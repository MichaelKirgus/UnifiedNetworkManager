import { poolTelemetry } from '../db';
import { LEADER_KEYS } from './leader';
import { initWorker, recordWorkerSkip, resetWorkerSkips, trackBeat } from './stats';
import { registerWorkerTrigger, unregisterWorkerTrigger } from './trigger';
import { getEffectiveSettingValue } from '../systemSettings';
import { BusyGuard, batchedDelete, retentionSweepBatchRows, runBoundedTx } from './retentionSweep';
import {
  DAY_MS,
  dailyPartitionDDL,
  dailyPartitionName,
  partitionEndMs,
  partitionNameDayStartMs,
  utcDayStartMs,
} from '../db/partitioning';

/**
 * Retention for syslog security-event rows (see routes/internal.ts
 * POST /plugin/security-events).
 *
 * The table is RANGE("tsMs")-partitioned by UTC day (converted from a plain
 * table at bootstrap — the old heap is kept as security_events_pre_partition).
 * The hourly sweep therefore:
 *
 *   1. ensures the daily partitions covering [cutoffDay .. today+2] (creating
 *      only the missing ones) so ingest never hits a routing gap,
 *   2. DROPs whole-day partitions whose upper bound is fully expired — the
 *      68 GB-backlog case that used to turn this sweep into ~9-minute
 *      batched-delete beats starving the connection pool (2026-12 incident),
 *   3. runs the batched delete as a fallback for rows partition drops cannot
 *      remove: expired rows inside the boundary day partition and
 *      out-of-window rows sitting in the DEFAULT partition (device clock skew).
 *
 * Partition maintenance is best-effort: if it fails (locks etc.) the sweep
 * logs and still enforces retention via the batched delete. Rows are cut by
 * `tsMs` (epoch ms of the syslog timestamp); unlike firewall_events there is
 * no NULL-ts fallback because ingest drops lines without a parseable
 * timestamp entirely.
 */

const SWEEP_INTERVAL_MS = 3_600_000; // hourly — same cadence as log retention
/** Daily partitions ensured past today (covers roll lag + near-future clock skew). */
const LOOKAHEAD_DAYS = 2;
/**
 * Time bounds for the partition-maintenance transaction. Empty-partition DDL
 * is milliseconds; a statement that exceeds 60 s is stuck behind lock
 * contention — abort it (runBoundedTx rolls back), warn, and retry next tick
 * instead of pinning a pooled connection like the 2026-12 stuck delete did.
 * (Postgres statement_timeout/lock_timeout bound each statement, not the
 * whole pass — a chain of sub-60 s statements is not capped in total.)
 */
export const SECURITY_EVENT_MAINTENANCE_STATEMENT_TIMEOUT_MS = 60_000;
export const SECURITY_EVENT_MAINTENANCE_LOCK_TIMEOUT_MS = 10_000;
/**
 * Time bounds for the batched security_events DELETE (the fallback path).
 * An indexed 5 000-row batch deletes in milliseconds; a statement exceeding
 * 120 s means the cutoff predicate is seq-scanning (missing/invalid index)
 * and must fail loudly. lock_timeout 10 s fails fast behind a long lock
 * instead of queueing behind it for hours — the 2026-12 stuck-delete shape.
 */
export const SECURITY_EVENT_DELETE_STATEMENT_TIMEOUT_MS = 120_000;
export const SECURITY_EVENT_DELETE_LOCK_TIMEOUT_MS = 10_000;
const sweepGuard = new BusyGuard();

/**
 * Ensures the daily partitions for [cutoffDay .. today+LOOKAHEAD_DAYS] and
 * drops whole-day partitions whose upper bound is fully before the cutoff.
 * The DEFAULT partition and any non-daily name are skipped automatically.
 *
 * Runs as ONE bounded transaction (runBoundedTx): the whole ensure+drop pass
 * shares the statement/lock timeouts, so a contended catalog read or DDL
 * aborts the pass instead of hanging. Each CREATE is wrapped in a savepoint:
 * a Postgres transaction that hit a statement error is aborted and refuses
 * every further statement, so the two tolerable per-day races below roll back
 * to their savepoint and continue — without that, one bad day would sink the
 * whole pass. Anything else rethrows (the sweep's best-effort catch contains
 * it and the batched delete still enforces retention).
 */
async function maintainPartitions(cutoffMs: number): Promise<void> {
  await runBoundedTx(
    poolTelemetry,
    {
      statementTimeoutMs: SECURITY_EVENT_MAINTENANCE_STATEMENT_TIMEOUT_MS,
      lockTimeoutMs: SECURITY_EVENT_MAINTENANCE_LOCK_TIMEOUT_MS,
    },
    async (client) => {
      // Child partitions of security_events (the `c` join is load-bearing —
      // without it the catalog read errors and NO maintenance happens).
      const found = await client.query(
        `SELECT c.relname AS name
         FROM pg_inherits i
         JOIN pg_class p ON p.oid = i.inhparent
         JOIN pg_class c ON c.oid = i.inhrelid
         WHERE p.relname = 'security_events' AND c.relkind = 'r'`
      );
      const existing = new Set<string>(found.rows.map((r: { name: unknown }) => String(r.name ?? '')));

      const cutoffDay = utcDayStartMs(cutoffMs);
      const today = utcDayStartMs(Date.now());
      const dayCount = Math.round((today - cutoffDay) / DAY_MS) + 1 + LOOKAHEAD_DAYS;
      for (let i = 0; i < dayCount; i++) {
        const dayStart = cutoffDay + i * DAY_MS;
        const name = dailyPartitionName('security_events', dayStart);
        if (existing.has(name)) continue;
        const savepoint = `sec_evt_${dayStart}`;
        await client.query(`SAVEPOINT ${savepoint}`);
        try {
          await client.query(dailyPartitionDDL('security_events', dayStart));
        } catch (err) {
          const code = (err as { code?: string }).code;
          const message = (err as Error).message ?? '';
          // (a) duplicate_object: a concurrent ensure won the race — the
          //     partition exists now, nothing left to do for this day.
          if (code === '23505') {
            await client.query(`ROLLBACK TO SAVEPOINT ${savepoint}`);
            continue;
          }
          // (b) DEFAULT still holds rows for this range (device clock skew
          //     parked them there): the partition cannot be attached until
          //     those rows are gone. Skip the day, keep the pass alive so
          //     FUTURE days still get created while the backlog drains.
          if (/would be violated by some row/.test(message)) {
            await client.query(`ROLLBACK TO SAVEPOINT ${savepoint}`);
            // eslint-disable-next-line no-console
            console.warn(
              `[security-event-retention] skipped partition ${name}: DEFAULT still holds rows for this range`
            );
            continue;
          }
          throw err; // unexpected — abort the whole pass (bounded tx rolls back)
        }
        await client.query(`RELEASE SAVEPOINT ${savepoint}`);
      }

      for (const name of existing) {
        const dayStart = partitionNameDayStartMs('security_events', name);
        if (dayStart === null) continue; // DEFAULT / pre_partition / malformed
        if (partitionEndMs(dayStart) <= cutoffMs) {
          await client.query(`DROP TABLE IF EXISTS ${name}`);
          // eslint-disable-next-line no-console
          console.log(`[security-event-retention] dropped expired partition ${name}`);
        }
      }
    }
  );
}

export async function sweepExpiredSecurityEvents(): Promise<void> {
  const retentionDays = Number(await getEffectiveSettingValue('securityEventRetentionDays')) || 7;
  const cutoffMs = Date.now() - retentionDays * 24 * 60 * 60 * 1000;

  // Partition maintenance runs FIRST and UNGUARDED: the delete guard exists
  // to stop stacked DELETEs, and a long delete must never be able to starve
  // maintenance (2026-12 incident: the guard was held for days while the
  // DEFAULT partition grew to ~134M rows). Maintenance is time-bounded
  // instead, and its failure is contained here so the delete still runs.
  try {
    await maintainPartitions(cutoffMs);
  } catch (err) {
    // Best-effort: the batched delete below still enforces retention.
    // eslint-disable-next-line no-console
    console.warn(
      '[security-event-retention] partition maintenance failed (falling back to batched delete):',
      (err as Error).message
    );
  }

  if (!sweepGuard.tryStart()) {
    // Previous DELETE still running — skip the delete this tick and record
    // the skip so a persistently stuck delete surfaces on the Workers page.
    recordWorkerSkip('securityEventRetention');
    return;
  }
  try {
    resetWorkerSkips('securityEventRetention');
    const batchRows = await retentionSweepBatchRows();
    const deleted = await batchedDelete(
      'security_events',
      '"tsMs" < $1',
      [cutoffMs],
      batchRows,
      poolTelemetry,
      {
        statementTimeoutMs: SECURITY_EVENT_DELETE_STATEMENT_TIMEOUT_MS,
        lockTimeoutMs: SECURITY_EVENT_DELETE_LOCK_TIMEOUT_MS,
      },
    );
    if (deleted > 0) {
      // eslint-disable-next-line no-console
      console.log(`[security-event-retention] swept ${deleted} row(s)`);
    }
  } finally {
    sweepGuard.end();
  }
}

/**
 * Starts the security-event retention sweep. Must be called only after the API
 * has bound its port (same rule as every other worker — see index.ts app.listen).
 */
export function startSecurityEventRetentionWorker(): () => void {
  initWorker('securityEventRetention', LEADER_KEYS.securityEventRetention);
  // eslint-disable-next-line no-console
  console.log('[security-event-retention] worker started (retention read live from Settings)');

  // First sweep runs immediately so stale rows from before the feature (or a
  // retention change) are cleaned up without waiting an hour.
  void trackBeat('securityEventRetention', sweepExpiredSecurityEvents).catch((err) => {
    // eslint-disable-next-line no-console
    console.error('[security-event-retention] initial sweep failed:', err);
  });

  const timer = setInterval(() => {
    void trackBeat('securityEventRetention', sweepExpiredSecurityEvents).catch((err) => {
      // eslint-disable-next-line no-console
      console.error('[security-event-retention] sweep failed:', err);
    });
  }, SWEEP_INTERVAL_MS);

  registerWorkerTrigger(
    'securityEventRetention',
    () => trackBeat('securityEventRetention', sweepExpiredSecurityEvents),
    SWEEP_INTERVAL_MS,
  );

  return () => {
    unregisterWorkerTrigger('securityEventRetention');
    clearInterval(timer);
  };
}