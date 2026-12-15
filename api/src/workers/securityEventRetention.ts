import { poolTelemetry } from '../db';
import { LEADER_KEYS } from './leader';
import { initWorker, trackBeat } from './stats';
import { registerWorkerTrigger, unregisterWorkerTrigger } from './trigger';
import { getEffectiveSettingValue } from '../systemSettings';
import { BusyGuard, batchedDelete, retentionSweepBatchRows } from './retentionSweep';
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
const sweepGuard = new BusyGuard();

/**
 * Ensures the daily partitions for [cutoffDay .. today+LOOKAHEAD_DAYS] and
 * drops whole-day partitions whose upper bound is fully before the cutoff.
 * The DEFAULT partition and any non-daily name are skipped automatically.
 */
async function maintainPartitions(cutoffMs: number): Promise<void> {
  const found = await poolTelemetry.query(
    `SELECT c.relname AS name
     FROM pg_inherits i
     JOIN pg_class p ON p.oid = i.inhparent
     WHERE p.relname = 'security_events' AND c.relkind = 'r'`
  );
  const existing = new Set<string>(found.rows.map((r: { name: unknown }) => String(r.name ?? '')));

  const cutoffDay = utcDayStartMs(cutoffMs);
  const today = utcDayStartMs(Date.now());
  const dayCount = Math.round((today - cutoffDay) / DAY_MS) + 1 + LOOKAHEAD_DAYS;
  for (let i = 0; i < dayCount; i++) {
    const dayStart = cutoffDay + i * DAY_MS;
    if (existing.has(dailyPartitionName('security_events', dayStart))) continue;
    await poolTelemetry.query(dailyPartitionDDL('security_events', dayStart));
  }

  for (const name of existing) {
    const dayStart = partitionNameDayStartMs('security_events', name);
    if (dayStart === null) continue; // DEFAULT / pre_partition / malformed
    if (partitionEndMs(dayStart) <= cutoffMs) {
      await poolTelemetry.query(`DROP TABLE IF EXISTS ${name}`);
      // eslint-disable-next-line no-console
      console.log(`[security-event-retention] dropped expired partition ${name}`);
    }
  }
}

export async function sweepExpiredSecurityEvents(): Promise<void> {
  if (!sweepGuard.tryStart()) return; // previous sweep still running — skip this tick
  try {
    const retentionDays = Number(await getEffectiveSettingValue('securityEventRetentionDays')) || 7;
    const cutoffMs = Date.now() - retentionDays * 24 * 60 * 60 * 1000;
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
    const batchRows = await retentionSweepBatchRows();
    const deleted = await batchedDelete('security_events', '"tsMs" < $1', [cutoffMs], batchRows, poolTelemetry);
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