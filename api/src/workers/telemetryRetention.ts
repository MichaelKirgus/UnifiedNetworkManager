import { LEADER_KEYS } from './leader';
import { initWorker, trackBeat } from './stats';
import { registerWorkerTrigger, unregisterWorkerTrigger } from './trigger';
import { getEffectiveSettingValue } from '../systemSettings';
import { poolTelemetry } from '../db';
import { BusyGuard, batchedDelete, retentionSweepBatchRows } from './retentionSweep';
import {
  DAY_MS,
  dailyPartitionDDLText,
  dailyPartitionName,
  defaultPartitionDDLText,
  partitionNameDayStartMs,
  utcDayStartMs,
} from '../db/partitioning';
import { DEFAULT_HORIZON_DAYS } from '../db/telemetryPartitioning';

/**
 * Retention for raw telemetry snapshots (see workers/telemetry.ts).
 *
 * Telemetry is the fastest-growing table in the system — one row per plugin
 * assignment per poll beat (~10 KB each with metrics + descriptors). Without
 * retention, 200 devices × 2 plugins at a 30s beat writes ~1.15M rows/day and
 * tens of GB/month; VACUUM pressure, bloat and backup size all degrade over
 * months even though every READ stays fast (the per-device index serves the
 * history endpoint).
 *
 * Telemetry is RANGE-partitioned by UTC day on "collectedAt" (converted at
 * bootstrap; the pre-conversion heap is kept as telemetry_pre_partition), so
 * the hourly sweep is now SELF-HEALING and DROP-FIRST:
 *
 *   0. ensures the partition horizon (relkind-gated: ONLY when `telemetry`
 *      is a partitioned table) — recreates the DEFAULT partition plus the
 *      daily partitions today..today+2 when missing, so a box up for days
 *      without a restart never accumulates rows in telemetry_default. The
 *      step is best-effort: on failure the sweep warns and continues, and
 *      on a plain (single-instance) heap it is skipped entirely;
 *   1. lists the child partitions of `telemetry` and DROPs each whole-day
 *      partition whose upper bound is fully past the cutoff — an instant,
 *      metadata-only operation instead of chipping at a huge expired backlog
 *      in delete batches;
 *   2. keeps the ORIGINAL batched cutoff DELETE unchanged as the fallback
 *      path: it covers expired rows inside the boundary day and out-of-window
 *      rows in telemetry_default (device clock skew). On a NOT-partitioned
 *      (plain) table the partition listing comes back empty and the sweep is
 *      byte-identical to the pre-partitioning behavior. Post-conversion the
 *      detached telemetry_pre_partition heap is NOT aged by this
 *      parent-targeted DELETE — it is a frozen snapshot removed only by a
 *      manual DROP (see the operator runbook).
 *
 * ISO-8601 strings compare correctly lexicographically, so a plain string
 * comparison is safe against the TEXT timestamp column in the fallback.
 *
 * The normalized inventory tables (networks/hosts/tunnels/routes/wifi) are NOT
 * touched here — they carry their own 24h stale sweep in workers/telemetry.ts
 * and hold only current-state rows, not history.
 */

const SWEEP_INTERVAL_MS = 3_600_000; // hourly — same cadence as log retention
const sweepGuard = new BusyGuard();

/**
 * Drops whole-day partitions of `telemetry` whose upper bound (dayStart +
 * DAY_MS) is fully at or past `cutoffMs`. Names come from the pg_inherits/
 * pg_class catalog and are re-validated through partitionNameDayStartMs
 * before reaching any DDL — telemetry_default, telemetry_pre_partition and
 * malformed names parse to null and are NEVER dropped, so no raw DB string is
 * ever interpolated into SQL beyond the validated `${table}_YYYYMMDD` shape.
 * A partially expired day (upper bound still after the cutoff) is kept — the
 * batched DELETE removes its expired rows instead.
 */
async function dropExpiredTelemetryPartitions(cutoffMs: number): Promise<void> {
  // Child partitions of telemetry (the flows.ts pattern). On a plain,
  // not-yet-partitioned table this returns zero rows — no DROPs, no error.
  const found = await poolTelemetry.query(
    `SELECT c.relname AS name
     FROM pg_inherits i
     JOIN pg_class p ON p.oid = i.inhparent
     JOIN pg_class c ON c.oid = i.inhrelid
     WHERE p.relname = 'telemetry' AND c.relkind = 'r'`,
  );
  for (const r of found.rows as Array<{ name: unknown }>) {
    const name = String(r.name ?? '');
    const day = partitionNameDayStartMs('telemetry', name);
    if (day === null) continue; // DEFAULT / pre_partition / malformed
    if (day + DAY_MS <= cutoffMs) {
      await poolTelemetry.query(`DROP TABLE IF EXISTS ${name}`);
      const daysPast = Math.round((cutoffMs - day) / DAY_MS);
      // eslint-disable-next-line no-console
      console.log(
        `[telemetry-retention] dropped expired partition ${name} (${daysPast} day(s) past retention)`,
      );
    }
  }
}

/**
 * Self-healing horizon ensure (2026-12-30 Task 5 fix): recreates missing
 * telemetry partitions so a box up for days without a restart does not route
 * new rows into telemetry_default. Mirrors the boot ensure
 * (db/telemetryPartitioning.ts) and the security_events maintainPartitions
 * doctrine — WITHOUT the bounded transaction: the CREATEs run in autocommit
 * with the boot ensure's per-statement tolerance, and the sweep's best-effort
 * outer catch is the safety valve (the batched delete still enforces
 * retention if this whole step fails).
 *
 * Relkind-gated: the retention worker is started in ALL modes (index.ts), and
 * on a single-instance install `telemetry` is a plain heap (relkind 'r') —
 * firing `CREATE TABLE … PARTITION OF telemetry` at it would error every
 * tick. The probe uses the SAME catalog query as the boot ensure; anything
 * other than 'p' (or a failed probe) skips the ensure entirely, so
 * single-instance behavior is byte-identical to the pre-fix sweep.
 *
 * Horizon: DEFAULT partition + daily partitions today..today+
 * DEFAULT_HORIZON_DAYS — the same set the boot ensure creates (it does NOT
 * recreate the parent table or the tier-2 indexes; those are boot-only).
 * Only MISSING partitions are created (the catalog listing is checked
 * first); the DDL itself is the IF-NOT-EXISTS form from
 * db/partitioning.ts, so no raw DB string is ever interpolated.
 */
async function ensureTelemetryHorizon(): Promise<void> {
  // (a) relkind probe — same pg_class+pg_namespace join as the boot ensure,
  // scoped to public.telemetry. A failed catalog read skips the ensure.
  let relkind: string | undefined;
  try {
    const kindRes = await poolTelemetry.query(
      `SELECT c.relkind FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
       WHERE n.nspname = 'public' AND c.relname = 'telemetry'`
    );
    const rows = (kindRes.rows ?? []) as Array<{ relkind?: string }>;
    if (rows.length > 0) relkind = rows[0].relkind;
  } catch (err) {
    // Probe failed — skip the ensure (same doctrine as the boot ensure's
    // probe-failure warn); the DROP + fallback below are intact.
    // eslint-disable-next-line no-console
    console.warn(
      '[telemetry-retention] telemetry relkind probe failed — horizon ensure skipped:',
      (err as Error).message,
    );
    return;
  }
  if (relkind !== 'p') return; // plain heap (single-instance) — nothing to ensure

  // (b) Existing children — skip days that already have a partition.
  const found = await poolTelemetry.query(
    `SELECT c.relname AS name
     FROM pg_inherits i
     JOIN pg_class p ON p.oid = i.inhparent
     JOIN pg_class c ON c.oid = i.inhrelid
     WHERE p.relname = 'telemetry' AND c.relkind = 'r'`
  );
  const existing = new Set(
    ((found.rows ?? []) as Array<{ name: unknown }>).map((r) => String(r.name ?? '')),
  );

  // (c) Per-CREATE tolerance, identical to the boot ensure's createPartition
  // closure (telemetryPartitioning.ts): 23505 = a concurrent ensure won the
  // race; the DEFAULT-constraint violation "would be violated by some row"
  // (SQLSTATE 23514 in real PG; the MESSAGE match is the primary guard) =
  // DEFAULT still holds rows for that range — skip the day, keep the pass
  // alive so later days are still created. Anything else PROPAGATES to the
  // sweep's best-effort catch.
  const createPartition = async (ddl: string, label: string): Promise<void> => {
    try {
      await poolTelemetry.query(ddl);
    } catch (err) {
      const code = (err as { code?: string }).code;
      const message = (err as Error).message ?? '';
      if (code === '23505' || /would be violated by some row/.test(message)) {
        // eslint-disable-next-line no-console
        console.warn(`[telemetry-retention] skipped partition ${label}: ${message}`);
        return;
      }
      throw err; // unexpected — the sweep's best-effort catch owns it
    }
  };

  if (!existing.has('telemetry_default')) {
    await createPartition(defaultPartitionDDLText('telemetry'), 'telemetry_default');
  }
  for (let d = 0; d <= DEFAULT_HORIZON_DAYS; d++) {
    const dayStart = utcDayStartMs(Date.now() + d * DAY_MS);
    const name = dailyPartitionName('telemetry', dayStart);
    if (existing.has(name)) continue;
    await createPartition(dailyPartitionDDLText('telemetry', dayStart), name);
  }
}

export async function sweepExpiredTelemetry(): Promise<void> {
  if (!sweepGuard.tryStart()) return; // previous sweep still running — skip this tick
  try {
    const retentionDays = Number(await getEffectiveSettingValue('telemetryRetentionDays')) || 7;
    const cutoffMs = Date.now() - retentionDays * DAY_MS;
    const cutoff = new Date(cutoffMs).toISOString();

    // Self-healing horizon ensure FIRST: recreate missing partitions (only
    // when the table is partitioned). Best-effort — on failure the DROP +
    // batched delete below still enforce retention.
    try {
      await ensureTelemetryHorizon();
    } catch (err) {
      // eslint-disable-next-line no-console
      console.warn(
        '[telemetry-retention] partition horizon ensure failed (continuing with drops + batched delete):',
        (err as Error).message,
      );
    }

    // DROP-first: cheap metadata-only removal of whole expired days.
    // Best-effort — if the catalog read or a DROP fails (locks etc.) the
    // batched delete below still enforces retention.
    try {
      await dropExpiredTelemetryPartitions(cutoffMs);
    } catch (err) {
      // eslint-disable-next-line no-console
      console.warn(
        '[telemetry-retention] partition drops failed (falling back to batched delete):',
        (err as Error).message,
      );
    }

    // Fallback (UNCHANGED shape): batched cutoff DELETE covering the
    // boundary day and DEFAULT-partition stragglers. On a plain
    // (not-partitioned) table this ages the whole heap, exactly as before
    // partitioning. The detached telemetry_pre_partition heap is NOT touched
    // by this parent-targeted DELETE — it is a frozen snapshot removed only
    // by a manual DROP (see the operator runbook).
    const batchRows = await retentionSweepBatchRows();
    const deleted = await batchedDelete('telemetry', '"collectedAt" < $1', [cutoff], batchRows, poolTelemetry);
    if (deleted > 0) {
      // eslint-disable-next-line no-console
      console.log(`[telemetry-retention] swept ${deleted} snapshot(s)`);
    }
  } finally {
    sweepGuard.end();
  }
}

/**
 * Starts the telemetry retention sweep. Must be called only after the API has
 * bound its port (same rule as every other worker — see index.ts app.listen).
 */
export function startTelemetryRetentionWorker(): () => void {
  initWorker('telemetryRetention', LEADER_KEYS.telemetryRetention);
  // eslint-disable-next-line no-console
  console.log('[telemetry-retention] worker started (retention read live from Settings)');

  // First sweep runs immediately so stale rows from before the feature (or a
  // retention change) are cleaned up without waiting an hour.
  void trackBeat('telemetryRetention', sweepExpiredTelemetry).catch((err) => {
    // eslint-disable-next-line no-console
    console.error('[telemetry-retention] initial sweep failed:', err);
  });

  const timer = setInterval(() => {
    void trackBeat('telemetryRetention', sweepExpiredTelemetry).catch((err) => {
      // eslint-disable-next-line no-console
      console.error('[telemetry-retention] sweep failed:', err);
    });
  }, SWEEP_INTERVAL_MS);

  registerWorkerTrigger('telemetryRetention', () => trackBeat('telemetryRetention', sweepExpiredTelemetry), SWEEP_INTERVAL_MS);

  return () => {
    unregisterWorkerTrigger('telemetryRetention');
    clearInterval(timer);
  };
}
