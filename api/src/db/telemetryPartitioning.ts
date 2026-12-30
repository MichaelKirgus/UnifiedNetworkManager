import type { Pool } from 'pg';
import {
  DAY_MS,
  dailyPartitionDDLText,
  dailyPartitionName,
  defaultPartitionDDLText,
  utcDayStartMs,
} from './partitioning';

/**
 * Creates or heals the partitioned telemetry table on the given (tier-2) pool.
 *
 * Mirrors db/securityEventsPartitioning.ts (same contract, new module — no
 * security_events internals imported): relkind-gated best-effort conversion →
 * rename the heap aside → empty partitioned parent → DEFAULT partition →
 * future daily partitions → tier-2 indexes. Tier-2 only: every statement goes
 * through the pool passed in (callers use poolTelemetry); the core pool is
 * untouched.
 *
 * telemetry became RANGE("collectedAt")-partitioned by UTC day (2026-12
 * telemetry-partitioning plan): retention DROPs whole expired days instead of
 * batched DELETEs churning the system's fastest-growing heap. An existing
 * plain table is renamed aside — data preserved for inspection/rollback — and
 * the partitioned parent below is created empty; there is NO data copy.
 * Best-effort throughout: a failed rename (e.g. an unexpected lock) leaves the
 * plain table in place and the batched-delete retention fallback still works
 * on it; boot must never die on any of this.
 */

/** Daily-partition lookahead: today .. today+2 — the same horizon the
 * security_events ensure uses (its `d <= 2` loop). Exported so the hourly
 * retention sweep's horizon-ensure step (workers/telemetryRetention.ts)
 * mirrors the boot horizon from a single source of truth. */
export const DEFAULT_HORIZON_DAYS = 2;

export interface EnsureTelemetryPartitionOptions {
  /** Number of days beyond today to pre-create (default 2 → 3 partitions). */
  horizonDays?: number;
}

export async function ensureTelemetryPartitions(
  p: Pool,
  opts: EnsureTelemetryPartitionOptions = {},
): Promise<void> {
  const horizonDays = opts.horizonDays ?? DEFAULT_HORIZON_DAYS;

  // (a) relkind probe — same pg_class+pg_namespace join as the
  // security_events ensure, scoped to public.telemetry. A failed catalog read
  // skips the conversion (relkind stays undefined → the full creation path
  // runs, which is a no-op over an existing table); boot continues either way.
  let relkind: string | undefined;
  try {
    const kindRes = await p.query(
      `SELECT c.relkind FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
       WHERE n.nspname = 'public' AND c.relname = 'telemetry'`
    );
    if (kindRes.rows.length > 0) relkind = kindRes.rows[0].relkind;
  } catch (err) {
    // eslint-disable-next-line no-console
    console.warn(
      '[db-telemetry] telemetry relkind probe failed — conversion skipped:',
      (err as Error).message
    );
  }

  // (b) Conversion: an existing plain table ('r') is renamed aside — data
  // preserved for inspection/rollback — in its OWN try/catch. A failed rename
  // (e.g. a lock held by a long query) leaves the plain table in place; the
  // retention fallback (batched delete) still works on it. CONTINUE either
  // way — boot must not die here. An already-partitioned table ('p') skips
  // the conversion entirely (idempotent restart).
  if (relkind === 'r') {
    try {
      await p.query(`ALTER TABLE telemetry RENAME TO telemetry_pre_partition`);
      // eslint-disable-next-line no-console
      console.log(
        '[db-telemetry] telemetry converted to a partitioned table — previous data kept in ' +
          'telemetry_pre_partition (inspect, then DROP TABLE when satisfied)'
      );
    } catch (err) {
      // eslint-disable-next-line no-console
      console.warn(
        '[db-telemetry] telemetry partition conversion skipped:',
        (err as Error).message
      );
    }
  }

  // (c) The partitioned parent — only when the table is not already
  // partitioned ('p' → conversion done, straight to dailies/indexes). Columns
  // mirror db/schema.ts:817-829 exactly; schema.ts is NOT modified (it
  // describes the pre-conversion heap form).
  if (relkind !== 'p') {
    await p.query(`
      CREATE TABLE IF NOT EXISTS telemetry (
        -- NO PRIMARY KEY here: Postgres requires every PK/unique constraint on a
        -- partitioned table to include the partition key (collectedAt) — "id
        -- TEXT PRIMARY KEY" aborts startup. Column list mirrors db/schema.ts:817-829
        -- exactly; schema.ts keeps .primaryKey() on id because it describes the
        -- pre-conversion heap form (precedent comment:
        -- db/securityEventsPartitioning.ts:62-67).
        id TEXT NOT NULL,
        "deviceId" TEXT NOT NULL,
        "pluginId" TEXT,
        "collectedAt" TEXT NOT NULL,
        health TEXT NOT NULL DEFAULT 'unknown',
        "healthReasons" TEXT,
        metrics TEXT NOT NULL DEFAULT '{}',
        "metricDescriptors" TEXT
      )
      PARTITION BY RANGE ("collectedAt")`);
  }

  // (d)+(e) DEFAULT partition + daily partitions today..today+horizonDays, so
  // ingest never hits a routing gap. The DEFAULT partition is the safety net
  // for device clock skew and anomalous collectedAt values: rows outside every
  // daily range must still be accepted rather than poison a batched INSERT;
  // the retention fallback (batched delete) covers them past the cutoff.
  //
  // Per-CREATE tolerance (house pattern, security_events 2026-12-30): these
  // CREATEs run in autocommit, so tolerance is a plain per-statement
  // try/catch + continue. Two error classes are tolerated: 23505
  // (duplicate_object — a concurrent ensure won the race) and the
  // DEFAULT-constraint violation "updated partition constraint for default
  // partition … would be violated by some row" (SQLSTATE 23514 in real PG;
  // the MESSAGE match is the primary guard regardless of code). Without this,
  // a restart while rows sit in DEFAULT aborts the loop and leaves later days
  // uncreated. Anything else PROPAGATES — the retry wrapper's job.
  const createPartition = async (ddl: string, label: string): Promise<void> => {
    try {
      await p.query(ddl);
    } catch (err) {
      const code = (err as { code?: string }).code;
      const message = (err as Error).message ?? '';
      if (code === '23505' || /would be violated by some row/.test(message)) {
        // eslint-disable-next-line no-console
        console.warn(`[db-telemetry] skipped partition ${label}: ${message}`);
        return;
      }
      throw err; // unexpected — the retry wrapper owns it
    }
  };
  await createPartition(defaultPartitionDDLText('telemetry'), 'telemetry_default');
  for (let d = 0; d <= horizonDays; d++) {
    const dayStart = utcDayStartMs(Date.now() + d * DAY_MS);
    await createPartition(
      dailyPartitionDDLText('telemetry', dayStart),
      dailyPartitionName('telemetry', dayStart)
    );
  }

  // (f) C1 fix (2026-12-30 whole-branch review): FREE the stranded
  // idx_telemetry_* index names before the parent's CREATE INDEX IF NOT
  // EXISTS below. PG keeps index names across a table rename, so after
  // step (b) the heap's indexes moved to telemetry_pre_partition WITH
  // their names — both `CREATE INDEX IF NOT EXISTS` would then silently
  // no-op (names are unique per schema and IF NOT EXISTS matches by name)
  // and the partitioned parent would end up with ZERO indexes: a read
  // regression worse than the pre-feature heap on tier-2 upgrades.
  //
  // UNCONDITIONAL — NOT inside the relkind==='r' branch: on a crash between
  // the table rename and the index CREATEs a restart sees relkind 'p' (or
  // undefined, telemetry renamed away) yet the names are still stranded on
  // the heap; only an unconditional probe-then-free heals that. IDEMPOTENT:
  // steady state probes find the indexes on the parent → no free → the
  // IF NOT EXISTS CREATEs no-op. An index already correctly on the parent
  // is never freed.
  //
  // Free approach: RENAME-ASIDE (preferred over DROP — it keeps the heap's
  // indexes alive while the heap is still a queryable inspect-then-DROP
  // snapshot, and mirrors the radpostauth rename-aside idiom at
  // db.ts:714-738). A stale `<name>_pre_partition` target from a partial
  // previous run is dropped first so the rename cannot fail on 42P07.
  // Best-effort like the surrounding conversion: a failing free must not
  // abort boot (the retention fallback still works) — log a clear warning,
  // because a failed free leaves the parent un-indexed.
  const TIER2_INDEX_NAMES = [
    'idx_telemetry_collected_at',
    'idx_telemetry_device_plugin_collected',
  ] as const;
  for (const indexName of TIER2_INDEX_NAMES) {
    try {
      const ownerRes = await p.query(
        `SELECT tablename FROM pg_indexes
         WHERE schemaname = 'public' AND indexname = '${indexName}'`
      );
      const owner: string | undefined = ownerRes.rows[0]?.tablename;
      // Name absent (fresh install) or already on the parent (steady state /
      // healed run) → nothing to free.
      if (owner === undefined || owner === 'telemetry') continue;
      const asideName = `${indexName}_pre_partition`;
      // Stale target from a partial previous run: drop it so the rename
      // below cannot collide (42P07).
      await p.query(`DROP INDEX IF EXISTS ${asideName}`);
      await p.query(
        `ALTER INDEX IF EXISTS ${indexName} RENAME TO ${asideName}`
      );
      // eslint-disable-next-line no-console
      console.log(
        `[db-telemetry] freed stranded index ${indexName} (was owned by ${owner}) — renamed to ${asideName}; recreating on the partitioned parent`
      );
    } catch (err) {
      // eslint-disable-next-line no-console
      console.warn(
        `[db-telemetry] failed to free stranded index ${indexName} — the partitioned parent may stay un-indexed:`,
        (err as Error).message
      );
    }
  }

  // (g) Tier-2 indexes — idx_telemetry_collected_at byte-identical to the
  // db/tier2Indexes.ts TIER2_INDEX_DDL entry; idx_telemetry_device_plugin_collected
  // per db/schema.ts:832-833 (same name + column order). Partitioned indexes
  // propagate to the partitions automatically. Step (f) above guarantees the
  // names are free, so these CREATEs land on the parent instead of no-oping.
  await p.query(`CREATE INDEX IF NOT EXISTS idx_telemetry_collected_at
      ON telemetry ("collectedAt")`);
  await p.query(`CREATE INDEX IF NOT EXISTS idx_telemetry_device_plugin_collected
      ON telemetry ("deviceId", "pluginId", "collectedAt")`);
}

/** Default retry schedule for the boot ensure: 6 attempts — 1 initial + 5
 * retries — spanning ~8.5 minutes total wait, enough to cover a telemetry
 * container starting up to that long after the API (identical to the
 * security_events wrapper). */
export const DEFAULT_TELEMETRY_ENSURE_DELAYS_MS: readonly number[] = [
  10_000, 30_000, 60_000, 120_000, 300_000,
];

export interface EnsureTelemetryRetryOptions {
  attempts?: number;
  delaysMs?: readonly number[];
  sleep?: (ms: number) => Promise<void>;
  run?: typeof ensureTelemetryPartitions;
}

/**
 * Boot-time wrapper around {@link ensureTelemetryPartitions} with bounded
 * retries and backoff (contract identical to the security_events wrapper).
 *
 * A slow-starting database must not leave telemetry unpartitioned until the
 * hourly retention sweep runs; the wrapper retries with backoff and —
 * critically — RESOLVES even after the final failure (boot must never die on
 * this): the hourly sweep is the safety net. Adds NO new DDL — same statements
 * as the wrapped ensure. `run` and `sleep` are injectable seams so tests can
 * drive the retry loop without module mocking or fake timers.
 */
export async function ensureTelemetryPartitionsWithRetry(
  p: Pool,
  opts: EnsureTelemetryRetryOptions = {},
): Promise<void> {
  const attempts = opts.attempts ?? DEFAULT_TELEMETRY_ENSURE_DELAYS_MS.length + 1;
  const delaysMs = opts.delaysMs ?? DEFAULT_TELEMETRY_ENSURE_DELAYS_MS;
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  const run = opts.run ?? ensureTelemetryPartitions;
  let lastMessage = 'unknown error';
  for (let attempt = 1; attempt <= attempts; attempt++) {
    try {
      await run(p);
      return;
    } catch (err) {
      lastMessage = (err as Error).message ?? String(err);
      // eslint-disable-next-line no-console
      console.warn(
        `[db-telemetry] telemetry partition ensure attempt ${attempt}/${attempts} failed: ${lastMessage}`,
      );
      if (attempt < attempts) {
        await sleep(delaysMs[attempt - 1] ?? delaysMs[delaysMs.length - 1] ?? 0);
      }
    }
  }
  // Boot must never die here: the hourly retention sweep retries maintenance.
  // eslint-disable-next-line no-console
  console.warn(
    `[db-telemetry] telemetry partition ensure gave up after ${attempts} attempts (hourly sweep will retry): ${lastMessage}`,
  );
}