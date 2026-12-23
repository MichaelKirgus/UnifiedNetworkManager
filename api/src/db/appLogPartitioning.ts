import type { Pool } from 'pg';
import { DAY_MS, dailyPartitionDDL, utcDayStartMs } from './partitioning';

/**
 * Creates or heals the app-log tier-2 tables on the given pool.
 *
 * Shared by BOTH bootstraps (telemetry split, point 4): initDbSteps() runs it
 * against the core pool, initDbTelemetry() against the tier-2 pool — the same
 * statements both paths, so the instances can never drift (mirrors
 * securityEventsPartitioning.ts). Idempotent: every statement is guarded by
 * IF NOT EXISTS; an already-correct install is a no-op.
 *
 * Layout per spec §6.2 + the security_events precedent:
 *   - app_log_micro   RANGE("tsMs")   daily UTC-day partitions + DEFAULT
 *   - app_log_agg_5m  RANGE(bucket)   same daily scheme (bucket = window-start ms)
 *   - app_log_agg_1h  RANGE(bucket)   same
 * Retention = DROP whole expired daily partitions (ingest worker's hourly
 * sweep, flows.ts pattern) instead of churning a multi-GB heap with DELETEs.
 *
 * NO primary keys: Postgres requires every PK/unique constraint on a
 * partitioned table to include the partition key (the security_events
 * CI-smoke lesson). Dedupe for pull channels is watermark-guarded upstream
 * (app_log_cursors); push is at-least-once by design (plan SD8).
 *
 * The DEFAULT partition is the clock-skew safety net: parsed timestamps come
 * from DEVICE/app clocks, so rows outside every daily range must still be
 * accepted rather than poison a batched INSERT.
 */
export async function ensureAppLogPartitioning(p: Pool): Promise<void> {
  // Raw log rows. `level` is normalized to UNM levels (debug|info|warn|error)
  // by the parser registry; access-log fields stay NULL for non-access parsers.
  // `id` is a per-row uuid (crypto.randomUUID at map time) — NOT a primary key
  // (partitioned-table rule); it exists so the retention sweep's batchedDelete
  // (WHERE id IN (SELECT id ...)) works like every other tier-2 table.
  await p.query(`
    CREATE TABLE IF NOT EXISTS app_log_micro (
      id TEXT NOT NULL,
      "tsMs" BIGINT NOT NULL,
      "applicationId" TEXT NOT NULL,
      "deviceId" TEXT,
      "pluginId" TEXT,
      level TEXT NOT NULL DEFAULT 'info',
      "srcIp" TEXT,
      "user" TEXT,
      method TEXT,
      path TEXT,
      status INT,
      bytes BIGINT,
      message TEXT NOT NULL,
      extra TEXT NOT NULL DEFAULT '{}'
    )
    PARTITION BY RANGE ("tsMs")`);
  // 5-minute rollups: (applicationId, level) → count/bytesSum per window.
  await p.query(`
    CREATE TABLE IF NOT EXISTS app_log_agg_5m (
      bucket BIGINT NOT NULL,
      "applicationId" TEXT NOT NULL,
      level TEXT NOT NULL,
      count BIGINT NOT NULL DEFAULT 0,
      "bytesSum" BIGINT NOT NULL DEFAULT 0
    )
    PARTITION BY RANGE (bucket)`);
  // 1-hour rollups — same shape, coarser window.
  await p.query(`
    CREATE TABLE IF NOT EXISTS app_log_agg_1h (
      bucket BIGINT NOT NULL,
      "applicationId" TEXT NOT NULL,
      level TEXT NOT NULL,
      count BIGINT NOT NULL DEFAULT 0,
      "bytesSum" BIGINT NOT NULL DEFAULT 0
    )
    PARTITION BY RANGE (bucket)`);

  // app_log_micro indexes: BRIN tsMs (spec §6.2 — append-only monotonic time),
  // btree (applicationId, tsMs) for the read API's per-app cursor queries,
  // btree tsMs for range scans, GIN trgm message for ILIKE search (the same
  // treatment as security_events.message / plugin_logs.message).
  await p.query(`
    CREATE INDEX IF NOT EXISTS idx_app_log_micro_ts_brin
      ON app_log_micro USING brin ("tsMs")`);
  await p.query(`
    CREATE INDEX IF NOT EXISTS idx_app_log_micro_app_ts
      ON app_log_micro ("applicationId", "tsMs")`);
  await p.query(`
    CREATE INDEX IF NOT EXISTS idx_app_log_micro_ts
      ON app_log_micro ("tsMs")`);
  await p.query(`
    CREATE INDEX IF NOT EXISTS idx_app_log_micro_message_trgm
      ON app_log_micro USING gin (message gin_trgm_ops)`);
  // Unique indexes on partitioned tables must include the partition key —
  // bucket is in the key triple for both aggregates.
  await p.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS uq_app_log_agg_5m_app_level_bucket
      ON app_log_agg_5m ("applicationId", level, bucket)`);
  await p.query(`
    CREATE UNIQUE INDEX IF NOT EXISTS uq_app_log_agg_1h_app_level_bucket
      ON app_log_agg_1h ("applicationId", level, bucket)`);

  // DEFAULT partition + the first daily partitions, created at boot so ingest
  // never hits a routing gap. Best-effort: the hourly sweep retries
  // maintenance (flows.ts ensureFlowPartitions pattern).
  try {
    for (const table of ['app_log_micro', 'app_log_agg_5m', 'app_log_agg_1h']) {
      await p.query(
        `CREATE TABLE IF NOT EXISTS ${table}_default PARTITION OF ${table} DEFAULT`
      );
      for (let d = 0; d <= 2; d++) {
        await p.query(dailyPartitionDDL(table, utcDayStartMs(Date.now() + d * DAY_MS)));
      }
    }
  } catch (err) {
    // eslint-disable-next-line no-console
    console.warn(
      '[db] app_log initial partition ensure failed (sweep will retry):',
      (err as Error).message
    );
  }
}