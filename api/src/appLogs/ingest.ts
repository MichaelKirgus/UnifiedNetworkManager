import type { Pool } from 'pg';
import { isTelemetrySplit, pool, poolTelemetry } from '../db';
import { getEffectiveSettingValue } from '../systemSettings';
import { BusyGuard, batchedDelete, retentionSweepBatchRows } from '../workers/retentionSweep';
import { initWorker, trackBeat } from '../workers/stats';
import { registerWorkerTrigger, unregisterWorkerTrigger } from '../workers/trigger';
import { LEADER_KEYS } from '../workers/leader';
import {
  DAY_MS,
  dailyPartitionDDL,
  dailyPartitionName,
  partitionEndMs,
  partitionNameDayStartMs,
  utcDayStartMs,
} from '../db/partitioning';
import type { LogLevel, ParsedLogLine } from './parsers';

/**
 * App-log ingest pipeline (Plan 3 Task 3) — mirrors workers/flows.ts:
 *
 *   push/collect → bounded queue → 1s drain (batched multi-row INSERT)
 *                 → 60s rollup (5m + 1h upserts, idempotent)
 *                 → hourly partition sweep (ensure + DROP expired)
 *
 * No dedupe key on app_log_micro (plan SD8): pull channels are guarded
 * upstream by app_log_cursors watermarks; push is at-least-once. Rollups are
 * idempotent upserts, so a re-rolled window is harmless.
 *
 * Retention (spec §6.2): raw logs 7d, 5m rollups 30d, 1h rollups 90d — whole
 * daily partitions are DROPped (the security_events 68 GB-backlog lesson);
 * batched delete is the fallback for boundary-day + DEFAULT-partition rows.
 */

// ── Row shape ────────────────────────────────────────────────────────────────

export interface AppLogRow {
  id: string;
  tsMs: number;
  applicationId: string;
  deviceId: string | null;
  pluginId: string | null;
  level: LogLevel;
  srcIp: string | null;
  user: string | null;
  method: string | null;
  path: string | null;
  status: number | null;
  bytes: number | null;
  message: string;
  /** JSON-serialized residual fields (never raw objects). */
  extra: string;
}

/** Attach application/device context to a parsed line (parser stays context-free). */
export function mapParsedToRow(
  parsed: ParsedLogLine,
  ctx: { applicationId: string; deviceId: string | null; pluginId: string | null }
): AppLogRow {
  return {
    id: crypto.randomUUID(),
    tsMs: parsed.tsMs,
    applicationId: ctx.applicationId,
    deviceId: ctx.deviceId,
    pluginId: ctx.pluginId,
    level: parsed.level,
    srcIp: parsed.srcIp ?? null,
    user: parsed.user ?? null,
    method: parsed.method ?? null,
    path: parsed.path ?? null,
    status: parsed.status ?? null,
    bytes: parsed.bytes ?? null,
    message: parsed.message,
    extra: parsed.extra ? JSON.stringify(parsed.extra) : '{}',
  };
}

// ── Bounded queue (drop-oldest; mirrors flows.ts) ───────────────────────────

const MAX_QUEUE_ROWS = 100_000;
const INSERT_BATCH_SIZE = 5_000;
const INSERT_CHUNK_SIZE = 1_000;
const INSERT_COLS = 14;

let queueCap = MAX_QUEUE_ROWS;
const appLogQueue: AppLogRow[] = [];
let droppedRows = 0;
let insertedTotal = 0;
let lastInsertAtMs: number | null = null;
let drainLastError: { message: string; atMs: number } | null = null;
let drainInFlight = false;

/** Enqueue rows; when the cap is hit the OLDEST rows are dropped (backpressure). */
export function enqueueAppLogRows(rows: AppLogRow[]): number {
  let accepted = 0;
  for (const r of rows) {
    if (appLogQueue.length >= queueCap) {
      appLogQueue.shift();
      droppedRows++;
    }
    appLogQueue.push(r);
    accepted++;
  }
  return accepted;
}

export function appLogQueueStats(): {
  queued: number;
  dropped: number;
  inserted: number;
  lastError: string | null;
  lastInsertAtMs: number | null;
} {
  return {
    queued: appLogQueue.length,
    dropped: droppedRows,
    inserted: insertedTotal,
    lastError: drainLastError ? drainLastError.message : null,
    lastInsertAtMs,
  };
}

/** Test seam: reset queue state (optionally shrinking the cap). */
export function __resetAppLogQueueForTests(cap: number = MAX_QUEUE_ROWS): void {
  queueCap = cap;
  appLogQueue.length = 0;
  droppedRows = 0;
  insertedTotal = 0;
  lastInsertAtMs = null;
  drainLastError = null;
  drainInFlight = false;
}

async function insertChunk(p: Pool, chunk: AppLogRow[]): Promise<void> {
  const params: unknown[] = [];
  let n = 1;
  const values = chunk.map((r) => {
    params.push(
      r.id, r.tsMs, r.applicationId, r.deviceId, r.pluginId, r.level,
      r.srcIp, r.user, r.method, r.path, r.status, r.bytes, r.message, r.extra
    );
    return `($${n++}, $${n++}, $${n++}, $${n++}, $${n++}, $${n++}, $${n++}, $${n++}, $${n++}, $${n++}, $${n++}, $${n++}, $${n++}, $${n++})`;
  });
  await p.query(
    `INSERT INTO app_log_micro (id, "tsMs", "applicationId", "deviceId", "pluginId", level, "srcIp", "user", method, path, status, bytes, message, extra)
     VALUES ${values.join(', ')}`,
    params
  );
}

async function drainOnce(p: Pool): Promise<void> {
  if (appLogQueue.length === 0) return;
  const batch = appLogQueue.splice(0, Math.min(appLogQueue.length, INSERT_BATCH_SIZE));
  for (let i = 0; i < batch.length; i += INSERT_CHUNK_SIZE) {
    const chunk = batch.slice(i, i + INSERT_CHUNK_SIZE);
    try {
      await insertChunk(p, chunk);
      insertedTotal += chunk.length;
      lastInsertAtMs = Date.now();
    } catch (err) {
      // Re-queue the failed chunk at the FRONT so no data is lost; the next
      // drain retries. The error surfaces on the ingest stats endpoint.
      appLogQueue.unshift(...chunk);
      drainLastError = { message: (err as Error).message, atMs: Date.now() };
      break;
    }
  }
  // A fully drained queue clears the last error — a recovered pipeline must
  // not keep showing an old failure.
  if (appLogQueue.length === 0) drainLastError = null;
}

/** One drain at a time — when the DB is slow, timer beats skip instead of stacking insert storms. */
export async function drainAppLogQueue(p: Pool): Promise<void> {
  if (drainInFlight) return;
  drainInFlight = true;
  try {
    await drainOnce(p);
  } finally {
    drainInFlight = false;
  }
}

// ── Rollups (idempotent upserts; flows.ts cursor pattern) ───────────────────

export const FIVE_MIN_MS = 300_000;
export const ONE_HOUR_MS = 3_600_000;
const ROLLUP_MAX_CATCHUP_MS = 24 * 3_600_000; // never roll more than a day at once

export function bucketStartMs(tsMs: number, windowMs: number): number {
  return Math.floor(tsMs / windowMs) * windowMs;
}

/** Completed bucket starts in [fromMs, toMs] (bucket + window <= toMs), capped. */
export function completedBuckets(fromMs: number, toMs: number, windowMs: number, cap: number): number[] {
  const out: number[] = [];
  let b = bucketStartMs(fromMs, windowMs);
  while (b + windowMs <= toMs && out.length < cap) {
    out.push(b);
    b += windowMs;
  }
  return out;
}

/**
 * Roll up every completed 5m/1h window in [fromBucketMs, toBucketMs] into the
 * aggregate table. Idempotent: the unique index on (applicationId, level,
 * bucket) makes re-rolling a window a no-op upsert.
 */
export async function rollupWindow(
  p: Pool,
  table: 'app_log_agg_5m' | 'app_log_agg_1h',
  windowMs: number,
  fromBucketMs: number,
  toBucketMs: number
): Promise<number> {
  let rolled = 0;
  for (const b of completedBuckets(fromBucketMs, toBucketMs, windowMs, Number.MAX_SAFE_INTEGER)) {
    await p.query(
      `INSERT INTO ${table} (bucket, "applicationId", level, count, "bytesSum")
       SELECT ("tsMs" / $2) * $2, "applicationId", level, count(*)::bigint, coalesce(sum(bytes), 0)::bigint
       FROM app_log_micro
       WHERE "tsMs" >= $1 AND "tsMs" < $3
       GROUP BY 1, 2, 3
       ON CONFLICT ("applicationId", level, bucket)
       DO UPDATE SET count = EXCLUDED.count, "bytesSum" = EXCLUDED."bytesSum"`,
      [b, windowMs, b + windowMs]
    );
    rolled++;
  }
  return rolled;
}

// Cursor of the last bucket boundary already rolled up (flows.ts pattern): on
// a fresh start only NEW data rolls; a missed beat catches up on the next pass.
let lastRolled5mBucketMs = bucketStartMs(Date.now(), FIVE_MIN_MS);
let lastRolled1hBucketMs = bucketStartMs(Date.now(), ONE_HOUR_MS);

/** Advance both rollup cursors from `nowMs`, rolling every completed window since the last pass. */
export async function rollupDueWindows(p: Pool, nowMs: number): Promise<void> {
  const from5 = Math.max(lastRolled5mBucketMs, nowMs - ROLLUP_MAX_CATCHUP_MS);
  await rollupWindow(p, 'app_log_agg_5m', FIVE_MIN_MS, from5, nowMs);
  lastRolled5mBucketMs = bucketStartMs(nowMs, FIVE_MIN_MS);

  const from1h = Math.max(lastRolled1hBucketMs, nowMs - ROLLUP_MAX_CATCHUP_MS);
  await rollupWindow(p, 'app_log_agg_1h', ONE_HOUR_MS, from1h, nowMs);
  lastRolled1hBucketMs = bucketStartMs(nowMs, ONE_HOUR_MS);
}

// ── Partitions + retention (securityEventRetention.ts pattern) ──────────────

const LOOKAHEAD_DAYS = 2;
const sweepGuard = new BusyGuard();

/**
 * Ensure the daily partitions covering [cutoffDay .. today+LOOKAHEAD_DAYS] and
 * DROP whole-day partitions whose upper bound is fully before the cutoff.
 * The DEFAULT partition and any non-daily name are skipped automatically.
 */
export async function maintainAppLogPartitions(
  p: Pool,
  table: string,
  cutoffMs: number,
  nowMs: number
): Promise<void> {
  const found = await p.query(
    `SELECT c.relname AS name
     FROM pg_inherits i
     JOIN pg_class p ON p.oid = i.inhparent
     WHERE p.relname = $1 AND c.relkind = 'r'`,
    [table]
  );
  const existing = new Set<string>(
    found.rows.map((r: { name: unknown }) => String(r.name ?? ''))
  );

  const cutoffDay = utcDayStartMs(cutoffMs);
  const today = utcDayStartMs(nowMs);
  const dayCount = Math.round((today - cutoffDay) / DAY_MS) + 1 + LOOKAHEAD_DAYS;
  for (let i = 0; i < dayCount; i++) {
    const dayStart = cutoffDay + i * DAY_MS;
    if (existing.has(dailyPartitionName(table, dayStart))) continue;
    await p.query(dailyPartitionDDL(table, dayStart));
  }

  for (const name of existing) {
    const dayStart = partitionNameDayStartMs(table, name);
    if (dayStart === null) continue; // DEFAULT / malformed
    if (partitionEndMs(dayStart) <= cutoffMs) {
      await p.query(`DROP TABLE IF EXISTS ${name}`);
      // eslint-disable-next-line no-console
      console.log(`[app-log-retention] dropped expired partition ${name}`);
    }
  }
}

function activePool(): Pool {
  return isTelemetrySplit ? poolTelemetry : pool;
}

/**
 * Hourly sweep: maintain partitions for all three app-log tables, then run the
 * batched delete as a fallback for rows partition drops cannot remove (expired
 * rows inside the boundary-day partition + DEFAULT-partition rows from device
 * clock skew). Partition maintenance is best-effort — the delete still
 * enforces retention if it fails (locks etc.).
 */
export async function sweepAppLogs(): Promise<void> {
  if (!sweepGuard.tryStart()) return; // previous sweep still running — skip this tick
  try {
    const p = activePool();
    const nowMs = Date.now();
    const microDays = Number(await getEffectiveSettingValue('appLogRetentionDays')) || 7;
    const agg5mDays = Number(await getEffectiveSettingValue('appLogAgg5mRetentionDays')) || 30;
    const agg1hDays = Number(await getEffectiveSettingValue('appLogAgg1hRetentionDays')) || 90;
    const microCutoff = nowMs - microDays * DAY_MS;
    try {
      await maintainAppLogPartitions(p, 'app_log_micro', microCutoff, nowMs);
      await maintainAppLogPartitions(p, 'app_log_agg_5m', nowMs - agg5mDays * DAY_MS, nowMs);
      await maintainAppLogPartitions(p, 'app_log_agg_1h', nowMs - agg1hDays * DAY_MS, nowMs);
    } catch (err) {
      // Best-effort: the batched delete below still enforces retention.
      // eslint-disable-next-line no-console
      console.warn(
        '[app-log-retention] partition maintenance failed (falling back to batched delete):',
        (err as Error).message
      );
    }
    const batchRows = await retentionSweepBatchRows();
    const deleted = await batchedDelete('app_log_micro', '"tsMs" < $1', [microCutoff], batchRows, p);
    if (deleted > 0) {
      // eslint-disable-next-line no-console
      console.log(`[app-log-retention] swept ${deleted} row(s)`);
    }
  } finally {
    sweepGuard.end();
  }
}

// ── Worker ───────────────────────────────────────────────────────────────────

const DRAIN_INTERVAL_MS = 1_000;
const ROLLUP_INTERVAL_MS = 60_000;
const SWEEP_INTERVAL_MS = 3_600_000;

/**
 * Starts the app-log ingest worker (drain 1s / rollup 60s / retention 1h).
 * Must be called only after the API has bound its port (same rule as every
 * other worker — see index.ts app.listen), under runAsLeader.
 */
export function startAppLogIngestWorker(): () => void {
  initWorker('appLogIngest', LEADER_KEYS.appLogIngest);
  // eslint-disable-next-line no-console
  console.log('[app-log-ingest] worker started (drain 1s / rollup 60s / retention 1h)');

  const drainTimer = setInterval(() => {
    void trackBeat('appLogIngest', async () => {
      await drainAppLogQueue(activePool());
    }).catch((err) => {
      // eslint-disable-next-line no-console
      console.error('[app-log-ingest] drain failed:', err);
    });
  }, DRAIN_INTERVAL_MS);

  const rollupTimer = setInterval(() => {
    void trackBeat('appLogIngestRollup', async () => {
      await rollupDueWindows(activePool(), Date.now());
    }).catch((err) => {
      // eslint-disable-next-line no-console
      console.error('[app-log-ingest] rollup failed:', err);
    });
  }, ROLLUP_INTERVAL_MS);

  const sweepTimer = setInterval(() => {
    void trackBeat('appLogRetention', sweepAppLogs).catch((err) => {
      // eslint-disable-next-line no-console
      console.error('[app-log-retention] sweep failed:', err);
    });
  }, SWEEP_INTERVAL_MS);

  // First sweep runs immediately so stale rows from before the feature (or a
  // retention change) are cleaned up without waiting an hour.
  void trackBeat('appLogRetention', sweepAppLogs).catch((err) => {
    // eslint-disable-next-line no-console
    console.error('[app-log-retention] initial sweep failed:', err);
  });

  registerWorkerTrigger(
    'appLogIngest',
    () => trackBeat('appLogIngest', async () => { await drainAppLogQueue(activePool()); }),
    DRAIN_INTERVAL_MS
  );

  return () => {
    unregisterWorkerTrigger('appLogIngest');
    clearInterval(drainTimer);
    clearInterval(rollupTimer);
    clearInterval(sweepTimer);
  };
}