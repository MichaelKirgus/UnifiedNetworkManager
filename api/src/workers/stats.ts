import type { Pool } from 'pg';
import { isTelemetrySplit, pool, poolTelemetry } from '../db';

/**
 * In-process observability for the worker infrastructure (Workers page).
 *
 * Every leader-gated worker registers here and reports its beat cadence,
 * leadership transitions, and errors. State is per-instance by design — the
 * status endpoint answers "what is THIS replica doing", which is exactly what
 * an operator needs when debugging HA behavior. A small ring buffer of events
 * (leadership acquired/lost, beat failures) gives a recent audit trail without
 * persisting anything.
 */

export interface WorkerRuntime {
  name: string;
  leaderKey: number;
  /** true while this instance holds the advisory lock for this worker. */
  isLeader: boolean;
  becameLeaderAt: string | null;
  beatsCompleted: number;
  lastBeatStartedAt: string | null;
  lastBeatFinishedAt: string | null;
  lastBeatDurationMs: number | null;
  beatErrors: number;
  lastError: string | null;
  /** Nominal beat period in milliseconds (null when unknown / not scheduled). */
  periodMs: number | null;
  /** Estimated next scheduled execution (ISO), or null when unscheduled. */
  nextBeatAt: string | null;
  /**
   * Guard-skip counters — attached by getWorkerRuntimes() ONLY when the worker
   * has skipped at least one cycle (Task 4 status visibility). Absent for
   * healthy workers so existing Workers-page payloads serialize unchanged.
   */
  skippedOverlaps?: { total: number; consecutive: number };
}

export interface TelemetryCycleStats {
  /** Completed /monitoring polls (all time since worker start). */
  cyclesCompleted: number;
  /** Beats skipped because the previous cycle was still running (cycle guard). */
  cyclesSkippedOverlap: number;
  devicesPolledLastCycle: number;
  assignmentsPolledLastCycle: number;
  lastCycleDurationMs: number | null;
  /** /monitoring calls currently in flight (dispatcher budget gauge). */
  pollsInFlight: number;
  /** Successful + failed polls completed in the trailing 60 s. */
  pollsPerMinute: number;
  /** Assignments whose metrics deadline has passed but are waiting for a free slot. */
  overdueWaiting: number;
  /** Duration of the most recent single /monitoring call (ms). */
  lastPollDurationMs: number | null;
  /**
   * Polls skipped because an infra dependency (secrets broker / DB) failed
   * — NO device signal was gathered. Rising during flow/syslog ingest
   * pressure means status decisions are being made on stale data.
   */
  pollsSkippedInfra: number;
  /**
   * DB writes that failed although the device answered fine (telemetry row
   * insert / devices.status persist). Data loss indicator under DB pressure;
   * never a device-health signal.
   */
  persistFailures: number;
}

export type SystemEventType =
  | 'leadership-acquired'
  | 'leadership-lost'
  | 'worker-started'
  | 'beat-error'
  /** A beat fired manually from the Workers & HA page (Workers → "Run now"). */
  | 'manual-trigger';

export interface SystemEvent {
  id: number;
  at: string;
  type: SystemEventType;
  worker: string | null;
  message: string;
}

const runtimes = new Map<string, WorkerRuntime>();
const events: SystemEvent[] = [];
let nextEventId = 1;
const MAX_EVENTS = 200;

export const telemetryStats: TelemetryCycleStats = {
  cyclesCompleted: 0,
  cyclesSkippedOverlap: 0,
  devicesPolledLastCycle: 0,
  assignmentsPolledLastCycle: 0,
  lastCycleDurationMs: null,
  pollsInFlight: 0,
  pollsPerMinute: 0,
  overdueWaiting: 0,
  lastPollDurationMs: null,
  pollsSkippedInfra: 0,
  persistFailures: 0,
};

/** Rolling window of poll completion timestamps (trailing-60s rate). */
const pollCompletionTimes: number[] = [];

/** Records one completed /monitoring call (success or failure). */
export function recordTelemetryPoll(durationMs: number): void {
  telemetryStats.cyclesCompleted += 1;
  telemetryStats.lastPollDurationMs = durationMs;
  const now = Date.now();
  pollCompletionTimes.push(now);
  // Drop timestamps older than the trailing window.
  while (pollCompletionTimes.length > 0 && pollCompletionTimes[0] < now - 60_000) {
    pollCompletionTimes.shift();
  }
  telemetryStats.pollsPerMinute = pollCompletionTimes.length;
}

/** Registers a worker (idempotent — restarts reset its counters). */
export function initWorker(name: string, leaderKey: number): void {
  if (!runtimes.has(name)) {
    runtimes.set(name, {
      name,
      leaderKey,
      isLeader: false,
      becameLeaderAt: null,
      beatsCompleted: 0,
      lastBeatStartedAt: null,
      lastBeatFinishedAt: null,
      lastBeatDurationMs: null,
      beatErrors: 0,
      lastError: null,
      periodMs: null,
      nextBeatAt: null,
    });
  }
}

/** Records a leadership transition (called by the leader-election layer). */
export function setLeaderState(name: string, isLeader: boolean): void {
  const rt = runtimes.get(name);
  if (!rt || rt.isLeader === isLeader) return;
  rt.isLeader = isLeader;
  rt.becameLeaderAt = isLeader ? new Date().toISOString() : null;
  recordEvent(
    isLeader ? 'leadership-acquired' : 'leadership-lost',
    `worker "${name}" ${isLeader ? 'acquired leadership' : 'lost leadership (stepped down to standby)'}`,
    name
  );
}

/** Wraps one worker beat: timestamps it, counts successes/errors. */
export async function trackBeat<T>(name: string, fn: () => Promise<T>): Promise<T> {
  const rt = runtimes.get(name);
  if (!rt) return fn();
  rt.lastBeatStartedAt = new Date().toISOString();
  const started = Date.now();
  // Re-estimate the next run from beat completion. For setInterval-based
  // workers the true tick is anchored to timer creation, so the estimate can
  // drift by at most one beat duration — fine for display purposes.
  const rescheduleNext = (): void => {
    if (rt.periodMs != null) rt.nextBeatAt = new Date(Date.now() + rt.periodMs).toISOString();
  };
  try {
    const result = await fn();
    rt.beatsCompleted += 1;
    rt.lastBeatFinishedAt = new Date().toISOString();
    rt.lastBeatDurationMs = Date.now() - started;
    rescheduleNext();
    return result;
  } catch (err) {
    rt.beatErrors += 1;
    const message = (err as Error)?.message ?? String(err);
    rt.lastError = message;
    recordEvent('beat-error', `worker "${name}" beat failed: ${message}`, name);
    rescheduleNext();
    throw err;
  }
}

/**
 * Records a worker's nominal beat period and (re)computes its next-run
 * estimate shown on the Workers page ("Next planned execution"). Called from
 * trigger registration with the interval's period, and by self-rescheduling
 * workers with their exact chosen delay. Pass `null` to clear (worker stopped
 * / standby). No-op for a worker that has not been initialized yet.
 */
export function setWorkerSchedule(name: string, periodMs: number | null): void {
  const rt = runtimes.get(name);
  if (!rt) return;
  rt.periodMs = periodMs;
  rt.nextBeatAt = periodMs == null ? null : new Date(Date.now() + periodMs).toISOString();
}

/** Records a telemetry poll cycle's outcome (called by workers/telemetry.ts). */
export function recordTelemetryCycle(devicesPolled: number, assignmentsPolled: number, durationMs: number): void {
  telemetryStats.devicesPolledLastCycle = devicesPolled;
  telemetryStats.assignmentsPolledLastCycle = assignmentsPolled;
  telemetryStats.lastCycleDurationMs = durationMs;
}

/** Records a beat skipped by the cycle guard (previous cycle still running). */
export function recordSkippedTelemetryBeat(): void {
  telemetryStats.cyclesSkippedOverlap += 1;
}

/** Per-worker counters for work skipped by guards (name → totals). */
const workerSkips = new Map<string, { total: number; consecutive: number }>();

/** Records one skipped cycle for `name` (guard hit; consecutive streak). */
export function recordWorkerSkip(name: string): void {
  const s = workerSkips.get(name);
  if (s) {
    s.total += 1;
    s.consecutive += 1;
  } else {
    workerSkips.set(name, { total: 1, consecutive: 1 });
  }
}

/** Clears the consecutive streak for `name` after a successful cycle (keeps total). */
export function resetWorkerSkips(name: string): void {
  const s = workerSkips.get(name);
  if (s) s.consecutive = 0;
}

/** Current skip counters for `name` (zeros when never recorded). */
export function getWorkerSkips(name: string): { total: number; consecutive: number } {
  const s = workerSkips.get(name);
  return s ? { total: s.total, consecutive: s.consecutive } : { total: 0, consecutive: 0 };
}

/** Appends to the event ring buffer (newest last, capped at MAX_EVENTS). */
export function recordEvent(type: SystemEventType, message: string, worker: string | null = null): void {
  events.push({ id: nextEventId++, at: new Date().toISOString(), type, worker, message });
  if (events.length > MAX_EVENTS) events.splice(0, events.length - MAX_EVENTS);
}

/** Snapshot of all registered workers (stable order). */
export function getWorkerRuntimes(): WorkerRuntime[] {
  return Array.from(runtimes.values()).map((rt) => {
    // Attach skip counters only once a skip was actually recorded — healthy
    // workers keep the exact previous payload shape (Task 4 visibility).
    const skips = getWorkerSkips(rt.name);
    return skips.total > 0 ? { ...rt, skippedOverlaps: skips } : rt;
  });
}

/** Recent events, newest first. */
export function getEvents(limit = 50): SystemEvent[] {
  return events.slice(-limit).reverse();
}

// --- Postgres health (read-only introspection) -------------------------------

// All user tables are listed (no fixed allow-list) — see getPostgresStats.

/**
 * One user table (or one partition, when returned in `partitions`). Regular
 * and partitioned-parent rows carry isPartitioned/partitionCount/partitionKey;
 * partition child rows carry bound + parent instead.
 */
export interface PostgresTableStat {
  name: string;
  approxRows: number;
  totalSizeBytes: number;
  totalSizePretty: string;
  /** True for partitioned parent tables (relkind 'p'). */
  isPartitioned?: boolean;
  /** Direct partition count (0/undefined when not partitioned). */
  partitionCount?: number;
  /** PARTITION BY definition, e.g. "RANGE (ts)" — set on partitioned parents only. */
  partitionKey?: string | null;
  /** Partition bound (e.g. "FOR VALUES FROM (...) TO (...)") — set on partition child rows only. */
  bound?: string | null;
  /** Parent table name — set on partition child rows only. */
  parent?: string;
}

export interface WaitEventStat {
  waitType: string;
  waitEvent: string;
  count: number;
}

export interface LongRunningTransaction {
  pid: number;
  usename: string;
  state: string;
  transactionDurationSec: number;
  queryDurationSec: number;
  query: string;
}

export interface TableBloatStat {
  name: string;
  liveTuples: number;
  deadTuples: number;
  deadTuplesPct: number;
  lastVacuum: string | null;
  lastAutovacuum: string | null;
}

/**
 * security_events DEFAULT partition footprint (Task 4 retention visibility) —
 * planner row estimate + total size in bytes, coerced from pg's bigint strings
 * at the probe boundary.
 */
export interface SecurityEventsDefaultStat {
  approxRows: number;
  sizeBytes: number;
}

export interface PostgresStats {
  version: string;
  databaseName: string;
  databaseSizePretty: string;
  maxConnections: number;
  connectionsTotal: number;
  connectionsActive: number;
  connectionsIdle: number;
  tables: PostgresTableStat[];
  /** One row per partition of every user partitioned table (for expandable rows). */
  partitions: PostgresTableStat[];
  /** Cache hit ratio (blks_hit / (blks_hit + blks_read)) — 0-1, higher is better. */
  cacheHitRatio: number;
  /** Current wait events for active connections. */
  waitEvents: WaitEventStat[];
  /** Long-running transactions (>60s) that may be blocking other operations. */
  longRunningTransactions: LongRunningTransaction[];
  /** Tables with highest dead tuple percentage (bloat candidates). */
  tableBloat: TableBloatStat[];
  /**
   * Telemetry (tier-2) instance snapshot — present ONLY when the DB split is
   * active (DATABASE_URL_TELEMETRY set). Single-instance payloads omit the
   * field entirely, so existing consumers are unaffected.
   */
  telemetry?: PostgresStats;
  /**
   * security_events DEFAULT partition footprint (Task 4 retention visibility)
   * — populated ONLY under `telemetry` when the DB split is active and the
   * probe succeeded; omitted on probe failure or single-instance payloads.
   */
  securityEventsDefault?: SecurityEventsDefaultStat;
}

/** One-shot read-only snapshot of ONE Postgres instance (pg_catalog only). */
async function getPostgresStatsFor(p: Pool): Promise<PostgresStats> {
  const [versionRes, sizeRes, maxConnRes, activityRes, tablesRes, partitionsRes, dbStatsRes, waitEventsRes, longTxRes, bloatRes] = await Promise.all([
    p.query('SELECT version() AS v'),
    p.query("SELECT current_database() AS db, pg_size_pretty(pg_database_size(current_database())) AS size"),
    p.query("SELECT setting::int AS n FROM pg_settings WHERE name = 'max_connections'"),
    p.query(`
      SELECT count(*)::int AS total,
             count(*) FILTER (WHERE state = 'active')::int AS active,
             count(*) FILTER (WHERE state = 'idle')::int AS idle
      FROM pg_stat_activity`),
    // ALL user tables (regular + partitioned parents). A partitioned parent's own
    // storage is 0 — its data lives in the partitions — so size/rows are summed
    // over the parent PLUS all direct partition children via a LATERAL aggregate.
    p.query(`
      SELECT c.relname AS name,
             (COALESCE(s.n_live_tup, 0) + COALESCE(p.part_rows, 0))::bigint AS rows,
             (pg_total_relation_size(c.oid) + COALESCE(p.part_bytes, 0))::bigint AS size_bytes,
             pg_size_pretty(pg_total_relation_size(c.oid) + COALESCE(p.part_bytes, 0)) AS size_pretty,
             (c.relkind = 'p') AS is_partitioned,
             COALESCE(p.partition_count, 0)::int AS partition_count,
             CASE WHEN c.relkind = 'p' THEN pg_get_partkeydef(c.oid) ELSE NULL END AS part_key
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
      LEFT JOIN pg_stat_user_tables s ON s.relid = c.oid
      LEFT JOIN LATERAL (
        SELECT count(*)::int AS partition_count,
               sum(pg_total_relation_size(i.inhrelid)) AS part_bytes,
               sum(COALESCE(cs.n_live_tup, 0))::bigint AS part_rows
        FROM pg_inherits i
        LEFT JOIN pg_stat_user_tables cs ON cs.relid = i.inhrelid
        WHERE i.inhparent = c.oid
      ) p ON true
      WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg_%'
        AND c.relkind IN ('r', 'p')
        -- Partition CHILDREN are not top-level tables — they appear under their
        -- parent (expandable) and are already summed into the parent's rows/size.
        AND NOT EXISTS (SELECT 1 FROM pg_inherits i2 WHERE i2.inhrelid = c.oid)
      ORDER BY (pg_total_relation_size(c.oid) + COALESCE(p.part_bytes, 0)) DESC`),
    // One row per partition of every user partitioned table — the expandable
    // detail under each parent on the Workers page.
    p.query(`
      SELECT parent.relname AS parent_name,
             c.relname AS name,
             pg_get_expr(c.relpartbound, c.oid) AS bound,
             COALESCE(s.n_live_tup, 0)::bigint AS rows,
             pg_total_relation_size(c.oid)::bigint AS size_bytes,
             pg_size_pretty(pg_total_relation_size(c.oid)) AS size_pretty
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
      LEFT JOIN pg_stat_user_tables s ON s.relid = c.oid
      JOIN pg_inherits i ON i.inhrelid = c.oid
      JOIN pg_class parent ON parent.oid = i.inhparent
      WHERE n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg_%'
        AND c.relkind IN ('r', 'p')
      ORDER BY parent_name, name`),
    // Database-level statistics for cache hit ratio and I/O metrics
    p.query(`
      SELECT blks_hit, blks_read,
             tup_returned, tup_fetched, tup_inserted, tup_updated, tup_deleted,
             xact_commit, xact_rollback
      FROM pg_stat_database
      WHERE datname = current_database()`),
    // Wait events for active connections
    p.query(`
      SELECT COALESCE(wait_event_type, 'CPU') AS wait_type,
             COALESCE(wait_event, 'running') AS wait_event,
             count(*)::int AS count
      FROM pg_stat_activity
      WHERE backend_type = 'client backend'
        AND state = 'active'
      GROUP BY 1, 2
      ORDER BY 3 DESC`),
    // Long-running transactions (>60s). backend_type = 'client backend' hides
    // PostgreSQL parallel query workers: they share the leader's xact_start/
    // query_start, so without the filter every parallelized query shows up as
    // several "transactions" (observed on prod 2026-12-06: one flow-security
    // baseline scan displayed as three). The wait-events query above filters
    // the same way.
    p.query(`
      SELECT pid,
             usename,
             state,
             EXTRACT(EPOCH FROM (now() - xact_start))::int AS transaction_duration_sec,
             EXTRACT(EPOCH FROM (now() - query_start))::int AS query_duration_sec,
             left(query, 200) AS query
      FROM pg_stat_activity
      WHERE state IN ('idle in transaction', 'active')
        AND backend_type = 'client backend'
        AND now() - xact_start > interval '1 minute'
        AND pid <> pg_backend_pid()
      ORDER BY transaction_duration_sec DESC
      LIMIT 10`),
    // Table bloat statistics (dead tuples)
    p.query(`
      SELECT relname AS name,
             n_live_tup AS live_tuples,
             n_dead_tup AS dead_tuples,
             CASE WHEN n_live_tup > 0
               THEN round(100.0 * n_dead_tup / n_live_tup, 2)
               ELSE 0
             END AS dead_tuples_pct,
             last_vacuum,
             last_autovacuum
      FROM pg_stat_user_tables
      WHERE n_dead_tup > 0
      ORDER BY n_dead_tup DESC
      LIMIT 20`),
  ]);

  const tables: PostgresTableStat[] = (tablesRes.rows ?? []).map((r) => ({
    name: String(r.name),
    approxRows: Number(r.rows),
    totalSizeBytes: Number(r.size_bytes),
    totalSizePretty: String(r.size_pretty),
    isPartitioned: Boolean(r.is_partitioned),
    partitionCount: Number(r.partition_count ?? 0),
    partitionKey: r.part_key ? String(r.part_key) : null,
  }));

  const partitions: PostgresTableStat[] = (partitionsRes.rows ?? []).map((r) => ({
    name: String(r.name),
    parent: String(r.parent_name),
    approxRows: Number(r.rows),
    totalSizeBytes: Number(r.size_bytes),
    totalSizePretty: String(r.size_pretty),
    bound: r.bound ? String(r.bound) : null,
  }));

  // Calculate cache hit ratio
  const dbStats = dbStatsRes.rows?.[0];
  const blksHit = Number(dbStats?.blks_hit ?? 0);
  const blksRead = Number(dbStats?.blks_read ?? 0);
  const cacheHitRatio = blksHit + blksRead > 0 ? blksHit / (blksHit + blksRead) : 1;

  // Parse wait events
  const waitEvents: WaitEventStat[] = (waitEventsRes.rows ?? []).map((r) => ({
    waitType: String(r.wait_type),
    waitEvent: String(r.wait_event),
    count: Number(r.count),
  }));

  // Parse long-running transactions
  const longRunningTransactions: LongRunningTransaction[] = (longTxRes.rows ?? []).map((r) => ({
    pid: Number(r.pid),
    usename: String(r.usename),
    state: String(r.state),
    transactionDurationSec: Number(r.transaction_duration_sec),
    queryDurationSec: Number(r.query_duration_sec),
    query: String(r.query),
  }));

  // Parse table bloat stats
  const tableBloat: TableBloatStat[] = (bloatRes.rows ?? []).map((r) => ({
    name: String(r.name),
    liveTuples: Number(r.live_tuples),
    deadTuples: Number(r.dead_tuples),
    deadTuplesPct: Number(r.dead_tuples_pct),
    lastVacuum: r.last_vacuum ? new Date(r.last_vacuum).toISOString() : null,
    lastAutovacuum: r.last_autovacuum ? new Date(r.last_autovacuum).toISOString() : null,
  }));

  return {
    version: String(versionRes.rows?.[0]?.v ?? 'unknown'),
    databaseName: String(sizeRes.rows?.[0]?.db ?? ''),
    databaseSizePretty: String(sizeRes.rows?.[0]?.size ?? '?'),
    maxConnections: Number(maxConnRes.rows?.[0]?.n ?? 100),
    connectionsTotal: Number(activityRes.rows?.[0]?.total ?? 0),
    connectionsActive: Number(activityRes.rows?.[0]?.active ?? 0),
    connectionsIdle: Number(activityRes.rows?.[0]?.idle ?? 0),
    tables,
    partitions,
    cacheHitRatio,
    waitEvents,
    longRunningTransactions,
    tableBloat,
  };
}

/**
 * Warn threshold for the security_events DEFAULT partition size (bytes) —
 * the 2026-12 incident surface (~134M rows / ~67 GiB grew there while
 * retention sweeps were skipped). Exported so ops can tune it later.
 */
export const SECURITY_EVENTS_DEFAULT_WARN_BYTES = 20 * 1024 * 1024 * 1024;

/** Consecutive skipped retention sweeps before the streak warning fires. */
const RETENTION_SKIP_STREAK_WARN = 3;

/** Per-condition dedup window for the retention-risk warning (10 minutes). */
const RETENTION_WARN_DEDUPE_MS = 10 * 60 * 1000;

/** Per-condition timestamp of the last emitted warning (module-level dedupe). */
const lastWarnedAt = new Map<string, number>();

/**
 * Emits the retention-risk warning at most once per condition per 10 minutes
 * (module-level lastWarnedAt map; tests drive the clock with
 * jest.spyOn(Date, 'now')).
 */
function warnRetentionRiskOnce(condition: 'size' | 'streak', detail: string): void {
  const now = Date.now();
  const last = lastWarnedAt.get(condition);
  if (last !== undefined && now - last < RETENTION_WARN_DEDUPE_MS) return;
  lastWarnedAt.set(condition, now);
  console.warn(
    '[status] security_events DEFAULT partition growing / retention sweeps skipping — investigate',
    detail
  );
}

/**
 * Read-only probe of the security_events DEFAULT partition footprint on the
 * telemetry pool — failure-tolerant by contract (Task 4): on error it warns
 * and returns null so status building NEVER fails because of this. The
 * namespace predicate mirrors the ensure code
 * (db/securityEventsPartitioning.ts: nspname = 'public') so a same-named
 * relation in another schema cannot shadow the probe.
 */
async function getSecurityEventsDefaultStat(): Promise<SecurityEventsDefaultStat | null> {
  try {
    const res = await poolTelemetry.query(
      `SELECT c.reltuples::bigint AS rows, pg_total_relation_size(c.oid) AS size FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND c.relname = 'security_events_default'`
    );
    const row = res.rows?.[0];
    if (!row) return null;
    // pg delivers bigint as string — coerce explicitly.
    return { approxRows: Number(row.rows), sizeBytes: Number(row.size) };
  } catch (err) {
    console.warn(
      '[status] security_events DEFAULT partition probe failed (omitting field):',
      (err as Error)?.message ?? err
    );
    return null;
  }
}

/**
 * One-shot read-only snapshot of the Postgres instance(s) (pg_catalog only).
 * Split mode (DATABASE_URL_TELEMETRY set): core stats under the existing
 * fields, the telemetry instance nested under `telemetry` — additive, so
 * single-instance payloads and existing consumers are unaffected. The
 * security_events DEFAULT partition footprint rides along under `telemetry`
 * (Task 4 retention visibility), and the retention-risk warning is evaluated
 * on every build, deduped per condition (see warnRetentionRiskOnce).
 */
export async function getPostgresStats(): Promise<PostgresStats> {
  const [core, telemetry, securityEventsDefault] = await Promise.all([
    getPostgresStatsFor(pool),
    isTelemetrySplit ? getPostgresStatsFor(poolTelemetry) : Promise.resolve(null),
    // The DEFAULT-partition probe runs ONLY on the telemetry pool, and only
    // when the split is active (same gate as the telemetry snapshot above).
    isTelemetrySplit ? getSecurityEventsDefaultStat() : Promise.resolve(null),
  ]);

  if (securityEventsDefault && securityEventsDefault.sizeBytes > SECURITY_EVENTS_DEFAULT_WARN_BYTES) {
    warnRetentionRiskOnce(
      'size',
      `security_events DEFAULT partition is ${securityEventsDefault.sizeBytes} bytes (threshold ${SECURITY_EVENTS_DEFAULT_WARN_BYTES})`
    );
  }
  // The retention worker records skips under this exact name
  // (workers/securityEventRetention.ts). The streak warning is split-independent.
  const retentionSkips = getWorkerSkips('securityEventRetention');
  if (retentionSkips.consecutive >= RETENTION_SKIP_STREAK_WARN) {
    warnRetentionRiskOnce(
      'streak',
      `securityEventRetention has skipped ${retentionSkips.consecutive} consecutive sweeps`
    );
  }

  if (!telemetry) return core;
  return {
    ...core,
    telemetry: securityEventsDefault ? { ...telemetry, securityEventsDefault } : telemetry,
  };
}
