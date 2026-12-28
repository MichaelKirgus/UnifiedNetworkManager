/**
 * Flow security insights — background worker (leader-gated, key 9021).
 *
 * Deterministic heuristics over the ENRICHED flow tiers (flow_agg_5m /
 * flow_agg_1h) that turn the raw traffic data into security findings:
 *
 *   1. new-destination — an internet destination IP never seen before on this
 *      network (checked against every dst stored in either agg tier). Always
 *      RECORDED; raises a notification only when the source moved at least
 *      `flowSecurityNewDstAlertMinBytes` to it in the triggering window
 *      (normal web browsing visits new sites constantly — volume is what makes
 *      a first-time destination interesting).
 *   2. port-scan       — one internal source talking to ≥ `flowSecurityScanMinDsts`
 *      DISTINCT destinations within a single 5-minute bucket (horizontal scan;
 *      critical at three times the threshold).
 *   3. egress-baseline — a (source → internet destination) pair whose average
 *      per-hour rate inside a rolling window (`flowSecurityEgressWindowHours`)
 *      exceeds its historical per-hour median (lookback `flowSecurityEgressBaselineDays`
 *      over the hourly tier) by at least `flowSecurityEgressBaselineMultiple`,
 *      with an absolute candidate floor of `flowSecurityEgressMinBytes`.
 *   4. beacon          — a (source → internet destination) pair active in ≥
 *      `flowSecurityBeaconMinBuckets` five-minute buckets inside a rolling window
 *      (`flowSecurityBeaconWindowHours`) with near-constant spacing (inter-bucket
 *      jitter ≤ `flowSecurityBeaconMaxJitterPercent`, coefficient of variation).
 *      The classic C2 check-in signature; heavy sustained transfers are excluded
 *      via `flowSecurityBeaconMaxAvgBytesPerBucket` (that's detector 3's domain).
 *
 * Findings land in flow_security_findings (one row per distinct condition,
 * upserted while it persists). A finding raises ONE notification when first
 * detected; rows not re-observed for 24 h auto-resolve and are pruned by the
 * retention setting. The Flows page "Security" section renders them via
 * GET /v1/flows/security, and automation rules can react to new findings with
 * a `securityFinding` trigger (workers/automations.ts).
 *
 * Timing: buckets are only analyzed once they closed at least one full rollup
 * interval ago — by then the flows worker's 5-minute rollup tick covering them
 * has definitely run. The cursor starts at "now truncated" on boot (same
 * convention as the rollup cursors): pre-existing history is never re-analyzed.
 * The new-destination seen-set is PERSISTENT (flow_security_seen_dst — one row
 * per distinct destination ever processed): a restart loads that small table
 * instead of re-scanning the aggregate tiers, and an upgraded deployment's
 * first run backfills history in bounded chunks (`flowSecuritySeenSetBackfillDays`
 * deep, `flowSecuritySeenSetBackfillChunkHours` per beat) before detector 1 goes
 * live — so the fleet's own past is never mistaken for "new destinations", and
 * the old boot-time full-table scan that could not finish on large fleets is
 * gone for good.
 */

import { v4 as uuidv4 } from 'uuid';
import { pool, poolTelemetry } from '../db';
import { getEffectiveValues } from '../systemSettings';
import { emitNotification } from '../notifications';
import { enrichNotificationNames, formatIpLabel } from '../utils/notificationHostnames';
import { findSuppression, getActiveSuppressions, resolveDeviceTags, type SuppressionRule } from '../securitySuppressions';
import { LEADER_KEYS } from './leader';
import { initWorker, trackBeat } from './stats';
import { registerWorkerTrigger, unregisterWorkerTrigger } from './trigger';

const BEAT_MS = 60_000;
const BUCKET_MS = 300_000; // flow_agg_5m bucket size
/** A bucket may be analyzed only once it closed at least one full rollup interval ago. */
const PROCESS_LAG_MS = 2 * BUCKET_MS;
/** Findings not re-observed for this long are no longer active conditions. */
const AUTO_RESOLVE_AFTER_MS = 86_400_000; // 24 h
/** Detector 3 (egress baseline) is throttled — the rolling window moves slowly. */
const EGRESS_CHECK_INTERVAL_MS = 30 * 60_000;

// 'ioc-hit' rows are written by workers/threatIntel.ts (threat-intel matching),
// 'dns-ioc-hit' rows by its DNS pass (queried domains vs domain-list feeds),
// 'dga' + 'dns-tunnel' rows by workers/dnsSecurity.ts (DNS heuristics over
// dns_query_events) and 'log-rule' rows by workers/logRules.ts (Sigma rules
// over ingested log lines) — they share this table, the auto-resolve sweep and
// the securityFinding automation trigger with the flow detectors.
export const FLOW_SECURITY_KINDS = ['new-destination', 'port-scan', 'egress-baseline', 'beacon', 'ioc-hit', 'dns-ioc-hit', 'dga', 'dns-tunnel', 'log-rule'] as const;
export type FlowSecurityKind = (typeof FLOW_SECURITY_KINDS)[number];

const SEVERITY_RANK: Record<'info' | 'warning' | 'critical', number> = { info: 0, warning: 1, critical: 2 };

// ── State ────────────────────────────────────────────────────────────────────

/** Last processed bucket START (ms). Only buckets after boot are analyzed. */
let cursorBucketMs = Math.floor(Date.now() / BUCKET_MS) * BUCKET_MS;
/** Every destination the persistent baseline knows: flow_security_seen_dst at
 * load time + everything processed/backfilled since. Never null after a
 * successful baseline load — a failed load leaves it null and the beat throws. */
let seenDstIps: Set<string> | null = null;
let lastEgressCheckMs = 0;
/** Active-bucket history per (src → internet dst) pair for the beacon detector.
 * Key `${srcIp}|${dstIp}` — IP strings never contain '|'. Values are sorted,
 * deduplicated bucket START times inside the rolling window. */
const beaconHistory = new Map<string, number[]>();
/** Safety cap on tracked pairs — a runaway fleet must not grow the map unbounded. */
const BEACON_MAX_TRACKED_PAIRS = 200_000;
/** Overlap guard — a slow beat must not pile up unbounded concurrent scans. */
let busy = false;
let lastRunAt: string | null = null;
let lastError: string | null = null;

/** Snapshot for GET /v1/flows/security (worker status line). */
export function getFlowSecurityStats(): {
  lastRunAt: string | null;
  lastError: string | null;
  cursorBucketMs: number;
  seenDstCount: number;
  beaconTrackedPairs: number;
  /** Historical backfill progress — null until the first state read. */
  seenBackfill: SeenBackfillState | null;
} {
  return {
    lastRunAt,
    lastError,
    cursorBucketMs,
    seenDstCount: seenDstIps?.size ?? 0,
    beaconTrackedPairs: beaconHistory.size,
    seenBackfill,
  };
}

/**
 * Clears and IMMEDIATELY reloads the seen-destination baseline from the
 * persistent table (POST /flows/security/baseline/reset), and clears the
 * historical-backfill watermark so the next beats re-verify coverage. The
 * reload races with anything that writes to flow_agg_5m/1h afterwards — rows
 * inserted after the load are "known", so a freshly seeded test destination is
 * never flagged as new. An eager reload right before seeding makes detection
 * deterministic; operationally it also re-baselines after backfills or
 * retention changes. A failed load is REPORTED ({reloaded: false}), not
 * thrown — the route turns it into a 503 with the reason in the API logs.
 */
export async function resetFlowSecurityBaseline(): Promise<{ reloaded: boolean; size: number }> {
  seenDstIps = null;
  try {
    await ensureSeenSet(); // mutates seenDstIps — read the size via a fresh call
  } catch {
    return { reloaded: false, size: 0 }; // reason logged + lastError set by ensureSeenSet
  }
  // Re-verify historical coverage against current aggregate data: clear the
  // persisted watermark so the next beats re-run the chunked backfill (already
  // known destinations are absorbed by ON CONFLICT — re-running is cheap).
  await pool.query(
    `INSERT INTO flow_security_seen_backfill (id, "updatedAt") VALUES (1, now())
     ON CONFLICT (id) DO UPDATE SET "cursorBucket" = NULL, "completedAt" = NULL, "updatedAt" = now()`
  );
  seenBackfill = null; // force the next backfill call to re-read the cleared watermark
  return { reloaded: true, size: getFlowSecurityStats().seenDstCount };
}

// ── Helpers ──────────────────────────────────────────────────────────────────

function humanBytes(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i += 1;
  }
  return `${v >= 100 ? Math.round(v) : v.toFixed(1)} ${units[i]}`;
}

function medianOf(values: number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1 ? sorted[mid] : (sorted[mid - 1] + sorted[mid]) / 2;
}

/** Verdict for one candidate pair in detectEgressBaseline. */
export interface EgressVerdict {
  severity: 'warning' | 'critical';
  /** avgHourly / baselineMedian, rounded to one decimal; null when the median is zero. */
  ratio: number | null;
  /** Median of the pair's per-hour baseline totals (bytes/hour). */
  baselineMedianBytes: number;
}

/**
 * Pure decision core of detectEgressBaseline — extracted for unit testing.
 * Returns null when NO finding is warranted: no baseline history at all
 * (first-time pairs are detector 1's job) or the window average stays below
 * `multiple`× the median. A zero-median baseline means ANY transfer above the
 * floor is anomalous for this pair; ratio ≥ 10 escalates to critical.
 */
export function egressVerdict(
  totalBytes: number,
  windowHours: number,
  baselineHourlyValues: number[],
  multiple: number
): EgressVerdict | null {
  if (baselineHourlyValues.length === 0) return null;
  const median = medianOf(baselineHourlyValues);
  const avgHourly = totalBytes / windowHours;
  // A zero-median baseline (pair was quiet in most active hours) means ANY
  // transfer above the floor is anomalous for this pair.
  if (median > 0 && avgHourly < median * multiple) return null;
  const ratio = median > 0 ? Math.round((avgHourly / median) * 10) / 10 : null;
  const severity: 'warning' | 'critical' = ratio !== null && ratio >= 10 ? 'critical' : 'warning';
  return { severity, ratio, baselineMedianBytes: median };
}

/** Verdict for one candidate pair in detectBeacons. */
export interface BeaconVerdict {
  severity: 'warning' | 'critical';
  /** Mean inter-bucket interval expressed in minutes (bucket units × 5). */
  periodMinutes: number;
  /** Number of active 5-minute buckets inside the rolling window. */
  bucketCount: number;
  /** Span from first to last active bucket, in hours (one decimal). */
  spanHours: number;
  /** Coefficient of variation of the inter-bucket intervals (0–1, three decimals). */
  jitterCv: number;
}

/**
 * Pure decision core of detectBeacons — extracted for unit testing.
 * `bucketStartsMs` are the START times (ms) of every 5-minute bucket in which
 * the pair was active, sorted ascending and deduplicated. Returns null when NO
 * finding is warranted: fewer than `minBuckets` active buckets, or the
 * inter-bucket intervals jitter by more than `maxJitterPercent` (coefficient
 * of variation × 100). Perfectly periodic activity over at least twice the
 * minimum bucket count escalates to critical — exact regularity is very strong
 * C2 evidence. Note: because buckets are 5-minute slots, a beacon with any
 * sub-5-minute period shows up in EVERY bucket (interval = 1 unit); longer
 * periods show up every k-th bucket.
 */
export function beaconVerdict(
  bucketStartsMs: number[],
  minBuckets: number,
  maxJitterPercent: number
): BeaconVerdict | null {
  if (bucketStartsMs.length < minBuckets) return null;
  const units: number[] = [];
  for (let i = 1; i < bucketStartsMs.length; i++) units.push((bucketStartsMs[i] - bucketStartsMs[i - 1]) / BUCKET_MS);
  const mean = units.reduce((a, b) => a + b, 0) / units.length;
  if (mean <= 0) return null;
  // Population std dev — the samples are small and we want a conservative
  // (slightly higher) jitter estimate, so no Bessel correction.
  const variance = units.reduce((a, b) => a + (b - mean) ** 2, 0) / units.length;
  const cv = Math.sqrt(variance) / mean;
  if (cv * 100 > maxJitterPercent) return null;
  const periodMinutes = Math.round(mean * (BUCKET_MS / 60_000));
  const spanHours = Math.round(((bucketStartsMs[bucketStartsMs.length - 1] - bucketStartsMs[0]) / 3_600_000) * 10) / 10;
  const severity: 'warning' | 'critical' = cv === 0 && bucketStartsMs.length >= minBuckets * 2 ? 'critical' : 'warning';
  return { severity, periodMinutes, bucketCount: bucketStartsMs.length, spanHours, jitterCv: Math.round(cv * 1_000) / 1_000 };
}

async function lookupDeviceName(deviceId: string): Promise<string | null> {
  try {
    const res = await pool.query(`SELECT name FROM devices WHERE id = $1`, [deviceId]);
    return res.rows.length > 0 ? String(res.rows[0].name) : null;
  } catch {
    return null;
  }
}

/**
 * Loads the persistent seen-destination baseline (flow_security_seen_dst — one
 * row per distinct destination the detector has already classified) into
 * memory. Called once, lazily on the first beat.
 *
 * History: v0.19.x scanned BOTH aggregate tiers with full-table DISTINCT
 * queries inside one timed transaction. That scan cannot finish inside the
 * statement timeout on large fleets (2026-12 prod incident: 287M rows / 73 GB,
 * 120 s timeout, the beat silently skipped forever — detector 1 was dead and
 * `seenDstCount` stayed 0 with no error anywhere). The persistent table makes
 * the load O(distinct destinations) instead of O(flow rows), and failures now
 * THROW so the beat surfaces them on the worker row (trackBeat → lastError /
 * beatErrors) instead of the old silent return-false.
 *
 * v0.19.4: the timeout itself is configurable via `flowSecuritySeenSetTimeoutMs`
 * (category 'Flows'); absent/invalid values fall back to the default below.
 * The table is tiny compared to the flow tiers, so the timeout only guards
 * against pool/DB pathology.
 */
const SEEN_SET_TIMEOUT_MS = 120_000;
/** Historical-backfill depth for upgraded deployments (setting: flowSecuritySeenSetBackfillDays). */
const SEEN_BACKFILL_DAYS_DEFAULT = 30;
/** One backfill chunk per beat (setting: flowSecuritySeenSetBackfillChunkHours). */
const SEEN_BACKFILL_CHUNK_HOURS_DEFAULT = 48;

async function ensureSeenSet(): Promise<void> {
  if (seenDstIps) return;
  // Settings-configurable guard; getEffectiveValues() never throws in
  // production (DB hiccup → env defaults), and a bad value falls back to the built-in default.
  const values = await getEffectiveValues().catch(() => null);
  const raw = Number(values?.flowSecuritySeenSetTimeoutMs);
  const timeoutMs = Number.isFinite(raw) && raw > 0 ? Math.floor(raw) : SEEN_SET_TIMEOUT_MS;
  let client: import('pg').PoolClient;
  try {
    client = await pool.connect(); // bounded wait — fails fast when the pool is exhausted
  } catch (err) {
    lastError = `seen-set load failed: ${(err as Error).message}`;
    // eslint-disable-next-line no-console
    console.error('[flow-security] seen-set load failed:', err);
    throw new Error(lastError); // the beat surfaces this on the worker row — no silent skip
  }
  try {
    await client.query('BEGIN');
    await client.query(`SET LOCAL statement_timeout = ${timeoutMs}`);
    // Sequential on purpose: one pg Client is one connection — concurrent
    // queries on it would interleave results.
    const res = await client.query(`SELECT "dstIp" FROM flow_security_seen_dst`);
    const set = new Set<string>();
    // Quoted DDL column names keep their case in pg result rows (r.dstIp, not r.dstip).
    for (const r of res.rows) set.add(String(r.dstIp));
    seenDstIps = set;
    // eslint-disable-next-line no-console
    console.log(`[flow-security] seen-destination baseline loaded (${set.size} known dst IPs from flow_security_seen_dst)`);
    await client.query('COMMIT');
  } catch (err) {
    try { await client.query('ROLLBACK'); } catch { /* connection already unusable */ }
    lastError = `seen-set load failed: ${(err as Error).message}`;
    // eslint-disable-next-line no-console
    console.error('[flow-security] seen-set load failed:', err);
    throw new Error(lastError);
  } finally {
    client.release();
  }
}

// ── Persistent seen-set: historical backfill ─────────────────────────────────

/** Snapshot of the persisted backfill watermark (flow_security_seen_backfill, singleton row). */
export interface SeenBackfillState {
  /** true while historical coverage is incomplete — detector 1 is suppressed. */
  pending: boolean;
  /** ISO timestamp the lookback was fully covered, null while pending. */
  completedAt: string | null;
  /** Resume point: oldest covered bucket START (ms); null = never started. */
  cursorBucketMs: number | null;
}

/** In-memory cache of the persisted watermark (module state, refreshed on load/reset). */
let seenBackfill: SeenBackfillState | null = null;

/** Reads (and caches) the persisted backfill watermark. */
async function loadSeenBackfillState(): Promise<SeenBackfillState> {
  if (seenBackfill) return seenBackfill;
  const res = await pool.query(
    `SELECT "cursorBucket", "completedAt" FROM flow_security_seen_backfill WHERE id = 1`
  );
  const row = res.rows[0];
  seenBackfill = {
    pending: !row?.completedAt,
    completedAt: row?.completedAt ? new Date(String(row.completedAt)).toISOString() : null,
    cursorBucketMs: row?.cursorBucket ? new Date(String(row.cursorBucket)).getTime() : null,
  };
  return seenBackfill;
}

/** Stamps coverage complete for a cursor already at/past the target (fast path — no scan). */
async function markSeenBackfillComplete(cursorMs: number): Promise<void> {
  await pool.query(
    `INSERT INTO flow_security_seen_backfill (id, "completedAt", "updatedAt") VALUES (1, now(), now())
     ON CONFLICT (id) DO UPDATE SET "completedAt" = now(), "updatedAt" = now()`
  );
  seenBackfill = { pending: false, completedAt: new Date().toISOString(), cursorBucketMs: cursorMs };
}

/**
 * One chunk of the historical backfill that fills the persistent seen-set on
 * upgraded deployments (where flow_security_seen_dst starts EMPTY) and after
 * baseline resets. Walks history BACKWARDS from the newest bucket in bounded
 * chunks — one INSERT…SELECT DISTINCT per aggregate tier per call, inside ONE
 * explicit transaction with the statement timeout armed. The cursor advances
 * ONLY in the same transaction as the inserts, so a crash mid-chunk simply
 * repeats it (ON CONFLICT DO NOTHING makes repeats free).
 *
 * Returns true when historical coverage is complete (the beat may run
 * detectors); false means another chunk is owed — the beat retries next tick.
 * Throws on failure so the beat surfaces the error on the worker row.
 */
export async function runSeenSetBackfill(): Promise<boolean> {
  const state = await loadSeenBackfillState();
  if (!state.pending) return true;

  const values = await getEffectiveValues().catch(() => null);
  const rawDays = Number(values?.flowSecuritySeenSetBackfillDays);
  const backfillDays = Number.isFinite(rawDays) && rawDays > 0 ? Math.floor(rawDays) : SEEN_BACKFILL_DAYS_DEFAULT;
  const rawChunk = Number(values?.flowSecuritySeenSetBackfillChunkHours);
  const chunkHours = Number.isFinite(rawChunk) && rawChunk > 0 ? Math.floor(rawChunk) : SEEN_BACKFILL_CHUNK_HOURS_DEFAULT;
  const rawTimeout = Number(values?.flowSecuritySeenSetTimeoutMs);
  const timeoutMs = Number.isFinite(rawTimeout) && rawTimeout > 0 ? Math.floor(rawTimeout) : SEEN_SET_TIMEOUT_MS;

  const nowBucketMs = Math.floor(Date.now() / BUCKET_MS) * BUCKET_MS;
  const targetMs = nowBucketMs - backfillDays * 86_400_000;
  const cursor = state.cursorBucketMs ?? nowBucketMs;
  if (cursor <= targetMs) {
    // Coverage already reached the lookback (e.g. a smaller setting after a
    // longer run) — stamp completion without scanning anything.
    await markSeenBackfillComplete(cursor);
    return true;
  }

  const toMs = cursor; // exclusive upper bound of this chunk
  const fromMs = Math.max(cursor - chunkHours * 3_600_000, targetMs); // final chunk may be partial
  const fromIso = new Date(fromMs).toISOString();
  const toIso = new Date(toMs).toISOString();

  let client: import('pg').PoolClient;
  try {
    client = await pool.connect(); // bounded wait — fails fast when the pool is exhausted
  } catch (err) {
    lastError = `seen-set backfill failed: ${(err as Error).message}`;
    // eslint-disable-next-line no-console
    console.error('[flow-security] seen-set backfill failed:', err);
    throw new Error(lastError);
  }
  try {
    await client.query('BEGIN');
    await client.query(`SET LOCAL statement_timeout = ${timeoutMs}`);
    // Bootstrap the singleton bookkeeping row (idempotent).
    await client.query(
      `INSERT INTO flow_security_seen_backfill (id) VALUES (1) ON CONFLICT (id) DO NOTHING`
    );
    // Both agg tiers, bounded by the bucket window. CROSS-INSTANCE: the
    // distinct destinations live in flow_agg_5m/1h (tier-2), the baseline in
    // flow_security_seen_dst (core) — the old INSERT…SELECT spanned both in
    // one statement. Read tier-2 first (pure SELECTs, no writes), then insert
    // into core inside this transaction. Core-side atomicity (inserts +
    // cursor) is unchanged; a crash between the reads and the transaction
    // just re-scans the same chunk next beat — the inserts are ON CONFLICT
    // DO NOTHING, so a re-run is idempotent.
    const [r5m, r1h] = await Promise.all([
      poolTelemetry.query<{ dstIp: unknown }>(
        `SELECT DISTINCT "dstIp" FROM flow_agg_5m WHERE bucket >= $1 AND bucket < $2`,
        [fromIso, toIso]
      ),
      poolTelemetry.query<{ dstIp: unknown }>(
        `SELECT DISTINCT "dstIp" FROM flow_agg_1h WHERE bucket >= $1 AND bucket < $2`,
        [fromIso, toIso]
      ),
    ]);
    const dstIps = [...r5m.rows, ...r1h.rows].map((r) => String(r.dstIp));
    const inserted = dstIps.length
      ? (
          await client.query(
            `INSERT INTO flow_security_seen_dst ("dstIp")
             SELECT unnest($1::inet[])
             ON CONFLICT ("dstIp") DO NOTHING
             RETURNING "dstIp"`,
            [dstIps]
          )
        ).rows
      : [];
    for (const r of inserted) seenDstIps?.add(String(r.dstIp));
    const complete = fromMs <= targetMs;
    // Cursor + completion stamp in the SAME transaction as the inserts —
    // atomic: a crash rolls the chunk back and the cursor with it.
    await client.query(
      complete
        ? `UPDATE flow_security_seen_backfill SET "cursorBucket" = $1, "completedAt" = now(), "updatedAt" = now() WHERE id = 1`
        : `UPDATE flow_security_seen_backfill SET "cursorBucket" = $1, "updatedAt" = now() WHERE id = 1`,
      [fromIso]
    );
    await client.query('COMMIT');
    seenBackfill = {
      pending: !complete,
      completedAt: complete ? new Date().toISOString() : state.completedAt,
      cursorBucketMs: fromMs,
    };
    // eslint-disable-next-line no-console
    console.log(`[flow-security] seen-set backfill chunk committed (${inserted.length} new dst IPs, cursor → ${fromIso}${complete ? ', coverage complete' : ''})`);
    return complete;
  } catch (err) {
    try { await client.query('ROLLBACK'); } catch { /* connection already unusable */ }
    lastError = `seen-set backfill failed: ${(err as Error).message}`;
    // eslint-disable-next-line no-console
    console.error('[flow-security] seen-set backfill failed:', err);
    throw new Error(lastError);
  } finally {
    client.release();
  }
}

/** Shared finding shape — also used by workers/threatIntel.ts ('ioc-hit') and
 * workers/logRules.ts ('log-rule'). */
export interface FindingInput {
  kind: FlowSecurityKind;
  /** Null for findings that are not IP-centric (e.g. a log-rule hit on a line without a source address). */
  srcIp: string | null;
  dstIp: string | null;
  severity: 'info' | 'warning' | 'critical';
  detail: string;
  context: Record<string, unknown>;
  deviceId: string | null;
  /** Stable identity of the ongoing condition. When present it is the upsert key INSTEAD of (kind, srcIp, dstIp) — used by log-rule findings. */
  dedupeKey?: string | null;
}

/**
 * Creates or refreshes a finding row for (kind, srcIp, dstIp) — or for the
 * explicit `dedupeKey` when one is given. Returns true when the row was NEW
 * (first detection of this condition) — callers raise the notification only in
 * that case so a persisting condition never re-spams.
 */
export async function upsertFinding(f: FindingInput): Promise<boolean> {
  const nowIso = new Date().toISOString();
  // Suppression gate (design 2026-12-28): a matching rule stamps the row and
  // makes this return false, so the caller never notifies. Fail-open — a
  // rules-load error leaves the finding visible. Device tags are resolved
  // only when a rule actually uses them (that would otherwise be an extra
  // query per finding).
  let rules: SuppressionRule[] = [];
  try {
    rules = await getActiveSuppressions();
  } catch (err) {
    // eslint-disable-next-line no-console
    console.error('[flow-security] suppression rule load failed — finding stays visible:', err);
  }
  let deviceTags: string[] | null = null;
  if (f.deviceId !== null && rules.some((r) => r.deviceTag !== null)) {
    try {
      deviceTags = await resolveDeviceTags(f.deviceId);
    } catch (err) {
      // eslint-disable-next-line no-console
      console.error('[flow-security] device tag resolution failed — tag rules skipped:', err);
    }
  }
  const stamp = findSuppression(f, rules, deviceTags)?.id ?? null;
  // Explicit dedupe key (log-rule findings): identity is the key itself, IP
  // columns are plain attributes and may be NULL.
  if (f.dedupeKey) {
    const existingK = await pool.query(
      `SELECT id, severity, "suppressedBy" FROM flow_security_findings WHERE "dedupeKey" = $1 AND status = 'open'`,
      [f.dedupeKey]
    );
    if (existingK.rows.length > 0) {
      const row = existingK.rows[0];
      const currentRank = SEVERITY_RANK[(row.severity as 'info' | 'warning' | 'critical')] ?? 1;
      const newSeverity = SEVERITY_RANK[f.severity] > currentRank ? f.severity : row.severity;
      const wasSuppressed = typeof row.suppressedBy === 'string' && row.suppressedBy !== '';
      await pool.query(
        `UPDATE flow_security_findings
         SET "lastSeenAt" = $1, occurrences = occurrences + 1, severity = $2, detail = $3, context = $4, "suppressedBy" = $5, status = 'open', "resolvedAt" = NULL
         WHERE id = $6`,
        [nowIso, newSeverity, f.detail.slice(0, 2_048), JSON.stringify(f.context), stamp, row.id]
      );
      // A row that was hidden and is visible again is this condition's first
      // notification-worthy occurrence — notify exactly once on the flip.
      return stamp === null && wasSuppressed;
    }
    await pool.query(
      `INSERT INTO flow_security_findings (id, kind, severity, "srcIp", "dstIp", detail, context, "deviceId", "firstSeenAt", "lastSeenAt", occurrences, status, "dedupeKey", "suppressedBy")
       VALUES ($1, $2, $3, $4::inet, $5::inet, $6, $7, $8, $9, $9, 1, 'open', $10, $11)`,
      [uuidv4(), f.kind, f.severity, f.srcIp, f.dstIp, f.detail.slice(0, 2_048), JSON.stringify(f.context), f.deviceId, nowIso, f.dedupeKey, stamp]
    );
    return stamp === null;
  }

  const existing = await pool.query(
    `SELECT id, severity, "suppressedBy" FROM flow_security_findings
     WHERE kind = $1 AND "srcIp" = $2::inet AND ("dstIp" IS NOT DISTINCT FROM $3::inet) AND status = 'open'`,
    [f.kind, f.srcIp, f.dstIp]
  );
  if (existing.rows.length > 0) {
    const row = existing.rows[0];
    // Never downgrade the severity of a live finding.
    const currentRank = SEVERITY_RANK[(row.severity as 'info' | 'warning' | 'critical')] ?? 1;
    const newSeverity = SEVERITY_RANK[f.severity] > currentRank ? f.severity : row.severity;
    const wasSuppressed = typeof row.suppressedBy === 'string' && row.suppressedBy !== '';
    await pool.query(
      `UPDATE flow_security_findings
       SET "lastSeenAt" = $1, occurrences = occurrences + 1, severity = $2, detail = $3, context = $4, "suppressedBy" = $5, status = 'open', "resolvedAt" = NULL
       WHERE id = $6`,
      [nowIso, newSeverity, f.detail.slice(0, 2_048), JSON.stringify(f.context), stamp, row.id]
    );
    // Un-suppressed recurrence: visible again → notify once (see above).
    return stamp === null && wasSuppressed;
  }
  await pool.query(
    `INSERT INTO flow_security_findings (id, kind, severity, "srcIp", "dstIp", detail, context, "deviceId", "firstSeenAt", "lastSeenAt", occurrences, status, "suppressedBy")
     VALUES ($1, $2, $3, $4::inet, $5::inet, $6, $7, $8, $9, $9, 1, 'open', $10)`,
    [uuidv4(), f.kind, f.severity, f.srcIp, f.dstIp, f.detail.slice(0, 2_048), JSON.stringify(f.context), f.deviceId, nowIso, stamp]
  );
  return stamp === null;
}

/** Emits the one-shot notification for a freshly detected finding. Best-effort. */
async function notifyFinding(f: FindingInput): Promise<void> {
  try {
    const deviceName = f.deviceId ? await lookupDeviceName(f.deviceId) : null;
    const srcLabel = (f.context.srcHostname as string | undefined) ?? f.srcIp;
    // Destination-side label: enriched hostnames ride in the finding context
    // (applyHostnamesToContext ran before the upsert); bare IP when unnamed.
    const dstLabel = f.dstIp ? formatIpLabel(f.dstIp, f.context.dstHostname as string | undefined) : '';
    let title = '';
    let message = f.detail;
    switch (f.kind) {
      case 'new-destination':
        title = `New internet destination from ${srcLabel}`;
        break;
      case 'port-scan':
        title = `Possible port scan from ${srcLabel} (${f.srcIp})`;
        break;
      case 'egress-baseline':
        title = `Unusual egress volume from ${srcLabel} to ${dstLabel}`;
        break;
      case 'beacon':
        title = `Possible beaconing from ${srcLabel} to ${dstLabel}`;
        break;
    }
    await emitNotification({
      severity: f.severity,
      kind: f.kind,
      source: f.deviceId ? 'device' : 'system',
      deviceId: f.deviceId ?? undefined,
      title,
      message,
      dedupeKey: `flow-security:${f.kind}:${f.srcIp}:${f.dstIp ?? ''}`,
      context: { ...f.context, srcIp: f.srcIp, dstIp: f.dstIp },
    });
  } catch (err) {
    // Notifications are best-effort by contract — never break the beat.
    lastError = `notification failed: ${(err as Error).message}`;
    // eslint-disable-next-line no-console
    console.error('[flow-security] notification emission failed:', err);
  }
}

// ── Detector 1: new internet destinations ───────────────────────────────────

async function detectNewDestinations(fromIso: string, toIso: string): Promise<void> {
  const values = await getEffectiveValues();
  const minAlertBytes = Number(values.flowSecurityNewDstAlertMinBytes) || 0;

  // Per (src → dst) pair in the window — only internet destinations are
  // interesting here (internal first-seen pairs are normal network growth).
  const res = await poolTelemetry.query(
    `SELECT "srcIp", "dstIp", SUM("estBytes")::bigint AS est_bytes,
            MAX("dstCountryCode") AS country, MAX("srcHostname") AS hostname,
            MAX("dstHostname") AS dst_hostname, MAX("srcDeviceId") AS device_id
     FROM flow_agg_5m
     WHERE bucket >= $1 AND bucket < $2
       AND "dstClass" = 'internet' AND "srcClass" IN ('internal', 'unknown')
     GROUP BY 1, 2`,
    [fromIso, toIso]
  );

  for (const r of res.rows) {
    const srcIp = String(r.srcIp);
    const dstIp = String(r.dstIp);
    if (seenDstIps!.has(dstIp)) continue; // known destination — not a finding
    const estBytes = Number(r.est_bytes ?? 0);
    const country = r.country ? String(r.country) : null;
    const hostname = r.hostname ? String(r.hostname) : null;
    const dstHostname = r.dst_hostname ? String(r.dst_hostname) : null;
    const deviceId = r.device_id ? String(r.device_id) : null;

    // A threshold of 0 means "notify for every new destination" (opt-in noise).
    const alertable = minAlertBytes <= 0 ? estBytes > 0 : estBytes >= minAlertBytes;
    // Enrich both sides before building the message: documented hosts >
    // inventory > rDNS. Unresolved sides keep the flow-seeded value or the
    // bare IP; enrichment is best-effort and never throws.
    const context: Record<string, unknown> = { estBytes, countryCode: country, srcHostname: hostname, dstHostname };
    const { srcLabel, dstLabel } = await enrichNotificationNames(context, srcIp, dstIp);
    const detail = `First observed traffic from ${srcLabel} to internet destination ${dstLabel}` +
      `${country ? ` (${country})` : ''} — ${humanBytes(estBytes)} in the triggering window.`;
    const isNew = await upsertFinding({
      kind: 'new-destination',
      srcIp,
      dstIp,
      severity: alertable ? 'warning' : 'info',
      detail,
      context,
      deviceId,
    });
    if (isNew && alertable) await notifyFinding({ kind: 'new-destination', srcIp, dstIp, severity: 'warning', detail, context, deviceId });
  }

  // Extend the persistent baseline with every destination in this window so
  // later windows — and restarts' table load — treat them as known. INSERT …
  // ON CONFLICT DO NOTHING keeps a retried beat idempotent; RETURNING feeds
  // the in-memory cache without re-reading the table.
  // Cross-instance: the distinct destinations live in flow_agg_5m (tier-2),
  // the persistent baseline in flow_security_seen_dst (core). One statement
  // cannot span both anymore — read tier-2, then insert into core. The insert
  // stays ON CONFLICT DO NOTHING, so a re-run after a crash is idempotent.
  const dstRes = await poolTelemetry.query(
    `SELECT DISTINCT "dstIp" FROM flow_agg_5m WHERE bucket >= $1 AND bucket < $2`,
    [fromIso, toIso]
  );
  if (dstRes.rows.length > 0) {
    const extended = await pool.query(
      `INSERT INTO flow_security_seen_dst ("dstIp")
       SELECT unnest($1::inet[])
       ON CONFLICT ("dstIp") DO NOTHING
       RETURNING "dstIp"`,
      [dstRes.rows.map((r) => String(r.dstIp))]
    );
    for (const r of extended.rows) seenDstIps!.add(String(r.dstIp));
  }
}

// ── Detector 2: horizontal port scans ───────────────────────────────────────

async function detectPortScans(fromIso: string, toIso: string): Promise<void> {
  const values = await getEffectiveValues();
  const minDsts = Number(values.flowSecurityScanMinDsts) || 10;

  // Per BUCKET × source — the scan condition is defined within one 5-minute
  // window (a catch-up batch must not merge several buckets into one count).
  const res = await poolTelemetry.query(
    `SELECT "srcIp", COUNT(DISTINCT "dstIp")::int AS dsts,
            COUNT(DISTINCT CASE WHEN "dstClass" = 'internal' THEN "dstIp" END)::int AS internal_dsts,
            SUM("estBytes")::bigint AS est_bytes,
            MAX("srcHostname") AS hostname, MAX("srcDeviceId") AS device_id
     FROM flow_agg_5m
     WHERE bucket >= $1 AND bucket < $2 AND "srcClass" IN ('internal', 'unknown')
     GROUP BY bucket, "srcIp"
     HAVING COUNT(DISTINCT "dstIp") >= $3`,
    [fromIso, toIso, minDsts]
  );

  for (const r of res.rows) {
    const srcIp = String(r.srcIp);
    const dsts = Number(r.dsts ?? 0);
    const internalDsts = Number(r.internal_dsts ?? 0);
    const estBytes = Number(r.est_bytes ?? 0);
    const hostname = r.hostname ? String(r.hostname) : null;
    const deviceId = r.device_id ? String(r.device_id) : null;
    // Three times the threshold is treated as an active scan, not a candidate.
    const severity: 'warning' | 'critical' = dsts >= minDsts * 3 ? 'critical' : 'warning';
    // Source-side enrichment only — the condition aggregates over many
    // destinations, so there is no single dst side to name.
    const context: Record<string, unknown> = { distinctDsts: dsts, internalDsts, estBytes, srcHostname: hostname };
    const { srcLabel } = await enrichNotificationNames(context, srcIp, null);
    const detail = `${srcLabel} contacted ${dsts} distinct destinations within one 5-minute flow bucket` +
      ` (${internalDsts} internal) — possible horizontal port scan.`;
    const input: FindingInput = {
      kind: 'port-scan',
      srcIp,
      dstIp: null, // the condition aggregates over many destinations
      severity,
      detail,
      context,
      deviceId,
    };
    const isNew = await upsertFinding(input);
    if (isNew) await notifyFinding(input);
  }
}

// ── Detector 3: sustained-egress baseline breach ────────────────────────────

async function detectEgressBaseline(windowEndMs: number): Promise<void> {
  const values = await getEffectiveValues();
  const windowHours = Number(values.flowSecurityEgressWindowHours) || 6;
  const minBytes = Number(values.flowSecurityEgressMinBytes) || 262_144_000;
  const baselineDays = Number(values.flowSecurityEgressBaselineDays) || 14;
  const multiple = Number(values.flowSecurityEgressBaselineMultiple) || 3;

  const windowStartMs = windowEndMs - windowHours * 3_600_000;
  // Candidate pairs: internal/unknown source → internet destination moving at
  // least the floor inside the rolling window. Bounded to the busiest 20 — a
  // baseline query per candidate is only worth it for real volume.
  const candRes = await poolTelemetry.query(
    `SELECT "srcIp", "dstIp", SUM("estBytes")::bigint AS total,
            MAX("dstCountryCode") AS country, MAX("srcHostname") AS hostname,
            MAX("dstHostname") AS dst_hostname, MAX("srcDeviceId") AS device_id
     FROM flow_agg_5m
     WHERE bucket >= $1 AND bucket < $2
       AND "dstClass" = 'internet' AND "srcClass" IN ('internal', 'unknown')
     GROUP BY 1, 2
     HAVING SUM("estBytes") >= $3
     ORDER BY total DESC LIMIT 20`,
    [new Date(windowStartMs).toISOString(), new Date(windowEndMs).toISOString(), minBytes]
  );

  // Baseline for ALL candidates in ONE pass over the lookback BEFORE the
  // window (agg_1h only stores hours that had traffic — median over each pair's
  // active hours). One hash-joined scan instead of one full partition scan per
  // candidate: on large fleets the per-pair loop was the dominant IO source.
  const bFromMs = windowStartMs - baselineDays * 86_400_000;
  const baseRes = await poolTelemetry.query(
    `SELECT f."srcIp", f."dstIp", array_agg(f."estBytes") AS hours
     FROM flow_agg_1h f
     JOIN (SELECT * FROM unnest($1::inet[], $2::inet[]) AS u(src, dst)) u
       ON f."srcIp" = u.src AND f."dstIp" = u.dst
     WHERE f.bucket >= $3 AND f.bucket < $4
     GROUP BY f."srcIp", f."dstIp"`,
    [candRes.rows.map((r) => String(r.srcIp)), candRes.rows.map((r) => String(r.dstIp)), new Date(bFromMs).toISOString(), new Date(windowStartMs).toISOString()]
  );
  const baseByPair = new Map<string, number[]>();
  for (const b of baseRes.rows) {
    baseByPair.set(`${b.srcIp}|${b.dstIp}`, (b.hours ?? []).map((x: unknown) => Number(x)));
  }

  for (const r of candRes.rows) {
    const srcIp = String(r.srcIp);
    const dstIp = String(r.dstIp);
    const total = Number(r.total ?? 0);
    const country = r.country ? String(r.country) : null;
    const hostname = r.hostname ? String(r.hostname) : null;
    const dstHostname = r.dst_hostname ? String(r.dst_hostname) : null;
    const deviceId = r.device_id ? String(r.device_id) : null;

    // No history → first-time pair (detector 1's job); within the normal range
    // → no finding. The verdict math is pure — unit-tested in flowSecurity.test.ts.
    const verdict = egressVerdict(total, windowHours, baseByPair.get(`${srcIp}|${dstIp}`) ?? [], multiple);
    if (!verdict) continue;
    const { severity, ratio } = verdict;
    // Enrich both sides before building the message (best-effort; unresolved
    // sides keep the flow-seeded value or the bare IP).
    const context: Record<string, unknown> = { windowHours, estBytes: total, baselineMedianBytes: Math.round(verdict.baselineMedianBytes), ratio, countryCode: country, srcHostname: hostname, dstHostname };
    const { srcLabel, dstLabel } = await enrichNotificationNames(context, srcIp, dstIp);
    const detail = `${srcLabel} sent ${humanBytes(total)} to ${dstLabel}${country ? ` (${country})` : ''} over the last ${windowHours} h — ` +
      (ratio !== null ? `about ${ratio}× its usual per-hour rate (median ${humanBytes(verdict.baselineMedianBytes)}/h).` : 'the pair had no meaningful history in the baseline window.');
    const input: FindingInput = {
      kind: 'egress-baseline',
      srcIp,
      dstIp,
      severity,
      detail,
      context,
      deviceId,
    };
    const isNew = await upsertFinding(input);
    if (isNew) await notifyFinding(input);
  }
}

// ── Detector 4: beaconing (periodic C2-style check-ins) ─────────────────────

/**
 * Tracks which 5-minute buckets each (src → internet dst) pair was active in
 * and flags near-constant spacing — the classic command-and-control check-in
 * signature. Pure periodicity math lives in beaconVerdict (unit-tested); this
 * function only maintains the rolling per-pair history and attributes findings.
 * Heavy sustained transfers are deliberately excluded (avg bytes per active
 * bucket above `flowSecurityBeaconMaxAvgBytesPerBucket`) — those are
 * exfiltration candidates, detector 3's domain.
 */
async function detectBeacons(fromMs: number, toMs: number): Promise<void> {
  const values = await getEffectiveValues();
  const minBuckets = Number(values.flowSecurityBeaconMinBuckets) || 6;
  const maxJitterPercent = Number.isFinite(Number(values.flowSecurityBeaconMaxJitterPercent)) ? Number(values.flowSecurityBeaconMaxJitterPercent) : 25;
  const windowHours = Number(values.flowSecurityBeaconWindowHours) || 24;
  const maxAvgBytes = Number(values.flowSecurityBeaconMaxAvgBytesPerBucket) || 4_194_304; // 4 MiB

  // Prune history older than the rolling window (and cap the map size).
  const windowStartMs = toMs - windowHours * 3_600_000;
  for (const [key, arr] of beaconHistory) {
    while (arr.length > 0 && arr[0] < windowStartMs) arr.shift();
    if (arr.length === 0) beaconHistory.delete(key);
  }
  if (beaconHistory.size > BEACON_MAX_TRACKED_PAIRS) {
    // eslint-disable-next-line no-console
    console.warn(`[flow-security] beacon history exceeded ${BEACON_MAX_TRACKED_PAIRS} pairs — resetting`);
    beaconHistory.clear();
  }

  // Every (bucket, src → internet dst) triple in the processed range.
  const res = await poolTelemetry.query(
    `SELECT bucket, "srcIp", "dstIp", MAX("srcHostname") AS hostname,
            MAX("dstHostname") AS dst_hostname, MAX("srcDeviceId") AS device_id
     FROM flow_agg_5m
     WHERE bucket >= $1 AND bucket < $2
       AND "dstClass" = 'internet' AND "srcClass" IN ('internal', 'unknown')
     GROUP BY 1, 2, 3 ORDER BY 1`,
    [new Date(fromMs).toISOString(), new Date(toMs).toISOString()]
  );

  const touched = new Map<string, { srcIp: string; dstIp: string; hostname: string | null; dstHostname: string | null; deviceId: string | null }>();
  for (const r of res.rows) {
    const bucketMs = new Date(String(r.bucket)).getTime();
    if (!Number.isFinite(bucketMs)) continue;
    const srcIp = String(r.srcIp);
    const dstIp = String(r.dstIp);
    const key = `${srcIp}|${dstIp}`;
    let arr = beaconHistory.get(key);
    if (!arr) { arr = []; beaconHistory.set(key, arr); }
    // One row per (bucket, pair) thanks to GROUP BY — the last-element check
    // keeps the array sorted + unique even on a retried beat.
    if (arr[arr.length - 1] !== bucketMs) arr.push(bucketMs);
    touched.set(key, {
      srcIp,
      dstIp,
      hostname: r.hostname ? String(r.hostname) : null,
      dstHostname: r.dst_hostname ? String(r.dst_hostname) : null,
      deviceId: r.device_id ? String(r.device_id) : null,
    });
  }
  if (touched.size === 0) return;

  // Average per-bucket bytes for the touched pairs over the WHOLE window — a
  // sustained heavy transfer is not a beacon. One hash-joined scan, same
  // pattern as detectEgressBaseline's baseline query.
  const keys = [...touched.keys()];
  const avgRes = await poolTelemetry.query(
    `SELECT f."srcIp", f."dstIp", AVG(f."estBytes") AS avg_bytes
     FROM flow_agg_5m f
     JOIN (SELECT * FROM unnest($1::inet[], $2::inet[]) AS u(src, dst)) u
       ON f."srcIp" = u.src AND f."dstIp" = u.dst
     WHERE f.bucket >= $3 AND f.bucket < $4
     GROUP BY f."srcIp", f."dstIp"`,
    [keys.map((k) => k.split('|')[0]), keys.map((k) => k.split('|')[1]), new Date(windowStartMs).toISOString(), new Date(toMs).toISOString()]
  );
  const avgByPair = new Map<string, number>();
  for (const a of avgRes.rows) avgByPair.set(`${a.srcIp}|${a.dstIp}`, Number(a.avg_bytes ?? 0));

  for (const [key, meta] of touched) {
    const arr = beaconHistory.get(key);
    if (!arr || arr.length === 0) continue;
    // The verdict math is pure — unit-tested in flowSecurity.test.ts.
    const verdict = beaconVerdict(arr, minBuckets, maxJitterPercent);
    if (!verdict) continue;
    const avgBytes = avgByPair.get(key);
    if (avgBytes !== undefined && avgBytes > maxAvgBytes) continue; // sustained heavy transfer — not a beacon

    // Enrich both sides before building the message (best-effort; unresolved
    // sides keep the flow-seeded value or the bare IP).
    const context: Record<string, unknown> = { periodMinutes: verdict.periodMinutes, bucketCount: verdict.bucketCount, spanHours: verdict.spanHours, jitterCv: verdict.jitterCv, avgBytesPerBucket: Math.round(avgBytes ?? 0), srcHostname: meta.hostname, dstHostname: meta.dstHostname };
    const { srcLabel, dstLabel } = await enrichNotificationNames(context, meta.srcIp, meta.dstIp);
    const detail = `${srcLabel} contacted ${dstLabel} in ${verdict.bucketCount} of the last ${windowHours} h with near-constant spacing` +
      ` (≈ every ${verdict.periodMinutes} min, jitter ${(verdict.jitterCv * 100).toFixed(0)}%) — possible beaconing / C2 check-in.`;
    const input: FindingInput = {
      kind: 'beacon',
      srcIp: meta.srcIp,
      dstIp: meta.dstIp,
      severity: verdict.severity,
      detail,
      context,
      deviceId: meta.deviceId,
    };
    const isNew = await upsertFinding(input);
    if (isNew) await notifyFinding(input);
  }
}

// ── Maintenance sweeps ───────────────────────────────────────────────────────

/** Auto-resolves stale findings and prunes rows past retention. Runs every beat. */
async function autoResolveAndPrune(): Promise<void> {
  const values = await getEffectiveValues();
  const nowIso = new Date().toISOString();
  const staleCutoff = new Date(Date.now() - AUTO_RESOLVE_AFTER_MS).toISOString();
  await pool.query(
    `UPDATE flow_security_findings SET status = 'resolved', "resolvedAt" = $1
     WHERE status = 'open' AND "lastSeenAt" < $2`,
    [nowIso, staleCutoff]
  );
  const retentionDays = Number(values.flowSecurityFindingsRetentionDays) || 30;
  const cutoff = new Date(Date.now() - retentionDays * 86_400_000).toISOString();
  await pool.query(`DELETE FROM flow_security_findings WHERE "lastSeenAt" < $1`, [cutoff]);
}

// ── Beat ─────────────────────────────────────────────────────────────────────

/**
 * Exported for unit testing (the beat is also wrapped in trackBeat by
 * startFlowSecurityWorker and the worker trigger).
 */
export async function beat(): Promise<void> {
  if (busy) return; // previous beat still running — skip this tick
  busy = true;
  try {
    const values = await getEffectiveValues();
    await autoResolveAndPrune();
    if (values.flowSecurityEnabled !== true) return; // master switch off — no new detections

    // Baseline gate BEFORE the nothing-new early return: the historical
    // backfill must progress even on quiet systems (otherwise a fleet with no
    // brand-new buckets would never finish covering its own history). A failed
    // load/chunk THROWS — trackBeat records it on the worker row instead of
    // the old silent skip that hid a permanently failing baseline.
    await ensureSeenSet();
    if (!(await runSeenSetBackfill())) return; // coverage pending — detectors suppressed, next beat continues

    const nowMs = Date.now();
    // Newest bucket START that closed at least one full rollup interval ago.
    const newestProcessableMs = Math.floor((nowMs - PROCESS_LAG_MS) / BUCKET_MS) * BUCKET_MS;
    if (newestProcessableMs <= cursorBucketMs) return; // nothing new to analyze

    const fromMs = cursorBucketMs + BUCKET_MS; // first unprocessed bucket start
    const toMs = newestProcessableMs + BUCKET_MS; // exclusive end of the last one
    const fromIso = new Date(fromMs).toISOString();
    const toIso = new Date(toMs).toISOString();

    await detectNewDestinations(fromIso, toIso);
    await detectPortScans(fromIso, toIso);
    await detectBeacons(fromMs, toMs);
    if (nowMs - lastEgressCheckMs >= EGRESS_CHECK_INTERVAL_MS) {
      await detectEgressBaseline(toMs);
      lastEgressCheckMs = nowMs;
    }

    cursorBucketMs = newestProcessableMs;
    lastRunAt = new Date().toISOString();
    lastError = null;
  } catch (err) {
    lastError = (err as Error).message;
    // eslint-disable-next-line no-console
    console.error('[flow-security] beat failed:', err);
    throw err; // trackBeat records the error; cursor stays put → next beat retries
  } finally {
    busy = false;
  }
}

/**
 * Starts the flow security worker. Must be called only after the API has bound
 * its port (same rule as every other worker — see index.ts app.listen).
 */
export function startFlowSecurityWorker(): () => void {
  initWorker('flowSecurity', LEADER_KEYS.flowSecurity);
  // eslint-disable-next-line no-console
  console.log('[flow-security] worker started');

  void trackBeat('flowSecurity', beat).catch((err) => {
    // eslint-disable-next-line no-console
    console.error('[flow-security] initial beat failed:', err);
  });

  const timer = setInterval(() => {
    void trackBeat('flowSecurity', beat).catch((err) => {
      // eslint-disable-next-line no-console
      console.error('[flow-security] beat failed:', err);
    });
  }, BEAT_MS);

  registerWorkerTrigger('flowSecurity', () => trackBeat('flowSecurity', beat), BEAT_MS);

  return () => {
    unregisterWorkerTrigger('flowSecurity');
    clearInterval(timer);
  };
}
