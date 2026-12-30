/**
 * Unit tests for workers/flowSecurity.ts.
 *
 * Covers:
 *  - the pure verdict cores (egressVerdict / beaconVerdict) — threshold semantics,
 *  - the PERSISTENT seen-destination baseline: table load inside one timed
 *    transaction, the chunked historical backfill with a persisted watermark
 *    (cursor advanced only after COMMIT, ON CONFLICT making retries free),
 *  - the beat's baseline gate: detection is suppressed while the backfill is
 *    pending, the gate runs BEFORE the nothing-new early return (so the
 *    backfill progresses even on quiet systems), and baseline failures reject
 *    the beat so they surface on the worker row instead of silently disabling
 *    detector 1 forever.
 */

// uuid v14 ships an ESM node entry that jest cannot require — the worker only
// needs it for row ids, which these tests never assert on.
jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));

// The baseline tests drive pool.connect()/pool.query() through fake clients —
// mock the db module instead of opening real connections.
jest.mock('../db', () => {
  const pool = { connect: jest.fn(), query: jest.fn() };
  // Split-DB alias: the worker reads the flow_agg tiers on the telemetry pool
  // and writes flow_security_* on core; in tests both handles are the same
  // mock (assertions key on SQL content, not pool identity).
  return { pool, poolTelemetry: pool };
});

// Settings are resolved per beat; mock them so tests are deterministic (the
// real module would fall back to env defaults via a failed DB read).
jest.mock('../systemSettings', () => ({ getEffectiveValues: jest.fn() }));

// Notification emission is asserted on in the beat test — never let it reach
// the real (DB-backed) notifications module.
jest.mock('../notifications', () => ({ emitNotification: jest.fn() }));

// Suppression gate (plan Task 5): keep the REAL pure matcher, stub the two
// DB-backed reads so the gate's rule list is the test input. Default: no
// rules → the gate is transparent to every pre-existing test below.
jest.mock('../securitySuppressions', () => {
  const actual = jest.requireActual('../securitySuppressions');
  return {
    ...actual,
    getActiveSuppressions: jest.fn(async () => []),
    resolveDeviceTags: jest.fn(async () => []),
  };
});

import {
  beat,
  beaconVerdict,
  egressVerdict,
  getFlowSecurityStats,
  resetFlowSecurityBaseline,
  runSeenSetBackfill,
  upsertFinding,
} from './flowSecurity';
import { getActiveSuppressions, resolveDeviceTags, type SuppressionRule } from '../securitySuppressions';
import { pool } from '../db';
import { getEffectiveValues } from '../systemSettings';
import { emitNotification } from '../notifications';

const mockPool = pool as unknown as { connect: jest.Mock; query: jest.Mock };
const mockSettings = getEffectiveValues as jest.Mock;
const mockEmitNotification = emitNotification as jest.Mock;

const MB = 1_048_576;
/** One flow_agg_5m bucket (must match BUCKET_MS in the worker). */
const B = 300_000;
/** Bucket-aligned epoch ms for deterministic interval math. */
const T0 = 1_700_000_000_000 - (1_700_000_000_000 % B);
const DAY_MS = 86_400_000;
const HOUR_MS = 3_600_000;

/** Built-in defaults — must mirror the worker constants / systemSettings.ts. */
const DEF_TIMEOUT_MS = 120_000;
const DEF_BACKFILL_DAYS = 30;
const DEF_CHUNK_HOURS = 48;

/** Settings resolved per beat in the baseline-load tests. */
const baseSettings = { flowSecuritySeenSetTimeoutMs: DEF_TIMEOUT_MS };
/** …plus explicit backfill settings (the built-in defaults made explicit). */
const backfillSettings = {
  ...baseSettings,
  flowSecuritySeenSetBackfillDays: DEF_BACKFILL_DAYS,
  flowSecuritySeenSetBackfillChunkHours: DEF_CHUNK_HOURS,
};

describe('egressVerdict', () => {
  it('returns null when there is no baseline history (first-time pair → detector 1)', () => {
    expect(egressVerdict(300 * MB, 6, [], 3)).toBeNull();
  });

  it('returns null while the window average stays below multiple×median', () => {
    // median 20 MB/h × 3 = 60 MB/h gate; 60 MB over 6 h = 10 MB/h avg → normal
    expect(egressVerdict(60 * MB, 6, [20 * MB], 3)).toBeNull();
  });

  it('fires exactly AT the threshold (the comparison is strict <)', () => {
    // 360 MB over 6 h = 60 MB/h avg == 3 × 20 MB/h → NOT skipped
    const v = egressVerdict(360 * MB, 6, [20 * MB], 3);
    expect(v).toEqual({ severity: 'warning', ratio: 3.0, baselineMedianBytes: 20 * MB });
  });

  it('treats a zero-median baseline as anomalous for ANY volume (ratio null)', () => {
    // odd count with middle value 0 → median 0; any transfer above the floor is flagged
    const v = egressVerdict(300 * MB, 6, [0, 0, 100 * MB], 3);
    expect(v).toEqual({ severity: 'warning', ratio: null, baselineMedianBytes: 0 });
  });

  it('uses the true median (odd and even counts), not the mean', () => {
    // sorted [1MB, 2MB, 100MB] → median 2MB; avg = 6h*? total 36MB/6h = 6MB/h = 3×median → fires at threshold
    expect(egressVerdict(36 * MB, 6, [100 * MB, 1 * MB, 2 * MB], 3)).toMatchObject({ ratio: 3.0 });
    // even count: sorted [1MB, 3MB] → median 2MB (mean would be 2MB too — use asymmetric values)
    expect(egressVerdict(36 * MB, 6, [1 * MB, 3 * MB], 3)).toMatchObject({ ratio: 3.0 });
  });

  it('rounds the ratio to one decimal', () => {
    // median 3 MB/h; total 171 MB over 6 h = 28.5 MB/h avg → ratio 9.5 (not 9 or 10)
    expect(egressVerdict(171 * MB, 6, [3 * MB], 3)).toMatchObject({ severity: 'warning', ratio: 9.5 });
  });

  it('escalates to critical at ratio ≥ 10 and stays warning just below', () => {
    // median 1 MB/h; total 60 MB over 6 h = 10 MB/h → exactly 10× → critical
    expect(egressVerdict(60 * MB, 6, [1 * MB], 3)).toMatchObject({ severity: 'critical', ratio: 10.0 });
    // total 62_337_850 B over 6 h = 9.908× the median → rounds to 9.9 → warning
    expect(egressVerdict(62_337_850, 6, [1 * MB], 3)).toMatchObject({ severity: 'warning', ratio: 9.9 });
  });

  it('honours a custom multiple setting', () => {
    // median 20 MB/h; avg 50 MB/h — below 3× (60) but above 2× (40)
    expect(egressVerdict(300 * MB, 6, [20 * MB], 3)).toBeNull();
    expect(egressVerdict(300 * MB, 6, [20 * MB], 2)).toMatchObject({ severity: 'warning', ratio: 2.5 });
  });
});

describe('beaconVerdict', () => {
  it('returns null below the minimum active-bucket count', () => {
    expect(beaconVerdict([T0, T0 + B, T0 + 2 * B], 6, 25)).toBeNull();
  });

  it('fires on perfectly periodic activity and reports period/span/jitter', () => {
    // every 3rd bucket = 15-min period; 6 buckets → span 75 min = 1.25 h (→ 1.3)
    const starts = [T0, T0 + 3 * B, T0 + 6 * B, T0 + 9 * B, T0 + 12 * B, T0 + 15 * B];
    expect(beaconVerdict(starts, 6, 25)).toEqual({
      severity: 'warning', periodMinutes: 15, bucketCount: 6, spanHours: 1.3, jitterCv: 0,
    });
  });

  it('escalates to critical on perfect periodicity over ≥ 2× the minimum count', () => {
    // 8 consecutive buckets with minBuckets=4 → 8 ≥ 8 and cv = 0 → critical
    const starts = Array.from({ length: 8 }, (_, i) => T0 + i * B);
    expect(beaconVerdict(starts, 4, 25)).toMatchObject({
      severity: 'critical', periodMinutes: 5,
    });
  });

  it('stays warning at exactly the minimum count even with zero jitter', () => {
    const starts = Array.from({ length: 6 }, (_, i) => T0 + i * B);
    expect(beaconVerdict(starts, 6, 25)).toMatchObject({ severity: 'warning' });
  });

  it('rejects high-jitter (irregular) spacing', () => {
    // intervals [1,4,2,7,3] buckets → cv ≈ 60% ≫ 25%
    const starts = [T0, T0 + B, T0 + 5 * B, T0 + 7 * B, T0 + 14 * B, T0 + 17 * B];
    expect(beaconVerdict(starts, 6, 25)).toBeNull();
  });

  it('accepts mild jitter within the threshold', () => {
    // intervals [3,4,3,4] → mean 3.5 buckets, population std 0.5 → cv ≈ 14.3%
    const starts = [T0, T0 + 3 * B, T0 + 7 * B, T0 + 10 * B, T0 + 14 * B];
    expect(beaconVerdict(starts, 5, 25)).toMatchObject({ periodMinutes: 18, spanHours: 1.2 });
  });

  it('honours a stricter jitter setting', () => {
    const starts = [T0, T0 + 3 * B, T0 + 7 * B, T0 + 10 * B, T0 + 14 * B]; // cv ≈ 14.3%
    expect(beaconVerdict(starts, 5, 10)).toBeNull();
    expect(beaconVerdict(starts, 5, 25)).not.toBeNull();
  });

  it('treats sub-5-minute beacons as every-bucket activity (period = one bucket)', () => {
    // a C2 check-in every 30 s shows up in EVERY 5-min bucket → interval = 1 unit
    const starts = Array.from({ length: 6 }, (_, i) => T0 + i * B);
    expect(beaconVerdict(starts, 6, 25)).toMatchObject({ periodMinutes: 5 });
  });
});

// ── Test harness for the persistent seen-set baseline ────────────────────────

/** Normalize whitespace so multi-line SQL literals can be matched robustly. */
const norm = (s: string) => s.replace(/\s+/g, ' ').trim();

/** SQL matchers over pool.query traffic (order-independent, substring based). */
const SQL = {
  autoResolve: (sql: string) => sql.includes(`UPDATE flow_security_findings SET status = 'resolved'`),
  prune: (sql: string) => sql.includes('DELETE FROM flow_security_findings'),
  backfillState: (sql: string) => sql.includes('SELECT "cursorBucket", "completedAt" FROM flow_security_seen_backfill'),
  backfillReset: (sql: string) => sql.includes('INSERT INTO flow_security_seen_backfill') && sql.includes('"cursorBucket" = NULL'),
  backfillComplete: (sql: string) => sql.includes('INSERT INTO flow_security_seen_backfill') && sql.includes('"completedAt" = now()') && !sql.includes('"cursorBucket" = NULL'),
  extendSeen: (sql: string) => sql.includes('INSERT INTO flow_security_seen_dst'),
  // Tier-2 distinct-dst reads (backfill chunks + the detection baseline extend).
  distinctDst5m: (sql: string) => sql.includes('SELECT DISTINCT "dstIp" FROM flow_agg_5m'),
  distinctDst1h: (sql: string) => sql.includes('SELECT DISTINCT "dstIp" FROM flow_agg_1h'),
  newDstDetector: (sql: string) => sql.includes('GROUP BY 1, 2') && !sql.includes('HAVING') && !sql.includes('LIMIT 20') && sql.includes('flow_agg_5m'),
  portScanDetector: (sql: string) => sql.includes('HAVING COUNT(DISTINCT'),
  beaconDetector: (sql: string) => sql.includes('GROUP BY 1, 2, 3'),
  egressCandidates: (sql: string) => sql.includes('HAVING SUM("estBytes")'),
  egressBaselineJoin: (sql: string) => sql.includes('unnest($1::inet[], $2::inet[])') && sql.includes('flow_agg_1h'),
  upsertExisting: (sql: string) => sql.includes('SELECT id, severity'),
  upsertInsert: (sql: string) => sql.includes('INSERT INTO flow_security_findings'),
  deviceName: (sql: string) => sql.includes('SELECT name FROM devices'),
  // Hostname-enrichment reads (shared notificationHostnames util): documented
  // hosts first, then the live inventory. The rDNS stage issues no SQL of its
  // own when rdnsEnabled is off (the settings mock below omits it).
  notifDocumentedHosts: (sql: string) => sql.includes('documented_host_ips'),
  notifHosts: (sql: string) => sql.includes('FROM hosts'),
};

interface PoolAnswer {
  match: (sql: string) => boolean;
  rows?: unknown[];
  fail?: boolean;
}

/**
 * Answers pool.query by SQL matcher (first match wins; unmatched SQL throws so
 * query-order drift surfaces as a test failure instead of silent {rows:[]}).
 * Returns the recorded calls for assertions.
 */
function answerPool(answers: PoolAnswer[]): Array<{ sql: string; params?: unknown[] }> {
  const calls: Array<{ sql: string; params?: unknown[] }> = [];
  mockPool.query.mockImplementation(async (sql: string, params?: unknown[]) => {
    calls.push({ sql: String(sql), params });
    for (const a of answers) {
      if (a.match(String(sql))) {
        if (a.fail) throw new Error('canceling statement due to statement timeout');
        return { rows: a.rows ?? [] };
      }
    }
    throw new Error(`unexpected pool.query SQL: ${sql}`);
  });
  return calls;
}

interface BaselineClientOpts {
  /** Rows for the persistent-table load (SELECT "dstIp" FROM flow_security_seen_dst). */
  seenRows?: string[];
  /** SQL matching this throws (statement-timeout simulation). */
  failOn?: RegExp;
}

/** Fake pg Client answering the seen-set/backfill transaction statements. */
function makeBaselineClient(opts: BaselineClientOpts = {}) {
  const release = jest.fn();
  const query = jest.fn(async (sql: string, params?: unknown[]) => {
    const s = norm(String(sql));
    if (/^(BEGIN|COMMIT|ROLLBACK)$/.test(s)) return { rows: [] };
    if (s.startsWith('SET LOCAL statement_timeout')) return { rows: [] };
    if (s.includes('SELECT "dstIp" FROM flow_security_seen_dst')) {
      if (opts.failOn && opts.failOn.test(s)) throw new Error(`canceling statement due to statement timeout (seen-table load)`);
      return { rows: (opts.seenRows ?? []).map((dstIp) => ({ dstIp })) };
    }
    if (s.includes('INSERT INTO flow_security_seen_backfill')) return { rows: [] }; // singleton bootstrap
    // Cross-instance chunk/detection insert: the distinct dst IPs arrive as an
    // inet[] param (read from tier-2 first); RETURNING echoes what was inserted.
    if (s.includes('INSERT INTO flow_security_seen_dst') && s.includes('unnest($1::inet[])')) {
      if (opts.failOn && opts.failOn.test(s)) throw new Error('canceling statement due to statement timeout (seen-dst insert)');
      const ips = Array.isArray(params?.[0]) ? (params[0] as unknown[]).map(String) : [];
      return { rows: ips.map((dstIp) => ({ dstIp })) };
    }
    if (s.startsWith('UPDATE flow_security_seen_backfill')) return { rows: [] }; // cursor advance
    throw new Error(`unexpected client SQL: ${sql}`);
  });
  return { client: { query, release }, query, release };
}

/** Silence worker logging for the duration of a test. */
function silenceConsole() {
  jest.spyOn(console, 'log').mockImplementation(() => {});
  jest.spyOn(console, 'error').mockImplementation(() => {});
  jest.spyOn(console, 'warn').mockImplementation(() => {});
}
function restoreConsole() {
  (console.log as jest.Mock).mockRestore();
  (console.error as jest.Mock).mockRestore();
  (console.warn as jest.Mock).mockRestore();
}

// ── Persistent seen-set baseline load ────────────────────────────────────────

describe('persistent seen-set baseline load (via resetFlowSecurityBaseline)', () => {
  beforeEach(() => {
    mockPool.connect.mockReset();
    mockPool.query.mockReset();
    mockEmitNotification.mockReset();
    mockSettings.mockReset();
    mockSettings.mockResolvedValue(baseSettings);
    silenceConsole();
  });
  afterEach(restoreConsole);

  it('loads the baseline from flow_security_seen_dst inside ONE transaction with a statement timeout', async () => {
    const { client, query, release } = makeBaselineClient({ seenRows: ['1.2.3.4', '5.6.7.8'] });
    mockPool.connect.mockResolvedValue(client);
    answerPool([{ match: SQL.backfillReset }]); // a successful reset also invalidates the backfill watermark

    const res = await resetFlowSecurityBaseline();

    expect(res).toEqual({ reloaded: true, size: 2 });
    expect(getFlowSecurityStats().seenDstCount).toBe(2);
    // Exact statement order — the timeout must be armed BEFORE the table read.
    expect(query.mock.calls.map((c) => norm(String(c[0])))).toEqual([
      'BEGIN',
      `SET LOCAL statement_timeout = ${DEF_TIMEOUT_MS}`,
      'SELECT "dstIp" FROM flow_security_seen_dst',
      'COMMIT',
    ]);
    expect(release).toHaveBeenCalledTimes(1); // connection always returned to the pool
  });

  it('rolls back, releases and reports failure when the table load times out (no crash, no leak)', async () => {
    const { client, query, release } = makeBaselineClient({ failOn: /flow_security_seen_dst/ });
    mockPool.connect.mockResolvedValue(client);
    answerPool([]); // the failed load must not reach the backfill invalidation

    const res = await resetFlowSecurityBaseline();

    expect(res).toEqual({ reloaded: false, size: 0 }); // seen-set stays null → next beat retries
    expect(query.mock.calls.map((c) => norm(String(c[0])))).toContain('ROLLBACK');
    expect(release).toHaveBeenCalledTimes(1);
  });

  it('reports failure (does not throw) when the pool cannot hand out a connection in time', async () => {
    mockPool.connect.mockRejectedValue(new Error('ConnectionTimeoutError: Pool acquisition timed out'));
    answerPool([]);

    const res = await resetFlowSecurityBaseline();

    expect(res).toEqual({ reloaded: false, size: 0 });
  });

  it('honors a custom seen-set timeout from settings', async () => {
    mockSettings.mockResolvedValue({ flowSecuritySeenSetTimeoutMs: 45_000 });
    const { client, query, release } = makeBaselineClient();
    mockPool.connect.mockResolvedValue(client);
    answerPool([{ match: SQL.backfillReset }]);

    const res = await resetFlowSecurityBaseline();

    expect(res).toEqual({ reloaded: true, size: 0 });
    expect(query.mock.calls.map((c) => norm(String(c[0])))).toContain(`SET LOCAL statement_timeout = 45000`);
    expect(release).toHaveBeenCalledTimes(1);
  });

  it('falls back to the built-in default when the setting is missing or invalid', async () => {
    for (const bad of [{}, { flowSecuritySeenSetTimeoutMs: 'garbage' }, { flowSecuritySeenSetTimeoutMs: -5 }]) {
      mockSettings.mockResolvedValue(bad);
      const { client, query } = makeBaselineClient();
      mockPool.connect.mockResolvedValue(client);
      answerPool([{ match: SQL.backfillReset }]);

      await resetFlowSecurityBaseline();

      expect(query.mock.calls.map((c) => norm(String(c[0])))).toContain(`SET LOCAL statement_timeout = ${DEF_TIMEOUT_MS}`);
    }
  });

  it('invalidates the historical backfill watermark on a successful reset', async () => {
    const { client } = makeBaselineClient({ seenRows: ['1.2.3.4'] });
    mockPool.connect.mockResolvedValue(client);
    const calls = answerPool([{ match: SQL.backfillReset }]);

    const res = await resetFlowSecurityBaseline();

    expect(res.reloaded).toBe(true);
    const invalidate = calls.filter((c) => SQL.backfillReset(c.sql));
    expect(invalidate).toHaveLength(1);
    expect(norm(invalidate[0].sql)).toContain('ON CONFLICT (id) DO UPDATE SET "cursorBucket" = NULL, "completedAt" = NULL');
  });
});

// ── Chunked historical backfill ──────────────────────────────────────────────

describe('historical backfill of the persistent seen-set (runSeenSetBackfill)', () => {
  beforeEach(() => {
    jest.useFakeTimers();
    mockPool.connect.mockReset();
    mockPool.query.mockReset();
    mockEmitNotification.mockReset();
    mockSettings.mockReset();
    mockSettings.mockResolvedValue(backfillSettings);
    silenceConsole();
  });
  afterEach(() => {
    jest.useRealTimers();
    restoreConsole();
  });

  it('reads the persisted watermark and runs ONE chunk per call while coverage is pending', async () => {
    const nowMs = T0 + 10 * B; // bucket-aligned fake "now"
    jest.setSystemTime(nowMs);
    const cursor0 = Math.floor(nowMs / B) * B;
    const fromMs = cursor0 - DEF_CHUNK_HOURS * HOUR_MS; // first chunk = newest 48 h
    const toMs = cursor0;
    const { client, release } = makeBaselineClient({ seenRows: ['1.2.3.4'] });
    mockPool.connect.mockResolvedValue(client);
    const calls = answerPool([
      { match: SQL.backfillReset },
      { match: SQL.backfillState, rows: [{ cursorBucket: null, completedAt: null }] },
      // Tier-2 chunk reads (the flow_agg tiers) — the cross-instance split.
      { match: SQL.distinctDst5m, rows: [{ dstIp: '9.9.9.9' }] },
      { match: SQL.distinctDst1h, rows: [] },
    ]);
    // Clean module state: reset reloads an empty-ish baseline and clears the watermark cache.
    expect((await resetFlowSecurityBaseline()).reloaded).toBe(true);
    // The reset and the chunk share the fake client — assert on the chunk's statements only.
    const chunkStart = client.query.mock.calls.length;

    const done = await runSeenSetBackfill();

    expect(done).toBe(false); // 30 days of history never fit into one 48 h chunk
    // One timed transaction: bootstrap → tier-2 reads → core unnest insert → cursor → COMMIT.
    const chunkCalls = client.query.mock.calls.slice(chunkStart);
    const sqls = chunkCalls.map((c) => norm(String(c[0])));
    expect(sqls[0]).toBe('BEGIN');
    expect(sqls[1]).toBe(`SET LOCAL statement_timeout = ${DEF_TIMEOUT_MS}`);
    expect(sqls[2]).toContain('INSERT INTO flow_security_seen_backfill (id) VALUES (1) ON CONFLICT (id) DO NOTHING');
    expect(sqls[3]).toContain('INSERT INTO flow_security_seen_dst ("dstIp") SELECT unnest($1::inet[])');
    expect(sqls[3]).toContain('ON CONFLICT ("dstIp") DO NOTHING');
    expect(sqls[4]).toContain('UPDATE flow_security_seen_backfill SET "cursorBucket" = $1');
    expect(sqls[5]).toBe('COMMIT');
    // The chunk window is [cursor − 48 h, cursor) on the TIER-2 reads, and the
    // cursor only moves AFTER the core insert.
    const reads = calls.filter((c) => SQL.distinctDst5m(c.sql) || SQL.distinctDst1h(c.sql));
    expect(reads.map((c) => c.params)).toEqual([
      [new Date(fromMs).toISOString(), new Date(toMs).toISOString()],
      [new Date(fromMs).toISOString(), new Date(toMs).toISOString()],
    ]);
    expect(chunkCalls[3][1]).toEqual([['9.9.9.9']]);
    expect(chunkCalls[4][1]).toEqual([new Date(fromMs).toISOString()]);
    // RETURNING rows extend the in-memory set without re-reading the table.
    expect(getFlowSecurityStats().seenDstCount).toBe(2);
    expect(getFlowSecurityStats().seenBackfill).toMatchObject({ pending: true, completedAt: null, cursorBucketMs: fromMs });
    expect(release).toHaveBeenCalledTimes(2); // reset load + chunk
  });

  it('marks coverage complete without scanning when the watermark is already past the target', async () => {
    const nowMs = T0 + 10 * B;
    jest.setSystemTime(nowMs);
    const { client } = makeBaselineClient({ seenRows: ['1.2.3.4'] });
    mockPool.connect.mockResolvedValue(client);
    answerPool([
      { match: SQL.backfillReset },
      { match: SQL.backfillState, rows: [{ cursorBucket: new Date(nowMs - 40 * DAY_MS).toISOString(), completedAt: null }] },
      { match: SQL.backfillComplete },
    ]);
    await resetFlowSecurityBaseline();

    const done = await runSeenSetBackfill();

    expect(done).toBe(true);
    // No chunk ran — the client only ever saw the reset's table load.
    expect(client.query.mock.calls.map((c) => norm(String(c[0])))).toEqual([
      'BEGIN',
      `SET LOCAL statement_timeout = ${DEF_TIMEOUT_MS}`,
      'SELECT "dstIp" FROM flow_security_seen_dst',
      'COMMIT',
    ]);
    expect(getFlowSecurityStats().seenBackfill).toMatchObject({ pending: false });
  });

  it('returns done without any extra database work once coverage completed', async () => {
    jest.setSystemTime(T0 + 10 * B);
    const { client } = makeBaselineClient({ seenRows: ['1.2.3.4'] });
    mockPool.connect.mockResolvedValue(client);
    const calls = answerPool([
      { match: SQL.backfillReset },
      { match: SQL.backfillState, rows: [{ cursorBucket: new Date(T0).toISOString(), completedAt: new Date(T0).toISOString() }] },
    ]);
    await resetFlowSecurityBaseline();

    const done = await runSeenSetBackfill();

    expect(done).toBe(true);
    // Exactly one state read (plus the reset's queries) — no chunk statements.
    expect(calls.filter((c) => SQL.backfillState(c.sql))).toHaveLength(1);
    expect(calls.filter((c) => SQL.extendSeen(c.sql))).toHaveLength(0);
  });

  it('walks history backwards chunk by chunk and completes exactly at the configured lookback', async () => {
    const nowMs = T0 + 10 * B;
    jest.setSystemTime(nowMs);
    const targetMs = nowMs - DEF_BACKFILL_DAYS * DAY_MS; // 30 d = 15 × 48 h chunks
    const { client } = makeBaselineClient();
    mockPool.connect.mockResolvedValue(client);
    answerPool([
      { match: SQL.backfillReset },
      { match: SQL.backfillState, rows: [{ cursorBucket: null, completedAt: null }] },
      { match: SQL.distinctDst5m, rows: [{ dstIp: '9.9.9.9' }] },
      { match: SQL.distinctDst1h, rows: [] },
    ]);
    await resetFlowSecurityBaseline(); // empty seen table

    const results: boolean[] = [];
    for (let i = 0; i < 15; i++) results.push(await runSeenSetBackfill());

    expect(results.slice(0, 14)).toEqual(Array(14).fill(false));
    expect(results[14]).toBe(true);
    // The final chunk lands exactly on the target boundary and stamps completedAt.
    const cursorUpdates = client.query.mock.calls.filter((c) => norm(String(c[0])).startsWith('UPDATE flow_security_seen_backfill'));
    expect(cursorUpdates).toHaveLength(15);
    expect(cursorUpdates[14][1]).toEqual([new Date(targetMs).toISOString()]);
    expect(norm(String(cursorUpdates[14][0]))).toContain('"completedAt" = now()');
    // Repeated RETURNING rows dedupe through the set (ON CONFLICT semantics).
    expect(getFlowSecurityStats().seenDstCount).toBe(1);
  });

  it('honors custom backfill window and chunk size from settings', async () => {
    const nowMs = T0 + 10 * B;
    jest.setSystemTime(nowMs);
    mockSettings.mockResolvedValue({
      flowSecuritySeenSetTimeoutMs: 30_000,
      flowSecuritySeenSetBackfillDays: 2,
      flowSecuritySeenSetBackfillChunkHours: 12,
    });
    const { client } = makeBaselineClient();
    mockPool.connect.mockResolvedValue(client);
    const calls = answerPool([
      { match: SQL.backfillReset },
      { match: SQL.backfillState, rows: [{ cursorBucket: null, completedAt: null }] },
      { match: SQL.distinctDst5m, rows: [] },
      { match: SQL.distinctDst1h, rows: [] },
    ]);
    await resetFlowSecurityBaseline();

    const results: boolean[] = [];
    for (let i = 0; i < 4; i++) results.push(await runSeenSetBackfill()); // 2 d = 4 × 12 h

    expect(results).toEqual([false, false, false, true]);
    // The chunk window now rides on the tier-2 reads (the core insert carries IPs).
    const firstRead = calls.find((c) => SQL.distinctDst5m(c.sql));
    expect(firstRead?.params).toEqual([new Date(nowMs - 12 * HOUR_MS).toISOString(), new Date(nowMs).toISOString()]);
    expect(client.query.mock.calls.map((c) => norm(String(c[0])))).toContain('SET LOCAL statement_timeout = 30000');
  });

  it('falls back to the built-in defaults when the settings are missing or invalid', async () => {
    jest.setSystemTime(T0 + 10 * B);
    for (const bad of [{}, { flowSecuritySeenSetBackfillDays: -3, flowSecuritySeenSetBackfillChunkHours: 'garbage' }]) {
      mockSettings.mockResolvedValue(bad);
      mockPool.connect.mockReset();
      mockPool.query.mockReset();
      const { client } = makeBaselineClient();
      mockPool.connect.mockResolvedValue(client);
      const calls = answerPool([
        { match: SQL.backfillReset },
        { match: SQL.backfillState, rows: [{ cursorBucket: null, completedAt: null }] },
        { match: SQL.distinctDst5m, rows: [] },
        { match: SQL.distinctDst1h, rows: [] },
      ]);
      await resetFlowSecurityBaseline();

      const results: boolean[] = [];
      for (let i = 0; i < 15; i++) results.push(await runSeenSetBackfill());

      expect(results[14]).toBe(true); // 30 d / 48 h → exactly 15 chunks
      const firstRead = calls.find((c) => SQL.distinctDst5m(c.sql));
      expect(firstRead?.params).toEqual([
        new Date(T0 + 10 * B - 48 * HOUR_MS).toISOString(),
        new Date(T0 + 10 * B).toISOString(),
      ]);
    }
  });

  it('rolls back and rethrows when a chunk times out — the beat surfaces it on the worker row', async () => {
    jest.setSystemTime(T0 + 10 * B);
    const { client, release } = makeBaselineClient();
    mockPool.connect.mockResolvedValue(client);
    answerPool([
      { match: SQL.backfillReset },
      { match: SQL.backfillState, rows: [{ cursorBucket: null, completedAt: null }] },
      // The tier-2 chunk read times out mid-transaction — the core txn must roll back.
      { match: SQL.distinctDst5m, fail: true },
      { match: SQL.distinctDst1h, rows: [] },
    ]);
    await resetFlowSecurityBaseline();

    await expect(runSeenSetBackfill()).rejects.toThrow(/statement timeout/);

    expect(client.query.mock.calls.map((c) => norm(String(c[0])))).toContain('ROLLBACK');
    expect(release).toHaveBeenCalledTimes(2); // reset load + failed chunk
    expect(getFlowSecurityStats().lastError).toMatch(/backfill/i);
    // The watermark did NOT advance past the failed chunk — the next beat retries.
    expect(getFlowSecurityStats().seenBackfill).toMatchObject({ pending: true, cursorBucketMs: null });
  });
});

// ── Beat: baseline gate, suppression, error surfacing ────────────────────────

describe('beat — baseline gate and detection (exported for unit testing)', () => {
  beforeEach(() => {
    mockPool.connect.mockReset();
    mockPool.query.mockReset();
    mockEmitNotification.mockReset();
    mockSettings.mockReset();
    silenceConsole();
  });
  afterEach(() => {
    jest.useRealTimers();
    restoreConsole();
  });

  it('runs the baseline gate BEFORE the nothing-new early return (backfill progresses on quiet systems)', async () => {
    // Real time: the module cursor is ~now, so newestProcessable < cursorBucketMs
    // and the beat would early-return — the gate must still run first.
    mockSettings.mockResolvedValue({ flowSecurityEnabled: true, flowSecuritySeenSetTimeoutMs: DEF_TIMEOUT_MS });
    const { client } = makeBaselineClient({ seenRows: ['1.2.3.4'] });
    mockPool.connect.mockResolvedValue(client);
    const calls = answerPool([
      { match: SQL.backfillReset }, // the setup reset invalidates the watermark
      { match: SQL.autoResolve },
      { match: SQL.prune },
      { match: SQL.backfillState, rows: [{ cursorBucket: null, completedAt: null }] },
      { match: SQL.distinctDst5m, rows: [] },
      { match: SQL.distinctDst1h, rows: [] },
    ]);
    await resetFlowSecurityBaseline();
    const cursorBefore = getFlowSecurityStats().cursorBucketMs;

    await beat();

    // The backfill state was read and a chunk attempted — the gate ran.
    expect(calls.filter((c) => SQL.backfillState(c.sql))).toHaveLength(1);
    expect(calls.filter((c) => c.sql.includes('flow_agg_5m'))).toHaveLength(1); // the tier-2 chunk read ran
    // Detection stayed suppressed while coverage is pending: no detector SQL ran.
    expect(calls.filter((c) => c.sql.includes('GROUP BY'))).toHaveLength(0);
    expect(getFlowSecurityStats().cursorBucketMs).toBe(cursorBefore); // cursor did not advance
    expect(getFlowSecurityStats().seenBackfill).toMatchObject({ pending: true });
  });

  it('proceeds to detection once the backfill completed and extends the persistent baseline', async () => {
    // Drive time past the 10-minute process lag so the beat has something to analyze.
    const cursorBefore = getFlowSecurityStats().cursorBucketMs;
    jest.useFakeTimers();
    jest.setSystemTime(cursorBefore + 25 * 60 * 1000); // newestProcessable = cursorBefore + 3 buckets
    const fromIso = new Date(cursorBefore + B).toISOString();
    const toIso = new Date(cursorBefore + 4 * B).toISOString();
    mockSettings.mockResolvedValue({ flowSecurityEnabled: true, flowSecuritySeenSetTimeoutMs: DEF_TIMEOUT_MS });
    // Clean baseline: empty seen table, completed backfill.
    const { client } = makeBaselineClient({ seenRows: [] });
    mockPool.connect.mockResolvedValue(client);
    const calls = answerPool([
      { match: SQL.backfillReset },
      { match: SQL.autoResolve },
      { match: SQL.prune },
      { match: SQL.backfillState, rows: [{ cursorBucket: new Date(cursorBefore).toISOString(), completedAt: new Date(cursorBefore).toISOString() }] },
      { match: SQL.newDstDetector, rows: [{ srcIp: '10.0.0.5', dstIp: '9.9.9.9', est_bytes: '5000', country: 'US', hostname: 'laptop', device_id: null }] },
      // Hostname enrichment for the finding's IPs — nothing resolves here, so
      // the notification falls back to seeded/bare labels (covered separately).
      { match: SQL.notifDocumentedHosts, rows: [] },
      { match: SQL.notifHosts, rows: [] },
      { match: SQL.distinctDst5m, rows: [{ dstIp: '9.9.9.9' }] }, // baseline-extend tier-2 read
      { match: SQL.upsertExisting, rows: [] }, // finding is new
      { match: SQL.upsertInsert },
      { match: SQL.portScanDetector, rows: [] },
      { match: SQL.beaconDetector, rows: [] }, // no pairs touched → no avg query
      { match: SQL.egressCandidates, rows: [] },
      { match: SQL.egressBaselineJoin, rows: [] },
      { match: SQL.extendSeen, rows: [{ dstIp: '9.9.9.9' }] },
    ]);
    await resetFlowSecurityBaseline();

    await beat();

    // The window's destinations were persisted into the baseline (tier-2 read →
    // core INSERT … unnest … ON CONFLICT … RETURNING).
    const extend = calls.filter((c) => SQL.extendSeen(c.sql));
    expect(extend).toHaveLength(1);
    // The core insert carries the IP array read from tier-2 (cross-instance).
    expect(extend[0].params).toEqual([['9.9.9.9']]);
    expect(getFlowSecurityStats().seenDstCount).toBe(1);
    // The unknown destination was recorded and notified (alert threshold 0 → notify on any volume).
    expect(mockEmitNotification).toHaveBeenCalledTimes(1);
    expect(mockEmitNotification.mock.calls[0][0]).toMatchObject({
      severity: 'warning',
      title: expect.stringContaining('New internet destination'),
    });
    // The cursor advanced to the newest processable bucket; the beat healed cleanly.
    expect(getFlowSecurityStats().cursorBucketMs).toBe(cursorBefore + 3 * B);
    expect(getFlowSecurityStats().lastRunAt).not.toBeNull();
    expect(getFlowSecurityStats().lastError).toBeNull();
  });

  it('rejects when the seen-set baseline cannot load — the failure surfaces instead of silently disabling detection', async () => {
    mockSettings.mockResolvedValue({ flowSecurityEnabled: true, flowSecuritySeenSetTimeoutMs: DEF_TIMEOUT_MS });
    // A failing table load leaves the seen-set null (reset reports it, does not throw).
    const { client } = makeBaselineClient({ failOn: /flow_security_seen_dst/ });
    mockPool.connect.mockResolvedValue(client);
    answerPool([]);
    expect(await resetFlowSecurityBaseline()).toEqual({ reloaded: false, size: 0 });

    mockPool.query.mockReset();
    const calls = answerPool([{ match: SQL.autoResolve }, { match: SQL.prune }]);

    await expect(beat()).rejects.toThrow(/seen-set load failed/);

    expect(getFlowSecurityStats().lastError).toMatch(/seen-set load failed/);
    // No detector SQL ran — the failure short-circuits the whole analysis.
    expect(calls.filter((c) => c.sql.includes('GROUP BY'))).toHaveLength(0);
  });

  it('does no baseline or detection work while the master switch is off', async () => {
    mockSettings.mockResolvedValue({ flowSecurityEnabled: false });
    const calls = answerPool([{ match: SQL.autoResolve }, { match: SQL.prune }]);

    await beat();

    // Only the finding sweeps run — no baseline load, no backfill, no detectors.
    expect(calls).toHaveLength(2);
    expect(mockPool.connect).not.toHaveBeenCalled();
  });

  // ── Hostname enrichment: documented_hosts > hosts > rDNS (rdns off here) ──

  /** Shared beat scaffolding for the enrichment tests: one new-destination pair. */
  async function runNewDstBeat(opts: { documented?: Array<Record<string, unknown>>; hosts?: Array<Record<string, unknown>> }) {
    const cursorBefore = getFlowSecurityStats().cursorBucketMs;
    jest.useFakeTimers();
    jest.setSystemTime(cursorBefore + 25 * 60 * 1000); // newestProcessable = cursorBefore + 3 buckets
    mockSettings.mockResolvedValue({ flowSecurityEnabled: true, flowSecuritySeenSetTimeoutMs: DEF_TIMEOUT_MS });
    const { client } = makeBaselineClient({ seenRows: [] });
    mockPool.connect.mockResolvedValue(client);
    const calls = answerPool([
      { match: SQL.backfillReset },
      { match: SQL.autoResolve },
      { match: SQL.prune },
      { match: SQL.backfillState, rows: [{ cursorBucket: new Date(cursorBefore).toISOString(), completedAt: new Date(cursorBefore).toISOString() }] },
      { match: SQL.newDstDetector, rows: [{ srcIp: '10.0.0.5', dstIp: '9.9.9.9', est_bytes: '5000', country: 'US', hostname: 'laptop', dst_hostname: null, device_id: null }] },
      { match: SQL.notifDocumentedHosts, rows: opts.documented ?? [] },
      { match: SQL.notifHosts, rows: opts.hosts ?? [] },
      { match: SQL.distinctDst5m, rows: [{ dstIp: '9.9.9.9' }] },
      { match: SQL.upsertExisting, rows: [] }, // finding is new
      { match: SQL.upsertInsert },
      { match: SQL.portScanDetector, rows: [] },
      { match: SQL.beaconDetector, rows: [] },
      { match: SQL.egressCandidates, rows: [] },
      { match: SQL.egressBaselineJoin, rows: [] },
      { match: SQL.extendSeen, rows: [{ dstIp: '9.9.9.9' }] },
    ]);
    await resetFlowSecurityBaseline();
    await beat();
    return calls;
  }

  it('embeds the documented-host name in the notification message and finding context', async () => {
    const calls = await runNewDstBeat({
      documented: [{ address: '9.9.9.9', dnsNames: '["printer-01.lab"]', friendlyName: null }],
    });

    expect(mockEmitNotification).toHaveBeenCalledTimes(1);
    const emitted = mockEmitNotification.mock.calls[0][0];
    // Subject side keeps its seeded name; the destination gains the curated one.
    expect(emitted.title).toBe('New internet destination from laptop');
    // The message text (the only thing the Notifications UI renders) carries the name.
    expect(emitted.message).toContain('to internet destination 9.9.9.9 (printer-01.lab)');
    // The finding context carries the resolved name + source tag…
    expect(emitted.context).toMatchObject({ dstHostname: 'printer-01.lab', dstHostnameSource: 'documented-host' });
    // …and so does the persisted finding row.
    const insert = calls.find((c) => SQL.upsertInsert(c.sql));
    expect(JSON.stringify(insert?.params)).toContain('printer-01.lab');
    // Dedupe key is unchanged by enrichment.
    expect(emitted.dedupeKey).toBe('flow-security:new-destination:10.0.0.5:9.9.9.9');
  });

  it('prefers the live-inventory hostname over the flow-seeded one', async () => {
    await runNewDstBeat({ hosts: [{ ip: '10.0.0.5', hostname: 'finance-pc1' }] });

    const emitted = mockEmitNotification.mock.calls[0][0];
    expect(emitted.title).toBe('New internet destination from finance-pc1');
    expect(emitted.context).toMatchObject({ srcHostname: 'finance-pc1', srcHostnameSource: 'hosts' });
  });

  it('falls back to bare IPs when nothing resolves — no undefined/null/empty-paren text', async () => {
    await runNewDstBeat({}); // both enrichment lookups empty

    const emitted = mockEmitNotification.mock.calls[0][0];
    expect(emitted.message).toContain('9.9.9.9');
    expect(emitted.message).not.toContain('(undefined)');
    expect(emitted.message).not.toContain('(null)');
    expect(emitted.message).not.toContain('()');
    // The flow-seeded source name survives enrichment untouched.
    expect(emitted.title).toBe('New internet destination from laptop');
  });
  it('keeps learning suppressed destinations into the seen-set baseline (the gate never touches baseline writes)', async () => {
    const cursorBefore = getFlowSecurityStats().cursorBucketMs;
    jest.useFakeTimers();
    jest.setSystemTime(cursorBefore + 25 * 60 * 1000);
    mockSettings.mockResolvedValue({ flowSecurityEnabled: true, flowSecuritySeenSetTimeoutMs: DEF_TIMEOUT_MS });
    const { client } = makeBaselineClient({ seenRows: [] });
    mockPool.connect.mockResolvedValue(client);
    // An ACTIVE rule matches the detector's srcIp — the finding will be stamped…
    const mockGetActive = getActiveSuppressions as jest.Mock;
    mockGetActive.mockResolvedValue([{
      id: 'r-tor', name: 'Tor relays', enabled: true, deviceId: null, deviceTag: null,
      srcIp: '10.0.0.5', srcCidr: null, dstIp: null, dstCidr: null, hostname: null,
      kinds: ['new-destination'], includeIocHits: false, note: '',
      createdAt: '2026-12-28T00:00:00.000Z', updatedAt: '2026-12-28T00:00:00.000Z',
    }]);
    const calls = answerPool([
      { match: SQL.backfillReset },
      { match: SQL.autoResolve },
      { match: SQL.prune },
      { match: SQL.backfillState, rows: [{ cursorBucket: new Date(cursorBefore).toISOString(), completedAt: new Date(cursorBefore).toISOString() }] },
      { match: SQL.newDstDetector, rows: [{ srcIp: '10.0.0.5', dstIp: '9.9.9.9', est_bytes: '5000', country: 'US', hostname: 'laptop', device_id: null }] },
      { match: SQL.notifDocumentedHosts, rows: [] },
      { match: SQL.notifHosts, rows: [] },
      { match: SQL.distinctDst5m, rows: [{ dstIp: '9.9.9.9' }] }, // baseline-extend tier-2 read
      { match: SQL.upsertExisting, rows: [] }, // finding is new
      { match: SQL.upsertInsert },
      { match: SQL.portScanDetector, rows: [] },
      { match: SQL.beaconDetector, rows: [] },
      { match: SQL.egressCandidates, rows: [] },
      { match: SQL.egressBaselineJoin, rows: [] },
      { match: SQL.extendSeen, rows: [{ dstIp: '9.9.9.9' }] },
    ]);
    await resetFlowSecurityBaseline();

    await beat();

    // …but the baseline STILL learns the destination (seen-set writes are ungated)…
    const extend = calls.filter((c) => SQL.extendSeen(c.sql));
    expect(extend).toHaveLength(1);
    expect(getFlowSecurityStats().seenDstCount).toBe(1);
    // …the finding row is stamped with the rule…
    const insert = calls.find((c) => SQL.upsertInsert(c.sql));
    expect(insert?.sql).toContain('"suppressedBy"');
    expect(insert?.params).toContain('r-tor');
    // …and no notification fires for a suppressed finding.
    expect(mockEmitNotification).not.toHaveBeenCalled();
    mockGetActive.mockResolvedValue([]); // restore the default for later tests
  });
});

// ── Task 5: the suppression gate inside upsertFinding ─────────────────────
// The gate runs before any SQL: load rules (60s cache, module-mocked above),
// resolve device tags only when a rule uses them, then stamp every INSERT /
// UPDATE with "suppressedBy" and return match ? false : isNew so a suppressed
// finding never raises its notification.
describe('upsertFinding suppression gate', () => {
  const mockGetActive = getActiveSuppressions as jest.Mock;
  const mockResolveTags = resolveDeviceTags as jest.Mock;

  const beacon = {
    kind: 'beacon' as const,
    srcIp: '10.116.2.3',
    dstIp: null,
    severity: 'warning' as const,
    detail: 'regular intervals to 10.116.2.3',
    context: {},
    deviceId: null,
  };

  function suppRule(over: Partial<SuppressionRule> = {}): SuppressionRule {
    return {
      id: 'r1',
      name: 'Tor relays',
      enabled: true,
      deviceId: null,
      deviceTag: null,
      srcIp: null,
      srcCidr: null,
      dstIp: null,
      dstCidr: null,
      hostname: null,
      kinds: [],
      includeIocHits: false,
      note: '',
      createdAt: '2026-12-28T00:00:00.000Z',
      updatedAt: '2026-12-28T00:00:00.000Z',
      ...over,
    };
  }

  beforeEach(() => {
    mockGetActive.mockClear();
    mockResolveTags.mockClear();
    mockGetActive.mockResolvedValue([]);
    mockResolveTags.mockResolvedValue([]);
  });

  it('NEW matching finding: INSERT carries the stamp and returns false (no notification)', async () => {
    mockGetActive.mockResolvedValue([suppRule({ id: 'r-tor', kinds: ['beacon'], srcCidr: '10.116.2.0/24' })]);
    const calls = answerPool([
      { match: SQL.upsertExisting, rows: [] },
      { match: SQL.upsertInsert, rows: [] },
    ]);
    const isNew = await upsertFinding(beacon);
    expect(isNew).toBe(false);
    const insert = calls.find((c) => SQL.upsertInsert(c.sql));
    expect(insert?.sql).toContain('"suppressedBy"');
    expect(insert?.params).toContain('r-tor');
  });

  it('existing open row: UPDATE refreshes the stamp and returns false', async () => {
    mockGetActive.mockResolvedValue([suppRule({ id: 'r-tor', kinds: ['beacon'], srcCidr: '10.116.2.0/24' })]);
    const calls = answerPool([
      { match: SQL.upsertExisting, rows: [{ id: 'f1', severity: 'warning', suppressedBy: null }] },
      { match: (sql) => sql.includes('UPDATE flow_security_findings'), rows: [] },
    ]);
    const isNew = await upsertFinding(beacon);
    expect(isNew).toBe(false);
    const update = calls.find((c) => c.sql.includes('UPDATE flow_security_findings'));
    expect(update?.sql).toContain('"suppressedBy" = $5');
    expect(update?.params?.[4]).toBe('r-tor');
    expect(update?.params?.[5]).toBe('f1');
  });

  it('previously stamped row, rule gone: UPDATE clears the stamp and returns true (un-suppressed recurrence notifies once)', async () => {
    mockGetActive.mockResolvedValue([]);
    const calls = answerPool([
      { match: SQL.upsertExisting, rows: [{ id: 'f1', severity: 'warning', suppressedBy: 'r-old' }] },
      { match: (sql) => sql.includes('UPDATE flow_security_findings'), rows: [] },
    ]);
    const isNew = await upsertFinding(beacon);
    expect(isNew).toBe(true);
    const update = calls.find((c) => c.sql.includes('UPDATE flow_security_findings'));
    expect(update?.params?.[4]).toBeNull();
  });

  it('IOC kind stays visible unless the rule opts in (includeIocHits)', async () => {
    mockGetActive.mockResolvedValue([suppRule({ id: 'r-ioc', kinds: ['ioc-hit'], srcCidr: '10.116.2.0/24', includeIocHits: false })]);
    const calls = answerPool([
      { match: SQL.upsertExisting, rows: [] },
      { match: SQL.upsertInsert, rows: [] },
    ]);
    const isNew = await upsertFinding({ ...beacon, kind: 'ioc-hit' });
    expect(isNew).toBe(true);
    const insert = calls.find((c) => SQL.upsertInsert(c.sql));
    expect(insert?.params).not.toContain('r-ioc');
  });

  it('includeIocHits:true lets a rule suppress IOC kinds', async () => {
    mockGetActive.mockResolvedValue([suppRule({ id: 'r-ioc', kinds: ['ioc-hit'], srcCidr: '10.116.2.0/24', includeIocHits: true })]);
    const calls = answerPool([
      { match: SQL.upsertExisting, rows: [] },
      { match: SQL.upsertInsert, rows: [] },
    ]);
    const isNew = await upsertFinding({ ...beacon, kind: 'ioc-hit' });
    expect(isNew).toBe(false);
    const insert = calls.find((c) => SQL.upsertInsert(c.sql));
    expect(insert?.params).toContain('r-ioc');
  });

  it('dedupeKey (log-rule) path stamps too', async () => {
    mockGetActive.mockResolvedValue([suppRule({ id: 'r-zabbix', kinds: ['log-rule'], srcCidr: '10.117.2.0/24' })]);
    const calls = answerPool([
      { match: (sql) => sql.includes('WHERE "dedupeKey" = $1'), rows: [] },
      { match: SQL.upsertInsert, rows: [] },
    ]);
    const isNew = await upsertFinding({ ...beacon, kind: 'log-rule', srcIp: '10.117.2.5', dedupeKey: 'rule42:sudo-exec' });
    expect(isNew).toBe(false);
    const insert = calls.find((c) => SQL.upsertInsert(c.sql));
    expect(insert?.sql).toContain('"dedupeKey"');
    expect(insert?.params).toContain('r-zabbix');
    expect(insert?.params).toContain('rule42:sudo-exec');
  });

  it('no rules: INSERT still carries the column (NULL) and behaves exactly as before', async () => {
    mockGetActive.mockResolvedValue([]);
    const calls = answerPool([
      { match: SQL.upsertExisting, rows: [] },
      { match: SQL.upsertInsert, rows: [] },
    ]);
    const isNew = await upsertFinding(beacon);
    expect(isNew).toBe(true);
    const insert = calls.find((c) => SQL.upsertInsert(c.sql));
    expect(insert?.sql).toContain('"suppressedBy"');
    expect(insert?.params?.[9]).toBeNull(); // stamp position in the IP-path INSERT
  });

  it('deviceTag rules resolve device tags (only when a rule uses them)', async () => {
    mockGetActive.mockResolvedValue([suppRule({ id: 'r-tag', kinds: ['beacon'], deviceTag: 'tor' })]);
    mockResolveTags.mockResolvedValue(['tor', 'edge']);
    const calls = answerPool([
      { match: SQL.upsertExisting, rows: [] },
      { match: SQL.upsertInsert, rows: [] },
    ]);
    const isNew = await upsertFinding({ ...beacon, deviceId: 'd1' });
    expect(isNew).toBe(false);
    expect(mockResolveTags).toHaveBeenCalledWith('d1');
    const insert = calls.find((c) => SQL.upsertInsert(c.sql));
    expect(insert?.params).toContain('r-tag');
  });

  it('skips tag resolution when no rule uses deviceTag', async () => {
    mockGetActive.mockResolvedValue([suppRule({ id: 'r-ip', kinds: ['beacon'], srcCidr: '10.116.2.0/24' })]);
    answerPool([
      { match: SQL.upsertExisting, rows: [] },
      { match: SQL.upsertInsert, rows: [] },
    ]);
    await upsertFinding({ ...beacon, deviceId: 'd1' });
    expect(mockResolveTags).not.toHaveBeenCalled();
  });

  it('fail-open: a rules-load error leaves the finding visible and unstamped', async () => {
    mockGetActive.mockRejectedValue(new Error('relation "security_suppressions" does not exist'));
    silenceConsole();
    const calls = answerPool([
      { match: SQL.upsertExisting, rows: [] },
      { match: SQL.upsertInsert, rows: [] },
    ]);
    const isNew = await upsertFinding(beacon);
    expect(isNew).toBe(true);
    const insert = calls.find((c) => SQL.upsertInsert(c.sql));
    expect(insert?.params?.[9]).toBeNull();
  });
});
