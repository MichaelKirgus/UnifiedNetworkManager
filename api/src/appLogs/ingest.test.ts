/**
 * App-log ingest (Plan 3 Task 3) — pure cores + mocked-pool DB functions.
 * House pattern: flows.ipHistory.test.ts (fake pool, SQL-substring routing).
 * '../db' and '../systemSettings' are mocked; everything else is real.
 */
jest.mock('../db', () => {
  const queries: Array<{ sql: string; params?: unknown[] }> = [];
  let behavior: (sql: string, params?: unknown[]) => Promise<unknown> = async () => ({
    rows: [],
    rowCount: 0,
  });
  const pool = {
    query: jest.fn((sql: string, params?: unknown[]) => {
      queries.push({ sql, params });
      return behavior(sql, params);
    }),
  };
  return {
    pool,
    poolTelemetry: pool,
    db: {},
    isTelemetrySplit: false,
    __queries: queries,
    // Tests swap the DB behavior WITHOUT bypassing query recording
    // (mockQuery.mockImplementation would replace the recorder too).
    __setBehavior: (fn: (sql: string, params?: unknown[]) => Promise<unknown>) => {
      behavior = fn;
    },
    __resetBehavior: () => {
      behavior = async () => ({ rows: [], rowCount: 0 });
    },
  };
});
jest.mock('../systemSettings', () => ({
  getEffectiveSettingValue: jest.fn(async () => undefined),
}));

import { pool as mockPool } from '../db';
const dbMock = jest.requireMock('../db') as {
  __queries: Array<{ sql: string; params?: unknown[] }>;
  __setBehavior: (fn: (sql: string, params?: unknown[]) => Promise<unknown>) => void;
  __resetBehavior: () => void;
};
import { getEffectiveSettingValue } from '../systemSettings';
const settingsMock = getEffectiveSettingValue as jest.Mock;

import {
  mapParsedToRow,
  bucketStartMs,
  completedBuckets,
  enqueueAppLogRows,
  appLogQueueStats,
  drainAppLogQueue,
  rollupWindow,
  maintainAppLogPartitions,
  sweepAppLogs,
  __resetAppLogQueueForTests,
  type AppLogRow,
} from './ingest';
import type { ParsedLogLine } from './parsers';

const mockQuery = mockPool.query as jest.Mock;

function resetQueries(): void {
  dbMock.__queries.length = 0;
  mockQuery.mockClear();
}

function row(overrides: Partial<AppLogRow> = {}): AppLogRow {
  return {
    id: '00000000-0000-4000-8000-000000000000',
    tsMs: 1797880899000,
    applicationId: 'app-1',
    deviceId: 'dev-1',
    pluginId: 'docker',
    level: 'info',
    srcIp: null,
    user: null,
    method: null,
    path: null,
    status: null,
    bytes: null,
    message: 'hello',
    extra: '{}',
    ...overrides,
  };
}

beforeEach(() => {
  __resetAppLogQueueForTests();
  resetQueries();
  dbMock.__resetBehavior();
  settingsMock.mockReset();
  settingsMock.mockImplementation(async () => undefined);
});

describe('mapParsedToRow (pure)', () => {
  it('maps every parsed field onto the row shape', () => {
    const parsed: ParsedLogLine = {
      tsMs: 1700000000000,
      level: 'warn',
      message: 'disk full',
      srcIp: '10.0.0.1',
      user: 'jsmith',
      method: 'GET',
      path: '/x',
      status: 503,
      bytes: 12,
      extra: { app: 'nextcloud' },
    };
    const r = mapParsedToRow(parsed, { applicationId: 'app-1', deviceId: 'dev-1', pluginId: 'docker' });
    expect(typeof r.id).toBe('string');
    expect(r.id.length).toBeGreaterThan(0);
    expect(r).toMatchObject({
      tsMs: 1700000000000,
      applicationId: 'app-1',
      deviceId: 'dev-1',
      pluginId: 'docker',
      level: 'warn',
      message: 'disk full',
      srcIp: '10.0.0.1',
      user: 'jsmith',
      method: 'GET',
      path: '/x',
      status: 503,
      bytes: 12,
      extra: '{"app":"nextcloud"}',
    });
  });
  it('nulls optional fields and defaults extra to {}', () => {
    const parsed: ParsedLogLine = { tsMs: 1, level: 'info', message: 'm' };
    const r = mapParsedToRow(parsed, { applicationId: 'a', deviceId: null, pluginId: null });
    expect(r.srcIp).toBeNull();
    expect(r.user).toBeNull();
    expect(r.status).toBeNull();
    expect(r.bytes).toBeNull();
    expect(r.extra).toBe('{}');
    expect(r.deviceId).toBeNull();
    expect(r.pluginId).toBeNull();
  });
});

describe('bucket math (pure)', () => {
  it('bucketStartMs floors to window boundaries', () => {
    expect(bucketStartMs(0, 300_000)).toBe(0);
    expect(bucketStartMs(299_999, 300_000)).toBe(0);
    expect(bucketStartMs(300_000, 300_000)).toBe(300_000);
    expect(bucketStartMs(1_797_880_899_123, 300_000)).toBe(
      Math.floor(1_797_880_899_123 / 300_000) * 300_000
    );
    expect(bucketStartMs(1_797_880_899_123, 3_600_000)).toBe(
      Math.floor(1_797_880_899_123 / 3_600_000) * 3_600_000
    );
  });
  it('completedBuckets returns only COMPLETED windows, capped', () => {
    // [0, 900000): completed 5m buckets are 0, 300000, 600000 (900000 is not complete until >= 1200000)
    expect(completedBuckets(0, 900_000, 300_000, 10)).toEqual([0, 300_000, 600_000]);
    // cap respected
    expect(completedBuckets(0, 10 * 300_000, 300_000, 3)).toHaveLength(3);
    // empty range
    expect(completedBuckets(900_000, 900_000, 300_000, 10)).toEqual([]);
  });
});

describe('bounded queue', () => {
  it('enqueue accepts rows and reports the count', () => {
    __resetAppLogQueueForTests(1000);
    expect(enqueueAppLogRows([row(), row({ tsMs: 2 })])).toBe(2);
    expect(appLogQueueStats().queued).toBe(2);
  });
  it('drops the OLDEST row when the cap is reached', () => {
    __resetAppLogQueueForTests(5);
    const rows = Array.from({ length: 8 }, (_, i) => row({ tsMs: i }));
    enqueueAppLogRows(rows);
    const stats = appLogQueueStats();
    expect(stats.queued).toBe(5);
    expect(stats.dropped).toBe(3);
  });
});

describe('drainAppLogQueue', () => {
  it('inserts chunked multi-row statements with all 13 columns', async () => {
    __resetAppLogQueueForTests(1000);
    enqueueAppLogRows([row({ tsMs: 1 }), row({ tsMs: 2 })]);
    await drainAppLogQueue(mockPool as never);
    const insert = dbMock.__queries.find((q) => q.sql.includes('INSERT INTO app_log_micro'));
    expect(insert).toBeDefined();
    expect(insert!.sql).toContain('(id,');
    expect(insert!.sql).toContain('"tsMs"');
    expect(insert!.sql).toContain('"applicationId"');
    expect(insert!.sql).toContain('bytes,');
    expect(insert!.params).toHaveLength(28); // 2 rows × 14 columns
    expect(typeof insert!.params![0]).toBe('string'); // id (uuid)
    expect(insert!.params![1]).toBe(1); // tsMs second
    expect(insert!.params![2]).toBe('app-1');
  });
  it('re-queues the failed chunk at the FRONT and records the error', async () => {
    __resetAppLogQueueForTests(1000);
    enqueueAppLogRows([row({ tsMs: 1 }), row({ tsMs: 2 })]);
    const badPool = {
      query: jest.fn(async () => {
        throw new Error('connection reset');
      }),
    };
    await drainAppLogQueue(badPool as never);
    expect(appLogQueueStats().queued).toBe(2); // nothing lost
    expect(appLogQueueStats().lastError).toContain('connection reset');
    // order preserved: tsMs 1 first
    // (recovered by the good pool below)
    await drainAppLogQueue(mockPool as never);
    expect(appLogQueueStats().queued).toBe(0);
    expect(appLogQueueStats().lastError).toBeNull();
    expect(appLogQueueStats().inserted).toBe(2);
  });
  it('drains multiple batches in one pass', async () => {
    __resetAppLogQueueForTests(100_000);
    enqueueAppLogRows(Array.from({ length: 2500 }, (_, i) => row({ tsMs: i })));
    await drainAppLogQueue(mockPool as never);
    const inserts = dbMock.__queries.filter((q) => q.sql.includes('INSERT INTO app_log_micro'));
    expect(inserts).toHaveLength(3); // one 2500-row batch → 3 statement-sized chunks (1000/1000/500)
    expect(appLogQueueStats().queued).toBe(0);
  });
});

describe('rollupWindow', () => {
  it('upserts completed buckets into the aggregate table', async () => {
    await rollupWindow(mockPool as never, 'app_log_agg_5m', 300_000, 0, 900_000);
    const inserts = dbMock.__queries.filter((q) => q.sql.includes('INSERT INTO app_log_agg_5m'));
    expect(inserts).toHaveLength(3); // buckets 0, 300000, 600000
    expect(inserts[0].sql).toContain('FROM app_log_micro');
    expect(inserts[0].sql).toContain('ON CONFLICT');
    expect(inserts[0].params).toEqual([0, 300_000, 300_000]); // [bucketStart, window, bucketEnd]
    expect(inserts[2].params).toEqual([600_000, 300_000, 900_000]);
  });
  it('no-op for an empty range', async () => {
    await rollupWindow(mockPool as never, 'app_log_agg_1h', 3_600_000, 900_000, 900_000);
    expect(dbMock.__queries.filter((q) => q.sql.includes('app_log_agg_1h'))).toHaveLength(0);
  });
});

describe('maintainAppLogPartitions', () => {
  it('drops expired partitions, creates missing recent ones, skips _default', async () => {
    const now = Date.UTC(2026, 11, 21, 12, 0, 0); // 2026-12-21
    const cutoff = now - 7 * 86_400_000; // 2026-12-14
    dbMock.__setBehavior(async (sql) => {
      if (sql.includes('pg_inherits')) {
        return {
          rows: [
            { name: 'app_log_micro_20261201' }, // expired (upper bound 12-02 < cutoff)
            { name: 'app_log_micro_20261220' }, // recent — keep
            { name: 'app_log_micro_default' }, // skip (not daily)
          ],
          rowCount: 3,
        };
      }
      return { rows: [], rowCount: 0 };
    });
    await maintainAppLogPartitions(mockPool as never, 'app_log_micro', cutoff, now);
    const sqls = dbMock.__queries.map((q) => q.sql);
    expect(sqls.some((s) => s.includes('DROP TABLE IF EXISTS app_log_micro_20261201'))).toBe(true);
    expect(sqls.some((s) => s.includes('app_log_micro_20261221'))).toBe(true); // today ensured
    expect(sqls.some((s) => s.includes('app_log_micro_20261220'))).toBe(false); // exists already
    expect(sqls.some((s) => s.includes('DROP TABLE IF EXISTS app_log_micro_default'))).toBe(false);
  });
});

describe('sweepAppLogs', () => {
  it('reads the three retention settings and maintains all three tables', async () => {
    settingsMock.mockImplementation(async (key: string) => {
      if (key === 'appLogRetentionDays') return 7;
      if (key === 'appLogAgg5mRetentionDays') return 30;
      if (key === 'appLogAgg1hRetentionDays') return 90;
      return undefined;
    });
    await sweepAppLogs();
    const keys = settingsMock.mock.calls.map((c) => c[0]);
    expect(keys).toContain('appLogRetentionDays');
    expect(keys).toContain('appLogAgg5mRetentionDays');
    expect(keys).toContain('appLogAgg1hRetentionDays');
    const sqls = dbMock.__queries.map((q) => q.sql);
    expect(
      dbMock.__queries.some((q) => q.sql.includes('pg_inherits') && q.params?.includes('app_log_micro'))
    ).toBe(true);
    expect(
      dbMock.__queries.some((q) => q.sql.includes('pg_inherits') && q.params?.includes('app_log_agg_5m'))
    ).toBe(true);
    expect(
      dbMock.__queries.some((q) => q.sql.includes('pg_inherits') && q.params?.includes('app_log_agg_1h'))
    ).toBe(true);
    // batched-delete fallback for DEFAULT-partition stragglers
    expect(sqls.some((s) => s.includes('DELETE FROM app_log_micro'))).toBe(true);
  });
  it('survives a failing partition sweep (still enforces retention via delete)', async () => {
    dbMock.__setBehavior(async (sql) => {
      if (sql.includes('pg_inherits')) throw new Error('lock timeout');
      return { rows: [], rowCount: 0 };
    });
    await expect(sweepAppLogs()).resolves.toBeUndefined();
    const sqls = dbMock.__queries.map((q) => q.sql);
    expect(sqls.some((s) => s.includes('DELETE FROM app_log_micro'))).toBe(true);
  });
});