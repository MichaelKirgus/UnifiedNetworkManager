jest.mock('../db', () => ({ pool: { connect: jest.fn(), query: jest.fn() } }));

import { getPostgresStats, getWorkerRuntimes, initWorker, setWorkerSchedule, trackBeat } from './stats';
import { pool } from '../db';

const mockPool = pool as unknown as { connect: jest.Mock; query: jest.Mock };

const NAME = 'scheduleTrackingTest';

const rtOf = () => getWorkerRuntimes().find((w) => w.name === NAME)!;

describe('next-run tracking (Workers page "Next planned execution")', () => {
  it('initWorker starts with no schedule', () => {
    initWorker(NAME, 1);
    expect(rtOf().periodMs).toBeNull();
    expect(rtOf().nextBeatAt).toBeNull();
  });

  it('setWorkerSchedule records the period and an upcoming next run', () => {
    setWorkerSchedule(NAME, 60_000);
    const rt = rtOf();
    expect(rt.periodMs).toBe(60_000);
    const next = new Date(rt.nextBeatAt!).getTime() - Date.now();
    expect(next).toBeGreaterThan(59_000);
    expect(next).toBeLessThan(61_000);
  });

  it('setWorkerSchedule(null) clears the schedule', () => {
    setWorkerSchedule(NAME, null);
    const rt = rtOf();
    expect(rt.periodMs).toBeNull();
    expect(rt.nextBeatAt).toBeNull();
  });

  it('a completed beat re-estimates the next run from its period', async () => {
    setWorkerSchedule(NAME, 30_000);
    await trackBeat(NAME, async () => {});
    const next = new Date(rtOf().nextBeatAt!).getTime() - Date.now();
    expect(next).toBeGreaterThan(29_000);
    expect(next).toBeLessThan(31_000);
  });

  it('a failed beat still re-estimates the next run', async () => {
    setWorkerSchedule(NAME, 30_000);
    await expect(trackBeat(NAME, async () => {
      throw new Error('boom');
    })).rejects.toThrow('boom');
    const next = new Date(rtOf().nextBeatAt!).getTime() - Date.now();
    expect(next).toBeGreaterThan(29_000);
  });

  it('a beat without a known period leaves nextBeatAt untouched', async () => {
    setWorkerSchedule(NAME, null);
    await trackBeat(NAME, async () => {});
    expect(rtOf().nextBeatAt).toBeNull();
  });

  it('setWorkerSchedule for an unknown worker is a no-op', () => {
    expect(() => setWorkerSchedule('never-registered', 1000)).not.toThrow();
  });
});

describe('getPostgresStats — long-running transactions panel query', () => {
  beforeEach(() => {
    mockPool.query.mockReset();
    mockPool.query.mockResolvedValue({ rows: [] });
  });

  it('filters parallel query workers out of the long-running transaction list', async () => {
    // PostgreSQL parallelized queries show up as several backends sharing the
    // leader's xact_start/query_start — without a backend_type filter the panel
    // triples every heavy query (observed on prod 2026-12-06: one seen-set
    // baseline scan displayed as three "transactions").
    await getPostgresStats();
    const sqls = mockPool.query.mock.calls.map((c) => String(c[0]));
    const longTx = sqls.find((s) => s.includes("xact_start > interval '1 minute'"));
    expect(longTx).toBeDefined();
    expect(longTx).toContain("backend_type = 'client backend'");
  });

  it('keeps the backend_type filter on the wait-events query', async () => {
    await getPostgresStats();
    const sqls = mockPool.query.mock.calls.map((c) => String(c[0]));
    const waitEvents = sqls.find((s) => s.includes('wait_event'));
    expect(waitEvents).toBeDefined();
    expect(waitEvents).toContain("backend_type = 'client backend'");
  });
});

describe('getPostgresStats — partition listing is generic over user-partitioned tables', () => {
  // The telemetry table became RANGE("collectedAt")-partitioned by UTC day
  // (roadmap Step 1 — telemetry-partitioning plan). The listing query joins
  // pg_inherits/pg_class with NO table-name filter, so telemetry_YYYYMMDD
  // children surface automatically — no code change was needed; these tests
  // pin that genericity so a future allowlist cannot silently hide them.

  /** SQL fragment identifying the partition-listing query. */
  const PARTITIONS_SQL = 'pg_get_expr(c.relpartbound';

  beforeEach(() => {
    mockPool.query.mockReset();
    mockPool.query.mockResolvedValue({ rows: [] });
  });

  it('the listing query filters only on namespace + relkind — no table-name allowlist', async () => {
    await getPostgresStats();
    const sqls = mockPool.query.mock.calls.map((c) => String(c[0]));
    const listing = sqls.find((s) => s.includes(PARTITIONS_SQL));
    expect(listing).toBeDefined();
    // Generic: no hardcoded table names anywhere in the query.
    expect(listing).not.toContain('telemetry');
    expect(listing).not.toContain('security_events');
    expect(listing).not.toMatch(/relname\s*(=|IN)\s*\(/);
    // It does join the inheritance catalog (the pg_inherits/pg_class shape).
    expect(listing).toContain('pg_inherits');
    expect(listing).toContain('pg_class');
  });

  it('telemetry_YYYYMMDD children appear in the partitions rows', async () => {
    // Mock the pg_inherits/pg_class result shape the query returns: one row
    // per partition child (parent_name, name, bound, rows, size).
    mockPool.query.mockImplementation((sql: string) => {
      if (String(sql).includes(PARTITIONS_SQL)) {
        return Promise.resolve({
          rows: [
            {
              parent_name: 'telemetry',
              name: 'telemetry_20261230',
              bound: "FOR VALUES FROM ('2026-12-30T00:00:00.000Z') TO ('2026-12-31T00:00:00.000Z')",
              rows: '4210',
              size_bytes: '8192',
              size_pretty: '8192 kB',
            },
            {
              parent_name: 'telemetry',
              name: 'telemetry_default',
              bound: 'DEFAULT',
              rows: '0',
              size_bytes: '0',
              size_pretty: '0 bytes',
            },
          ],
        });
      }
      return Promise.resolve({ rows: [] });
    });

    const result = await getPostgresStats();
    const telemetry = result.partitions.filter((p) => p.parent === 'telemetry');
    expect(telemetry.map((p) => p.name)).toEqual(['telemetry_20261230', 'telemetry_default']);
    // pg delivers bigint as string — the mapper must coerce to numbers.
    expect(telemetry[0].approxRows).toBe(4210);
    expect(telemetry[0].totalSizeBytes).toBe(8192);
    expect(telemetry[0].bound).toContain('FOR VALUES FROM');
    expect(telemetry[1].bound).toBe('DEFAULT');
  });
});
