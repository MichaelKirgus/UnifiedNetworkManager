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
