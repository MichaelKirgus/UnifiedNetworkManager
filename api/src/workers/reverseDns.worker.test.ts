/**
 * Unit tests for workers/reverseDns.ts (the backfill worker) — v0.19.3: the
 * history write-back UPDATE must run inside an explicit transaction with a
 * statement timeout, roll back on failure and always release its connection.
 */

jest.mock('../db', () => {
  const pool = { connect: jest.fn(), query: jest.fn() };
  // Split-DB aliases: the worker runs entirely on the telemetry pool; in
  // tests both handles are the same mock.
  return { pool, poolTelemetry: pool };
});
jest.mock('../systemSettings', () => ({ getEffectiveValues: jest.fn() }));
jest.mock('../utils/reverseDns', () => ({
  parseRdnsConfig: jest.fn(() => ({ timeoutMs: 1_000 })),
  pruneRdnsCache: jest.fn(async () => 0),
  resolveHostnames: jest.fn(),
}));

import { pool } from '../db';
import { getEffectiveValues } from '../systemSettings';
import { resolveHostnames } from '../utils/reverseDns';
import { startReverseDnsWorker } from './reverseDns';

const mockPool = pool as unknown as { connect: jest.Mock; query: jest.Mock };
const mockGetValues = getEffectiveValues as jest.Mock;
const mockResolve = resolveHostnames as jest.Mock;

/** Poll until `cond` holds or the deadline passes (the beat is async). */
async function waitFor(cond: () => boolean, ms = 3_000): Promise<void> {
  const start = Date.now();
  while (!cond()) {
    if (Date.now() - start > ms) throw new Error('waitFor timed out');
    await new Promise((r) => setTimeout(r, 10));
  }
}

describe('reverseDns worker write-back — v0.19.3 guards', () => {
  let stop: (() => void) | undefined;

  beforeEach(() => {
    mockPool.connect.mockReset();
    mockPool.query.mockReset();
    mockGetValues.mockReset();
    mockResolve.mockReset();
    jest.spyOn(console, 'log').mockImplementation(() => {});
    jest.spyOn(console, 'warn').mockImplementation(() => {});
    jest.spyOn(console, 'error').mockImplementation(() => {});
  });

  afterEach(() => {
    stop?.(); // clear the beat interval — no open handles
    (console.log as jest.Mock).mockRestore();
    (console.warn as jest.Mock).mockRestore();
    (console.error as jest.Mock).mockRestore();
  });

  it('wraps each direction write-back in BEGIN / SET LOCAL statement_timeout / UPDATE / COMMIT and releases', async () => {
    mockGetValues.mockResolvedValue({
      rdnsEnabled: true, rdnsBatchLimit: 200, rdnsScope: 'external', rdnsBackfillWindowDays: 7,
    });
    // Candidate scan (pool.query): first direction finds one IP, second none.
    mockPool.query
      .mockResolvedValueOnce({ rows: [{ ip: '9.9.9.9' }] })
      .mockResolvedValueOnce({ rows: [] });
    mockResolve.mockResolvedValue([['9.9.9.9', 'host.example']]);

    const clients: Array<{ query: jest.Mock; release: jest.Mock }> = [];
    mockPool.connect.mockImplementation(async () => {
      const release = jest.fn();
      const query = jest.fn(async (sql: string) => {
        if (/^BEGIN$/.test(sql)) return {};
        if (/SET LOCAL statement_timeout/.test(sql)) return {};
        if (/^UPDATE flow_agg_5m/.test(sql)) return { rowCount: 7 };
        if (/^COMMIT$/.test(sql)) return {};
        throw new Error(`unexpected SQL: ${sql}`);
      });
      clients.push({ query, release });
      return { query, release };
    });

    stop = startReverseDnsWorker();
    await waitFor(() =>
      clients.length === 2 &&
      clients.every((c) => c.query.mock.calls.some(([s]) => /^COMMIT$/.test(String(s))))
    );

    // One transaction per direction; the timeout is armed BEFORE the UPDATE.
    for (const { query, release } of clients) {
      expect(query.mock.calls.map((c) => String(c[0]))).toEqual([
        'BEGIN',
        'SET LOCAL statement_timeout = 300000',
        expect.stringContaining('UPDATE flow_agg_5m'),
        'COMMIT',
      ]);
      expect(release).toHaveBeenCalledTimes(1); // connection always returned to the pool
    }
  });

  it('honors a custom write-back timeout from settings (v0.19.4)', async () => {
    mockGetValues.mockResolvedValue({
      rdnsEnabled: true, rdnsBatchLimit: 200, rdnsScope: 'external', rdnsBackfillWindowDays: 7,
      rdnsWriteBackTimeoutMs: 45_000,
    });
    mockPool.query
      .mockResolvedValueOnce({ rows: [{ ip: '9.9.9.9' }] })
      .mockResolvedValueOnce({ rows: [] });
    mockResolve.mockResolvedValue([['9.9.9.9', 'host.example']]);

    const clients: Array<{ query: jest.Mock; release: jest.Mock }> = [];
    mockPool.connect.mockImplementation(async () => {
      const release = jest.fn();
      const query = jest.fn(async (sql: string) => {
        if (/^BEGIN$/.test(sql)) return {};
        if (/SET LOCAL statement_timeout/.test(sql)) return {};
        if (/^UPDATE flow_agg_5m/.test(sql)) return { rowCount: 7 };
        if (/^COMMIT$/.test(sql)) return {};
        throw new Error(`unexpected SQL: ${sql}`);
      });
      clients.push({ query, release });
      return { query, release };
    });

    stop = startReverseDnsWorker();
    await waitFor(() =>
      clients.length === 2 &&
      clients.every((c) => c.query.mock.calls.some(([s]) => /^COMMIT$/.test(String(s))))
    );

    for (const { query } of clients) {
      expect(query.mock.calls.map((c) => String(c[0]))).toContain('SET LOCAL statement_timeout = 45000');
    }
  });

  it('rolls back and releases when the UPDATE times out (beat survives, no leak)', async () => {
    mockGetValues.mockResolvedValue({
      rdnsEnabled: true, rdnsBatchLimit: 200, rdnsScope: 'external', rdnsBackfillWindowDays: 7,
    });
    mockPool.query
      .mockResolvedValueOnce({ rows: [{ ip: '9.9.9.9' }] })
      .mockResolvedValueOnce({ rows: [] });
    mockResolve.mockResolvedValue([['9.9.9.9', 'host.example']]);

    // One shared client object serves both direction write-backs (mock only).
    const release = jest.fn();
    const query = jest.fn(async (sql: string) => {
      if (/^BEGIN$/.test(sql)) return {};
      if (/SET LOCAL statement_timeout/.test(sql)) return {};
      if (/^UPDATE flow_agg_5m/.test(sql)) throw new Error('canceling statement due to statement timeout');
      if (/^ROLLBACK$/.test(sql)) return {};
      throw new Error(`unexpected SQL: ${sql}`);
    });
    mockPool.connect.mockResolvedValue({ query, release });

    stop = startReverseDnsWorker();
    await waitFor(() => release.mock.calls.length >= 2);

    // Both directions failed → two full BEGIN/…/ROLLBACK cycles, nothing committed.
    const sqls = query.mock.calls.map((c) => String(c[0]));
    expect(sqls.filter((s) => s === 'BEGIN')).toHaveLength(2);
    expect(sqls.filter((s) => s === 'ROLLBACK')).toHaveLength(2);
    expect(sqls).not.toContain('COMMIT');
    expect(release).toHaveBeenCalledTimes(2); // no connection leaked despite the failure
  });

  it('skips a direction cleanly when the pool cannot hand out a connection in time', async () => {
    mockGetValues.mockResolvedValue({
      rdnsEnabled: true, rdnsBatchLimit: 200, rdnsScope: 'external', rdnsBackfillWindowDays: 7,
    });
    mockPool.query
      .mockResolvedValueOnce({ rows: [{ ip: '9.9.9.9' }] })
      .mockResolvedValueOnce({ rows: [] });
    mockResolve.mockResolvedValue([['9.9.9.9', 'host.example']]);
    mockPool.connect.mockRejectedValue(new Error('ConnectionTimeoutError: Pool acquisition timed out'));

    stop = startReverseDnsWorker();
    // The beat must complete (both directions skipped) without throwing — the
    // .catch in startReverseDnsWorker would log "initial beat failed" otherwise.
    await waitFor(() => mockPool.connect.mock.calls.length >= 2);
    expect(console.warn).toHaveBeenCalled();
    expect(console.error).not.toHaveBeenCalledWith(expect.stringContaining('initial beat failed'), expect.anything());
  });
});
