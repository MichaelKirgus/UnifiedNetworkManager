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
import { startReverseDnsWorker, WRITE_BACK_CHUNK_IPS } from './reverseDns';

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

/**
 * Write-back chunking (fix 4 — the 233 s single UPDATE on prod): the history
 * write-back must NOT be one giant join statement. Per-IP equality UPDATEs
 * (deterministic index seeks — no join for the planner to mis-plan), grouped
 * into transactions of WRITE_BACK_CHUNK_IPS so a timed-out chunk rolls back
 * only itself instead of the whole direction (the old shape retried from
 * zero every beat and could starve forever near the timeout).
 */
describe('reverseDns worker write-back — chunked per-IP UPDATEs', () => {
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
    stop?.();
    (console.log as jest.Mock).mockRestore();
    (console.warn as jest.Mock).mockRestore();
    (console.error as jest.Mock).mockRestore();
  });

  /** Build an N-IP positive-resolve fixture + a client-recording pool mock. */
  function fixture(nIps: number, failFirstUpdate = false) {
    const ips = Array.from({ length: nIps }, (_, i) => `10.0.0.${i % 250}.${Math.floor(i / 250) + 1}`);
    mockGetValues.mockResolvedValue({
      rdnsEnabled: true, rdnsBatchLimit: 200, rdnsScope: 'external', rdnsBackfillWindowDays: 7,
    });
    mockPool.query
      .mockResolvedValueOnce({ rows: ips.map((ip) => ({ ip })) })
      .mockResolvedValueOnce({ rows: [] });
    mockResolve.mockResolvedValue(ips.map((ip) => [ip, `host-${ip}`]));
    const clients: Array<{ query: jest.Mock; release: jest.Mock }> = [];
    let updateCount = 0;
    mockPool.connect.mockImplementation(async () => {
      const release = jest.fn();
      const query = jest.fn(async (sql: string, values?: unknown[]) => {
        if (/^BEGIN$/.test(sql)) return {};
        if (/SET LOCAL statement_timeout/.test(sql)) return {};
        if (/^UPDATE flow_agg_5m/.test(sql)) {
          updateCount += 1;
          if (failFirstUpdate && updateCount === 1) {
            throw new Error('canceling statement due to statement timeout');
          }
          return { rowCount: 1, values };
        }
        if (/^COMMIT$/.test(sql)) return {};
        if (/^ROLLBACK$/.test(sql)) return {};
        throw new Error(`unexpected SQL: ${sql}`);
      });
      clients.push({ query, release });
      return { query, release };
    });
    return { ips, clients };
  }

  const updateCalls = (c: { query: jest.Mock }) =>
    c.query.mock.calls.filter(([s]) => /^UPDATE flow_agg_5m/.test(String(s)));

  it('chunk size is a pinned constant (changing it is a deliberate act)', () => {
    expect(WRITE_BACK_CHUNK_IPS).toBe(20);
  });

  it('writes back one equality UPDATE per IP inside a single chunk transaction', async () => {
    const { ips, clients } = fixture(3);
    stop = startReverseDnsWorker();
    await waitFor(() => clients.length >= 2 && clients.every((c) =>
      c.query.mock.calls.some(([s]) => /^COMMIT$/.test(String(s)))));

    // 3 IPs < chunk size → one transaction per direction, three UPDATEs each.
    expect(clients).toHaveLength(2);
    const dirCols = [
      { ip: 'srcIp', host: 'srcHostname', source: 'srcHostnameSource', class: 'srcClass' },
      { ip: 'dstIp', host: 'dstHostname', source: 'dstHostnameSource', class: 'dstClass' },
    ];
    clients.forEach((c, di) => {
      const col = dirCols[di];
      const sqls = c.query.mock.calls.map(([s]) => String(s));
      expect(sqls).toHaveLength(6);
      expect(sqls[0]).toBe('BEGIN');
      expect(sqls[1]).toContain('SET LOCAL statement_timeout = 300000');
      expect(sqls[2]).toMatch(/^UPDATE flow_agg_5m/);
      expect(sqls[3]).toMatch(/^UPDATE flow_agg_5m/);
      expect(sqls[4]).toMatch(/^UPDATE flow_agg_5m/);
      expect(sqls[5]).toBe('COMMIT');
      const ups = updateCalls(c);
      expect(ups).toHaveLength(3);
      // Per-IP equality shape: bound ip → $1::inet, hostname → $2, window → $3.
      // NO unnest/join — the planner must only be able to plan an index seek.
      for (const [i, [sql, values]] of ups.entries()) {
        const s = String(sql);
        expect(s).toContain(`"${col.ip}" = $1::inet`);
        expect(s).toContain(`"${col.host}" = $2`);
        expect(s).toContain(`"${col.host}" IS NULL`);
        expect(s).toContain(`"${col.source}"`);
        expect(s).toContain("'reverse-dns'");
        expect(s).toContain(`"${col.class}" = 'internet'`); // external scope guard
        expect(s).toContain('bucket >= $3');
        expect(s).not.toContain('unnest'); // the old join shape is gone
        expect(values).toHaveLength(3);
        expect(values![0]).toBe(ips[i]);
        expect(values![1]).toBe(`host-${ips[i]}`);
        expect(typeof values![2]).toBe('string'); // backfill window lower bound (ISO)
      }
    });
  });

  it('splits >chunk-size IP lists into multiple chunk transactions', async () => {
    const { ips, clients } = fixture(WRITE_BACK_CHUNK_IPS + 5); // 25 IPs
    stop = startReverseDnsWorker();
    await waitFor(() => clients.length >= 4 && clients.every((c) =>
      c.query.mock.calls.some(([s]) => /^(COMMIT|ROLLBACK)$/.test(String(s)))));

    // 25 IPs = 20 + 5 → two transactions PER direction (4 total).
    expect(clients).toHaveLength(4);
    const sizes = clients.map((c) => updateCalls(c).length);
    expect(sizes).toEqual([WRITE_BACK_CHUNK_IPS, 5, WRITE_BACK_CHUNK_IPS, 5]);
    // Every chunk committed (nothing lost), every connection released.
    for (const c of clients) {
      expect(c.query.mock.calls.some(([s]) => /^COMMIT$/.test(String(s)))).toBe(true);
      expect(c.release).toHaveBeenCalledTimes(1);
    }
    // All 50 per-IP UPDATEs (25 IPs × 2 directions) bound the right IPs.
    const allIps = clients.flatMap((c) => updateCalls(c).map(([, v]) => (v as unknown[])[0]));
    expect(new Set(allIps)).toEqual(new Set(ips));
  });

  it('a timed-out chunk rolls back only itself — later chunks still commit', async () => {
    const { clients } = fixture(WRITE_BACK_CHUNK_IPS + 5, true); // fail the 1st UPDATE
    stop = startReverseDnsWorker();
    await waitFor(() => clients.length >= 4 && clients.every((c) =>
      c.query.mock.calls.some(([s]) => /^(COMMIT|ROLLBACK)$/.test(String(s)))));

    // Chunk 1 (direction src) timed out → ROLLBACK; the other 3 transactions committed.
    const rollbackCount = clients.flatMap((c) => c.query.mock.calls)
      .filter(([s]) => /^ROLLBACK$/.test(String(s))).length;
    const commitCount = clients.flatMap((c) => c.query.mock.calls)
      .filter(([s]) => /^COMMIT$/.test(String(s))).length;
    expect(rollbackCount).toBe(1);
    expect(commitCount).toBe(3);
    expect(console.warn).toHaveBeenCalled(); // the failed chunk is logged…
    expect(console.error).not.toHaveBeenCalledWith(
      expect.stringContaining('initial beat failed'), expect.anything(),
    ); // …but the beat survives.
    for (const c of clients) expect(c.release).toHaveBeenCalledTimes(1); // no leaks
  });
});
