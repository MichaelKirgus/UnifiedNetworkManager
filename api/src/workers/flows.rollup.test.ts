/**
 * C1 correctness tests for the flows rollup worker:
 *  - busy flags: overlapping timer beats must not run two drains/rolls at once;
 *  - transactional 5m upsert: all chunks of one pass commit atomically and a
 *    mid-window failure rolls back (no half-rolled window to double-count);
 *  - idempotent counters: the ON CONFLICT clause replaces, never increments.
 */

jest.mock('../db', () => {
  const pool = { query: jest.fn(), connect: jest.fn() };
  // Split-DB aliases: the rollup reads flow_micro and runs its transactions on
  // the telemetry pool; core lookups (devices/sites) stay on pool. In tests
  // both handles are the same mock.
  return { pool, poolTelemetry: pool };
});
jest.mock('../systemSettings', () => ({
  getEffectiveSettingValue: jest.fn(async () => '7'),
  getEffectiveValues: jest.fn(async () => ({
    flowInternalRanges: '10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16',
    flowExternalRanges: '',
    localTrafficCountry: '',
    rdnsEnabled: false,
  })),
}));
jest.mock('../utils/geoIp', () => ({ lookupGeoIp: jest.fn(async () => null) }));
jest.mock('../utils/reverseDns', () => ({ resolveHostnames: jest.fn(async () => new Map()) }));

import { pool } from '../db';

// Fake time BEFORE the module loads so its cursors start at a known bucket
// boundary (12:00 UTC). Later tests advance the clock past it.
jest.useFakeTimers().setSystemTime(new Date('2026-12-02T12:00:00.000Z'));
// eslint-disable-next-line @typescript-eslint/no-var-requires
const flows = require('./flows') as typeof import('./flows');

afterAll(() => {
  jest.useRealTimers();
});

const queryMock = pool.query as unknown as jest.Mock;
const connectMock = pool.connect as unknown as jest.Mock;

const ROLLUP_SELECT = /SELECT date_trunc\('minute'/;
const AGG_INSERT = /INSERT INTO flow_agg_5m/;

/** A fake PoolClient for the transactional insert path. */
function fakeClient(insertImpl?: (sql: string) => unknown) {
  const query = jest.fn(async (sql: string) => {
    if (AGG_INSERT.test(sql)) return insertImpl ? insertImpl(sql) : { rowCount: 1 };
    return { rowCount: 0 };
  });
  return { client: { query, release: jest.fn() }, query };
}

type FlowMicro = Parameters<typeof flows.enqueueFlowRows>[0][number];

/** One internal→internal micro row (no GeoIP / rDNS enrichment needed). */
function microRow(): Record<string, unknown> {
  return {
    minute: new Date('2026-12-02T12:25:00.000Z'),
    srcIp: '10.0.0.1',
    dstIp: '10.0.0.2',
    proto: 6,
    agent_ip: '',
    bytes: 100n,
    packets: 10n,
    sample_rate: 4,
    src_port: 80,
    dst_port: 443,
    agent_count: 1,
  };
}

function drainRow(ip: string): FlowMicro {
  return {
    ts: '2026-12-02T12:00:00.000Z',
    collectorId: 'c1',
    srcIp: ip,
    dstIp: '10.0.0.9',
    proto: 6,
    srcPort: 80,
    dstPort: 443,
    bytes: 10,
    packets: 1,
    sampleCount: 1,
    sampleRate: 1,
    agentIp: null,
    agentCount: 0,
  };
}

beforeEach(() => {
  queryMock.mockReset();
  connectMock.mockReset();
  queryMock.mockResolvedValue({ rows: [] });
});

describe('rollup busy flags', () => {
  test('a second 5-min tick while one is in flight no-ops', async () => {
    jest.setSystemTime(new Date('2026-12-02T12:07:00.000Z')); // bucket 12:05 > cursor 12:00

    let releaseFirst: () => void;
    const gate = new Promise<void>((r) => {
      releaseFirst = r;
    });
    queryMock.mockImplementation(async (sql: string) => {
      if (ROLLUP_SELECT.test(sql)) await gate; // hold the first tick in its SELECT
      return { rows: [] };
    });

    const first = flows.rollupTo5m(); // sets the in-flight flag synchronously
    const second = flows.rollupTo5m(); // must return immediately, zero queries
    releaseFirst!();
    await Promise.all([first, second]);

    const selects = queryMock.mock.calls.filter(([sql]) => ROLLUP_SELECT.test(String(sql))).length;
    expect(selects).toBe(1);
  });

  test('overlapping drain beats do not stack insert storms', async () => {
    flows.enqueueFlowRows([drainRow('10.0.0.1')]);
    let releaseInsert: () => void;
    const gate = new Promise<void>((r) => {
      releaseInsert = r;
    });
    queryMock.mockImplementation(async (sql: string) => {
      if (/INSERT INTO flow_micro/.test(sql)) await gate; // first insert in flight
      return { rows: [] };
    });

    const first = flows.drainQueue(); // splices batch 1, insert pending
    flows.enqueueFlowRows([drainRow('10.0.0.2')]); // arrives while the insert is pending
    const second = flows.drainQueue(); // guard → no-op (without it: a parallel insert)
    releaseInsert!();
    await Promise.all([first, second]);

    const inserts = queryMock.mock.calls.filter(([sql]) => /INSERT INTO flow_micro/.test(String(sql))).length;
    expect(inserts).toBe(1);
  });
});

describe('transactional 5m upsert', () => {
  test('all chunks of one pass run in a single transaction and commit', async () => {
    jest.setSystemTime(new Date('2026-12-02T12:31:00.000Z')); // bucket 12:30 > cursor 12:05 (advanced by guard test)
    queryMock.mockImplementation(async (sql: string) => {
      if (ROLLUP_SELECT.test(sql)) return { rows: [microRow()] };
      return { rows: [] };
    });
    const { client, query } = fakeClient();
    connectMock.mockResolvedValue(client);

    await flows.rollupTo5m();

    const calls = query.mock.calls.map((c) => String(c[0]));
    expect(calls[0]).toBe('BEGIN');
    expect(calls).toContain('COMMIT');
    expect(calls).not.toContain('ROLLBACK');
    expect(client.release).toHaveBeenCalledTimes(1);

    // Idempotent counters: replace, never increment.
    const insertSql = calls.find((s) => AGG_INSERT.test(s))!;
    expect(insertSql).toContain('bytes = EXCLUDED.bytes');
    expect(insertSql).not.toContain('flow_agg_5m.bytes + EXCLUDED.bytes');
  });

  test('a mid-window insert failure rolls back the whole pass and releases', async () => {
    jest.setSystemTime(new Date('2026-12-02T12:41:00.000Z')); // bucket 12:40 > cursor 12:30 (advanced by commit test)
    queryMock.mockImplementation(async (sql: string) => {
      if (ROLLUP_SELECT.test(sql)) return { rows: [microRow()] };
      return { rows: [] };
    });
    const { client, query } = fakeClient(() => {
      throw new Error('boom');
    });
    connectMock.mockResolvedValue(client);

    await expect(flows.rollupTo5m()).rejects.toThrow('boom');

    const calls = query.mock.calls.map((c) => String(c[0]));
    expect(calls[0]).toBe('BEGIN');
    expect(calls).toContain('ROLLBACK');
    expect(calls).not.toContain('COMMIT');
    expect(client.release).toHaveBeenCalledTimes(1);
  });
});
