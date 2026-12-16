/**
 * Unit tests for GET /v1/flows/ip-history (flows IP-history feature).
 *
 * House pattern per routes/diagnostics.runs.test.ts / radius.authEnrich.test.ts:
 * no supertest — the exported handler seam is called directly with fake req/res,
 * and the pg pool is mocked, routed by SQL substring. What is pinned here:
 * input validation (400s before any query), tier selection at the 31-day
 * boundary, the IP/peer/direction/proto SQL predicates with quoted camelCase
 * columns, LIMIT clamping, and the row mapping (DB-computed direction,
 * Number() coercion of BIGINT strings, device-name enrichment, nulls).
 */

// uuid v14 ships an ESM entry jest cannot require — the router's module graph
// reaches it via the flow-security worker (house pattern: db.ts → uuid).
jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));

jest.mock('../db', () => {
  const pool = { query: jest.fn() };
  const db = {
    query: {
      devices: { findMany: jest.fn() },
    },
    select: jest.fn(),
  };
  // Split-DB aliases: flow_agg queries run on the telemetry pool, device
  // enrichment on core. In tests both handles are the same mock.
  return { pool, db, poolTelemetry: pool, dbTelemetry: db };
});

import type { Request, Response } from 'express';
import { pool } from '../db';
import { flowsIpHistoryHandler } from './flows';

const mockQuery = pool.query as jest.Mock;

const IP = '116.202.82.204';
const PEER = '2.56.98.121';
const DAY_MS = 86_400_000;

function fakeRes() {
  const res: any = {
    statusCode: 200,
    body: undefined as unknown,
    status(code: number) {
      res.statusCode = code;
      return res;
    },
    json(body: unknown) {
      res.body = body;
      return res;
    },
  };
  return res;
}

function req(query: Record<string, unknown>) {
  return { query } as unknown as Request;
}

/** Route the mocked pool by SQL substring; flow tier + helpers answer canned rows. */
function mockPool(opts: {
  flowRows?: any[];
  deviceNames?: Record<string, string>;
  siteExists?: boolean;
  siteDeviceIds?: string[];
} = {}) {
  mockQuery.mockImplementation(async (sql: string, params?: unknown[]) => {
    if (sql.includes('FROM flow_agg_5m') || sql.includes('FROM flow_agg_1h')) {
      return { rows: opts.flowRows ?? [] };
    }
    if (sql.includes('FROM devices WHERE id = ANY')) {
      // loadDeviceNames: ids arrive as one text[] bind; only known ids answer.
      const ids: string[] = Array.isArray(params?.[0]) ? (params[0] as string[]) : [];
      const names = opts.deviceNames ?? {};
      return { rows: ids.filter((id) => names[id] != null).map((id) => ({ id, name: names[id] })) };
    }
    if (sql.includes('FROM sites')) {
      return { rows: opts.siteExists ? [{ id: 'site-1' }] : [] };
    }
    if (sql.includes('"siteId" = $1')) {
      return { rows: (opts.siteDeviceIds ?? []).map((id) => ({ id })) };
    }
    return { rows: [] };
  });
}

function lastFlowCall(): { sql: string; params: unknown[] } {
  const call = mockQuery.mock.calls.find(([sql]: any[]) => String(sql).includes('FROM flow_agg'));
  if (!call) throw new Error('expected a flow_agg query, none was made');
  return { sql: String(call[0]), params: (call[1] as unknown[]) ?? [] };
}

function flowQueryMade(): boolean {
  return mockQuery.mock.calls.some(([sql]: any[]) => String(sql).includes('FROM flow_agg'));
}

/** $N bind value for a clause matched by regex (N read from the SQL itself). */
function bindFor(sql: string, params: unknown[], pattern: RegExp): unknown {
  const m = sql.match(pattern);
  if (!m) throw new Error(`clause not found: ${pattern}`);
  const n = Number(m[1]);
  return params[n - 1];
}

beforeEach(() => {
  jest.clearAllMocks();
});

test('answers 400 when ip is missing', async () => {
  mockPool();
  const res = fakeRes();
  await flowsIpHistoryHandler(req({}), res);
  expect(res.statusCode).toBe(400);
  expect(mockQuery).not.toHaveBeenCalled();
});

test('answers 400 for an invalid ip literal', async () => {
  mockPool();
  const res = fakeRes();
  await flowsIpHistoryHandler(req({ ip: 'not-an-ip' }), res);
  expect(res.statusCode).toBe(400);
  // Validation is a pure literal check — no inet round-trip, no flow query.
  expect(mockQuery).not.toHaveBeenCalled();
});

test('answers 400 for an invalid direction', async () => {
  mockPool();
  const res = fakeRes();
  await flowsIpHistoryHandler(req({ ip: IP, direction: 'sideways' }), res);
  expect(res.statusCode).toBe(400);
  expect(mockQuery).not.toHaveBeenCalled();
});

test('answers 400 for an invalid peerIp literal', async () => {
  mockPool();
  const res = fakeRes();
  await flowsIpHistoryHandler(req({ ip: IP, peerIp: 'peer-nope' }), res);
  expect(res.statusCode).toBe(400);
  expect(mockQuery).not.toHaveBeenCalled();
});

test('picks flow_agg_5m for windows up to 31 days', async () => {
  mockPool();
  const to = Date.now();
  const res = fakeRes();
  await flowsIpHistoryHandler(
    req({ ip: IP, from: new Date(to - 20 * DAY_MS).toISOString(), to: new Date(to).toISOString() }),
    res,
  );
  expect(res.statusCode).toBe(200);
  expect(lastFlowCall().sql).toContain('FROM flow_agg_5m');
  expect((res.body as any).table).toBe('flow_agg_5m');
});

test('picks flow_agg_1h for windows beyond 31 days', async () => {
  mockPool();
  const to = Date.now();
  const res = fakeRes();
  await flowsIpHistoryHandler(
    req({ ip: IP, from: new Date(to - 45 * DAY_MS).toISOString(), to: new Date(to).toISOString() }),
    res,
  );
  expect(res.statusCode).toBe(200);
  expect(lastFlowCall().sql).toContain('FROM flow_agg_1h');
  expect((res.body as any).table).toBe('flow_agg_1h');
});

test('filters to the queried IP on either side', async () => {
  mockPool();
  const res = fakeRes();
  await flowsIpHistoryHandler(req({ ip: IP }), res);
  const { sql, params } = lastFlowCall();
  expect(sql).toContain('("srcIp" = $3::inet OR "dstIp" = $3::inet)');
  expect(params[2]).toBe(IP);
});

test('applies the peer pair clause when peerIp is given', async () => {
  mockPool();
  const res = fakeRes();
  await flowsIpHistoryHandler(req({ ip: IP, peerIp: PEER }), res);
  const { sql, params } = lastFlowCall();
  expect(sql).toContain(
    '(("srcIp" = $3::inet AND "dstIp" = $4::inet) OR ("srcIp" = $4::inet AND "dstIp" = $3::inet))',
  );
  expect(params[3]).toBe(PEER);
});

test('direction out narrows to srcIp only', async () => {
  mockPool();
  const res = fakeRes();
  await flowsIpHistoryHandler(req({ ip: IP, direction: 'out' }), res);
  const { sql } = lastFlowCall();
  // The side predicate is a standalone AND-fragment. (The SELECT also carries
  // a CASE on "srcIp" for the direction column, so bare-column assertions
  // would be ambiguous — match the AND-prefixed predicate instead.)
  expect(sql).toContain('AND "srcIp" = $3::inet');
  expect(sql).not.toContain('OR "dstIp" = $3::inet');
});

test('direction in narrows to dstIp only', async () => {
  mockPool();
  const res = fakeRes();
  await flowsIpHistoryHandler(req({ ip: IP, direction: 'in' }), res);
  const { sql } = lastFlowCall();
  expect(sql).toContain('AND "dstIp" = $3::inet');
  expect(sql).not.toContain('OR "srcIp" = $3::inet');
});

test('binds proto as an integer parameter when given', async () => {
  mockPool();
  const res = fakeRes();
  await flowsIpHistoryHandler(req({ ip: IP, proto: 6 }), res);
  const { sql, params } = lastFlowCall();
  expect(bindFor(sql, params, /proto = \$(\d+)/)).toBe(6);
});

test('orders by bucket descending and defaults the limit to 100', async () => {
  mockPool();
  const res = fakeRes();
  await flowsIpHistoryHandler(req({ ip: IP }), res);
  const { sql, params } = lastFlowCall();
  expect(sql).toContain('ORDER BY bucket DESC');
  expect(bindFor(sql, params, /LIMIT \$(\d+)/)).toBe(100);
});

test('clamps the limit to 500', async () => {
  mockPool();
  const res = fakeRes();
  await flowsIpHistoryHandler(req({ ip: IP, limit: 9999 }), res);
  const { sql, params } = lastFlowCall();
  expect(bindFor(sql, params, /LIMIT \$(\d+)/)).toBe(500);
});

test('maps rows: DB direction, Number() coercion, name enrichment, nulls preserved', async () => {
  mockPool({
    flowRows: [
      {
        bucket: new Date('2026-12-14T03:05:00Z'),
        direction: 'out',
        srcIp: IP,
        dstIp: PEER,
        proto: 6,
        bytes: '1234567890',
        estBytes: '1300000000',
        packets: '9000',
        srcPort: 51820,
        dstPort: 443,
        srcHostname: 'cust-x',
        dstHostname: null,
        srcCountryCode: null,
        dstCountryCode: 'NL',
        srcDeviceId: 'dev-1',
        dstDeviceId: null,
      },
      {
        bucket: new Date('2026-12-14T03:10:00Z'),
        direction: 'in',
        srcIp: PEER,
        dstIp: IP,
        proto: 6,
        bytes: '42',
        estBytes: '42',
        packets: '1',
        srcPort: 12345,
        dstPort: 80,
        srcHostname: null,
        dstHostname: 'web-1',
        srcCountryCode: 'NL',
        dstCountryCode: null,
        srcDeviceId: null,
        dstDeviceId: 'dev-2',
      },
    ],
    deviceNames: { 'dev-1': 'GWST01-CUST', 'dev-2': 'WEB-01' },
  });
  const res = fakeRes();
  await flowsIpHistoryHandler(req({ ip: IP }), res);
  expect(res.statusCode).toBe(200);
  const body = res.body as any;
  expect(body.ip).toBe(IP);
  expect(body.rows).toHaveLength(2);
  // direction passes through from the DB-computed CASE (inet-equal, not JS string compare)
  expect(body.rows[0].direction).toBe('out');
  expect(body.rows[1].direction).toBe('in');
  // BIGINT columns arrive from pg as strings — the response coerces to numbers
  expect(body.rows[0].bytes).toBe(1234567890);
  expect(typeof body.rows[0].bytes).toBe('number');
  expect(body.rows[0].estBytes).toBe(1300000000);
  expect(body.rows[0].packets).toBe(9000);
  expect(body.rows[0].bucket).toBe('2026-12-14T03:05:00.000Z');
  expect(body.rows[0].srcDeviceName).toBe('GWST01-CUST');
  expect(body.rows[0].dstDeviceName).toBeNull();
  expect(body.rows[0].dstHostname).toBeNull();
  expect(body.rows[0].dstCountryCode).toBe('NL');
  // NULL device id → NULL name (no undefined leaking into JSON)
  expect(body.rows[1].srcDeviceName).toBeNull();
  expect(body.rows[1].dstDeviceName).toBe('WEB-01');
});

test('answers 400 for an unknown siteId without querying flows', async () => {
  mockPool({ siteExists: false });
  const res = fakeRes();
  await flowsIpHistoryHandler(req({ ip: IP, siteId: 'nope' }), res);
  expect(res.statusCode).toBe(400);
  expect(flowQueryMade()).toBe(false);
});

test('accepts an IPv6 literal', async () => {
  mockPool();
  const v6 = '2a03:4000:29:153::30';
  const res = fakeRes();
  await flowsIpHistoryHandler(req({ ip: v6 }), res);
  expect(res.statusCode).toBe(200);
  expect(lastFlowCall().params[2]).toBe(v6);
});