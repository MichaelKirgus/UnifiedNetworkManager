/**
 * Unit tests for Task 2 of the RADIUS auth-enrichment plan: the auth-log and
 * slave-events routes must enrich every row via authEnrich.enrichAuthRows and
 * serve ONLY the public fields (clientName/clientKind/clientDetail/nasName) —
 * the internal site/source/deviceName extras are stripped before the response.
 *
 * House pattern per routes/diagnostics.runs.test.ts: no supertest — the routes
 * are pinned through their exported handler seams (authLogHandler /
 * slaveEventsHandler) with fake req/res, and both db access layers the handlers
 * actually touch are mocked (drizzle db.query for auth-log, pg pool for
 * slave-events).
 */

// uuid v14 ships an ESM node entry jest cannot require — the router's module
// graph reaches it via auth middleware → db (house pattern:
// routes/diagnostics.permissions.test.ts).
jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));

jest.mock('../db', () => ({
  pool: { query: jest.fn() },
  db: {
    query: {
      radpostauth: { findMany: jest.fn() },
    },
    select: jest.fn(),
  },
}));

// The enricher itself is pinned by its own suite (radius/authEnrich.test.ts);
// here we only pin the ROUTE WIRING: the enriched match fields reach the
// response and the internal extras (site/source/deviceName) never do.
jest.mock('../radius/authEnrich', () => ({
  enrichAuthRows: jest.fn(async (rows: any[]) =>
    rows.map((r) => ({
      ...r,
      clientName: 'kiris-laptop',
      clientKind: 'documented-host',
      clientDetail: 'd',
      nasName: 'Lobby-AP',
      site: 'Office',
      source: null,
      deviceName: null,
    }))
  ),
}));

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import type { Request, Response } from 'express';
import { db, pool } from '../db';
import { enrichAuthRows } from '../radius/authEnrich';
import { authLogHandler, slaveEventsHandler } from './radius';

const findManyAuth = db.query.radpostauth.findMany as jest.Mock;
const mockSelect = db.select as jest.Mock;
const mockPoolQuery = pool.query as jest.Mock;
const mockEnrich = enrichAuthRows as jest.Mock;

/** Prod-shaped radpostauth row (drizzle $inferSelect). */
const AUTH_ROW = {
  id: 1n,
  username: 'kiris@unm.example',
  reply: 'Access-Reject: Failed to authenticate (user not found)',
  calledStationId: 'lobby-ap',
  callingStationId: 'aa:bb:cc:dd:ee:ff',
  authdate: new Date('2026-12-14T10:00:00.000Z'),
};

/** Prod-shaped radius_slave_auth_events row (raw pool query). */
const SLAVE_EVENT_ROW = {
  id: 7,
  targetId: 'slave-1',
  username: 'kiris@unm.example',
  result: 'reject',
  calledStationId: 'lobby-ap',
  callingStationId: 'aa:bb:cc:dd:ee:ff',
  authdate: new Date('2026-12-14T09:00:00.000Z'),
};

function makeReq(
  overrides: { query?: Record<string, unknown>; params?: Record<string, string> } = {}
): Request {
  return {
    query: overrides.query ?? {},
    params: overrides.params ?? {},
    user: { sub: 'user-1' },
  } as unknown as Request;
}

function makeRes(): Response & { statusCode: number; body: unknown } {
  const res = {
    statusCode: 0,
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
  return res as unknown as Response & { statusCode: number; body: unknown };
}

beforeEach(() => {
  // clearAllMocks (NOT resetAllMocks — reset would wipe the enrichAuthRows
  // mock implementation provided in the jest.mock factory above).
  jest.clearAllMocks();
  findManyAuth.mockResolvedValue([]);
  mockSelect.mockReturnValue({ from: () => ({ where: () => Promise.resolve([{ n: 0 }]) }) });
});

describe('GET /radius/auth-log — enrichment wiring', () => {
  it('legacy mode (no page param) returns enriched plain array', async () => {
    findManyAuth.mockResolvedValue([AUTH_ROW]);

    const res = makeRes();
    await authLogHandler(makeReq({ query: {} }), res);

    expect(res.statusCode).toBe(200);
    expect(Array.isArray(res.body)).toBe(true);
    const row = (res.body as Array<Record<string, unknown>>)[0];
    expect(row.clientName).toBe('kiris-laptop');
    expect(row.clientKind).toBe('documented-host');
    expect(row.clientDetail).toBe('d');
    expect(row.nasName).toBe('Lobby-AP');
    // Internal notification extras must NEVER ride the API response.
    expect('site' in row).toBe(false);
    expect('source' in row).toBe(false);
    expect('deviceName' in row).toBe(false);
    // The enricher was fed the view rows (calledStationId + username + callingStationId).
    expect(mockEnrich).toHaveBeenCalledTimes(1);
    const fed = mockEnrich.mock.calls[0][0] as Array<Record<string, unknown>>;
    expect(fed[0]).toMatchObject({ calledStationId: 'lobby-ap', username: 'kiris@unm.example' });
    // Legacy fields still intact.
    expect(row.username).toBe('kiris@unm.example');
    expect(row.result).toBe('reject');
  });

  it('paged mode returns enriched envelope', async () => {
    findManyAuth.mockResolvedValue([AUTH_ROW]);
    mockSelect.mockReturnValue({ from: () => ({ where: () => Promise.resolve([{ n: 1 }]) }) });

    const res = makeRes();
    await authLogHandler(makeReq({ query: { page: '1', pageSize: '50' } }), res);

    expect(res.statusCode).toBe(200);
    const body = res.body as { rows: Array<Record<string, unknown>>; total: number; page: number; pageSize: number };
    expect(body.rows[0].nasName).toBe('Lobby-AP');
    expect(body.rows[0].clientName).toBe('kiris-laptop');
    expect(typeof body.total).toBe('number');
    expect(body.total).toBe(1);
    expect('source' in body.rows[0]).toBe(false);
    expect('site' in body.rows[0]).toBe(false);
    expect('deviceName' in body.rows[0]).toBe(false);
    // Envelope keys unchanged.
    expect(body.page).toBe(1);
    expect(body.pageSize).toBe(50);
  });

  it('search SQL covers username AND both station ids (BSSID/SSID/client-MAC filtering)', () => {
    // Structural pin (the repo has no HTTP-layer test rig): the quick-search
    // box is the only filter surface on server-paginated tables, so its SQL
    // must ILIKE all three columns — username plus the RAW Called-/Calling-
    // Station-Id — for BSSID/SSID/client-MAC filtering to work regardless of
    // which format each AP firmware reports.
    const src = readFileSync(join(__dirname, 'radius.ts'), 'utf8');
    const start = src.indexOf('if (search)');
    expect(start).toBeGreaterThan(-1);
    const block = src.slice(start, src.indexOf('const where =', start));
    expect(block).toContain('ilike(schema.radpostauth.username');
    expect(block).toContain('ilike(schema.radpostauth.calledStationId');
    expect(block).toContain('ilike(schema.radpostauth.callingStationId');
  });
});

describe('GET /radius/slaves/:id/events — enrichment wiring', () => {
  it('enriches mirrored events; envelope { targetId, events } unchanged', async () => {
    // First pool.query = push-target existence check; second = events slice.
    mockPoolQuery
      .mockResolvedValueOnce({ rows: [{ id: 'slave-1' }] })
      .mockResolvedValueOnce({ rows: [SLAVE_EVENT_ROW] });

    const res = makeRes();
    await slaveEventsHandler(makeReq({ params: { id: 'slave-1' } }), res);

    expect(res.statusCode).toBe(200);
    const body = res.body as { targetId: string; events: Array<Record<string, unknown>> };
    expect(body.targetId).toBe('slave-1');
    expect(body.events[0].clientKind).toBe('documented-host');
    expect(body.events[0].clientName).toBe('kiris-laptop');
    expect(body.events[0].nasName).toBe('Lobby-AP');
    expect('site' in body.events[0]).toBe(false);
    expect('source' in body.events[0]).toBe(false);
    expect('deviceName' in body.events[0]).toBe(false);
    // Legacy fields still intact.
    expect(body.events[0].username).toBe('kiris@unm.example');
    expect(body.events[0].result).toBe('reject');
  });
});