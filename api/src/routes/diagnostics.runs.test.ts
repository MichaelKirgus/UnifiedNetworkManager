/**
 * Unit tests for the diagnostics history routes (Plan 2, Task 5):
 * GET /diagnostics/runs (paged, filtered, device-scoped, newest first) and
 * GET /diagnostics/runs/{id} (full row; single 404 for unknown AND
 * out-of-scope — no existence leak).
 *
 * The repo has no supertest (the plan's test doctrine), so the routes are
 * pinned through their exported handler seams (runsListHandler /
 * runDetailHandler) with fake req/res, exactly like Task 4's
 * artifactDownloadHandler — and the drizzle WHERE composition is asserted by
 * RENDERING the composed clause with drizzle's PgDialect (SQL + bound params),
 * which pins the filter set, the scope IN filter, and the from-inclusive /
 * to-exclusive window semantics without a database.
 */

// uuid v14 ships an ESM node entry jest cannot require — the router's module
// graph reaches it via auth middleware → db (house pattern:
// routes/diagnostics.permissions.test.ts).
jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));

jest.mock('../db', () => ({
  pool: { query: jest.fn() },
  db: {
    query: {
      diagnosticRuns: { findMany: jest.fn(), findFirst: jest.fn() },
      devices: { findMany: jest.fn() },
      users: { findMany: jest.fn() },
    },
    select: jest.fn(),
  },
}));
jest.mock('../deviceAccess', () => ({
  canAccessDevice: jest.fn(),
  allowedDeviceIds: jest.fn(),
}));
jest.mock('../fileRepo', () => ({
  openRepoFile: jest.fn(),
  recordRepoFileUse: jest.fn(),
}));

import { PgDialect } from 'drizzle-orm/pg-core';
import type { Request, Response } from 'express';
import { db } from '../db';
import { allowedDeviceIds, canAccessDevice } from '../deviceAccess';
import { buildRunsWhere, diagnosticsRouter, runDetailHandler, runsListHandler } from './diagnostics';

const findManyRuns = db.query.diagnosticRuns.findMany as jest.Mock;
const findFirstRun = db.query.diagnosticRuns.findFirst as jest.Mock;
const findManyDevices = db.query.devices.findMany as jest.Mock;
const findManyUsers = db.query.users.findMany as jest.Mock;
const mockAllowed = allowedDeviceIds as jest.Mock;
const mockCanAccess = canAccessDevice as jest.Mock;
const mockSelect = db.select as jest.Mock;

const dialect = new PgDialect();

/** Prod-shaped run row (ping, clean, finished). */
const RUN_ROW = {
  id: 'run-1',
  deviceId: 'dev-1',
  pluginId: 'plug-1',
  testType: 'ping',
  params: { target: '8.8.8.8', count: 3 },
  status: 'ok',
  result: { reachable: true, avgMs: 1.2, jitterMs: 0.1, lossPercent: 0, sent: 3, received: 3 },
  error: null,
  artifactFileId: null,
  executedBy: null,
  startedAt: '2026-11-15T10:00:00.000Z',
  finishedAt: '2026-11-15T10:00:03.000Z',
  durationMs: 3000,
};

/** The spec's DiagnosticRunSummary shape for RUN_ROW on device 'core-sw-01'. */
const SUMMARY = {
  id: 'run-1',
  deviceId: 'dev-1',
  deviceName: 'core-sw-01',
  pluginId: 'plug-1',
  testType: 'ping',
  status: 'ok',
  startedAt: '2026-11-15T10:00:00.000Z',
  finishedAt: '2026-11-15T10:00:03.000Z',
  durationMs: 3000,
  artifactAvailable: false,
};

function makeReq(overrides: { query?: Record<string, unknown>; params?: Record<string, string> } = {}): Request {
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
    setHeader: jest.fn(),
  };
  return res as unknown as Response & { statusCode: number; body: unknown };
}

/** Stubs the count chain db.select({...}).from(t).where(w) → rows. */
function mockCount(rows: Array<{ n: number }>): void {
  mockSelect.mockReturnValue({ from: () => ({ where: () => Promise.resolve(rows) }) });
}

beforeEach(() => {
  jest.resetAllMocks();
  mockAllowed.mockResolvedValue(null); // unrestricted unless a test scopes
  findManyRuns.mockResolvedValue([]);
  findFirstRun.mockResolvedValue(undefined);
  findManyDevices.mockResolvedValue([]);
  findManyUsers.mockResolvedValue([]);
  mockCount([{ n: 0 }]);
});

describe('GET /diagnostics/runs — query composition', () => {
  it('filters runs by deviceId/testType/status/from/to in one query', async () => {
    findManyRuns.mockResolvedValue([RUN_ROW]);
    findManyDevices.mockResolvedValue([{ id: 'dev-1', name: 'core-sw-01' }]);
    mockCount([{ n: 1 }]);

    const res = makeRes();
    await runsListHandler(
      makeReq({
        query: {
          deviceId: 'dev-1',
          testType: 'ping',
          status: 'ok',
          from: '2026-11-01T00:00:00.000Z',
          to: '2026-12-01T00:00:00.000Z',
        },
      }),
      res
    );

    expect(res.statusCode).toBe(200);
    // ONE findMany for the slice (the total rides a separate count query).
    expect(findManyRuns).toHaveBeenCalledTimes(1);
    const arg = findManyRuns.mock.calls[0][0];

    // All five filters compose into the single WHERE — from is INCLUSIVE
    // (>=), to is EXCLUSIVE (<) on startedAt (spec + lexicographic TEXT convention).
    const rendered = dialect.sqlToQuery(arg.where);
    expect(rendered.sql).toContain('"deviceId" =');
    expect(rendered.sql).toContain('"testType" =');
    expect(rendered.sql).toContain('"status" =');
    expect(rendered.sql).toContain('"startedAt" >=');
    expect(rendered.sql).toContain('"startedAt" <');
    expect(rendered.params).toEqual([
      'dev-1',
      'ping',
      'ok',
      '2026-11-01T00:00:00.000Z',
      '2026-12-01T00:00:00.000Z',
    ]);

    // Newest first (spec: DiagnosticRunsPagedResponse) — startedAt is ISO
    // TEXT, so a plain DESC is a correct chronological order.
    expect(arg.orderBy).toHaveLength(1);
    expect(dialect.sqlToQuery(arg.orderBy[0]).sql).toContain('"startedAt" desc');

    // The house paged envelope {rows,total,page,pageSize} (useServerTable shape).
    expect(res.body).toEqual({ rows: [SUMMARY], total: 1, page: 1, pageSize: 50 });
  });

  it('buildRunsWhere returns undefined when no filters and no scope apply', () => {
    expect(buildRunsWhere({}, null)).toBeUndefined();
  });

  it('400s an invalid pagination value or filter enum before querying', async () => {
    const resPage = makeRes();
    await runsListHandler(makeReq({ query: { pageSize: 0 } }), resPage);
    expect(resPage.statusCode).toBe(400);
    expect(resPage.body).toEqual({ error: '"pageSize" must be a positive integer' });

    const resType = makeRes();
    await runsListHandler(makeReq({ query: { testType: 'bogus' } }), resType);
    expect(resType.statusCode).toBe(400);

    expect(findManyRuns).not.toHaveBeenCalled();
  });
});

describe('GET /diagnostics/runs — device scope', () => {
  it('applies the device-scope IN filter for scoped callers', async () => {
    // Scoped caller: allowedDeviceIds → Set{dev-1} filters the slice to dev-1.
    mockAllowed.mockResolvedValue(new Set(['dev-1']));
    await runsListHandler(makeReq({}), makeRes());
    const scoped = dialect.sqlToQuery(findManyRuns.mock.calls[0][0].where);
    expect(scoped.sql).toContain('"deviceId" in');
    expect(scoped.params).toEqual(['dev-1']);

    jest.clearAllMocks();
    mockCount([{ n: 0 }]);

    // Unrestricted caller (devices:all): null → NO scope filter; with no other
    // filters the query runs unbounded (where undefined).
    mockAllowed.mockResolvedValue(null);
    await runsListHandler(makeReq({}), makeRes());
    expect(findManyRuns.mock.calls[0][0].where).toBeUndefined();

    jest.clearAllMocks();

    // Empty scope (scoped caller owning zero devices): empty envelope WITHOUT
    // touching the table — drizzle rejects inArray([]) and there is nothing
    // to show anyway.
    mockAllowed.mockResolvedValue(new Set());
    const resEmpty = makeRes();
    await runsListHandler(makeReq({}), resEmpty);
    expect(findManyRuns).not.toHaveBeenCalled();
    expect(resEmpty.body).toEqual({ rows: [], total: 0, page: 1, pageSize: 50 });

    jest.clearAllMocks();

    // Requested deviceId outside the caller's scope: same empty envelope,
    // no query (mirrors routes/logs.ts).
    mockAllowed.mockResolvedValue(new Set(['dev-2']));
    const resOther = makeRes();
    await runsListHandler(makeReq({ query: { deviceId: 'dev-1' } }), resOther);
    expect(findManyRuns).not.toHaveBeenCalled();
    expect(resOther.body).toEqual({ rows: [], total: 0, page: 1, pageSize: 50 });
  });
});

describe('GET /diagnostics/runs — executor resolution', () => {
  it('resolves executedBy to usernames with raw-id fallback', async () => {
    findManyRuns.mockResolvedValue([
      { ...RUN_ROW, id: 'run-a', executedBy: 'user-1' },
      { ...RUN_ROW, id: 'run-b', executedBy: 'user-x' }, // deleted user / token label → raw fallback
      { ...RUN_ROW, id: 'run-c', executedBy: null },
    ]);
    findManyDevices.mockResolvedValue([{ id: 'dev-1', name: 'core-sw-01' }]);
    findManyUsers.mockResolvedValue([{ id: 'user-1', username: 'alice' }]);
    mockCount([{ n: 3 }]);

    const res = makeRes();
    await runsListHandler(makeReq({}), res);

    expect(res.statusCode).toBe(200);
    // plans.ts pattern: ONE extra users query per list call, never per row.
    expect(findManyUsers).toHaveBeenCalledTimes(1);
    const usersWhere = dialect.sqlToQuery(findManyUsers.mock.calls[0][0].where);
    expect(usersWhere.sql).toContain('"id" in');
    expect([...usersWhere.params].sort()).toEqual(['user-1', 'user-x']);

    const rows = (res.body as { rows: Array<Record<string, unknown>> }).rows;
    expect(rows[0].executedBy).toBe('alice'); // resolved username
    expect(rows[1].executedBy).toBe('user-x'); // raw-id fallback — never empty
    expect(rows[2].executedBy).toBeUndefined(); // null → key omitted (spec: optional)
  });
});

describe('GET /diagnostics/runs/{id} — detail', () => {
  it('404s run detail for unknown ids and out-of-scope devices', async () => {
    // Unknown id → 404.
    findFirstRun.mockResolvedValue(undefined);
    const resUnknown = makeRes();
    await runDetailHandler(makeReq({ params: { id: 'nope' } }), resUnknown);
    expect(resUnknown.statusCode).toBe(404);
    expect(resUnknown.body).toEqual({ error: 'run not found' });

    // Known row on an out-of-scope device → the SAME 404 body — run and device
    // existence are never leaked (mirrors Task 4's artifactDownloadHandler).
    // (The unknown-id case short-circuits BEFORE canAccessDevice — no scope
    // lookup for a row that does not exist — so the mock sees exactly 1 call.)
    findFirstRun.mockResolvedValue(RUN_ROW);
    mockCanAccess.mockResolvedValue(false);
    const resScope = makeRes();
    await runDetailHandler(makeReq({ params: { id: 'run-1' } }), resScope);
    expect(resScope.statusCode).toBe(404);
    expect(resScope.body).toEqual({ error: 'run not found' });

    expect(mockCanAccess).toHaveBeenCalledTimes(1);
  });

  it('returns the full row: summary + params + result + executedByName; deleted device → deviceName null', async () => {
    // An ERROR run: result is NULL (the error field carries the failure text)
    // and the device row is GONE (runs outlive devices, no FKs) — the run must
    // still render, with deviceName null.
    findFirstRun.mockResolvedValue({
      ...RUN_ROW,
      status: 'error',
      result: null,
      error: 'device unreachable',
      executedBy: 'user-1',
    });
    mockCanAccess.mockResolvedValue(true);
    findManyDevices.mockResolvedValue([]);
    findManyUsers.mockResolvedValue([{ id: 'user-1', username: 'alice' }]);

    const res = makeRes();
    await runDetailHandler(makeReq({ params: { id: 'run-1' } }), res);

    expect(res.statusCode).toBe(200);
    expect(res.body).toEqual({
      id: 'run-1',
      deviceId: 'dev-1',
      deviceName: null,
      pluginId: 'plug-1',
      testType: 'ping',
      status: 'error',
      error: 'device unreachable',
      startedAt: '2026-11-15T10:00:00.000Z',
      finishedAt: '2026-11-15T10:00:03.000Z',
      durationMs: 3000,
      executedBy: 'alice',
      artifactAvailable: false,
      params: { target: '8.8.8.8', count: 3 },
      result: null, // null on error/rejected runs — key always present (spec: required)
      executedByName: 'alice',
    });
  });
});

describe('router registration', () => {
  it('registers the history routes beside the artifact route without shadowing it', () => {
    const router = diagnosticsRouter();
    // Express types Layer.match as internal-only; cast for the runtime check.
    const routeLayers = router.stack
      .filter((l) => l.route)
      .map((l) => ({ path: l.route!.path, layer: l as unknown as { match: (p: string) => unknown } }));
    const paths = routeLayers.map((l) => l.path);
    expect(paths).toContain('/diagnostics/runs');
    expect(paths).toContain('/diagnostics/runs/:id');
    expect(paths).toContain('/diagnostics/runs/:id/artifact');

    // Express 5 matches on full segment count — the '/diagnostics/runs/:id'
    // route can never swallow the artifact path (coexistence pinned).
    const idLayer = routeLayers.find((l) => l.path === '/diagnostics/runs/:id')!.layer;
    const artifactLayer = routeLayers.find((l) => l.path === '/diagnostics/runs/:id/artifact')!.layer;
    expect(Boolean(idLayer.match('/diagnostics/runs/abc/artifact'))).toBe(false);
    expect(Boolean(idLayer.match('/diagnostics/runs/abc'))).toBe(true);
    expect(Boolean(artifactLayer.match('/diagnostics/runs/abc/artifact'))).toBe(true);
  });
});