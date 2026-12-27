/**
 * Unit tests for utils/deviceScope.ts — buildDeviceScopeFilter.
 *
 * The helper was extracted from the four-branch device/site scope block that was
 * inlined across the API routes. These tests pin the behaviour that the call
 * sites depend on for byte-identical responses:
 *   - each of the four scope branches (deviceId+siteId verify, deviceId eq,
 *     siteId subquery, allowed inArray);
 *   - the empty short-circuits (allowed empty set, deviceId not allowed, device
 *     not in site, site subquery empty);
 *   - defaultEmpty (unrestricted + no filter);
 *   - the site-subquery shape (devices looked up by siteId, then filtered by the
 *     allowed set before building the IN list).
 *
 * The db layer is mocked with a full-export factory (house pattern, cf.
 * deviceViews.test.ts) and allowedDeviceIds is mocked so each branch is driven
 * deterministically. The returned WHERE clause is rendered with PgDialect so the
 * exact SQL text and bound params (the IN-list contents) are asserted.
 */
jest.mock('../db', () => {
  const devicesFindFirst = jest.fn(async (_opts?: unknown): Promise<unknown> => undefined);
  const devicesFindMany = jest.fn(async (_opts?: unknown): Promise<unknown[]> => []);
  return {
    __mock: { devicesFindFirst, devicesFindMany },
    db: {
      query: {
        devices: { findFirst: devicesFindFirst, findMany: devicesFindMany },
      },
    },
  };
});
jest.mock('../deviceAccess', () => {
  const allowedDeviceIds = jest.fn(async (_req?: unknown): Promise<Set<string> | null> => null);
  return { __mock: { allowedDeviceIds }, allowedDeviceIds };
});

import { pgTable, text, PgDialect } from 'drizzle-orm/pg-core';
import type { Request } from 'express';
import { buildDeviceScopeFilter } from './deviceScope';

interface DbMocks {
  devicesFindFirst: jest.Mock;
  devicesFindMany: jest.Mock;
}
interface AccessMocks {
  allowedDeviceIds: jest.Mock;
}
const dbMocks = (jest.requireMock('../db') as { __mock: DbMocks }).__mock;
const accessMocks = (jest.requireMock('../deviceAccess') as { __mock: AccessMocks }).__mock;

const dialect = new PgDialect();
// Stand-in inventory table so the rendered SQL is unambiguous ("scope_test").
const table = pgTable('scope_test', { deviceId: text('deviceId') });

function req(query: Record<string, string | undefined>): Request {
  return { query } as unknown as Request;
}
function render(where: unknown): { sql: string; params: unknown[] } {
  const q = dialect.sqlToQuery(where as never);
  return { sql: q.sql, params: q.params };
}

describe('buildDeviceScopeFilter', () => {
  beforeEach(() => {
    jest.resetAllMocks();
  });

  // ---- Branch 1: deviceId + siteId (membership verify) ----
  it('deviceId+siteId with device in site -> eq(table.deviceId, deviceId)', async () => {
    accessMocks.allowedDeviceIds.mockResolvedValue(null);
    dbMocks.devicesFindFirst.mockResolvedValue({ id: 'd1', siteId: 's1' });

    const out = await buildDeviceScopeFilter(req({ deviceId: 'd1', siteId: 's1' }), { deviceTable: table });

    expect(out.empty).toBe(false);
    expect(render(out.where!)).toEqual({ sql: '"scope_test"."deviceId" = $1', params: ['d1'] });
    // Membership check queried devices by id.
    expect(dbMocks.devicesFindFirst).toHaveBeenCalledTimes(1);
    expect(render(dbMocks.devicesFindFirst.mock.calls[0][0].where)).toEqual({
      sql: '"devices"."id" = $1',
      params: ['d1'],
    });
    expect(dbMocks.devicesFindMany).not.toHaveBeenCalled();
  });

  it('deviceId+siteId with device in a DIFFERENT site -> empty', async () => {
    accessMocks.allowedDeviceIds.mockResolvedValue(null);
    dbMocks.devicesFindFirst.mockResolvedValue({ id: 'd1', siteId: 'OTHER' });

    const out = await buildDeviceScopeFilter(req({ deviceId: 'd1', siteId: 's1' }), { deviceTable: table });

    expect(out.empty).toBe(true);
    expect(out.where).toBeUndefined();
  });

  it('deviceId+siteId with device missing -> empty', async () => {
    accessMocks.allowedDeviceIds.mockResolvedValue(null);
    dbMocks.devicesFindFirst.mockResolvedValue(undefined);

    const out = await buildDeviceScopeFilter(req({ deviceId: 'd1', siteId: 's1' }), { deviceTable: table });

    expect(out.empty).toBe(true);
    expect(out.where).toBeUndefined();
  });

  // ---- Branch 2: deviceId only ----
  it('deviceId only -> eq(table.deviceId, deviceId), no membership lookup', async () => {
    accessMocks.allowedDeviceIds.mockResolvedValue(new Set(['d1']));

    const out = await buildDeviceScopeFilter(req({ deviceId: 'd1' }), { deviceTable: table });

    expect(out.empty).toBe(false);
    expect(render(out.where!)).toEqual({ sql: '"scope_test"."deviceId" = $1', params: ['d1'] });
    expect(dbMocks.devicesFindFirst).not.toHaveBeenCalled();
    expect(dbMocks.devicesFindMany).not.toHaveBeenCalled();
  });

  // ---- Empty short-circuits before the branches ----
  it('allowed empty set -> empty (regardless of filters)', async () => {
    accessMocks.allowedDeviceIds.mockResolvedValue(new Set());

    const out = await buildDeviceScopeFilter(req({}), { deviceTable: table });

    expect(out.empty).toBe(true);
    expect(out.where).toBeUndefined();
    expect(dbMocks.devicesFindFirst).not.toHaveBeenCalled();
    expect(dbMocks.devicesFindMany).not.toHaveBeenCalled();
  });

  it('deviceId not in allowed set -> empty', async () => {
    accessMocks.allowedDeviceIds.mockResolvedValue(new Set(['other']));

    const out = await buildDeviceScopeFilter(req({ deviceId: 'd1' }), { deviceTable: table });

    expect(out.empty).toBe(true);
    expect(out.where).toBeUndefined();
    expect(dbMocks.devicesFindFirst).not.toHaveBeenCalled();
  });

  // ---- Branch 3: siteId (site subquery + allowed filter) ----
  it('siteId -> subquery devices by siteId, then inArray over the site devices', async () => {
    accessMocks.allowedDeviceIds.mockResolvedValue(null);
    dbMocks.devicesFindMany.mockResolvedValue([{ id: 'd1' }, { id: 'd2' }]);

    const out = await buildDeviceScopeFilter(req({ siteId: 's1' }), { deviceTable: table });

    expect(out.empty).toBe(false);
    expect(render(out.where!)).toEqual({ sql: '"scope_test"."deviceId" in ($1, $2)', params: ['d1', 'd2'] });
    // Site-subquery shape: devices looked up by siteId.
    expect(dbMocks.devicesFindMany).toHaveBeenCalledTimes(1);
    expect(render(dbMocks.devicesFindMany.mock.calls[0][0].where)).toEqual({
      sql: '"devices"."siteId" = $1',
      params: ['s1'],
    });
    expect(dbMocks.devicesFindFirst).not.toHaveBeenCalled();
  });

  it('siteId filters the site devices down to the allowed set (IN-list contents)', async () => {
    accessMocks.allowedDeviceIds.mockResolvedValue(new Set(['d1']));
    dbMocks.devicesFindMany.mockResolvedValue([{ id: 'd1' }, { id: 'd2' }, { id: 'd3' }]);

    const out = await buildDeviceScopeFilter(req({ siteId: 's1' }), { deviceTable: table });

    expect(out.empty).toBe(false);
    expect(render(out.where!)).toEqual({ sql: '"scope_test"."deviceId" in ($1)', params: ['d1'] });
  });

  it('siteId with no devices in the site -> empty', async () => {
    accessMocks.allowedDeviceIds.mockResolvedValue(null);
    dbMocks.devicesFindMany.mockResolvedValue([]);

    const out = await buildDeviceScopeFilter(req({ siteId: 's1' }), { deviceTable: table });

    expect(out.empty).toBe(true);
    expect(out.where).toBeUndefined();
  });

  it('siteId where every site device is outside the allowed set -> empty', async () => {
    accessMocks.allowedDeviceIds.mockResolvedValue(new Set(['other']));
    dbMocks.devicesFindMany.mockResolvedValue([{ id: 'd1' }]);

    const out = await buildDeviceScopeFilter(req({ siteId: 's1' }), { deviceTable: table });

    expect(out.empty).toBe(true);
    expect(out.where).toBeUndefined();
  });

  // ---- Branch 4: allowed (scoped caller, no filters) ----
  it('scoped caller with no filters -> inArray over the allowed ids', async () => {
    accessMocks.allowedDeviceIds.mockResolvedValue(new Set(['d1', 'd2']));

    const out = await buildDeviceScopeFilter(req({}), { deviceTable: table });

    expect(out.empty).toBe(false);
    expect(render(out.where!)).toEqual({ sql: '"scope_test"."deviceId" in ($1, $2)', params: ['d1', 'd2'] });
    expect(dbMocks.devicesFindFirst).not.toHaveBeenCalled();
    expect(dbMocks.devicesFindMany).not.toHaveBeenCalled();
  });

  // ---- Fall-through: unrestricted caller, no filters ----
  it('unrestricted caller with no filters -> no clause, not empty (default)', async () => {
    accessMocks.allowedDeviceIds.mockResolvedValue(null);

    const out = await buildDeviceScopeFilter(req({}), { deviceTable: table });

    expect(out.empty).toBe(false);
    expect(out.where).toBeUndefined();
  });

  // ---- defaultEmpty ----
  it('defaultEmpty=true -> unrestricted caller with no filters is empty', async () => {
    accessMocks.allowedDeviceIds.mockResolvedValue(null);

    const out = await buildDeviceScopeFilter(req({}), { deviceTable: table, defaultEmpty: true });

    expect(out.empty).toBe(true);
    expect(out.where).toBeUndefined();
  });

  it('defaultEmpty=true does NOT affect a scoped caller (branch 4 still wins)', async () => {
    accessMocks.allowedDeviceIds.mockResolvedValue(new Set(['d1']));

    const out = await buildDeviceScopeFilter(req({}), { deviceTable: table, defaultEmpty: true });

    expect(out.empty).toBe(false);
    expect(render(out.where!)).toEqual({ sql: '"scope_test"."deviceId" in ($1)', params: ['d1'] });
  });

  it('defaultEmpty=true does NOT affect deviceId/siteId branches', async () => {
    accessMocks.allowedDeviceIds.mockResolvedValue(new Set(['d1']));

    const out = await buildDeviceScopeFilter(req({ deviceId: 'd1' }), { deviceTable: table, defaultEmpty: true });

    expect(out.empty).toBe(false);
    expect(render(out.where!)).toEqual({ sql: '"scope_test"."deviceId" = $1', params: ['d1'] });
  });
});
