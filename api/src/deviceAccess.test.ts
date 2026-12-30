/**
 * deviceAccess.test.ts — unit tests for the device-scope enforcement core.
 *
 * Pins the groupIds leg of device scope (2026-12-29 device-group-scope plan,
 * Task 1): parseDeviceScope preserves groupIds, isScopeEmpty counts them, and
 * allowedDeviceIds admits devices whose groupId is in the scope. The
 * fail-open regression pin (a group-only scope must NOT resolve to
 * unrestricted) is the security-critical case.
 *
 * DB is mocked per the house jest.mock full-export-factory pattern (cf.
 * utils/deviceViews.test.ts). deviceAccess.ts imports schema from the separate
 * './db/schema' module (real, pure drizzle definitions — safe to load), so
 * eq()/inArray() build against real Columns; the mocked finders ignore the
 * where clause entirely.
 */
jest.mock('./db', () => {
  const devicesFindMany = jest.fn(async (_opts?: unknown) => [] as unknown[]);
  const usersFindFirst = jest.fn(async (_opts?: unknown) => null as unknown);
  const rolesFindMany = jest.fn(async (_opts?: unknown) => [] as unknown[]);
  return {
    __mock: { devicesFindMany, usersFindFirst, rolesFindMany },
    db: {
      query: {
        devices: { findMany: devicesFindMany },
        users: { findFirst: usersFindFirst },
        roles: { findMany: rolesFindMany },
      },
    },
  };
});

import {
  allowedDeviceIds,
  invalidateDeviceAccessCache,
  isScopeEmpty,
  parseDeviceScope,
} from './deviceAccess';
import type { Request } from 'express';

const mocks = (jest.requireMock('./db') as {
  __mock: {
    devicesFindMany: jest.Mock;
    usersFindFirst: jest.Mock;
    rolesFindMany: jest.Mock;
  };
}).__mock;

const ROWS = [
  { id: 'd1', siteId: null, tags: ['t1'], groupId: 'g1' },
  { id: 'd2', siteId: null, tags: [], groupId: null },
  { id: 'd3', siteId: 's1', tags: [], groupId: null },
];

function reqFor(sub: string, permissions: string[] = ['devices:read']): Request {
  return { user: { sub, permissions } } as unknown as Request;
}

/** Scope the single user 'u1' carries; roles stay empty unless a test adds them. */
function setUser(deviceScope: unknown, roles = '[]'): void {
  mocks.usersFindFirst.mockResolvedValue({ id: 'u1', roles, deviceScope });
}

describe('parseDeviceScope', () => {
  it('preserves non-empty groupIds (deduped, empty strings dropped)', () => {
    expect(parseDeviceScope({ groupIds: ['g1', 'g1', ''] })).toEqual({ groupIds: ['g1'] });
  });

  it('drops absent/empty groupIds', () => {
    expect(parseDeviceScope({ groupIds: [] })).toEqual({});
    expect(parseDeviceScope({ siteIds: ['s1'] })).toEqual({ siteIds: ['s1'] });
  });

  it('survives corrupt JSON', () => {
    expect(parseDeviceScope('{not json')).toEqual({});
  });
});

describe('isScopeEmpty', () => {
  it('a group-only scope is NOT empty — fail-open regression pin', () => {
    expect(isScopeEmpty({ groupIds: ['g1'] })).toBe(false);
  });

  it('an empty scope is empty', () => {
    expect(isScopeEmpty({})).toBe(true);
  });
});

describe('allowedDeviceIds', () => {
  beforeEach(() => {
    // Reset mocks AND module-level caches: they persist across tests in one file.
    mocks.devicesFindMany.mockReset();
    mocks.usersFindFirst.mockReset();
    mocks.rolesFindMany.mockReset();
    mocks.devicesFindMany.mockResolvedValue([]);
    mocks.usersFindFirst.mockResolvedValue(null);
    mocks.rolesFindMany.mockResolvedValue([]);
    invalidateDeviceAccessCache();
  });

  it('group rule admits members only — end-to-end fail-open pin', async () => {
    setUser('{"groupIds":["g1"]}');
    mocks.devicesFindMany.mockResolvedValue(ROWS);
    const allowed = await allowedDeviceIds(reqFor('u1'));
    expect(allowed).toBeInstanceOf(Set); // NOT null — a group-only scope is restricted
    expect(allowed!.has('d1')).toBe(true);
    expect(allowed!.has('d2')).toBe(false); // groupId = null never matches
    expect(allowed!.has('d3')).toBe(false);
  });

  it('union with site/tag rules — the new leg does not shadow the old ones', async () => {
    setUser('{"siteIds":["s1"],"groupIds":["g1"]}');
    mocks.devicesFindMany.mockResolvedValue(ROWS);
    const allowed = await allowedDeviceIds(reqFor('u1'));
    expect(allowed!.has('d1')).toBe(true); // via group
    expect(allowed!.has('d3')).toBe(true); // via site
    expect(allowed!.has('d2')).toBe(false);
  });

  it('devices:all bypasses — returns null', async () => {
    setUser('{"groupIds":["g1"]}');
    mocks.devicesFindMany.mockResolvedValue(ROWS);
    const allowed = await allowedDeviceIds(reqFor('u1', ['devices:all']));
    expect(allowed).toBeNull();
  });

  it('empty scope stays unrestricted', async () => {
    setUser('{}');
    mocks.devicesFindMany.mockResolvedValue(ROWS);
    const allowed = await allowedDeviceIds(reqFor('u1'));
    expect(allowed).toBeNull(); // pre-feature accounts keep visibility
  });

  it('empty group → empty allowed set, not null', async () => {
    setUser('{"groupIds":["g-none"]}');
    mocks.devicesFindMany.mockResolvedValue(ROWS);
    const allowed = await allowedDeviceIds(reqFor('u1'));
    expect(allowed).toBeInstanceOf(Set);
    expect(allowed!.size).toBe(0); // restricted-to-nothing
  });

  it('role scope unions with user scope', async () => {
    setUser('{}', '["operator"]');
    mocks.rolesFindMany.mockResolvedValue([{ deviceScope: '{"groupIds":["g1"]}' }]);
    mocks.devicesFindMany.mockResolvedValue(ROWS);
    const allowed = await allowedDeviceIds(reqFor('u1'));
    expect(allowed!.has('d1')).toBe(true);
    expect(allowed!.size).toBe(1);
  });

  it('db error fails closed to an empty set', async () => {
    setUser('{"groupIds":["g1"]}');
    mocks.devicesFindMany.mockRejectedValue(new Error('down'));
    const allowed = await allowedDeviceIds(reqFor('u1'));
    expect(allowed).toBeInstanceOf(Set);
    expect(allowed!.size).toBe(0); // fails closed — never an accidental grant
  });

  it('invalidateDeviceAccessCache drops per-user caches', async () => {
    setUser('{"groupIds":["g1"]}');
    mocks.devicesFindMany.mockResolvedValue(ROWS);
    const first = await allowedDeviceIds(reqFor('u1'));
    expect(first!.has('d1')).toBe(true);

    // d1 moves to another group; the cached set must NOT see it yet.
    mocks.devicesFindMany.mockResolvedValue([
      { id: 'd1', siteId: null, tags: [], groupId: 'g2' },
    ]);
    const stale = await allowedDeviceIds(reqFor('u1'));
    expect(stale!.has('d1')).toBe(true); // cache proven — old set served

    invalidateDeviceAccessCache();
    const fresh = await allowedDeviceIds(reqFor('u1'));
    expect(fresh!.has('d1')).toBe(false); // d1 moved out of g1
  });
});