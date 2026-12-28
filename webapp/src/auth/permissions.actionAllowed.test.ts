// @vitest-environment jsdom
/**
 * Unit tests for the Task 6 permission-aware helpers (fine-grained RBAC).
 *
 * `actionAllowed` is the single generic gate every catalog-driven action
 * entry uses (no vendor permission strings, no hardcoded lists).
 * `refreshStoredPermissions` re-reads /auth/me and writes the live
 * effectivePermissions into the same store `can()`/`getPermissions()` read —
 * errors are swallowed so a transient 401/network blip never breaks the UI.
 * `groupPermissionCatalog` / `findOrphanPermissions` drive the grouped
 * Roles/Users permission pickers and the orphan-permission chips.
 *
 * The api client is mocked the way the page tests do it — importActual
 * spread so the module's type-only exports keep resolving.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  return {
    ...actual,
    api: { ...actual.api, me: vi.fn() },
    ApiError: actual.ApiError,
  };
});

import { api } from '../api/client';
import {
  actionAllowed,
  findOrphanPermissions,
  getPermissions,
  groupPermissionCatalog,
  refreshStoredPermissions,
  setPermissions,
} from './permissions';

const meMock = api.me as unknown as ReturnType<typeof vi.fn>;

describe('actionAllowed', () => {
  beforeEach(() => {
    localStorage.clear();
  });

  it('allows entries that declare no requiredPermission', () => {
    expect(actionAllowed({})).toBe(true);
    expect(actionAllowed({ requiredPermission: undefined })).toBe(true);
  });

  it('denies a declared permission the session does not carry', () => {
    setPermissions(['devices:read']);
    expect(actionAllowed({ requiredPermission: 'devices:reboot' })).toBe(false);
  });

  it('allows a declared permission the session carries', () => {
    setPermissions(['devices:reboot']);
    expect(actionAllowed({ requiredPermission: 'devices:reboot' })).toBe(true);
  });
});

describe('refreshStoredPermissions', () => {
  beforeEach(() => {
    localStorage.clear();
    meMock.mockReset();
  });

  it('writes the live effectivePermissions from /auth/me into the store', async () => {
    meMock.mockResolvedValue({ effectivePermissions: ['devices:read', 'devices:reboot'] });
    setPermissions(['stale']);
    await refreshStoredPermissions();
    expect(getPermissions()).toEqual(['devices:read', 'devices:reboot']);
  });

  it('leaves the store untouched when /auth/me returns no effectivePermissions', async () => {
    meMock.mockResolvedValue({});
    setPermissions(['keep']);
    await refreshStoredPermissions();
    expect(getPermissions()).toEqual(['keep']);
  });

  it('swallows errors and leaves the store untouched', async () => {
    meMock.mockRejectedValue(new Error('401'));
    setPermissions(['keep']);
    await expect(refreshStoredPermissions()).resolves.toBeUndefined();
    expect(getPermissions()).toEqual(['keep']);
  });
});

describe('groupPermissionCatalog', () => {
  it('puts a Core section first, then one section per pluginName', () => {
    const sections = groupPermissionCatalog([
      { id: 'devices:read', description: 'Read devices' },
      { id: 'a:one', description: 'A', pluginName: 'alpha-plugin', actions: ['one'] },
      { id: 'users:read', description: 'Read users' },
      { id: 'b:two', description: 'B', pluginName: 'beta-plugin', actions: ['two'] },
      { id: 'a:three', description: 'A', pluginName: 'alpha-plugin', actions: ['three'] },
    ]);
    expect(sections.map((s) => s.name)).toEqual(['Core', 'alpha-plugin', 'beta-plugin']);
    expect(sections[0].isCore).toBe(true);
    expect(sections[0].permissions.map((p) => p.id)).toEqual(['devices:read', 'users:read']);
    expect(sections[1].permissions.map((p) => p.id)).toEqual(['a:one', 'a:three']);
    expect(sections[2].isCore).toBe(false);
  });

  it('omits the Core section when no entry lacks a pluginName', () => {
    const sections = groupPermissionCatalog([
      { id: 'a:one', description: 'A', pluginName: 'alpha-plugin', actions: ['one'] },
    ]);
    expect(sections.map((s) => s.name)).toEqual(['alpha-plugin']);
  });
});

describe('findOrphanPermissions', () => {
  it('returns selected ids absent from the served catalog, deduped, in order', () => {
    const catalog = [
      { id: 'devices:read', description: 'Read devices' },
      { id: 'users:read', description: 'Read users' },
    ];
    expect(findOrphanPermissions(['ghost:perm', 'devices:read', 'ghost:perm', 'other:ghost'], catalog)).toEqual([
      'ghost:perm',
      'other:ghost',
    ]);
  });

  it('returns nothing when every selected id is served', () => {
    const catalog = [{ id: 'devices:read', description: 'Read devices' }];
    expect(findOrphanPermissions(['devices:read'], catalog)).toEqual([]);
  });
});

afterEach(() => {
  localStorage.clear();
  vi.clearAllMocks();
});
