import {
  extractRequiredPermission,
  collectDeclaredPermissions,
  diffDeclaredPermissions,
  PERMISSION_DESCRIPTIONS,
  ALL_PERMISSIONS,
} from './permissions';

// Ruling C8 (2026-12-22): vendor plugins declare the permissions their actions
// require IN THEIR /discover CATALOG (ActionDescriptor.requiredPermission); the
// API enforces them generically from the persisted catalog. The core catalog in
// permissions.ts must stay vendor-agnostic — these tests pin both halves.

describe('plugin-declared permission parsing (pure catalog helpers)', () => {
  const descriptors = JSON.stringify([
    { id: 'npm.proxyhost.list', riskLevel: 'read' },
    { id: 'npm.proxyhost.create', riskLevel: 'write', requiredPermission: 'npm:write' },
    { id: 'npm.proxyhost.delete', riskLevel: 'dangerous', requiredPermission: 'npm:write' },
    { id: 'other.action', riskLevel: 'write', requiredPermission: 'other:perm' },
  ]);

  test('extractRequiredPermission returns the declared permission for a matching action', () => {
    expect(extractRequiredPermission(descriptors, 'npm.proxyhost.create')).toBe('npm:write');
  });

  test('extractRequiredPermission returns null for read actions and unknown ids', () => {
    expect(extractRequiredPermission(descriptors, 'npm.proxyhost.list')).toBeNull();
    expect(extractRequiredPermission(descriptors, 'nope.nope')).toBeNull();
  });

  test('extractRequiredPermission survives malformed catalog JSON', () => {
    expect(extractRequiredPermission('{not json', 'npm.proxyhost.create')).toBeNull();
    expect(extractRequiredPermission('', 'npm.proxyhost.create')).toBeNull();
  });

  test('extractRequiredPermission ignores non-string declarations', () => {
    const bad = JSON.stringify([{ id: 'x.y', requiredPermission: 42 }]);
    expect(extractRequiredPermission(bad, 'x.y')).toBeNull();
  });

  test('collectDeclaredPermissions dedupes across entries, stable order', () => {
    expect(collectDeclaredPermissions(descriptors)).toEqual(['npm:write', 'other:perm']);
  });

  test('collectDeclaredPermissions ignores entries without declarations and bad JSON', () => {
    expect(collectDeclaredPermissions('[]')).toEqual([]);
    expect(collectDeclaredPermissions('garbage')).toEqual([]);
    expect(collectDeclaredPermissions(JSON.stringify([null, 5, 'str', { id: 'a.b' }]))).toEqual([]);
  });
});

describe('core catalog stays vendor-agnostic', () => {
  test('no vendor-plugin permission id is registered in API core', () => {
    // Vendor permissions (npm:write, mailcow:* …) come from plugin catalogs,
    // never from this file — guard the layering boundary (user ruling 2026-12-22).
    expect(ALL_PERMISSIONS).not.toContain('npm:write');
    expect(PERMISSION_DESCRIPTIONS['npm:write']).toBeUndefined();
    for (const id of ALL_PERMISSIONS) {
      expect(id).not.toMatch(/^npm:/);
    }
  });
});

describe('discovery-time permission diff (ruling C8 addendum)', () => {
  const oldCatalog = JSON.stringify([
    { id: 'npm.proxyhost.list', requiredPermission: 'npm:write' },
  ]);
  const newCatalog = JSON.stringify([
    { id: 'npm.proxyhost.list', requiredPermission: 'npm:write' },
    { id: 'npm.proxyhost.create', requiredPermission: 'npm:extra:write' },
  ]);

  test('returns ids newly declared by the updated catalog', () => {
    expect(diffDeclaredPermissions(oldCatalog, newCatalog)).toEqual(['npm:extra:write']);
  });

  test('empty diff for unchanged catalogs (routine polls never resync)', () => {
    expect(diffDeclaredPermissions(oldCatalog, oldCatalog)).toEqual([]);
  });

  test('new plugin (old null) → every declared permission is new', () => {
    expect(diffDeclaredPermissions(null, newCatalog)).toEqual(['npm:write', 'npm:extra:write']);
  });

  test('catalog-less upsert (new null) never triggers a resync', () => {
    expect(diffDeclaredPermissions(oldCatalog, null)).toEqual([]);
  });

  test('garbage JSON on either side is tolerated', () => {
    expect(diffDeclaredPermissions('{bad', newCatalog)).toEqual(['npm:write', 'npm:extra:write']);
    expect(diffDeclaredPermissions(oldCatalog, 'nope')).toEqual([]);
  });
});