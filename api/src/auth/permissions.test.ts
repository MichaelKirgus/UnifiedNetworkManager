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
  // LEGACY fixture — deliberate pre-invariant conflation: after the
  // fine-grained-RBAC work the real nginxproxymanager plugin declares
  // `npm:npm.proxyhost.delete` for its dangerous delete (Task 7). This
  // fixture KEEPS the old shape (dangerous + shared `npm:write`) on purpose:
  // the core parsing helpers must stay tolerant of pre-invariant declarations
  // still persisted in old plugin catalogs — the D1 invariant is enforced at
  // plugin startup by the SDK validator (validatePermissionDeclarations),
  // never by these core parsers.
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
  // Vendor enumeration (plugins/* at time of writing): nginxproxymanager,
  // ix-truenas, opnsense, mikrotik-routeros, mikrotik-swos, openwrt,
  // lancom-lcos/lx/sx, netcup-scp, mailcow, freeradius, gigaset-dect,
  // homeassistant, shelly, zabbix, wled, fbox, litellm, plus the generic-*
  // and other hyphenated capability plugins. Tokens are unambiguous vendor
  // proper nouns or hyphenated directory names; generic tech nouns a core
  // description may legitimately use (docker, nut, icmp, syslog) are
  // deliberately EXCLUDED. Note the bare token 'radius' is NOT pinned — the
  // CORE owns the radius:* namespace via the unm-radius sidecar — while
  // 'freeradius' (the product/plugin name) stays in the set: it appearing in
  // a core description is exactly the leak this pin exists to catch.
  const VENDOR_TOKENS = [
    'nginx', 'truenas', 'opnsense', 'mikrotik', 'routeros', 'openwrt',
    'lancom', 'lcos', 'netcup', 'mailcow', 'freeradius', 'gigaset', 'dect',
    'homeassistant', 'shelly', 'zabbix', 'wled', 'fbox', 'litellm',
    'generic-http', 'generic-ipmi', 'generic-ntp', 'generic-snmp',
    'generic-ssh', 'generic-windows', 'web-fetch', 'file-repo',
    'flow-collector', 'basic-auth', 'basic-notifications',
    'secrets-provider', 'syslog-collector',
  ];

  test('no vendor-plugin permission id is registered in API core', () => {
    // Vendor permissions (npm:write, mailcow:* …) come from plugin catalogs,
    // never from this file — guard the layering boundary (user ruling 2026-12-22).
    expect(ALL_PERMISSIONS).not.toContain('npm:write');
    expect(PERMISSION_DESCRIPTIONS['npm:write']).toBeUndefined();
    for (const id of ALL_PERMISSIONS) {
      expect(id).not.toMatch(/^npm:/);
    }
  });

  test('no permission id or description string contains a vendor plugin name', () => {
    // Boundary-parity pin (Task 8): plugin names live in plugin catalogs,
    // never in core permission ids or descriptions. Comments in permissions.ts
    // may name plugins for context ("OPNsense rc services, TrueNAS middleware")
    // — only the EXPORTED strings are pinned here, word-boundary + case-
    // insensitive so e.g. "knowledging" cannot false-positive on 'wled'.
    for (const [id, description] of Object.entries(PERMISSION_DESCRIPTIONS)) {
      for (const token of VENDOR_TOKENS) {
        const vendor = new RegExp(`\\b${token}\\b`, 'i');
        expect(id).not.toMatch(vendor);
        expect(description).not.toMatch(vendor);
      }
    }
  });

  test('plugins:delete is a registered core permission (removal-gate parity)', () => {
    // Tasks 2/5 registered this id for DELETE /plugins/:id — the route is gated
    // by requirePermission('plugins:delete') + 2FA and purges the permission
    // grants the plugin sourced exclusively (D2/D3). Passes by construction
    // today; this is a boundary pin: a refactor that drops the id from the core
    // catalog would silently strip the removal route of its permission, so
    // membership must STAY.
    expect(ALL_PERMISSIONS).toContain('plugins:delete');
    expect(PERMISSION_DESCRIPTIONS['plugins:delete']).toBeDefined();
    expect(typeof PERMISSION_DESCRIPTIONS['plugins:delete']).toBe('string');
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
