/**
 * TrueNAS action registry — permission-declaration SHAPE tests (fine-grained
 * RBAC reference sweep, Task 7). These pin the catalog contract that the API's
 * plans gate enforces from the persisted catalog:
 *
 *  - riskLevel 'dangerous'            → exactly `truenas:<actionId>` (unique)
 *  - destructive action id (non-read) → exactly `truenas:<actionId>`
 *  - audit-promoted writes            → exactly `truenas:<actionId>`
 *  - every other write                → exactly `truenas:write`
 *  - reads                            → no requiredPermission
 *  - no dangerous/destructive action hides behind the shared `truenas:write`
 *    domain id (the D1 invariant, mirrored from the SDK validator).
 *
 * The declarations are derived by `declareTruenasPermissions` in ./actions
 * (documented derivation helper — see docs/README.md); these tests pin the
 * FINAL registry values, so the derivation and the contract cannot drift.
 */
import { isDestructiveActionId } from '@unm/plugin-sdk';

// actions.ts imports fsSftpPool from ./index (a deliberate circular edge);
// index.ts boots the plugin server at import time, so the circular edge is
// mocked here to keep the registry importable in a unit test.
jest.mock('./index', () => ({ fsSftpPool: { get: jest.fn(), closeAll: jest.fn() } }));

import { registry } from './actions';

const PREFIX = 'truenas';

/**
 * Writes promoted from `truenas:write` to a per-action permission by the D1
 * audit (irreversible software replacement / system-wide channel change).
 * One-line rationale for each lives in docs/README.md.
 */
const AUDIT_PROMOTED_WRITES = [
  'containers.upgrade',
  'containers.update',
  'images.update',
  'update.profile.set',
  'containers.image.set',
] as const;

const actions = registry.listActions();

function isPerAction(a: { id: string; riskLevel: string }): boolean {
  return a.riskLevel === 'dangerous' || isDestructiveActionId(a.id) || (AUDIT_PROMOTED_WRITES as readonly string[]).includes(a.id);
}

describe('truenas permission declarations (registry shape)', () => {
  test('the registry is populated (sanity)', () => {
    expect(actions.length).toBeGreaterThan(0);
  });

  test('every dangerous action declares exactly truenas:<actionId>', () => {
    const dangerous = actions.filter((a) => a.riskLevel === 'dangerous');
    expect(dangerous.length).toBeGreaterThan(0);
    for (const a of dangerous) {
      expect(a.requiredPermission).toBe(`${PREFIX}:${a.id}`);
    }
  });

  test('dangerous per-action permissions are unique (no sharing)', () => {
    const perms = actions.filter((a) => a.riskLevel === 'dangerous').map((a) => a.requiredPermission);
    expect(new Set(perms).size).toBe(perms.length);
  });

  test('every destructive-id non-read action declares exactly truenas:<actionId>', () => {
    const destructive = actions.filter((a) => a.riskLevel !== 'read' && isDestructiveActionId(a.id));
    expect(destructive.length).toBeGreaterThan(0);
    for (const a of destructive) {
      expect(a.requiredPermission).toBe(`${PREFIX}:${a.id}`);
    }
  });

  test('audit-promoted writes declare per-action permissions', () => {
    for (const id of AUDIT_PROMOTED_WRITES) {
      const a = registry.getAction(id);
      expect(a).toBeDefined();
      if (!a) continue;
      expect(a.riskLevel).toBe('write');
      expect(a.requiredPermission).toBe(`${PREFIX}:${id}`);
    }
  });

  test('every other write declares exactly truenas:write', () => {
    const others = actions.filter((a) => a.riskLevel !== 'read' && !isPerAction(a));
    expect(others.length).toBeGreaterThan(0);
    for (const a of others) {
      expect(a.requiredPermission).toBe(`${PREFIX}:write`);
    }
  });

  test('reads declare no requiredPermission', () => {
    const reads = actions.filter((a) => a.riskLevel === 'read');
    expect(reads.length).toBeGreaterThan(0);
    for (const a of reads) {
      expect(a.requiredPermission).toBeUndefined();
    }
  });

  test('no dangerous/destructive action shares the truenas:write domain id (D1)', () => {
    for (const a of actions) {
      if (a.riskLevel === 'read') continue;
      if (a.riskLevel === 'dangerous' || isDestructiveActionId(a.id)) {
        expect(a.requiredPermission).not.toBe(`${PREFIX}:write`);
      }
    }
  });

  test('the /discover catalog carries requiredPermission through', () => {
    const catalog = registry.listCatalog();
    const del = catalog.find((c) => c.id === 'containers.delete');
    const write = catalog.find((c) => c.id === 'services.start');
    const read = catalog.find((c) => c.id === 'system.info.read');
    expect(del?.requiredPermission).toBe('truenas:containers.delete');
    expect(write?.requiredPermission).toBe('truenas:write');
    expect(read?.requiredPermission).toBeUndefined();
  });
});
