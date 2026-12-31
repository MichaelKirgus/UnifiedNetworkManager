/**
 * Shelly action registry — permission-declaration SHAPE tests (fine-grained
 * RBAC migration). These pin the catalog contract that the API's plans gate
 * enforces from the persisted catalog:
 *
 *  - riskLevel 'dangerous'            → exactly `shelly:<actionId>` (unique)
 *  - destructive action id (non-read) → exactly `shelly:<actionId>`
 *  - audit-promoted writes            → exactly `shelly:<actionId>`
 *  - every other write                → exactly `shelly:write`
 *  - reads                            → no requiredPermission
 *  - no dangerous/destructive action hides behind the shared `shelly:write`
 *    domain id (the D1 invariant, mirrored from the SDK validator).
 *
 * The declarations are derived by `declareShellyPermissions` in ./actions
 * (documented derivation helper — see docs/README.md); these tests pin the
 * FINAL registry values, so the derivation and the contract cannot drift.
 *
 * Id-shape note: the action ids already carry the `shelly.` prefix, so
 * per-action permissions take the double-prefix shape `shelly:shelly.<id>`
 * (namespace `shelly:` + action id `shelly.<id>`). The ids are never renamed
 * — persisted plans/grants reference them (same shape as nginxproxymanager's
 * `npm:npm.proxyhost.delete`).
 */
import { isDestructiveActionId } from '@unm/plugin-sdk';

import { shellyActions } from './actions';

const PREFIX = 'shelly';

/**
 * Writes promoted from `shelly:write` to a per-action permission by the D1
 * audit (forced workload termination — a full device reboot). One-line
 * rationale for each lives in docs/README.md.
 */
const AUDIT_PROMOTED_WRITES = [
  'shelly.reboot',
] as const;

const actions = shellyActions.listActions();

function isPerAction(a: { id: string; riskLevel: string }): boolean {
  return (
    a.riskLevel === 'dangerous' ||
    isDestructiveActionId(a.id) ||
    (AUDIT_PROMOTED_WRITES as readonly string[]).includes(a.id)
  );
}

describe('shelly permission declarations (registry shape)', () => {
  test('the registry is populated (sanity)', () => {
    expect(actions.length).toBeGreaterThan(0);
  });

  test('every dangerous action declares exactly shelly:<actionId>', () => {
    const dangerous = actions.filter((a) => a.riskLevel === 'dangerous');
    expect(dangerous.length).toBeGreaterThan(0);
    for (const a of dangerous) {
      expect(a.requiredPermission).toBe(`${PREFIX}:${a.id}`);
    }
  });

  test('dangerous per-action permissions are unique (no sharing)', () => {
    const perms = actions
      .filter((a) => a.riskLevel === 'dangerous')
      .map((a) => a.requiredPermission);
    expect(new Set(perms).size).toBe(perms.length);
  });

  test('every destructive-id non-read action declares exactly shelly:<actionId>', () => {
    // ADJUSTMENT (documented): the Shelly surface has NO destructive-id
    // actions — no id contains delete/destroy/kill/wipe/purge/remove/reset/
    // unmount/unassign/decommission/terminate/detach. The test is kept (not
    // deleted) and pins the zero count, so a future destructive-id action
    // sneaking in without a per-action declaration fails here.
    const destructive = actions.filter((a) => a.riskLevel !== 'read' && isDestructiveActionId(a.id));
    expect(destructive.length).toBe(0);
    for (const a of destructive) {
      expect(a.requiredPermission).toBe(`${PREFIX}:${a.id}`);
    }
  });

  test('audit-promoted writes declare per-action permissions', () => {
    for (const id of AUDIT_PROMOTED_WRITES) {
      const a = shellyActions.getAction(id);
      expect(a).toBeDefined();
      if (!a) continue;
      expect(a.riskLevel).toBe('write');
      expect(a.requiredPermission).toBe(`${PREFIX}:${id}`);
    }
  });

  test('every other write declares exactly shelly:write', () => {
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

  test('no dangerous/destructive action shares the shelly:write domain id (D1)', () => {
    for (const a of actions) {
      if (a.riskLevel === 'read') continue;
      if (a.riskLevel === 'dangerous' || isDestructiveActionId(a.id)) {
        expect(a.requiredPermission).not.toBe(`${PREFIX}:write`);
      }
    }
  });

  test('the /discover catalog carries requiredPermission through', () => {
    const catalog = shellyActions.listCatalog();
    const del = catalog.find((c) => c.id === 'shelly.config.restore');
    const write = catalog.find((c) => c.id === 'shelly.setRelay');
    const read = catalog.find((c) => c.id === 'shelly.config.backup');
    expect(del?.requiredPermission).toBe('shelly:shelly.config.restore');
    expect(write?.requiredPermission).toBe('shelly:write');
    expect(read?.requiredPermission).toBeUndefined();
  });
});