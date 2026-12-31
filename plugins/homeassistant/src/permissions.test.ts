/**
 * Home Assistant action registry — permission-declaration SHAPE tests
 * (fine-grained RBAC migration). These pin the catalog contract that the
 * API's plans gate enforces from the persisted catalog:
 *
 *  - riskLevel 'dangerous'            → exactly `homeassistant:<actionId>` (unique)
 *  - destructive action id (non-read) → exactly `homeassistant:<actionId>`
 *  - audit-promoted writes            → exactly `homeassistant:<actionId>`
 *  - every other write                → exactly `homeassistant:write`
 *  - reads                            → no requiredPermission
 *  - no dangerous/destructive action hides behind the shared
 *    `homeassistant:write` domain id (the D1 invariant, mirrored from the
 *    SDK validator).
 *
 * The declarations are derived by `declareHomeassistantPermissions` in
 * ./actions (documented derivation helper — see docs/README.md); these
 * tests pin the FINAL registry values, so the derivation and the contract
 * cannot drift.
 */
import { isDestructiveActionId } from '@unm/plugin-sdk';

import { haActions } from './actions';

const PREFIX = 'homeassistant';

/**
 * Writes promoted from `homeassistant:write` to a per-action permission by
 * the D1 audit. `ha.entity.service` is an unrestricted service escape hatch
 * (any <domain>.<service> — e.g. update.install or homeassistant.restart),
 * so it can flash firmware or restart the HA host and must not hide behind
 * the shared `:write` id. One-line rationale lives in docs/README.md.
 */
const AUDIT_PROMOTED_WRITES = [
  'ha.entity.service',
] as const;

const actions = haActions.listActions();

function isPerAction(a: { id: string; riskLevel: string }): boolean {
  return (
    a.riskLevel === 'dangerous' ||
    isDestructiveActionId(a.id) ||
    (AUDIT_PROMOTED_WRITES as readonly string[]).includes(a.id)
  );
}

describe('homeassistant permission declarations (registry shape)', () => {
  test('the registry is populated (sanity)', () => {
    expect(actions.length).toBeGreaterThan(0);
  });

  test('every dangerous action declares exactly homeassistant:<actionId>', () => {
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

  test('every destructive-id non-read action declares exactly homeassistant:<actionId>', () => {
    const destructive = actions.filter((a) => a.riskLevel !== 'read' && isDestructiveActionId(a.id));
    // No catalog id (ha.entity.*, ha.update.*) matches DESTRUCTIVE_ID_PATTERN
    // — delete/destroy/kill/wipe/purge/remove/reset/unmount/unassign/
    // decommission/terminate/detach — asserted so a future destructive id
    // cannot sneak in undeclared.
    expect(destructive.length).toBe(0);
    for (const a of destructive) {
      expect(a.requiredPermission).toBe(`${PREFIX}:${a.id}`);
    }
  });

  test('audit-promoted writes declare per-action permissions', () => {
    for (const id of AUDIT_PROMOTED_WRITES) {
      const a = haActions.getAction(id);
      expect(a).toBeDefined();
      if (!a) continue;
      expect(a.riskLevel).toBe('write');
      expect(a.requiredPermission).toBe(`${PREFIX}:${id}`);
    }
  });

  test('every other write declares exactly homeassistant:write', () => {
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

  test('no dangerous/destructive action shares the homeassistant:write domain id (D1)', () => {
    for (const a of actions) {
      if (a.riskLevel === 'read') continue;
      if (a.riskLevel === 'dangerous' || isDestructiveActionId(a.id)) {
        expect(a.requiredPermission).not.toBe(`${PREFIX}:write`);
      }
    }
  });

  test('the /discover catalog carries requiredPermission through', () => {
    const catalog = haActions.listCatalog();
    const install = catalog.find((c) => c.id === 'ha.update.install');
    const service = catalog.find((c) => c.id === 'ha.entity.service');
    const write = catalog.find((c) => c.id === 'ha.entity.turnOn');
    const read = catalog.find((c) => c.id === 'ha.entity.list');
    expect(install?.requiredPermission).toBe('homeassistant:ha.update.install');
    expect(service?.requiredPermission).toBe('homeassistant:ha.entity.service');
    expect(write?.requiredPermission).toBe('homeassistant:write');
    expect(read?.requiredPermission).toBeUndefined();
  });
});