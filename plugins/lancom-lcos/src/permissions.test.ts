/**
 * LANCOM LCOS action registry — permission-declaration SHAPE tests
 * (fine-grained RBAC migration). These pin the catalog contract that the API's
 * plans gate enforces from the persisted catalog:
 *
 *  - riskLevel 'dangerous'            → exactly `lancom-lcos:<actionId>` (unique)
 *  - destructive action id (non-read) → exactly `lancom-lcos:<actionId>`
 *  - audit-promoted writes            → exactly `lancom-lcos:<actionId>`
 *  - every other write                → exactly `lancom-lcos:write`
 *  - reads                            → no requiredPermission
 *  - no dangerous/destructive action hides behind the shared `lancom-lcos:write`
 *    domain id (the D1 invariant, mirrored from the SDK validator).
 *
 * The declarations are derived by `declareLancomLcosPermissions` in
 * ./actions/registry (documented derivation helper — see docs/README.md);
 * these tests pin the FINAL registry values, so the derivation and the
 * contract cannot drift.
 */
import { isDestructiveActionId } from '@unm/plugin-sdk';

import { registry } from './actions/registry';

const PREFIX = 'lancom-lcos';

/**
 * Writes promoted from `lancom-lcos:write` to a per-action permission by the
 * D1 audit (irreversible data loss / irrecoverable replacement / forced
 * workload termination / security-boundary change). The audit found NONE —
 * every genuinely destructive operation already carries riskLevel 'dangerous'
 * or a destructive id, and the plugin exposes no firmware/OS update, reboot or
 * firewall-rule WRITE action. One-line rationales for the borderline keeps
 * live in docs/README.md.
 */
const AUDIT_PROMOTED_WRITES: readonly string[] = [];

const actions = registry.listActions();

function isPerAction(a: { id: string; riskLevel: string }): boolean {
  return (
    a.riskLevel === 'dangerous' ||
    isDestructiveActionId(a.id) ||
    AUDIT_PROMOTED_WRITES.includes(a.id)
  );
}

describe('lancom-lcos permission declarations (registry shape)', () => {
  test('the registry is populated (sanity)', () => {
    expect(actions.length).toBeGreaterThan(0);
  });

  test('every dangerous action declares exactly lancom-lcos:<actionId>', () => {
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

  test('every destructive-id non-read action declares exactly lancom-lcos:<actionId>', () => {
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

  test('every other write declares exactly lancom-lcos:write', () => {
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

  test('no dangerous/destructive action shares the lancom-lcos:write domain id (D1)', () => {
    for (const a of actions) {
      if (a.riskLevel === 'read') continue;
      if (a.riskLevel === 'dangerous' || isDestructiveActionId(a.id)) {
        expect(a.requiredPermission).not.toBe(`${PREFIX}:write`);
      }
    }
  });

  test('the /discover catalog carries requiredPermission through', () => {
    const catalog = registry.listCatalog();
    const dangerous = catalog.find((c) => c.id === 'config.restore');
    const write = catalog.find((c) => c.id === 'system.name.set');
    const read = catalog.find((c) => c.id === 'network.state.read');
    expect(dangerous?.requiredPermission).toBe('lancom-lcos:config.restore');
    expect(write?.requiredPermission).toBe('lancom-lcos:write');
    expect(read?.requiredPermission).toBeUndefined();
  });
});