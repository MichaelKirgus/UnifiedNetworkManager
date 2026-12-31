/**
 * MikroTik RouterOS action registry — permission-declaration SHAPE tests
 * (fine-grained RBAC migration). These pin the catalog contract that the API's
 * plans gate enforces from the persisted catalog:
 *
 *  - riskLevel 'dangerous'            → exactly `routeros:<actionId>` (unique)
 *  - destructive action id (non-read) → exactly `routeros:<actionId>`
 *  - audit-promoted writes            → exactly `routeros:<actionId>`
 *  - every other write                → exactly `routeros:write`
 *  - reads                            → no requiredPermission
 *  - no dangerous/destructive action hides behind the shared `routeros:write`
 *    domain id (the D1 invariant, mirrored from the SDK validator).
 *
 * The declarations are derived by `declareRouterosPermissions` in
 * ./actions/registry (documented derivation helper — see docs/README.md);
 * these tests pin the FINAL registry values, so the derivation and the
 * contract cannot drift. The actions modules do not import ./index (no boot
 * cycle), so unlike plugins/ix-truenas no jest.mock('./index') guard is needed.
 */
import { isDestructiveActionId } from '@unm/plugin-sdk';

import { registry, listCatalog } from './actions/registry';

const PREFIX = 'routeros';

/**
 * Writes promoted from `routeros:write` to a per-action permission by the D1
 * audit (firewall security-boundary change / auth-policy change). One-line
 * rationale for each lives in docs/README.md.
 */
const AUDIT_PROMOTED_WRITES = [
  'firewall.rule.add',
  'firewall.rule.update',
  'firewall.rule.toggle',
  'firewall.alias.add',
  'system.user.add',
] as const;

const actions = registry.listActions();

function isPerAction(a: { id: string; riskLevel: string }): boolean {
  return (
    a.riskLevel === 'dangerous' ||
    isDestructiveActionId(a.id) ||
    (AUDIT_PROMOTED_WRITES as readonly string[]).includes(a.id)
  );
}

describe('mikrotik-routeros permission declarations (registry shape)', () => {
  test('the registry is populated (sanity)', () => {
    expect(actions.length).toBeGreaterThan(0);
  });

  test('every dangerous action declares exactly routeros:<actionId>', () => {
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

  test('every destructive-id non-read action declares exactly routeros:<actionId>', () => {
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

  test('every other write declares exactly routeros:write', () => {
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

  test('no dangerous/destructive action shares the routeros:write domain id (D1)', () => {
    for (const a of actions) {
      if (a.riskLevel === 'read') continue;
      if (a.riskLevel === 'dangerous' || isDestructiveActionId(a.id)) {
        expect(a.requiredPermission).not.toBe(`${PREFIX}:write`);
      }
    }
  });

  test('the /discover catalog carries requiredPermission through', () => {
    // The SDK registry's own catalog mapper…
    const sdkCatalog = registry.listCatalog();
    const reboot = sdkCatalog.find((c) => c.id === 'system.reboot');
    const write = sdkCatalog.find((c) => c.id === 'vlan.add');
    const read = sdkCatalog.find((c) => c.id === 'system.info.read');
    expect(reboot?.requiredPermission).toBe('routeros:system.reboot');
    expect(write?.requiredPermission).toBe('routeros:write');
    expect(read?.requiredPermission).toBeUndefined();

    // …and the hand-rolled mapper /discover actually serves (kept because it
    // reports deviceCount 'N' for every entry on purpose) — same passthrough.
    const served = listCatalog();
    const servedReboot = served.find((c) => c.id === 'system.reboot');
    const servedWrite = served.find((c) => c.id === 'vlan.add');
    const servedRead = served.find((c) => c.id === 'system.info.read');
    expect(servedReboot?.requiredPermission).toBe('routeros:system.reboot');
    expect(servedWrite?.requiredPermission).toBe('routeros:write');
    expect(servedRead?.requiredPermission).toBeUndefined();
    for (const entry of served) {
      expect(entry.deviceCount).toBe('N');
    }
  });
});