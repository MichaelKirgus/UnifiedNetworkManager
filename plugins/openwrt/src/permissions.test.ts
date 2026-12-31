/**
 * OpenWrt action registry — permission-declaration SHAPE tests (fine-grained
 * RBAC migration). These pin the catalog contract that the API's plans gate
 * enforces from the persisted catalog:
 *
 *  - riskLevel 'dangerous'            → exactly `openwrt:<actionId>` (unique)
 *  - destructive action id (non-read) → exactly `openwrt:<actionId>`
 *  - audit-promoted writes            → exactly `openwrt:<actionId>`
 *  - every other write                → exactly `openwrt:write`
 *  - reads                            → no requiredPermission
 *  - no dangerous/destructive action hides behind the shared `openwrt:write`
 *    domain id (the D1 invariant, mirrored from the SDK validator).
 *
 * The declarations are derived by `declareOpenwrtPermissions()` in
 * ./actions/registry (documented derivation helper — see docs/README.md);
 * these tests pin the FINAL registry values, so the derivation and the
 * contract cannot drift. The multi-device intents served from ./plan are
 * declared through the same shared helper (openwrtPermission) and are pinned
 * in the catalog test below.
 */
import { isDestructiveActionId } from '@unm/plugin-sdk';

import { registry } from './actions/registry';
import { listCatalog } from './plan';

const PREFIX = 'openwrt';

/**
 * Writes promoted from `openwrt:write` to a per-action permission by the D1
 * audit (security-boundary change: firewall rule mutation, plus the reload
 * that applies staged changes to the live boundary). One-line rationale for
 * each lives in docs/README.md.
 */
const AUDIT_PROMOTED_WRITES = [
  'firewall.rule.add',
  'firewall.rule.update',
  'firewall.rule.toggle',
  'firewall.reload',
] as const;

const actions = registry.listActions();

function isPerAction(a: { id: string; riskLevel: string }): boolean {
  return (
    a.riskLevel === 'dangerous' ||
    isDestructiveActionId(a.id) ||
    (AUDIT_PROMOTED_WRITES as readonly string[]).includes(a.id)
  );
}

describe('openwrt permission declarations (registry shape)', () => {
  test('the registry is populated (sanity)', () => {
    expect(actions.length).toBeGreaterThan(0);
  });

  test('every dangerous action declares exactly openwrt:<actionId>', () => {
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

  test('every destructive-id non-read action declares exactly openwrt:<actionId>', () => {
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

  test('every other write declares exactly openwrt:write', () => {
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

  test('no dangerous/destructive action shares the openwrt:write domain id (D1)', () => {
    for (const a of actions) {
      if (a.riskLevel === 'read') continue;
      if (a.riskLevel === 'dangerous' || isDestructiveActionId(a.id)) {
        expect(a.requiredPermission).not.toBe(`${PREFIX}:write`);
      }
    }
  });

  test('the /discover catalog carries requiredPermission through', () => {
    // SDK registry passthrough (single-device actions) — representative ids
    // for each class: dangerous, destructive-id, promoted, write, read.
    const catalog = registry.listCatalog();
    const dangerous = catalog.find((c) => c.id === 'system.reboot');
    const destructive = catalog.find((c) => c.id === 'firewall.rule.delete');
    const promoted = catalog.find((c) => c.id === 'firewall.rule.add');
    const write = catalog.find((c) => c.id === 'dns.host.add');
    const read = catalog.find((c) => c.id === 'system.status.read');
    expect(dangerous?.requiredPermission).toBe('openwrt:system.reboot');
    expect(destructive?.requiredPermission).toBe('openwrt:firewall.rule.delete');
    expect(promoted?.requiredPermission).toBe('openwrt:firewall.rule.add');
    expect(write?.requiredPermission).toBe('openwrt:write');
    expect(read?.requiredPermission).toBeUndefined();

    // The SERVED catalog (plan.ts listCatalog — what /discover returns) must
    // carry the same declarations AND declare the multi-device intents
    // (same shared helper), so no entry ships without a permission.
    const served = listCatalog();
    const servedPromoted = served.find((c) => c.id === 'firewall.reload');
    const servedRead = served.find((c) => c.id === 'interfaces.read');
    const tunnel = served.find((c) => c.id === 'wireguard.tunnel.create');
    const sitesite = served.find((c) => c.id === 'openvpn.sitesite.create');
    const backRoute = served.find((c) => c.id === 'routes.backRoute.create');
    expect(servedPromoted?.requiredPermission).toBe('openwrt:firewall.reload');
    expect(servedRead?.requiredPermission).toBeUndefined();
    expect(tunnel?.requiredPermission).toBe('openwrt:write');
    expect(sitesite?.requiredPermission).toBe('openwrt:write');
    expect(backRoute?.requiredPermission).toBe('openwrt:write');
  });
});
