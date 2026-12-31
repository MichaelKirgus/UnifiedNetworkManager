/**
 * OPNsense action registry — permission-declaration SHAPE tests (fine-grained
 * RBAC migration). These pin the catalog contract that the API's plans gate
 * enforces from the persisted catalog:
 *
 *  - riskLevel 'dangerous'            → exactly `opnsense:<actionId>` (unique)
 *  - destructive action id (non-read) → exactly `opnsense:<actionId>`
 *  - audit-promoted writes            → exactly `opnsense:<actionId>`
 *  - every other write                → exactly `opnsense:write`
 *  - reads                            → no requiredPermission
 *  - no dangerous/destructive action hides behind the shared `opnsense:write`
 *    domain id (the D1 invariant, mirrored from the SDK validator).
 *
 * The declarations are derived by `declareOpnsensePermission(s)` in
 * ./actions/registry (documented derivation helper — see docs/README.md);
 * these tests pin the FINAL registry values, so the derivation and the
 * contract cannot drift. Importing the registry also exercises the SDK
 * `validatePermissionDeclarations` fail-fast (createRegistry runs it at
 * module import because permissionPrefix is set).
 */
import { isDestructiveActionId } from '@unm/plugin-sdk';

import { registry } from './actions/registry';
import { listCatalog } from './plan';

const PREFIX = 'opnsense';

/**
 * Writes promoted from `opnsense:write` to a per-action permission by the D1
 * audit (the firewall module — rules, their aliases, the NAT rule sets and the
 * apply — plus local user creation, which sets/resets passwords). One-line
 * rationale for each lives in docs/README.md.
 */
const AUDIT_PROMOTED_WRITES = [
  'firewall.rule.add',
  'firewall.rule.update',
  'firewall.rule.toggle',
  'firewall.apply',
  'firewall.alias.add',
  'firewall.alias.update',
  'firewall.alias.reconfigure',
  'firewall.dNat.add',
  'firewall.dNat.update',
  'firewall.dNat.toggle',
  'firewall.sourceNat.add',
  'firewall.sourceNat.update',
  'firewall.sourceNat.toggle',
  'firewall.oneToOne.add',
  'firewall.oneToOne.update',
  'firewall.oneToOne.toggle',
  'firewall.npt.add',
  'firewall.npt.update',
  'firewall.npt.toggle',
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

describe('opnsense permission declarations (registry shape)', () => {
  test('the registry is populated (sanity)', () => {
    expect(actions.length).toBeGreaterThan(0);
  });

  test('every dangerous action declares exactly opnsense:<actionId>', () => {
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

  test('every destructive-id non-read action declares exactly opnsense:<actionId>', () => {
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

  test('every other write declares exactly opnsense:write', () => {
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

  test('no dangerous/destructive action shares the opnsense:write domain id (D1)', () => {
    for (const a of actions) {
      if (a.riskLevel === 'read') continue;
      if (a.riskLevel === 'dangerous' || isDestructiveActionId(a.id)) {
        expect(a.requiredPermission).not.toBe(`${PREFIX}:write`);
      }
    }
  });

  test('the /discover catalog carries requiredPermission through', () => {
    // /discover serves plan.ts's listCatalog() (it adds beOnly + the
    // multi-device intents the SDK factory does not model).
    const catalog = listCatalog();
    const reboot = catalog.find((c) => c.id === 'system.reboot');
    const ruleAdd = catalog.find((c) => c.id === 'firewall.rule.add');
    const write = catalog.find((c) => c.id === 'dhcp.reconfigure');
    const read = catalog.find((c) => c.id === 'system.status.read');
    const intent = catalog.find((c) => c.id === 'wireguard.tunnel.create');
    expect(reboot?.requiredPermission).toBe('opnsense:system.reboot');
    expect(ruleAdd?.requiredPermission).toBe('opnsense:firewall.rule.add');
    expect(write?.requiredPermission).toBe('opnsense:write');
    expect(read?.requiredPermission).toBeUndefined();
    expect(intent?.requiredPermission).toBe('opnsense:write');
  });
});