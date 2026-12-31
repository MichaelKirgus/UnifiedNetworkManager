/**
 * LANCOM SX action registry — permission-declaration SHAPE tests (fine-grained
 * RBAC migration). These pin the catalog contract that the API's plans gate
 * enforces from the persisted catalog:
 *
 *  - riskLevel 'dangerous'            → exactly `lancom-sx:<actionId>` (unique)
 *  - destructive action id (non-read) → exactly `lancom-sx:<actionId>`
 *  - audit-promoted writes            → exactly `lancom-sx:<actionId>`
 *    (the D1 audit promoted NOTHING for this plugin — every write is a
 *    reversible, read-verified SNMP-SET config change; see docs/README.md —
 *    the list is kept so a future promotion is pinned the moment it lands)
 *  - every other write                → exactly `lancom-sx:write`
 *  - reads                            → no requiredPermission
 *  - no dangerous/destructive action hides behind the shared `lancom-sx:write`
 *    domain id (the D1 invariant, mirrored from the SDK validator).
 *
 * The declarations are derived by `declareLancomSxPermissions` in
 * ./actions/registry (documented derivation helper — see docs/README.md);
 * these tests pin the FINAL registry values, so the derivation and the
 * contract cannot drift.
 */
import { isDestructiveActionId } from '@unm/plugin-sdk';

import { registry } from './actions/registry';

const PREFIX = 'lancom-sx';

/**
 * Writes promoted from `lancom-sx:write` to a per-action permission by the D1
 * audit. EMPTY for this plugin (all writes are reversible config; rationale in
 * docs/README.md). The loop below stays meaningful as soon as an entry lands.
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

describe('lancom-sx permission declarations (registry shape)', () => {
  test('the registry is populated (sanity)', () => {
    expect(actions.length).toBeGreaterThan(0);
  });

  test('every dangerous action declares exactly lancom-sx:<actionId>', () => {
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

  test('every destructive-id non-read action declares exactly lancom-sx:<actionId>', () => {
    const destructive = actions.filter((a) => a.riskLevel !== 'read' && isDestructiveActionId(a.id));
    // No action id in this catalog matches DESTRUCTIVE_ID_PATTERN (verified:
    // all ids are *.set / *.read) — the per-action tier is carried entirely by
    // the dangerous riskLevel. The loop still pins the contract for any future
    // destructive id.
    for (const a of destructive) {
      expect(a.requiredPermission).toBe(`${PREFIX}:${a.id}`);
    }
  });

  test('audit-promoted writes declare per-action permissions', () => {
    // Empty promotion list for this plugin (docs/README.md audit trail); the
    // assertions below activate automatically if a promotion is ever added.
    for (const id of AUDIT_PROMOTED_WRITES) {
      const a = registry.getAction(id);
      expect(a).toBeDefined();
      if (!a) continue;
      expect(a.riskLevel).toBe('write');
      expect(a.requiredPermission).toBe(`${PREFIX}:${id}`);
    }
  });

  test('every other write declares exactly lancom-sx:write', () => {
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

  test('no dangerous/destructive action shares the lancom-sx:write domain id (D1)', () => {
    for (const a of actions) {
      if (a.riskLevel === 'read') continue;
      if (a.riskLevel === 'dangerous' || isDestructiveActionId(a.id)) {
        expect(a.requiredPermission).not.toBe(`${PREFIX}:write`);
      }
    }
  });

  test('the /discover catalog carries requiredPermission through', () => {
    const catalog = registry.listCatalog();
    const dangerous = catalog.find((c) => c.id === 'vlan.pvid.set');
    const write = catalog.find((c) => c.id === 'poe.mode.set');
    const read = catalog.find((c) => c.id === 'ports.state.read');
    expect(dangerous?.requiredPermission).toBe('lancom-sx:vlan.pvid.set');
    expect(write?.requiredPermission).toBe('lancom-sx:write');
    expect(read?.requiredPermission).toBeUndefined();
  });
});