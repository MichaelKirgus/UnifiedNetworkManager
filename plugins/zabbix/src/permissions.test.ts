/**
 * Zabbix action registry — permission-declaration SHAPE tests (fine-grained
 * RBAC migration). These pin the catalog contract that the API's plans gate
 * enforces from the persisted catalog:
 *
 *  - riskLevel 'dangerous'            → exactly `zabbix:<actionId>` (unique)
 *  - destructive action id (non-read) → exactly `zabbix:<actionId>`
 *  - audit-promoted writes            → exactly `zabbix:<actionId>`
 *  - every other write                → exactly `zabbix:write`
 *  - reads                            → no requiredPermission
 *  - no dangerous/destructive action hides behind the shared `zabbix:write`
 *    domain id (the D1 invariant, mirrored from the SDK validator).
 *
 * The declarations are derived by `declareZabbixPermissions` in ./actions
 * (documented derivation helper — see docs/README.md); these tests pin the
 * FINAL registry values, so the derivation and the contract cannot drift.
 *
 * Plugin-shape notes (differ from the docker reference by design):
 *  - the registry has ZERO dangerous and ZERO destructive-id actions — the
 *    zero counts are asserted explicitly so a future addition cannot slip
 *    through unreviewed;
 *  - the registry has ZERO read actions (monitoring is served by the
 *    /monitoring poll endpoint, not by catalog actions) — the reads test
 *    expects zero and documents it;
 *  - ZABBIX_AUDIT_PROMOTED_WRITES is EMPTY by audit outcome (both writes are
 *    reversible/derived mirror operations — see docs/README.md) — the
 *    promotion test pins the empty list.
 */
import { isDestructiveActionId } from '@unm/plugin-sdk';

import { registry } from './actions';

const PREFIX = 'zabbix';

/**
 * Writes promoted from `zabbix:write` to a per-action permission by the D1
 * audit (irreversible data loss / irrecoverable replacement / forced workload
 * termination / security-boundary change). EMPTY by audit outcome — see
 * docs/README.md for the per-action rationales.
 */
const AUDIT_PROMOTED_WRITES = [] as const;

const actions = registry.listActions();

function isPerAction(a: { id: string; riskLevel: string }): boolean {
  return (
    a.riskLevel === 'dangerous' ||
    isDestructiveActionId(a.id) ||
    (AUDIT_PROMOTED_WRITES as readonly string[]).includes(a.id)
  );
}

describe('zabbix permission declarations (registry shape)', () => {
  test('the registry is populated (sanity)', () => {
    expect(actions.length).toBeGreaterThan(0);
  });

  test('every dangerous action declares exactly zabbix:<actionId>', () => {
    const dangerous = actions.filter((a) => a.riskLevel === 'dangerous');
    // Zero by plugin shape — asserted explicitly (no dangerous actions exist).
    expect(dangerous.length).toBe(0);
    for (const a of dangerous) {
      expect(a.requiredPermission).toBe(`${PREFIX}:${a.id}`);
    }
  });

  test('dangerous per-action permissions are unique (no sharing)', () => {
    const perms = actions
      .filter((a) => a.riskLevel === 'dangerous')
      .map((a) => a.requiredPermission);
    // Zero dangerous actions → zero permissions; uniqueness trivially holds.
    expect(perms.length).toBe(0);
    expect(new Set(perms).size).toBe(perms.length);
  });

  test('every destructive-id non-read action declares exactly zabbix:<actionId>', () => {
    const destructive = actions.filter((a) => a.riskLevel !== 'read' && isDestructiveActionId(a.id));
    // Zero by plugin shape — no action id matches DESTRUCTIVE_ID_PATTERN
    // (asserted explicitly so a future destructive id cannot slip through).
    expect(destructive.length).toBe(0);
    for (const a of destructive) {
      expect(a.requiredPermission).toBe(`${PREFIX}:${a.id}`);
    }
  });

  test('audit-promoted writes declare per-action permissions', () => {
    // EMPTY by audit outcome — pinned so a future promotion must come with a
    // README rationale (docs/README.md) and flip this assertion.
    expect(AUDIT_PROMOTED_WRITES.length).toBe(0);
    for (const id of AUDIT_PROMOTED_WRITES) {
      const a = registry.getAction(id);
      expect(a).toBeDefined();
      if (!a) continue;
      expect(a.riskLevel).toBe('write');
      expect(a.requiredPermission).toBe(`${PREFIX}:${id}`);
    }
  });

  test('every other write declares exactly zabbix:write', () => {
    const others = actions.filter((a) => a.riskLevel !== 'read' && !isPerAction(a));
    expect(others.length).toBeGreaterThan(0);
    for (const a of others) {
      expect(a.requiredPermission).toBe(`${PREFIX}:write`);
    }
  });

  test('reads declare no requiredPermission', () => {
    const reads = actions.filter((a) => a.riskLevel === 'read');
    // Zero read actions in this registry — monitoring is served by the
    // /monitoring poll endpoint (health + host/problem tables), not by
    // catalog actions. Asserted explicitly and documented.
    expect(reads.length).toBe(0);
    for (const a of reads) {
      expect(a.requiredPermission).toBeUndefined();
    }
  });

  test('no dangerous/destructive action shares the zabbix:write domain id (D1)', () => {
    for (const a of actions) {
      if (a.riskLevel === 'read') continue;
      if (a.riskLevel === 'dangerous' || isDestructiveActionId(a.id)) {
        expect(a.requiredPermission).not.toBe(`${PREFIX}:write`);
      }
    }
  });

  test('the /discover catalog carries requiredPermission through', () => {
    const catalog = registry.listCatalog();
    // No read actions exist in this registry — the passthrough check uses the
    // plugin's two representative write actions instead of a read entry.
    const sync = catalog.find((c) => c.id === 'zabbix.host.sync');
    const create = catalog.find((c) => c.id === 'zabbix.host.create');
    expect(sync?.requiredPermission).toBe('zabbix:write');
    expect(create?.requiredPermission).toBe('zabbix:write');
    // No per-action ids exist — every catalog entry shares the domain id.
    const perms = new Set(catalog.map((c) => c.requiredPermission));
    expect(perms.size).toBe(1);
    expect(perms.has('zabbix:write')).toBe(true);
  });
});