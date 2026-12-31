/**
 * Generic-SSH action registry — permission-declaration SHAPE tests
 * (fine-grained RBAC migration). These pin the catalog contract that the
 * API's plans gate enforces from the persisted catalog:
 *
 *  - riskLevel 'dangerous'            → exactly `ssh:<actionId>` (unique)
 *  - destructive action id (non-read) → exactly `ssh:<actionId>`
 *  - audit-promoted writes            → exactly `ssh:<actionId>`
 *  - every other write                → exactly `ssh:write`
 *  - reads                            → no requiredPermission
 *  - no dangerous/destructive action hides behind the shared `ssh:write`
 *    domain id (the D1 invariant, mirrored from the SDK validator).
 *
 * The declarations are derived by `declareSshPermissions` in
 * ./actions/registry (documented derivation helper — see docs/README.md);
 * these tests pin the FINAL registry values, so the derivation and the
 * contract cannot drift.
 */
import { isDestructiveActionId } from '@unm/plugin-sdk';

import { registry } from './actions/registry';

const PREFIX = 'ssh';

/**
 * Writes promoted from `ssh:write` to a per-action permission by the D1
 * audit (irrecoverable replacement of running software/config, or
 * security-boundary changes). One-line rationale for each lives in
 * docs/README.md.
 */
const AUDIT_PROMOTED_WRITES = [
  'firewall.rule.add',
  'firewall.rule.update',
  'security.rebaseline',
  'wireguard.server.set',
  'wireguard.peer.add',
  'containers.deploy-compose',
  'containers.update',
  'images.update',
] as const;

const actions = registry.listActions();

function isPerAction(a: { id: string; riskLevel: string }): boolean {
  return (
    a.riskLevel === 'dangerous' ||
    isDestructiveActionId(a.id) ||
    (AUDIT_PROMOTED_WRITES as readonly string[]).includes(a.id)
  );
}

describe('generic-ssh permission declarations (registry shape)', () => {
  test('the registry is populated (sanity)', () => {
    expect(actions.length).toBeGreaterThan(0);
  });

  test('every dangerous action declares exactly ssh:<actionId>', () => {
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

  test('every destructive-id non-read action declares exactly ssh:<actionId>', () => {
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

  test('every other write declares exactly ssh:write', () => {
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

  test('no dangerous/destructive action shares the ssh:write domain id (D1)', () => {
    for (const a of actions) {
      if (a.riskLevel === 'read') continue;
      if (a.riskLevel === 'dangerous' || isDestructiveActionId(a.id)) {
        expect(a.requiredPermission).not.toBe(`${PREFIX}:write`);
      }
    }
  });

  test('the /discover catalog carries requiredPermission through', () => {
    const catalog = registry.listCatalog();
    const del = catalog.find((c) => c.id === 'snapshot.restore');
    const write = catalog.find((c) => c.id === 'images.pull');
    const read = catalog.find((c) => c.id === 'routes.read');
    expect(del?.requiredPermission).toBe('ssh:snapshot.restore');
    expect(write?.requiredPermission).toBe('ssh:write');
    expect(read?.requiredPermission).toBeUndefined();
  });
});