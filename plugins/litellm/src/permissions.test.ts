/**
 * LiteLLM action registry — permission-declaration SHAPE tests (fine-grained
 * RBAC migration). These pin the catalog contract that the API's plans gate
 * enforces from the persisted catalog:
 *
 *  - riskLevel 'dangerous'            → exactly `litellm:<actionId>` (unique)
 *  - destructive action id (non-read) → exactly `litellm:<actionId>`
 *  - audit-promoted writes            → exactly `litellm:<actionId>`
 *  - every other write                → exactly `litellm:write`
 *  - reads                            → no requiredPermission
 *  - no dangerous/destructive action hides behind the shared `litellm:write`
 *    domain id (the D1 invariant, mirrored from the SDK validator).
 *
 * The declarations are derived by `declareLitellmPermissions` in ./actions
 * (documented derivation helper — see docs/README.md); these tests pin the
 * FINAL registry values, so the derivation and the contract cannot drift.
 *
 * Litellm-specific shape (divergences from plugins/docker's mirror, by design):
 *  - the catalog has ZERO dangerous and ZERO read actions — the docker template
 *    asserts `> 0` for those classes; here we assert the counts are exactly 0
 *    (documented per the migration brief) so a future dangerous/read action
 *    that forgets its declaration still trips one of the other tests.
 *  - the audit-promotion list is EMPTY (both writes audited, neither crossed a
 *    D1 box — see docs/README.md); the mechanism test still runs and asserts
 *    the list is empty, so adding an entry without a per-action declaration
 *    fails loudly.
 */
import { isDestructiveActionId } from '@unm/plugin-sdk';

import { litellmActions as registry } from './actions';

const PREFIX = 'litellm';

/**
 * Writes promoted from `litellm:write` to a per-action permission by the D1
 * audit (irreversible data loss / irrecoverable replacement / forced workload
 * termination / security-boundary change). EMPTY for litellm — both catalog
 * writes were audited and kept at `litellm:write` (rationale in docs/README.md).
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

describe('litellm permission declarations (registry shape)', () => {
  test('the registry is populated (sanity)', () => {
    expect(actions.length).toBeGreaterThan(0);
  });

  test('every dangerous action declares exactly litellm:<actionId> (zero dangerous — documented)', () => {
    const dangerous = actions.filter((a) => a.riskLevel === 'dangerous');
    // Documented divergence from the docker mirror (which asserts > 0):
    // litellm's catalog has NO dangerous actions — pinned at exactly 0 so a
    // future dangerous action still has to carry its per-action declaration.
    expect(dangerous.length).toBe(0);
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

  test('every destructive-id non-read action declares exactly litellm:<actionId>', () => {
    const destructive = actions.filter((a) => a.riskLevel !== 'read' && isDestructiveActionId(a.id));
    // Neither catalog id (llm.deployment.toggle, llm.test_connection) matches
    // DESTRUCTIVE_ID_PATTERN — asserted so a future destructive id cannot
    // sneak in undeclared.
    expect(destructive.length).toBe(0);
    for (const a of destructive) {
      expect(a.requiredPermission).toBe(`${PREFIX}:${a.id}`);
    }
  });

  test('audit-promoted writes declare per-action permissions (list empty — mechanism intact)', () => {
    // The D1 audit promoted NOTHING for litellm; pin that so an unpaired
    // addition to LITELLM_AUDIT_PROMOTED_WRITES fails this test.
    expect(AUDIT_PROMOTED_WRITES.length).toBe(0);
    for (const id of AUDIT_PROMOTED_WRITES) {
      const a = registry.getAction(id);
      expect(a).toBeDefined();
      if (!a) continue;
      expect(a.riskLevel).toBe('write');
      expect(a.requiredPermission).toBe(`${PREFIX}:${id}`);
    }
  });

  test('every other write declares exactly litellm:write', () => {
    const others = actions.filter((a) => a.riskLevel !== 'read' && !isPerAction(a));
    expect(others.length).toBeGreaterThan(0);
    for (const a of others) {
      expect(a.requiredPermission).toBe(`${PREFIX}:write`);
    }
  });

  test('reads declare no requiredPermission (catalog has zero reads — documented)', () => {
    const reads = actions.filter((a) => a.riskLevel === 'read');
    // Documented divergence from the docker mirror: litellm's catalog is
    // write-only (monitoring rides /monitoring, not action descriptors).
    expect(reads.length).toBe(0);
    for (const a of reads) {
      expect(a.requiredPermission).toBeUndefined();
    }
  });

  test('no dangerous/destructive action shares the litellm:write domain id (D1)', () => {
    for (const a of actions) {
      if (a.riskLevel === 'read') continue;
      if (a.riskLevel === 'dangerous' || isDestructiveActionId(a.id)) {
        expect(a.requiredPermission).not.toBe(`${PREFIX}:write`);
      }
    }
  });

  test('the /discover catalog carries requiredPermission through', () => {
    const catalog = registry.listCatalog();
    const toggle = catalog.find((c) => c.id === 'llm.deployment.toggle');
    const probe = catalog.find((c) => c.id === 'llm.test_connection');
    expect(toggle?.requiredPermission).toBe('litellm:write');
    expect(probe?.requiredPermission).toBe('litellm:write');
    // No read-class catalog entries exist in this plugin (see above).
    for (const c of catalog) {
      if (c.riskLevel === 'read') expect(c.requiredPermission).toBeUndefined();
    }
  });
});