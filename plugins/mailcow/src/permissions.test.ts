/**
 * Mailcow action registry — permission-declaration SHAPE tests (fine-grained
 * RBAC migration). These pin the catalog contract that the API's plans gate
 * enforces from the persisted catalog:
 *
 *  - riskLevel 'dangerous'            → exactly `mailcow:<actionId>` (unique)
 *  - destructive action id (non-read) → exactly `mailcow:<actionId>`
 *  - audit-promoted writes            → exactly `mailcow:<actionId>`
 *  - every other write                → exactly `mailcow:write`
 *  - reads                            → no requiredPermission
 *  - no dangerous/destructive action hides behind the shared `mailcow:write`
 *    domain id (the D1 invariant, mirrored from the SDK validator).
 *
 * The declarations are derived by `declareMailcowPermissions` in ./actions
 * (documented derivation helper — see docs/README.md); these tests pin the
 * FINAL registry values, so the derivation and the contract cannot drift.
 *
 * Mailcow-specific notes:
 *  - The plugin has NO read actions — every catalog entry is a write or
 *    dangerous action, so the read-shape test asserts the absence instead.
 *  - The D1 audit promoted NO writes (the CRUD surface is additive/reversible;
 *    the destructive half already sits behind dangerous `*.delete` actions),
 *    so the promotion test is intentionally empty — it still pins the list
 *    against drift if a future promotion is added.
 */
import { isDestructiveActionId } from '@unm/plugin-sdk';

import { registry } from './actions';

const PREFIX = 'mailcow';

/**
 * Writes promoted from `mailcow:write` to a per-action permission by the D1
 * audit. EMPTY for mailcow — every write is additive or reversible config,
 * and each entity's destructive operation is already a dangerous `*.delete`
 * action with its own permission. Rationale (promotions AND borderline keeps)
 * lives in docs/README.md.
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

describe('mailcow permission declarations (registry shape)', () => {
  test('the registry is populated (sanity)', () => {
    expect(actions.length).toBeGreaterThan(0);
  });

  test('every dangerous action declares exactly mailcow:<actionId>', () => {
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

  test('every destructive-id non-read action declares exactly mailcow:<actionId>', () => {
    const destructive = actions.filter((a) => a.riskLevel !== 'read' && isDestructiveActionId(a.id));
    expect(destructive.length).toBeGreaterThan(0);
    for (const a of destructive) {
      expect(a.requiredPermission).toBe(`${PREFIX}:${a.id}`);
    }
  });

  test('audit-promoted writes declare per-action permissions', () => {
    // Empty for mailcow (see the file header) — the loop pins the list shape
    // so a future promotion cannot slip in without a per-action declaration.
    for (const id of AUDIT_PROMOTED_WRITES) {
      const a = registry.getAction(id);
      expect(a).toBeDefined();
      if (!a) continue;
      expect(a.riskLevel).toBe('write');
      expect(a.requiredPermission).toBe(`${PREFIX}:${id}`);
    }
  });

  test('every other write declares exactly mailcow:write', () => {
    const others = actions.filter((a) => a.riskLevel !== 'read' && !isPerAction(a));
    expect(others.length).toBeGreaterThan(0);
    for (const a of others) {
      expect(a.requiredPermission).toBe(`${PREFIX}:write`);
    }
  });

  test('reads declare no requiredPermission (mailcow ships no read actions)', () => {
    const reads = actions.filter((a) => a.riskLevel === 'read');
    expect(reads.length).toBe(0);
    for (const a of reads) {
      expect(a.requiredPermission).toBeUndefined();
    }
    // Every catalogued action is a non-read and declares its permission.
    for (const a of actions) {
      expect(a.requiredPermission).toBeDefined();
    }
  });

  test('no dangerous/destructive action shares the mailcow:write domain id (D1)', () => {
    for (const a of actions) {
      if (a.riskLevel === 'read') continue;
      if (a.riskLevel === 'dangerous' || isDestructiveActionId(a.id)) {
        expect(a.requiredPermission).not.toBe(`${PREFIX}:write`);
      }
    }
  });

  test('the /discover catalog carries requiredPermission through', () => {
    const catalog = registry.listCatalog();
    const del = catalog.find((c) => c.id === 'mail.mailbox.delete');
    const stack = catalog.find((c) => c.id === 'mailcow.stack.update');
    const write = catalog.find((c) => c.id === 'mail.domain.create');
    expect(del?.requiredPermission).toBe('mailcow:mail.mailbox.delete');
    expect(stack?.requiredPermission).toBe('mailcow:mailcow.stack.update');
    expect(write?.requiredPermission).toBe('mailcow:write');
  });
});