/**
 * WLED action registry — permission-declaration SHAPE tests (fine-grained
 * RBAC migration). These pin the catalog contract that the API's plans gate
 * enforces from the persisted catalog:
 *
 *  - riskLevel 'dangerous'            → exactly `wled:<actionId>` (unique)
 *  - destructive action id (non-read) → exactly `wled:<actionId>`
 *  - audit-promoted writes            → exactly `wled:<actionId>`
 *  - every other write                → exactly `wled:write`
 *  - reads                            → no requiredPermission
 *  - no dangerous/destructive action hides behind the shared `wled:write`
 *    domain id (the D1 invariant, mirrored from the SDK validator).
 *
 * The declarations are derived by `declareWledPermissions` in ./actions
 * (documented derivation helper — see docs/README.md); these tests pin the
 * FINAL registry values, so the derivation and the contract cannot drift.
 *
 * Note: no WLED action id matches DESTRUCTIVE_ID_PATTERN (no delete/destroy/
 * reset/... verbs in the catalog) — that test therefore asserts the vacuous
 * invariant explicitly instead of expecting a non-empty set.
 */
import { isDestructiveActionId } from '@unm/plugin-sdk';

import { wledActions } from './actions';

const PREFIX = 'wled';

/**
 * Writes promoted from `wled:write` to a per-action permission by the D1
 * audit (irrecoverable firmware replacement + forced device reboot).
 * One-line rationale for each lives in docs/README.md.
 */
const AUDIT_PROMOTED_WRITES = [
  'wled.firmware.revert',
] as const;

const actions = wledActions.listActions();

function isPerAction(a: { id: string; riskLevel: string }): boolean {
  return (
    a.riskLevel === 'dangerous' ||
    isDestructiveActionId(a.id) ||
    (AUDIT_PROMOTED_WRITES as readonly string[]).includes(a.id)
  );
}

describe('wled permission declarations (registry shape)', () => {
  test('the registry is populated (sanity)', () => {
    expect(actions.length).toBeGreaterThan(0);
  });

  test('every dangerous action declares exactly wled:<actionId>', () => {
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

  test('every destructive-id non-read action declares exactly wled:<actionId>', () => {
    // No WLED action id carries a DESTRUCTIVE_ID_PATTERN verb — the invariant
    // holds vacuously; pinned so a future destructive-id action cannot slip
    // in behind the shared `wled:write` domain id.
    const destructive = actions.filter((a) => a.riskLevel !== 'read' && isDestructiveActionId(a.id));
    for (const a of destructive) {
      expect(a.requiredPermission).toBe(`${PREFIX}:${a.id}`);
    }
  });

  test('audit-promoted writes declare per-action permissions', () => {
    for (const id of AUDIT_PROMOTED_WRITES) {
      const a = wledActions.getAction(id);
      expect(a).toBeDefined();
      if (!a) continue;
      expect(a.riskLevel).toBe('write');
      expect(a.requiredPermission).toBe(`${PREFIX}:${id}`);
    }
  });

  test('every other write declares exactly wled:write', () => {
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

  test('no dangerous/destructive action shares the wled:write domain id (D1)', () => {
    for (const a of actions) {
      if (a.riskLevel === 'read') continue;
      if (a.riskLevel === 'dangerous' || isDestructiveActionId(a.id)) {
        expect(a.requiredPermission).not.toBe(`${PREFIX}:write`);
      }
    }
  });

  test('the /discover catalog carries requiredPermission through', () => {
    const catalog = wledActions.listCatalog();
    const dangerous = catalog.find((c) => c.id === 'wled.firmware.update');
    const write = catalog.find((c) => c.id === 'wled.state.set');
    const read = catalog.find((c) => c.id === 'wled.config.backup');
    expect(dangerous?.requiredPermission).toBe('wled:wled.firmware.update');
    expect(write?.requiredPermission).toBe('wled:write');
    expect(read?.requiredPermission).toBeUndefined();
  });
});