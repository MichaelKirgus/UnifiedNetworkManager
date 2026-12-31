/**
 * generic-windows action registry — permission-declaration SHAPE tests
 * (fine-grained RBAC migration). These pin the catalog contract that the API's
 * plans gate enforces from the persisted catalog:
 *
 *  - riskLevel 'dangerous'            → exactly `windows:<actionId>` (unique)
 *  - destructive action id (non-read) → exactly `windows:<actionId>`
 *  - audit-promoted writes            → exactly `windows:<actionId>`
 *  - every other write                → exactly `windows:write`
 *  - reads                            → no requiredPermission
 *  - no dangerous/destructive action hides behind the shared `windows:write`
 *    domain id (the D1 invariant, mirrored from the SDK validator).
 *
 * The declarations are derived by `declareWindowsPermissions` in ./actions
 * (documented derivation helper — see docs/README.md); these tests pin the
 * FINAL registry values, so the derivation and the contract cannot drift.
 *
 * No jest.mock('./index') guard is needed here: src/actions/index.ts imports
 * only ../collect (pure scripts + parsers) and the SDK — it never pulls in the
 * plugin server entry (src/index.ts), so there is no boot cycle to break
 * (unlike plugins/ix-truenas, whose actions.ts imports fsSftpPool from ./index).
 */
import { isDestructiveActionId } from '@unm/plugin-sdk';

import { registry } from './actions';

const PREFIX = 'windows';

/**
 * Writes promoted from `windows:write` to a per-action permission by the D1
 * audit. EMPTY for phase 1: the only writes hitting an audit box
 * (windows.update.install — irrecoverable OS-software replacement;
 * system.reboot — forced workload termination) are already `dangerous`,
 * which mechanically forces their per-action id. The mechanism is kept
 * (mirroring plugins/docker) for phase-2 writes. One-line rationale for the
 * audit lives in docs/README.md.
 */
const AUDIT_PROMOTED_WRITES: readonly string[] = [];

const actions = registry.listActions();

function isPerAction(a: { id: string; riskLevel: string }): boolean {
  return (
    a.riskLevel === 'dangerous' ||
    isDestructiveActionId(a.id) ||
    (AUDIT_PROMOTED_WRITES as readonly string[]).includes(a.id)
  );
}

describe('windows permission declarations (registry shape)', () => {
  test('the registry is populated (sanity)', () => {
    expect(actions.length).toBeGreaterThan(0);
  });

  test('every dangerous action declares exactly windows:<actionId>', () => {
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

  test('every destructive-id non-read action declares exactly windows:<actionId>', () => {
    const destructive = actions.filter((a) => a.riskLevel !== 'read' && isDestructiveActionId(a.id));
    // Phase 1 has no destructive-id action ids (none of the five ids contains
    // delete/destroy/kill/wipe/purge/remove/reset/unmount/unassign/
    // decommission/terminate/detach — verified against DESTRUCTIVE_ID_PATTERN).
    // The invariant is still enforced for every one that appears: phase-2
    // firewall-rule actions (e.g. firewall.rule.delete) will hit this test.
    for (const a of destructive) {
      expect(a.requiredPermission).toBe(`${PREFIX}:${a.id}`);
    }
  });

  test('audit-promoted writes declare per-action permissions', () => {
    // Vacuous while AUDIT_PROMOTED_WRITES is empty (phase 1 — the dangerous
    // classification already covers every audit-box write); the loop pins the
    // contract for every id the D1 audit promotes later.
    for (const id of AUDIT_PROMOTED_WRITES) {
      const a = registry.getAction(id);
      expect(a).toBeDefined();
      if (!a) continue;
      expect(a.riskLevel).toBe('write');
      expect(a.requiredPermission).toBe(`${PREFIX}:${id}`);
    }
  });

  test('every other write declares exactly windows:write', () => {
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

  test('no dangerous/destructive action shares the windows:write domain id (D1)', () => {
    for (const a of actions) {
      if (a.riskLevel === 'read') continue;
      if (a.riskLevel === 'dangerous' || isDestructiveActionId(a.id)) {
        expect(a.requiredPermission).not.toBe(`${PREFIX}:write`);
      }
    }
  });

  test('the /discover catalog carries requiredPermission through', () => {
    const catalog = registry.listCatalog();
    const dangerous = catalog.find((c) => c.id === 'windows.update.install');
    const write = catalog.find((c) => c.id === 'system.reboot.cancel');
    const read = catalog.find((c) => c.id === 'system.info.read');
    expect(dangerous?.requiredPermission).toBe('windows:windows.update.install');
    expect(write?.requiredPermission).toBe('windows:write');
    expect(read?.requiredPermission).toBeUndefined();
  });
});