import { ActionDescriptor } from './types';
import { createRegistry, isDestructiveActionId } from '@unm/plugin-sdk';
import { systemActions } from './system';
import { firewallActions } from './firewall';
import { wireguardActions } from './wireguard';
import { ipsecActions } from './ipsec';
import { openvpnActions } from './openvpn';
import { routeActions } from './routes';
import { interfaceActions } from './interfaces';
import { dnsActions } from './dns';
import { dhcpActions } from './dhcp';
import { trafficshaperActions } from './trafficshaper';
import { ntpdActions, syslogActions, monitActions } from './services';
import { syncActions } from './sync';
import { securityActions } from './security';
import { configBackupActions } from './configBackup';
import { userActions } from './users';
import { l2TopologyAction } from './l2Topology';
import { networkIntentActions } from './networkIntents';
import { dnsIntentActions } from './dnsIntents';

/**
 * The action registry — the single source of truth for everything this plugin
 * can do. It serves three entry points:
 *  - /discover → listCatalog() (plan.ts), which serves these declared actions
 *    (with requiredPermission passthrough) + the multi-device intents
 *  - /plan     → getAction(intent).provision(...) to request durable credentials
 *  - /config   → getAction(step.actionId).execute(ctx, input) to run one step
 */

const ALL_ACTIONS: ActionDescriptor[] = [
  ...systemActions,
  ...firewallActions,
  ...wireguardActions,
  ...ipsecActions,
  ...openvpnActions,
  ...routeActions,
  ...interfaceActions,
  ...dnsActions,
  ...dhcpActions,
  ...trafficshaperActions,
  ...ntpdActions,
  ...syslogActions,
  ...monitActions,
  ...syncActions,
  ...securityActions,
  // File-repo config backup + SSH restore (gap fill — snapshots are appliance-local).
  ...configBackupActions,
  // Local user management (version-aware /api/auth/user ↔ /api/core/user).
  ...userActions,
  l2TopologyAction,
  ...networkIntentActions,
  // Canonical DNS intents (dns.set / dns.delete) — fan-out via plan workflow.
  ...dnsIntentActions,
];

/**
 * Writes promoted from the shared `opnsense:write` to a per-action permission
 * by the D1 audit (docs/README.md — "Permission declarations"). One-line
 * rationale for each promotion and every borderline keep lives there.
 *
 * The whole firewall module is promoted: filter rules, the aliases their match
 * scope depends on, the NAT rule sets (dNat port-forwards expose internal
 * services to the WAN) and the apply that activates staged changes are all
 * security-boundary changes (D1 box 4). `system.user.add` creates/updates a
 * local user and sets/resets its password (auth policy — box 4). Borderline
 * keeps (security.rebaseline, service stop/restart, …) are reasoned in
 * docs/README.md — "Permission declarations".
 */
const OPNSENSE_AUDIT_PROMOTED_WRITES = [
  // Filter rules + apply.
  'firewall.rule.add',
  'firewall.rule.update',
  'firewall.rule.toggle',
  'firewall.apply',
  // Aliases — they define the match scope of the rules that reference them.
  'firewall.alias.add',
  'firewall.alias.update',
  'firewall.alias.reconfigure',
  // NAT rule sets (dNat / sourceNat / oneToOne / npt) — one CRUD shape.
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
  // Auth policy — creates/updates a local user and sets/resets the password.
  'system.user.add',
] as const;

/**
 * Derives the fine-grained RBAC declaration for ONE (id, riskLevel) pair
 * (docs/PLUGIN-DEVELOPMENT.md — "Permission declarations
 * (ActionDescriptor.requiredPermission)"):
 *  - riskLevel 'read'              → no requiredPermission;
 *  - 'dangerous' OR destructive id → exactly `opnsense:<actionId>` (the D1
 *    invariant — a shared domain id on a dangerous/destructive action is a
 *    startup violation, enforced by the SDK validator below);
 *  - audit-promoted write          → exactly `opnsense:<actionId>`;
 *  - every other write             → the shared `opnsense:write`.
 *
 * Exported so the planner serves the SAME derivation for the multi-device
 * intents (which are IntentDescriptors, never pass through createRegistry, and
 * are still gated by the API via their intentActionId) — one source of truth,
 * no drift between the action catalog and the intent catalog.
 */
export function declareOpnsensePermission(
  id: string,
  riskLevel: ActionDescriptor['riskLevel'],
): string | undefined {
  if (riskLevel === 'read') return undefined;
  const perAction =
    riskLevel === 'dangerous' ||
    isDestructiveActionId(id) ||
    (OPNSENSE_AUDIT_PROMOTED_WRITES as readonly string[]).includes(id);
  return perAction ? `opnsense:${id}` : 'opnsense:write';
}

function declareOpnsensePermissions(actions: ActionDescriptor[]): ActionDescriptor[] {
  return actions.map((a) => {
    const requiredPermission = declareOpnsensePermission(a.id, a.riskLevel);
    return requiredPermission === undefined ? a : { ...a, requiredPermission };
  });
}

const DECLARED_ACTIONS: ActionDescriptor[] = declareOpnsensePermissions(ALL_ACTIONS);

/**
 * The SDK registry. `permissionPrefix: 'opnsense'` runs
 * validatePermissionDeclarations at module import — fail-fast: a declaration
 * outside the namespace, or a dangerous/destructive action hiding behind the
 * shared `opnsense:write`, throws here instead of drifting into the persisted
 * catalog. The hand-rolled accessors below remain the public surface (they add
 * the edition-aware filtering + the beOnly field the SDK factory does not
 * model) and serve the DECLARED actions, so /discover carries requiredPermission.
 */
export const registry = createRegistry(DECLARED_ACTIONS, { permissionPrefix: 'opnsense' });

const byId = new Map<string, ActionDescriptor>(DECLARED_ACTIONS.map((a) => [a.id, a]));

/** Returns the action for an id, or undefined. */
export function getAction(id: string): ActionDescriptor | undefined {
  return byId.get(id);
}

/** All actions (the full catalog). */
export function listActions(): ActionDescriptor[] {
  return DECLARED_ACTIONS;
}

/**
 * The subset of the catalog executable on a given edition. BE-only actions are
 * dropped for CE devices unless they declare a ceFallback (in which case the
 * planner substitutes the fallback action id instead).
 */
export function listActionsForEdition(edition: 'ce' | 'be'): ActionDescriptor[] {
  if (edition === 'be') return DECLARED_ACTIONS;
  return DECLARED_ACTIONS.filter((a) => !a.beOnly || a.ceFallback);
}

/** Resolves the effective action id for an edition (applies ceFallback). */
export function resolveActionForEdition(id: string, edition: 'ce' | 'be'): ActionDescriptor | undefined {
  const action = byId.get(id);
  if (!action) return undefined;
  if (edition === 'ce' && action.beOnly) {
    return action.ceFallback ? byId.get(action.ceFallback) : undefined;
  }
  return action;
}

/** Distinct module names, for catalog grouping in the webapp. */
export function listModules(): string[] {
  return [...new Set(DECLARED_ACTIONS.map((a) => a.module))];
}
