import { ActionDescriptor } from './types';
import { createRegistry, isDestructiveActionId } from '@unm/plugin-sdk';
import { l2TopologyAction } from './l2Topology';
import { networkIntentActions } from './networkIntents';
import { dnsIntentActions } from './dnsIntents';
import { clockSyncAction } from './clock';
import { systemActions } from './system';
import { networkActions } from './network';
import { firewallActions } from './firewall';
import { vpnActions } from './vpn';
import { backupActions } from './backup';
import { firmwareActions } from './firmware';

/**
 * The action registry — the single source of truth for everything this plugin
 * can do. It serves three entry points:
 *  - /discover → listActions() (the catalog the API persists + validates against)
 *  - /plan     → buildPlan() to fan out intents across a device batch
 *  - /config   → getAction(step.actionId).execute(ctx, input) to run one step
 */

const ALL_ACTIONS: ActionDescriptor[] = [
  l2TopologyAction,
  ...networkIntentActions,
  // Canonical DNS intents (dns.set / dns.delete) — fan-out via plan workflow.
  ...dnsIntentActions,
  clockSyncAction,
  // 0.4.0 — full feature surface (System / Network / Firewall / VPN / Backup / Updates).
  ...systemActions,
  ...networkActions,
  ...firewallActions,
  ...vpnActions,
  ...backupActions,
  ...firmwareActions,
];

/**
 * Writes promoted from `routeros:write` to a per-action permission by the D1
 * audit (firewall security-boundary change / auth-policy change). One-line
 * rationale for each lives in docs/README.md.
 */
const ROUTEROS_AUDIT_PROMOTED_WRITES = [
  'firewall.rule.add',
  'firewall.rule.update',
  'firewall.rule.toggle',
  'firewall.alias.add',
  'system.user.add',
] as const;

/**
 * Derives the fine-grained RBAC declarations (permission namespace `routeros`):
 * reads declare nothing; dangerous actions, destructive-id actions and
 * audit-promoted writes declare their own `routeros:<actionId>`; every other
 * write shares `routeros:write`. Applied to the actions array before
 * createRegistry — its `permissionPrefix` option then runs the SDK validator
 * at module import, so a declaration violation fails the plugin's startup
 * instead of drifting into the persisted catalog. Final values are pinned by
 * src/permissions.test.ts (derivation and contract cannot drift).
 */
function declareRouterosPermissions(
  actions: ActionDescriptor[],
): ActionDescriptor[] {
  return actions.map((a) => {
    if (a.riskLevel === 'read') return a;
    const perAction =
      a.riskLevel === 'dangerous' ||
      isDestructiveActionId(a.id) ||
      (ROUTEROS_AUDIT_PROMOTED_WRITES as readonly string[]).includes(a.id);
    return { ...a, requiredPermission: perAction ? `routeros:${a.id}` : 'routeros:write' };
  });
}

const DECLARED_ACTIONS: ActionDescriptor[] = declareRouterosPermissions(ALL_ACTIONS);

/**
 * The SDK registry — runs `validatePermissionDeclarations` at import
 * (fail-fast: a declaration violation is a startup violation). The /config
 * dispatch and /discover keep serving through the hand-rolled mappers below
 * (they preserve this plugin's deliberate `deviceCount: 'N'` fan-out shape);
 * the registry's role here is validation + catalog.
 */
export const registry = createRegistry(DECLARED_ACTIONS, { permissionPrefix: 'routeros' });

const byId = new Map<string, ActionDescriptor>(DECLARED_ACTIONS.map((a) => [a.id, a]));

/** Returns the action for an id, or undefined. */
export function getAction(id: string): ActionDescriptor | undefined {
  return byId.get(id);
}

/** All actions (the full catalog). */
export function listActions(): ActionDescriptor[] {
  return DECLARED_ACTIONS;
}

/** The catalog as advertised in /discover — the API persists it and validates
 * plan inputs against its inputSchema. deviceCount is reported as 'N' for
 * EVERY entry on purpose: buildPlan() fans out each action to one step per
 * device (there are no fixed-count multi-device intents here), so a numeric
 * count would make the API reject legitimate multi-device plans. That
 * deliberate deviation from the SDK registry's listCatalog() is why this
 * mapper is kept — it now passes `requiredPermission` through from the
 * declared descriptor so the persisted catalog carries the fine-grained RBAC
 * declarations. */
export function listCatalog() {
  return DECLARED_ACTIONS.map((a) => ({
    id: a.id,
    label: a.label,
    description: a.description,
    module: a.module,
    riskLevel: a.riskLevel,
    deviceCount: 'N' as const,
    timeoutMs: a.timeoutMs,
    retryOnDispatchFailure: a.retryOnDispatchFailure,
    requiredPermission: a.requiredPermission,
    inputSchema: a.inputSchema,
  }));
}

/** Module names present in the catalog (grouping hint for /discover). */
export function listModules(): string[] {
  return Array.from(new Set(DECLARED_ACTIONS.map((a) => a.module)));
}
