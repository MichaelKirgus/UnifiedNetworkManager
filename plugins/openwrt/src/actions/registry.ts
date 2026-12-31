/**
 * Action registry — the single source of truth for everything this plugin can
 * do. Serves three entry points (opnsense pattern):
 *  - /discover → listActions() (the catalog the API persists + validates against)
 *  - /plan     → getAction(intent).provision(...) to request durable credentials
 *  - /config   → getAction(step.actionId).execute(ctx, input) to run one step
 *
 * The multi-device INTENT catalog (listCatalog) lives in ../plan.ts so it can
 * merge single-device actions with the tunnel/back-route intents — mirroring
 * opnsense exactly.
 *
 * Fine-grained RBAC: every catalog entry declares its required permission in
 * the `openwrt:` namespace. Declarations are derived by
 * `declareOpenwrtPermissions()` below (documented derivation — see
 * docs/README.md) and fed to the SDK's `createRegistry`, whose
 * `permissionPrefix` option runs `validatePermissionDeclarations` at module
 * import: a declaration violation (e.g. a dangerous action hiding behind the
 * shared `openwrt:write`) fails the plugin's startup instead of drifting into
 * the persisted catalog. Final values are pinned by src/permissions.test.ts,
 * so derivation and contract cannot drift.
 */

import { createRegistry, isDestructiveActionId } from '@unm/plugin-sdk';
import type { ActionContext, ActionDescriptor } from './types';
import { SYSTEM_ACTIONS } from './system';
import { SNAPSHOT_ACTIONS } from './snapshots';
import { FIREWALL_ACTIONS } from './firewall';
import { WIREGUARD_ACTIONS } from './wireguard';
import { OPENVPN_ACTIONS } from './openvpn';
import { ROUTES_ACTIONS } from './routes';
import { INTERFACE_ACTIONS } from './interfaces';
import { networkIntentActions } from './networkIntents';
import { dnsIntentActions } from './dnsIntents';
import { DNS_ACTIONS, DHCP_ACTIONS } from './dnsDhcp';
import { WIRELESS_ACTIONS } from './wireless';
import { SECURITY_ACTIONS } from './security';

const ALL_ACTIONS: ActionDescriptor[] = [
  ...SYSTEM_ACTIONS,
  ...SNAPSHOT_ACTIONS,
  ...FIREWALL_ACTIONS,
  ...WIREGUARD_ACTIONS,
  ...OPENVPN_ACTIONS,
  ...ROUTES_ACTIONS,
  ...INTERFACE_ACTIONS,
  // Canonical fleet intents (network.create / network.delete / l2.topology.read).
  ...networkIntentActions,
  // Canonical DNS intents (dns.set / dns.delete) — fan-out via plan workflow.
  ...dnsIntentActions,
  ...DNS_ACTIONS,
  ...DHCP_ACTIONS,
  ...WIRELESS_ACTIONS,
  ...SECURITY_ACTIONS,
];

/**
 * Writes promoted from `openwrt:write` to a per-action permission by the D1
 * audit (security-boundary change: firewall rule mutation, plus the reload
 * that makes staged changes live on the running boundary). One-line rationale
 * for each lives in docs/README.md.
 */
const OPENWRT_AUDIT_PROMOTED_WRITES = [
  'firewall.rule.add',
  'firewall.rule.update',
  'firewall.rule.toggle',
  'firewall.reload',
] as const;

/**
 * Derives the fine-grained RBAC declaration for one catalog entry:
 *  - reads declare nothing;
 *  - dangerous actions, destructive-id actions and audit-promoted writes
 *    declare their own `openwrt:<actionId>`;
 *  - every other write shares `openwrt:write`.
 * Shared by `declareOpenwrtPermissions` AND ../plan.ts — the multi-device
 * intents are plan-level descriptors (not SDK-validated ActionDescriptors),
 * but they are served in the same /discover catalog and gated by the same API
 * plans gate, so they are declared through this same helper to keep the
 * served catalog gap-free.
 */
export function openwrtPermission(id: string, riskLevel: string): string | undefined {
  if (riskLevel === 'read') return undefined;
  const perAction =
    riskLevel === 'dangerous' ||
    isDestructiveActionId(id) ||
    (OPENWRT_AUDIT_PROMOTED_WRITES as readonly string[]).includes(id);
  return perAction ? `openwrt:${id}` : 'openwrt:write';
}

/**
 * Derives the fine-grained RBAC declarations (permission namespace `openwrt`)
 * over the aggregated action array. Mirrors plugins/docker's
 * declareDockerPermissions: applied BEFORE createRegistry, whose
 * `permissionPrefix` option then runs the SDK validator at module import.
 */
function declareOpenwrtPermissions(actions: ActionDescriptor[]): ActionDescriptor[] {
  return actions.map((a) => {
    if (a.riskLevel === 'read') return a;
    return { ...a, requiredPermission: openwrtPermission(a.id, a.riskLevel) };
  });
}

const DECLARED_ACTIONS: ActionDescriptor[] = declareOpenwrtPermissions(ALL_ACTIONS);

/**
 * SDK registry over the declared actions. `permissionPrefix: 'openwrt'` runs
 * `validatePermissionDeclarations` at module import (fail-fast), and
 * `listCatalog()` passes `requiredPermission` through verbatim. /discover
 * actually serves ../plan.ts's listCatalog() (it adds the multi-device
 * intents); this registry is the validation + catalog source of truth.
 */
export const registry = createRegistry<ActionContext>(DECLARED_ACTIONS, {
  permissionPrefix: 'openwrt',
});

const byId = new Map<string, ActionDescriptor>(DECLARED_ACTIONS.map((a) => [a.id, a]));

/** Returns the action for an id, or undefined. */
export function getAction(id: string): ActionDescriptor | undefined {
  return byId.get(id);
}

/** All single-device actions (the full catalog). */
export function listActions(): ActionDescriptor[] {
  return DECLARED_ACTIONS;
}

/** Distinct module names, for catalog grouping in the webapp. */
export function listModules(): string[] {
  return [...new Set(DECLARED_ACTIONS.map((a) => a.module))];
}
