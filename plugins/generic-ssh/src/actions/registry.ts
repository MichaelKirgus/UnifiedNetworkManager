/**
 * Action registry — the single source of truth for everything this plugin can
 * do. Serves three entry points (openwrt pattern):
 *  - /discover → listCatalog() (the catalog the API persists + validates against)
 *  - /plan     → getAction(intent).provision(...) to request durable credentials
 *  - /config   → getAction(step.actionId).execute(ctx, input) to run one step
 *
 * The multi-device INTENT catalog (listCatalogWithIntents) lives in ../plan.ts
 * so it can merge single-device actions with the tunnel intent.
 */

import { createRegistry, isDestructiveActionId } from '@unm/plugin-sdk';
import type { ActionDescriptor as SdkActionDescriptor, CatalogEntry } from '@unm/plugin-sdk';
import type { ActionContext } from './types';
import { SYSTEM_ACTIONS } from './system';
import { ROUTES_ACTIONS } from './routes';
import { SNAPSHOT_ACTIONS } from './backup';
import { WIREGUARD_ACTIONS } from './wireguard';
import { PACKAGES_ACTIONS } from './packages';
import { SECURITY_ACTIONS } from './security';
import { DOCKER_ACTIONS } from './docker';
import { FIREWALL_LOG_ACTIONS } from './firewallLog';
import { FIREWALL_RULES_ACTIONS } from './firewallRules';
import { networkIntentActions } from './networkIntents';

const ALL_ACTIONS: SdkActionDescriptor<ActionContext>[] = [
  ...SYSTEM_ACTIONS,
  ...ROUTES_ACTIONS,
  ...SNAPSHOT_ACTIONS,
  ...WIREGUARD_ACTIONS,
  ...PACKAGES_ACTIONS,
  ...SECURITY_ACTIONS,
  // Kernel firewall drop logging (Firewall Events page) — behavior-preserving
  // nftables log twins on existing DROP/REJECT rules.
  ...FIREWALL_LOG_ACTIONS,
  // Canonical firewall rule writes (firewall.rule.add/update/delete) — gated
  // per device by the `firewallRulesEnabled` setting (default OFF).
  ...FIREWALL_RULES_ACTIONS,
  // Docker / Compose (Containers page) — only meaningful on hosts that run a
  // docker daemon; the actions degrade to clear errors elsewhere.
  ...DOCKER_ACTIONS,
  // Canonical fleet intents (network.create / network.delete / l2.topology.read).
  ...networkIntentActions,
];

/**
 * Writes promoted from `ssh:write` to a per-action permission by the D1 audit
 * (irrecoverable replacement of running software/config, or security-boundary
 * changes). One-line rationale for each lives in docs/README.md.
 */
const SSH_AUDIT_PROMOTED_WRITES = [
  // Box 4 — firewall rules: add/update change kernel filtering decisions.
  'firewall.rule.add',
  'firewall.rule.update',
  // Box 4 — security boundary: rewrites file-integrity baselines and clears
  // open findings; an actor who tampered with a watched file could re-baseline
  // to erase the evidence (audit-suppression change).
  'security.rebaseline',
  // Box 4 — credential scope: rewrites the WireGuard server identity
  // ([Interface]) and materializes the private-key file on the host.
  'wireguard.server.set',
  // Box 4 — auth policy: grants a new authenticated access principal
  // (AllowedIPs-scoped) into the tunneled network.
  'wireguard.peer.add',
  // Box 2 — irrecoverable replacement: `up -d` over an existing compose
  // project recreates running containers with new config/images; the
  // exists-guard is best-effort (on probe failure the update proceeds).
  // Mirrors the docker plugin's promotion of the same id.
  'containers.deploy-compose',
  // Box 2 — irrecoverable replacement: overwrites a saved compose project's
  // YAML and re-applies it (running-config replacement). Mirrors ix-truenas.
  'containers.update',
  // Box 2 — irrecoverable replacement: re-pulls image refs and restarts every
  // running container using them. Mirrors docker + ix-truenas.
  'images.update',
] as const;

/**
 * Fine-grained RBAC declarations (prefix `ssh`): reads declare nothing,
 * dangerous / destructive-id / audit-promoted writes declare exactly
 * `ssh:<actionId>`, every other write shares `ssh:write`. Derived here so the
 * SDK validator runs at module import and fails plugin startup on any
 * violation. Mirrors plugins/docker's declareDockerPermissions.
 */
function declareSshPermissions(
  actions: SdkActionDescriptor<ActionContext>[],
): SdkActionDescriptor<ActionContext>[] {
  return actions.map((a) => {
    if (a.riskLevel === 'read') return a;
    const perAction =
      a.riskLevel === 'dangerous' ||
      isDestructiveActionId(a.id) ||
      (SSH_AUDIT_PROMOTED_WRITES as readonly string[]).includes(a.id);
    return { ...a, requiredPermission: perAction ? `ssh:${a.id}` : 'ssh:write' };
  });
}

export const registry = createRegistry<ActionContext>(declareSshPermissions(ALL_ACTIONS), {
  permissionPrefix: 'ssh',
});

/** Returns the action for an id, or undefined. */
export function getAction(id: string): SdkActionDescriptor<ActionContext> | undefined {
  return registry.getAction(id);
}

/** All single-device actions (the full catalog). */
export function listActions(): SdkActionDescriptor<ActionContext>[] {
  return registry.listActions();
}

/** Single-device action catalog entries. */
export function listCatalog(): CatalogEntry[] {
  return registry.listCatalog();
}
