/**
 * Canonical firewall-rule actions — Phase 2 Option A (policy-as-rule).
 *
 * The webapp's firewall page drives every vendor through one contract
 * (packages/plugin-sdk/src/intents.ts). SCP has no per-rule model — the rules
 * live INSIDE a named policy — so the identity is the (policy × interface)
 * pair:
 *
 *   `vendorRuleId = scp:<policyId>:<UPPERCASED-MAC>`
 *
 * | Verb   | Writes                                                                 | Verification                                        |
 * |--------|-------------------------------------------------------------------------|-----------------------------------------------------|
 * | add    | create the policy (`description` = policy name, one rule)                | policy exists + (when not disabled) interface references it |
 * |         | attach it to the interface (`enabled !== false`); `enabled: false`    | via getInterfaceFirewall                            |
 * |         | creates the policy but does NOT attach it                             |                                                     |
 * | update | rewrite the policy — canonical fields patch the FIRST rule, any other  | policy re-read; name patched via re-read            |
 * |         | rules are preserved verbatim; `description` also renames the policy   |                                                     |
 * | toggle | ensure the interface's policy set contains (enabled) or excludes       | interface re-read after task completion             |
 * |         | (!enabled) the policy                                                 |                                                     |
 * | delete | only when NO interface on the resolved server references the policy →   | policy gone from the list                           |
 * |         | delete the policy (otherwise fail with the in-use interface list)      |                                                     |
 *
 * Field mapping (canonical → policy/rule):
 *   description → the policy NAME (+ the first rule's description)
 *   action      → ACCEPT / DROP (`other` → hard fail — SCP only supports ACCEP / DROP)
 *   protocol    → TCP / UDP / ICMP / ICMPv6 (anything else → hard fail)
 *   sourceIp    → rule.sources = [sourceIp]   ("" / omit → any)
 *   destIp      → rule.destinations = [destIp]
 *   sourcePort  → rule.sourcePorts
 *   destPort    → rule.destinationPorts
 *   enabled     → add: attach default-true (false = policy created but not attached)
 *                 toggle: the enable/disable verb
 *                 update: IGNORED — toggle owns the enable/disable state
 *   scope       → NOT representable in SCP → ignored
 *   ipVersion   → NOT representable in SCP → ignored
 *   position    → NOT clone-safe — SCP has no position concept → ignored
 *
 * `enabled: false` on add is an explicit "create but leave detached" — the
 * rule will not appear in any interface's policy set until attached via toggle.
 */

import { ActionDescriptor, ActionResult, pollUntil, isTransientTransportError } from '@unm/plugin-sdk';
import type { ScpClient, ScpServerFirewall, ScpFirewallPolicy, ScpFirewallRule, ScpTaskInfo } from './client/scpClient';
import { ScpApiError } from './client/scpClient';
import type { ScpActionContext } from './actions';

function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/** API errors are final; transport errors are retryable (mirrors the other actions). */
function failureResult(err: unknown): ActionResult {
  const retryable = !(err instanceof ScpApiError) && isTransientTransportError(err);
  return { success: false, error: errMsg(err), ...(retryable ? { retryable: true } : {}) };
}

// --- helpers ────────────────────────────────────────────────────────────────────

/** Resolves the SCP user id bound to this token (needed for policy endpoints). */
async function requireUserId(ctx: ScpActionContext): Promise<number | null> {
  return ctx.client.resolveUserId();
}

/** Resolves the account's default server (first live entry). Null when none. */
async function defaultServerId(ctx: ScpActionContext): Promise<number | null> {
  const servers = await ctx.client.listServers();
  const first = servers[0];
  return typeof first?.id === 'number' && first.id > 0 ? first.id : null;
}

/** Resolves the server for this action — explicit input, else the account's default. */
async function resolveServerId(ctx: ScpActionContext, input: Record<string, unknown>): Promise<number | null> {
  const explicit = typeof input['serverId'] === 'number' ? input['serverId'] : typeof input['serverId'] === 'string' && /^\d+$/.test(input['serverId']) ? parseInt(input['serverId'], 10) : null;
  if (explicit !== null && explicit > 0) return explicit;
  return defaultServerId(ctx);
}

/** Normalizes a MAC the SCP API returns (case-insensitive) to uppercase for identity. */
function normalizeMac(mac: unknown): string | null {
  if (typeof mac !== 'string') return null;
  const m = mac.trim().toUpperCase();
  return /^([0-9A-F]{2}:){5}[0-9A-F]{2}$/.test(m) ? m : null;
}

/** Parses the canonical identity `scp:<policyId>:<MAC>`. */
function parseIdentity(vendorRuleId: unknown): { policyId: number; mac: string } | null {
  if (typeof vendorRuleId !== 'string') return null;
  const m = vendorRuleId.trim().match(/^scp:(\d+):([0-9A-Fa-f:]{17})$/);
  if (!m) return null;
  const mac = normalizeMac(m[2]);
  if (!mac) return null;
  const policyId = parseInt(m[1], 10);
  if (!Number.isInteger(policyId) || policyId <= 0) return null;
  return { policyId, mac };
}

/** Canonical action → SCP rule action. `other` is not representable. */
function ruleAction(action: unknown): 'ACCEPT' | 'DROP' | null {
  if (typeof action !== 'string') return 'ACCEPT';
  const a = action.trim().toLowerCase();
  if (a === 'allow') return 'ACCEPT';
  if (a === 'deny') return 'DROP';
  return null; // 'other' is not supported by SCP
}

/** Canonical protocol → SCP rule protocol. Anything else is not supported. */
function ruleProtocol(protocol: unknown): 'TCP' | 'UDP' | 'ICMP' | 'ICMPv6' | null {
  if (typeof protocol !== 'string') return null;
  const p = protocol.trim().toLowerCase();
  if (p === 'tcp') return 'TCP';
  if (p === 'udp') return 'UDP';
  if (p === 'icmp') return 'ICMP';
  if (p === 'icmpv6' || p === 'icmpv6') return 'ICMPv6';
  return null; // 'all'/'any'/numeric — not supported by SCP
}

const MAC_PATTERN = /^([0-9A-F]{2}:){5}[0-9A-F]{2}$/i;

/** Waits for a task to reach a terminal state (mirrors the other actions). */
async function waitForTask(client: ScpClient, task: ScpTaskInfo | undefined, timeoutMs = 180_000): Promise<{ ok: boolean; task?: ScpTaskInfo }> {
  if (!task?.uuid) return { ok: false };
  const wait = await pollUntil(
    async () => client.getTask(task.uuid),
    (t) => t.state === 'FINISHED' || t.state === 'ERROR' || t.state === 'CANCELED',
    { timeoutMs, intervalMs: 3_000 },
  );
  const final = wait.value;
  return { ok: !!final && final.state === 'FINISHED', task: final };
}

/** Re-read one interface's firewall; null on failure (never throws). */
async function readInterfaceFirewall(ctx: ScpActionContext, serverId: number, mac: string): Promise<ScpServerFirewall | null> {
  try {
    return await ctx.client.getInterfaceFirewall(serverId, mac);
  } catch {
    return null;
  }
}

/** Normalizes a policy ref (number or {id}) to a number. */
function policyIdOf(ref: number | { id?: number } | undefined | null): number | null {
  if (typeof ref === 'number' && ref > 0) return ref;
  if (ref && typeof ref === 'object' && typeof ref.id === 'number' && ref.id > 0) return ref.id;
  return null;
}

function policyRefs(fw: ScpServerFirewall, key: 'userPolicies' | 'copiedPolicies'): number[] {
  const out: number[] = [];
  for (const ref of fw[key] ?? []) {
    const id = policyIdOf(ref as number | { id?: number });
    if (id !== null) out.push(id);
  }
  return out;
}

function policyInUseBy(fw: ScpServerFirewall, policyId: number): boolean {
  return policyRefs(fw, 'userPolicies').includes(policyId) || policyRefs(fw, 'copiedPolicies').includes(policyId);
}

/** Reads every policy the account defines, keyed by id (null when unreadable). */
async function fetchPolicies(ctx: ScpActionContext, userId: number): Promise<Map<number, ScpFirewallPolicy> | null> {
  try {
    const policies = await ctx.client.listFirewallPolicies(userId);
    return new Map(policies.map((p) => [p.id, p]));
  } catch {
    return null;
  }
}

/** Builds the canonical rule patch onto the first rule (or a fresh rule when the policy has none). */
function buildRule(patch: Record<string, unknown>, existing: ScpFirewallRule | undefined): { rule: ScpFirewallRule | null; error?: string } {
  const next: ScpFirewallRule = existing ? { ...existing } : { direction: 'INGRESS', protocol: 'TCP', action: 'ACCEPT' };

  if (patch['action'] !== undefined) {
    const action = ruleAction(patch['action']);
    if (!action) return { rule: null, error: 'action "other" is not supported by netcup SCP — only allow | deny.' };
    next.action = action;
  }
  if (patch['protocol'] !== undefined) {
    const protocol = ruleProtocol(patch['protocol']);
    if (!protocol) return { rule: null, error: 'protocol must be tcp | udp | icmp | icmpv6 — SCP has no other protocols.' };
    next.protocol = protocol;
  }
  if (patch['protocol'] === undefined && !existing) {
    return { rule: null, error: 'protocol is required when adding the first rule to a policy.' };
  }

  const srcIp = typeof patch['sourceIp'] === 'string' ? patch['sourceIp'].trim() : undefined;
  if (srcIp !== undefined) next.sources = srcIp === '' ? [] : [srcIp];

  const destIp = typeof patch['destIp'] === 'string' ? patch['destIp'].trim() : undefined;
  if (destIp !== undefined) next.destinations = destIp === '' ? [] : [destIp];

  const srcPort = typeof patch['sourcePort'] === 'string' ? patch['sourcePort'].trim() : undefined;
  if (srcPort !== undefined) next.sourcePorts = srcPort === '' ? null : srcPort;

  const destPort = typeof patch['destPort'] === 'string' ? patch['destPort'].trim() : undefined;
  if (destPort !== undefined) next.destinationPorts = destPort === '' ? null : destPort;

  const description = typeof patch['description'] === 'string' ? patch['description'].trim() : undefined;
  if (description !== undefined && description !== '') next.description = description;

  // SCP rejects empty rule bodies — ensure at least one rule-ish scalar is set.
  if (!next.protocol) return { rule: null, error: 'protocol is required.' };
  return { rule: next };
}

/** The description/name the policy gets — uses `description` when provided, else keeps the existing. */
function policyName(patch: Record<string, unknown>, existing: ScpFirewallPolicy | undefined): string | null {
  const description = typeof patch['description'] === 'string' ? patch['description'].trim() : '';
  if (description) return description;
  if (existing?.name) return existing.name;
  return null;
}

// --- actions ─────────────────────────────────────────────────────────────────────

const firewallRuleAddAction: ActionDescriptor<ScpActionContext> = {
  id: 'firewall.rule.add',
  label: 'Add firewall rule',
  description:
    'Creates a policy with one rule (`description` = policy name = rule description) and attaches it to the interface. `enabled: false` creates the policy without attaching it. Identity: scp:<policyId>:<MAC>.',
  module: 'Firewall',
  riskLevel: 'write',
  deviceCount: 1,
  inputSchema: {
    serverId: { type: 'number', min: 1, description: 'SCP server id (defaults to the account’s first server)' },
    interfaceMac: { type: 'string', required: true, minLength: 8, maxLength: 23, pattern: '^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$', description: 'Interface MAC to attach the policy to (see the Networks rows)' },
    description: { type: 'string', required: true, minLength: 1, maxLength: 255, description: 'Policy name — also the rule description (must be unique per account)' },
    enabled: { type: 'boolean', default: true, description: 'Attach the policy to the interface (false = create detached)' },
    action: { type: 'string', enum: ['allow', 'deny'], default: 'allow', description: 'Rule action — allow | deny (not other)' },
    protocol: { type: 'string', enum: ['tcp', 'udp', 'icmp', 'icmpv6'], description: 'Rule protocol' },
    sourceIp: { type: 'string', maxLength: 128, description: 'Source address/CIDR' },
    destIp: { type: 'string', maxLength: 128, description: 'Destination address/CIDR' },
    sourcePort: { type: 'string', maxLength: 32, description: 'Source port(s) or range' },
    destPort: { type: 'string', maxLength: 32, description: 'Destination port(s) or range' },
  },
  async execute(ctx, input) {
    const mac = normalizeMac(input['interfaceMac']);
    if (!mac) return { success: false, error: 'interfaceMac must look like a MAC address (XX:XX:XX:XX:XX:XX).' };

    const userId = await requireUserId(ctx);
    if (userId === null) return { success: false, error: 'Could not resolve the SCP user id for this token — no tasks with an executing user were found. Run any task in the SCP UI once, then retry.' };

    const serverId = await resolveServerId(ctx, input);
    if (serverId === null) return { success: false, error: 'Could not resolve an SCP server for this action — no servers in the account.' };

    const description = String(input['description']).trim();
    const action = ruleAction(input['action']);
    if (!action) return { success: false, error: 'action "other" is not supported by netcup SCP — only allow | deny.' };
    const protocol = input['protocol'] === undefined ? null : ruleProtocol(input['protocol']);
    if (input['protocol'] !== undefined && !protocol) return { success: false, error: 'protocol must be tcp | udp | icmp | icmpv6.' };

    // Idempotency — a policy with the same name already exists.
    const existing = await fetchPolicies(ctx, userId);
    const sameName = [...(existing?.values() ?? [])].find((p) => p.name === description);
    if (sameName) return { success: true, details: { skipped: `policy "${description}" already exists (id ${sameName.id})`, policyId: sameName.id }, applied: false, verified: true };

    const rule: ScpFirewallRule = {
      direction: 'INGRESS',
      protocol: protocol ?? 'TCP',
      action,
      description,
    };
    if (typeof input['sourceIp'] === 'string' && input['sourceIp'].trim() !== '') rule.sources = [input['sourceIp'].trim()];
    if (typeof input['destIp'] === 'string' && input['destIp'].trim() !== '') rule.destinations = [input['destIp'].trim()];
    if (typeof input['sourcePort'] === 'string' && input['sourcePort'].trim() !== '') rule.sourcePorts = input['sourcePort'].trim();
    if (typeof input['destPort'] === 'string' && input['destPort'].trim() !== '') rule.destinationPorts = input['destPort'].trim();

    try {
      // Create the policy — account-scoped.
      const created = await ctx.client.createFirewallPolicy(userId, { name: description, description, rules: [rule] });
      const policyId = created?.id;
      if (!policyId) return { success: false, error: 'SCP did not return the new policy id.' };

      // Attach iff enabled (default true).
      if (input['enabled'] !== false) {
        const fw = await readInterfaceFirewall(ctx, serverId, mac);
        if (!fw) return { success: false, error: `Could not read the current firewall state for ${mac} — policy ${policyId} was created but NOT attached; retry with: firewall.rule.toggle.` };
        const userPolicies = policyRefs(fw, 'userPolicies');
        const copiedPolicies = policyRefs(fw, 'copiedPolicies');
        if (!userPolicies.includes(policyId)) {
          const task = await ctx.client.putInterfaceFirewall(serverId, mac, { userPolicies: [...userPolicies, policyId], copiedPolicies, active: fw.active !== false });
          const taskRes = await waitForTask(ctx.client, task);
          if (!taskRes.ok) return { success: false, error: 'Policy attach task did not reach FINISHED.' };
        }
        // Verify — the interface references the policy.
        const after = await readInterfaceFirewall(ctx, serverId, mac);
        if (!after || !policyInUseBy(after, policyId)) return { success: false, error: `Verification failed — interface ${mac} does not reference policy ${policyId}.` };
        return { success: true, applied: true, verified: true, details: { policyId, mac, name: description } };
      }

      // Disabled — verify the policy exists.
      const after = await fetchPolicies(ctx, userId);
      if (!after?.get(policyId)) return { success: false, error: `Verification failed — policy ${policyId} not found after create.` };
      return { success: true, applied: true, verified: true, details: { policyId, mac, name: description, attached: false } };
    } catch (err) {
      return failureResult(err);
    }
  },
};

const firewallRuleUpdateAction: ActionDescriptor<ScpActionContext> = {
  id: 'firewall.rule.update',
  label: 'Update firewall rule',
  description:
    'Patches the first rule of a policy (canonical fields) and rewrites the policy. Any additional rules are preserved verbatim. `description` renames the policy too. Toggle owns enable/disable — `enabled` is ignored here.',
  module: 'Firewall',
  riskLevel: 'write',
  deviceCount: 1,
  inputSchema: {
    vendorRuleId: { type: 'string', required: true, minLength: 1, maxLength: 128, description: 'Rule identity — scp:<policyId>:<MAC> (from firewall.rules.read)' },
    description: { type: 'string', maxLength: 255, description: 'New policy name (+ the first rule description)' },
    action: { type: 'string', enum: ['allow', 'deny'], description: 'New rule action — allow | deny' },
    protocol: { type: 'string', enum: ['tcp', 'udp', 'icmp', 'icmpv6'], description: 'New rule protocol' },
    sourceIp: { type: 'string', maxLength: 128, description: 'New source matcher ("" clears it)' },
    destIp: { type: 'string', maxLength: 128, description: 'New destination matcher ("" clears it)' },
    sourcePort: { type: 'string', maxLength: 32, description: 'New source port(s) ("" clears it)' },
    destPort: { type: 'string', maxLength: 32, description: 'New destination port(s) ("" clears it)' },
  },
  async execute(ctx, input) {
    const identity = parseIdentity(input['vendorRuleId']);
    if (!identity) return { success: false, error: 'Invalid vendorRuleId — expected form scp:<policyId>:<MAC> (from firewall.rules.read).' };

    const userId = await requireUserId(ctx);
    if (userId === null) return { success: false, error: 'Could not resolve the SCP user id for this token.' };

    const policies = await fetchPolicies(ctx, userId);
    if (!policies) return { success: false, error: 'Could not read the firewall policies.' };
    const policy = policies.get(identity.policyId);
    if (!policy) return { success: false, error: `Policy ${identity.policyId} not found.` };

    const existing = policy.rules?.[0];
    const { rule, error } = buildRule(input, existing);
    if (error || !rule) return { success: false, error: error ?? 'Nothing to change — provide at least one field.' };

    const name = policyName(input, policy);
    if (!name) return { success: false, error: 'description is required when the policy has no name.' };

    const rules = [rule, ...(policy.rules?.slice(1) ?? [])];

    // Nothing-to-change guard — compare the effective rule + name against the current policy.
    const nameChanged = name !== policy.name;
    const ruleChanged = JSON.stringify(rule) !== JSON.stringify(existing ?? null);
    if (!nameChanged && !ruleChanged) return { success: true, applied: false, verified: true, details: { noChange: true, policyId: policy.id } };

    try {
      await ctx.client.updateFirewallPolicy(userId, policy.id, { name, description: typeof input['description'] === 'string' ? input['description'].trim() || undefined : undefined, rules });
      const after = await fetchPolicies(ctx, userId);
      const afterPolicy = after?.get(identity.policyId);
      if (!afterPolicy) return { success: false, error: `Verification failed — policy ${identity.policyId} gone after update.` };
      if (nameChanged && afterPolicy.name !== name) return { success: false, error: `Verification failed — policy name is ${afterPolicy.name}, expected ${name}.` };
      return { success: true, applied: true, verified: true, details: { policyId: policy.id, name } };
    } catch (err) {
      return failureResult(err);
    }
  },
};

const firewallRuleToggleAction: ActionDescriptor<ScpActionContext> = {
  id: 'firewall.rule.toggle',
  label: 'Enable / disable firewall rule',
  description: 'Ensures the interface’s policy set contains (enabled) or excludes (disabled) the policy. Verification = re-read the interface’s firewall.',
  module: 'Firewall',
  riskLevel: 'write',
  deviceCount: 1,
  retryOnDispatchFailure: false,
  inputSchema: {
    vendorRuleId: { type: 'string', required: true, minLength: 1, maxLength: 128, description: 'Rule identity — scp:<policyId>:<MAC> (from firewall.rules.read)' },
    enabled: { type: 'boolean', required: true, description: 'New enabled state' },
  },
  async execute(ctx, input) {
    const identity = parseIdentity(input['vendorRuleId']);
    if (!identity) return { success: false, error: 'Invalid vendorRuleId — expected form scp:<policyId>:<MAC>.' };
    if (typeof input['enabled'] !== 'boolean') return { success: false, error: 'enabled must be a boolean.' };

    const serverId = await resolveServerId(ctx, input);
    if (serverId === null) return { success: false, error: 'Could not resolve an SCP server for this action.' };

    try {
      const fw = await readInterfaceFirewall(ctx, serverId, identity.mac);
      if (!fw) return { success: false, error: `Could not read the current firewall state for ${identity.mac}.` };
      const userPolicies = policyRefs(fw, 'userPolicies');
      const copiedPolicies = policyRefs(fw, 'copiedPolicies');
      const inSet = userPolicies.includes(identity.policyId);

      // A copied/shared policy cannot be detached via this action — it is
      // managed by the shared-policy operator, not the interface.
      if (!inSet && copiedPolicies.includes(identity.policyId)) {
        return { success: false, error: `Policy ${identity.policyId} is a shared/copied policy — detach it in the SCP UI; the canonical actions only manage user policies.` };
      }

      if (input['enabled'] === true && !inSet) {
        const task = await ctx.client.putInterfaceFirewall(serverId, identity.mac, { userPolicies: [...userPolicies, identity.policyId], copiedPolicies, active: fw.active !== false });
        const taskRes = await waitForTask(ctx.client, task);
        if (!taskRes.ok) return { success: false, error: 'Policy attach task did not reach FINISHED.' };
      } else if (input['enabled'] === false && inSet) {
        const task = await ctx.client.putInterfaceFirewall(serverId, identity.mac, { userPolicies: userPolicies.filter((id) => id !== identity.policyId), copiedPolicies, active: fw.active !== false });
        const taskRes = await waitForTask(ctx.client, task);
        if (!taskRes.ok) return { success: false, error: 'Policy detach task did not reach FINISHED.' };
      }

      // Verify — the interface's policy set reflects the desired state.
      const after = await readInterfaceFirewall(ctx, serverId, identity.mac);
      if (!after) return { success: false, error: 'Verification failed — could not re-read the interface firewall.' };
      const afterSet = policyRefs(after, 'userPolicies').includes(identity.policyId);
      if (input['enabled'] === true && !afterSet) return { success: false, error: 'Verification failed — policy not present after toggle.' };
      if (input['enabled'] === false && afterSet) return { success: false, error: 'Verification failed — policy still present after toggle.' };
      const alreadyInDesired = (input['enabled'] === true && inSet) || (input['enabled'] === false && !inSet);
      return { success: true, applied: !alreadyInDesired, verified: true, details: { policyId: identity.policyId, mac: identity.mac, enabled: input['enabled'] } };
    } catch (err) {
      return failureResult(err);
    }
  },
};

const firewallRuleDeleteAction: ActionDescriptor<ScpActionContext> = {
  id: 'firewall.rule.delete',
  label: 'Delete firewall rule',
  description:
    'Deletes the policy backing a rule — only when NO interface on the resolved server references it. Otherwise fails with the in-use interface list.',
  module: 'Firewall',
  riskLevel: 'dangerous',
  deviceCount: 1,
  retryOnDispatchFailure: false,
  inputSchema: {
    vendorRuleId: { type: 'string', required: true, minLength: 1, maxLength: 128, description: 'Rule identity — scp:<policyId>:<MAC> (from firewall.rules.read)' },
    serverId: { type: 'number', min: 1, description: 'SCP server id (defaults to the account’s first server)' },
  },
  async execute(ctx, input) {
    const identity = parseIdentity(input['vendorRuleId']);
    if (!identity) return { success: false, error: 'Invalid vendorRuleId — expected form scp:<policyId>:<MAC>.' };

    const userId = await requireUserId(ctx);
    if (userId === null) return { success: false, error: 'Could not resolve the SCP user id for this token.' };

    const serverId = await resolveServerId(ctx, input);
    if (serverId === null) return { success: false, error: 'Could not resolve an SCP server for this action.' };

    try {
      // In-use check — every interface on the resolved server.
      const interfaces = await ctx.client.getInterfaces(serverId, false);
      const inUse: string[] = [];
      for (const iface of interfaces) {
        if (!iface.mac) continue;
        const mac = normalizeMac(iface.mac);
        if (!mac) continue;
        const fw = await readInterfaceFirewall(ctx, serverId, mac);
        if (fw && policyInUseBy(fw, identity.policyId)) inUse.push(mac);
      }
      if (inUse.length > 0) {
        return { success: false, error: `Policy ${identity.policyId} is still referenced by ${inUse.length} interface(s) (${inUse.join(', ')}) — detach it (firewall.rule.toggle) before deleting.` };
      }

      await ctx.client.deleteFirewallPolicy(userId, identity.policyId);
      // Verify — the policy is gone.
      const after = await fetchPolicies(ctx, userId);
      if (after?.get(identity.policyId)) return { success: false, error: `Verification failed — policy ${identity.policyId} still present after delete.` };
      return { success: true, applied: true, verified: true, details: { policyId: identity.policyId } };
    } catch (err) {
      return failureResult(err);
    }
  },
};

export const CANONICAL_FIREWALL_ACTIONS: ActionDescriptor<ScpActionContext>[] = [
  firewallRuleAddAction,
  firewallRuleUpdateAction,
  firewallRuleToggleAction,
  firewallRuleDeleteAction,
];
