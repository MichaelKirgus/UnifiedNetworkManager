import * as fw from '../client/firewall';
import { fetchLiveSessions } from '../client/hostStates';
import { ActionDescriptor } from './types';

/**
 * Firewall actions: filter rules, aliases and NAT rule sets. All writes are
 * STAGED — they modify the configuration but only become active after an
 * explicit `firewall.apply` / reconfigure step (OPNsense's two-phase model).
 */

function dataOf(res: { ok: boolean; data: unknown }): Record<string, unknown> | undefined {
  return res.ok && res.data !== null && typeof res.data === 'object' ? (res.data as Record<string, unknown>) : undefined;
}

/** Extracts the rows[] array from a search response. */
function rowsOf(res: { ok: boolean; data: unknown }): Record<string, unknown>[] {
  const d = dataOf(res);
  return Array.isArray(d?.['rows']) ? (d!['rows'] as Record<string, unknown>[]) : [];
}

/**
 * Maps the canonical (vendor-agnostic) rule input onto the native OPNsense
 * rule object. Only provided fields are written — OPNsense applies partial
 * patches, so unprovided fields keep their current values. `vendorRuleId` is
 * handled by the caller (the action's `execute` passes it to the client call).
 */
function opnsenseRuleFromCanonical(input: Record<string, unknown>): Record<string, unknown> {
  const rule: Record<string, unknown> = {};
  if (typeof input.description === 'string') rule['description'] = input.description;
  if (typeof input.enabled === 'boolean') rule['disabled'] = input.enabled ? '0' : '1';
  if (typeof input.action === 'string' && input.action) {
    // allow/deny map to OPNsense's pass/block; anything else passes through.
    rule['action'] = input.action === 'allow' ? 'pass' : input.action === 'deny' ? 'block' : input.action;
  }
  if (typeof input.protocol === 'string' && input.protocol) rule['protocol'] = input.protocol;
  if (typeof input.sourceIp === 'string') rule['source_net'] = input.sourceIp;
  if (typeof input.destIp === 'string') rule['destination_net'] = input.destIp;
  if (typeof input.sourcePort === 'string') rule['source_port'] = input.sourcePort;
  if (typeof input.destPort === 'string') rule['destination_port'] = input.destPort;
  if (typeof input.scope === 'string') rule['interface'] = input.scope;
  if (typeof input.ipVersion === 'string') {
    rule['ipprotocol'] = input.ipVersion === 'v6' ? 'inet6' : input.ipVersion === 'v4' ? 'inet' : 'inet46';
  }
  return rule;
}

export const firewallActions: ActionDescriptor[] = [
  // --- Reads -----------------------------------------------------------------

  {
    id: 'firewall.rules.read',
    label: 'Read filter rules',
    module: 'Firewall',
    riskLevel: 'read',
    deviceCount: 1,
    inputSchema: { searchPhrase: { type: 'string' } },
    execute: async (ctx, input) => {
      const res = await fw.searchFilterRules(ctx.client, input.searchPhrase ? { searchPhrase: String(input.searchPhrase), current: 1, rowCount: 200 } : undefined);
      return { success: res.ok, details: { rows: rowsOf(res as { ok: boolean; data: unknown }) } };
    },
  },
  {
    id: 'firewall.aliases.read',
    label: 'Read aliases',
    module: 'Firewall',
    riskLevel: 'read',
    deviceCount: 1,
    inputSchema: {},
    execute: async (ctx) => {
      const res = await fw.searchAliases(ctx.client);
      return { success: res.ok, details: { rows: rowsOf(res as { ok: boolean; data: unknown }) } };
    },
  },

  // ------------------------------------------------------------------
  // Live sessions (state-table snapshot — on-demand only, NOT polled)
  // ------------------------------------------------------------------

  {
    id: 'firewall.sessions.read',
    label: 'Read live sessions (state table)',
    module: 'Firewall',
    riskLevel: 'read',
    deviceCount: 1,
    inputSchema: { limit: { type: 'number', default: 100, min: 1, max: 500 } },
    execute: async (ctx, input) => {
      const n = Number(input.limit);
      const limit = Math.min(500, Math.max(1, Number.isFinite(n) ? Math.trunc(n) : 100));
      const res = await fetchLiveSessions(ctx.client, limit);
      if (res === null) {
        return { success: false, error: 'Could not read the live state table (query_states unavailable).' };
      }
      return { success: true, details: { count: res.rows.length, total: res.total, rows: res.rows } };
    },
  },

  // --- Filter rules ------------------------------------------------------------

  {
    id: 'firewall.rule.add',
    label: 'Add filter rule (staged)',
    module: 'Firewall',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: {
      description: { type: 'string', required: false, maxLength: 255, description: 'Rule description / name (OPNsense: rule.description)' },
      enabled: { type: 'boolean', required: false, description: 'Enabled (default: true — pass the rule in an enabled state)' },
      action: { type: 'string', required: false, enum: ['allow', 'deny', 'other'], description: 'allow (pass) | deny (block) | other (vendor-native pass-through)' },
      protocol: { type: 'string', required: false, maxLength: 32, description: 'Protocol (tcp, udp, icmp, …)' },
      sourceIp: { type: 'string', required: false, maxLength: 128, description: 'Source address/CIDR/alias' },
      destIp: { type: 'string', required: false, maxLength: 128, description: 'Destination address/CIDR/alias' },
      sourcePort: { type: 'string', required: false, maxLength: 32, description: 'Source port(s) or range' },
      destPort: { type: 'string', required: false, maxLength: 32, description: 'Destination port(s) or range' },
      scope: { type: 'string', required: false, maxLength: 64, description: 'IF scope label (OPNsense: interface)' },
      ipVersion: { type: 'string', required: false, enum: ['v4', 'v6', 'both'], description: 'IP family' },
    },
    execute: async (ctx, input) => {
      const res = await fw.addFilterRule(ctx.client, opnsenseRuleFromCanonical(input));
      return { success: res.ok, applied: false, details: dataOf(res) ?? {} };
    },
  },
  {
    id: 'firewall.rule.update',
    label: 'Update filter rule (staged)',
    module: 'Firewall',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: {
      vendorRuleId: { type: 'string', required: true, minLength: 1, maxLength: 128, description: 'Rule uuid from firewall.rules.read (vendorRuleId)' },
      description: { type: 'string', required: false, maxLength: 255 },
      enabled: { type: 'boolean', required: false },
      action: { type: 'string', required: false, enum: ['allow', 'deny', 'other'] },
      protocol: { type: 'string', required: false, maxLength: 32 },
      sourceIp: { type: 'string', required: false, maxLength: 128 },
      destIp: { type: 'string', required: false, maxLength: 128 },
      sourcePort: { type: 'string', required: false, maxLength: 32 },
      destPort: { type: 'string', required: false, maxLength: 32 },
      scope: { type: 'string', required: false, maxLength: 64 },
      ipVersion: { type: 'string', required: false, enum: ['v4', 'v6', 'both'] },
    },
    execute: async (ctx, input) => {
      const res = await fw.setFilterRule(ctx.client, String(input.vendorRuleId), opnsenseRuleFromCanonical(input));
      return { success: res.ok, applied: false, details: dataOf(res) ?? {} };
    },
  },
  {
    id: 'firewall.rule.toggle',
    label: 'Enable/disable filter rule (staged)',
    module: 'Firewall',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: {
      vendorRuleId: { type: 'string', required: true, minLength: 1, maxLength: 128, description: 'Rule uuid from firewall.rules.read (vendorRuleId)' },
      enabled: { type: 'boolean', required: true },
    },
    execute: async (ctx, input) => {
      const res = await fw.toggleFilterRule(ctx.client, String(input.vendorRuleId), Boolean(input.enabled));
      return { success: res.ok, applied: false, details: dataOf(res) ?? {} };
    },
  },
  {
    id: 'firewall.rule.delete',
    label: 'Delete filter rule (staged)',
    module: 'Firewall',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: {
      vendorRuleId: { type: 'string', required: true, minLength: 1, maxLength: 128, description: 'Rule uuid from firewall.rules.read (vendorRuleId)' },
    },
    execute: async (ctx, input) => {
      const res = await fw.deleteFilterRule(ctx.client, String(input.vendorRuleId));
      return { success: res.ok, applied: false, details: dataOf(res) ?? {} };
    },
  },
  {
    id: 'firewall.apply',
    label: 'Apply staged firewall changes (reload pf)',
    module: 'Firewall',
    riskLevel: 'write',
    deviceCount: 1,
    inputSchema: {},
    execute: async (ctx) => {
      const res = await fw.applyFilter(ctx.client);
      return { success: res.ok, applied: res.ok, details: dataOf(res) ?? {} };
    },
  },

  // --- Aliases -------------------------------------------------------------------

  {
    id: 'firewall.alias.add',
    label: 'Add alias (staged)',
    module: 'Firewall',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: { item: { type: 'object', required: true, description: 'Alias object (name, address, ...)' } },
    execute: async (ctx, input) => {
      const res = await fw.addAlias(ctx.client, (input.item as Record<string, unknown>) ?? {});
      return { success: res.ok, applied: false, details: dataOf(res) ?? {} };
    },
  },
  {
    id: 'firewall.alias.update',
    label: 'Update alias (staged)',
    module: 'Firewall',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: { uuid: { type: 'string', required: true }, item: { type: 'object', required: true } },
    execute: async (ctx, input) => {
      const res = await fw.setAlias(ctx.client, String(input.uuid), (input.item as Record<string, unknown>) ?? {});
      return { success: res.ok, applied: false, details: dataOf(res) ?? {} };
    },
  },
  {
    id: 'firewall.alias.delete',
    label: 'Delete alias (staged)',
    module: 'Firewall',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: { uuid: { type: 'string', required: true } },
    execute: async (ctx, input) => {
      const res = await fw.deleteAlias(ctx.client, String(input.uuid));
      return { success: res.ok, applied: false, details: dataOf(res) ?? {} };
    },
  },
  {
    id: 'firewall.alias.reconfigure',
    label: 'Apply staged alias changes',
    module: 'Firewall',
    riskLevel: 'write',
    deviceCount: 1,
    inputSchema: {},
    execute: async (ctx) => {
      const res = await fw.reconfigureAliases(ctx.client);
      return { success: res.ok, applied: res.ok, details: dataOf(res) ?? {} };
    },
  },

  // --- NAT (port forwards / source nat / one-to-one / npt) ---------------------------

  ...(['dNat', 'sourceNat', 'oneToOne', 'npt'] as const).flatMap((kind): ActionDescriptor[] => {
    const ops = kind === 'dNat' ? fw.dNat : kind === 'sourceNat' ? fw.sourceNat : kind === 'oneToOne' ? fw.oneToOne : fw.npt;
    const label = kind === 'dNat' ? 'Port forward (DNAT)' : kind === 'sourceNat' ? 'Source NAT' : kind === 'oneToOne' ? 'One-to-one NAT' : 'NPT';
    return [
      {
        id: `firewall.${kind}.read`,
        label: `Read ${label} rules`,
        module: 'Firewall',
        riskLevel: 'read',
        deviceCount: 1,
        inputSchema: {},
        execute: async (ctx) => {
          const res = await ops.search(ctx.client);
          return { success: res.ok, details: { rows: rowsOf(res as { ok: boolean; data: unknown }) } };
        },
      },
      {
        id: `firewall.${kind}.add`,
        label: `Add ${label} rule (staged)`,
        module: 'Firewall',
        riskLevel: 'write',
        staged: true,
        deviceCount: 1,
        inputSchema: { rule: { type: 'object', required: true } },
        execute: async (ctx, input) => {
          const res = await ops.add(ctx.client, (input.rule as Record<string, unknown>) ?? {});
          return { success: res.ok, applied: false, details: dataOf(res) ?? {} };
        },
      },
      {
        id: `firewall.${kind}.update`,
        label: `Update ${label} rule (staged)`,
        module: 'Firewall',
        riskLevel: 'write',
        staged: true,
        deviceCount: 1,
        inputSchema: { uuid: { type: 'string', required: true }, rule: { type: 'object', required: true } },
        execute: async (ctx, input) => {
          const res = await ops.set(ctx.client, String(input.uuid), (input.rule as Record<string, unknown>) ?? {});
          return { success: res.ok, applied: false, details: dataOf(res) ?? {} };
        },
      },
      {
        id: `firewall.${kind}.toggle`,
        label: `Enable/disable ${label} rule (staged)`,
        module: 'Firewall',
        riskLevel: 'write',
        staged: true,
        deviceCount: 1,
        inputSchema: { uuid: { type: 'string', required: true }, enabled: { type: 'boolean', required: true } },
        execute: async (ctx, input) => {
          const res = await ops.toggle(ctx.client, String(input.uuid), Boolean(input.enabled));
          return { success: res.ok, applied: false, details: dataOf(res) ?? {} };
        },
      },
      {
        id: `firewall.${kind}.delete`,
        label: `Delete ${label} rule (staged)`,
        module: 'Firewall',
        riskLevel: 'write',
        staged: true,
        deviceCount: 1,
        inputSchema: { uuid: { type: 'string', required: true } },
        execute: async (ctx, input) => {
          const res = await ops.del(ctx.client, String(input.uuid));
          return { success: res.ok, applied: false, details: dataOf(res) ?? {} };
        },
      },
    ];
  }),
];
