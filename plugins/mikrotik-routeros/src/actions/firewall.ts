/**
 * Firewall-module actions for RouterOS (verified live on 7.21 LTS).
 *
 * RouterOS firewall rules have NO name field — the `comment` property is the
 * only human-manageable identifier, so every rule this plugin creates carries
 * one (as `description` in the canonical input, written as the rule's `comment`)
 * and update/toggle/delete address rules by `vendorRuleId` (the `.id`).
 *
 * Tables (all verified): /ip/firewall/filter, /ip/firewall/nat,
 * /ip/firewall/address-list (fields: `list`, `address`). Writes apply
 * IMMEDIATELY — there is no staged model; every write is verified by re-read.
 *
 * Canonical contract (Phase 1): `description` ↔ comment, `enabled` ↔ disabled
 * (inverted), `scope` ↔ chain, `sourceIp`/`destIp` ↔ src-address/dst-address,
 * `sourcePort`/`destPort` ↔ src-port/dst-port, `action` ↔ native action
 * (accept/drop/reject/…). `table` is required on add (filter vs nat) and
 * `chain`/`table` is required via `scope`. The old `ruleId`/`comment`/
 * `srcAddress`/`dstAddress`/`srcPort`/`dstPort`/`disabled`/`comment` fields
 * were removed — the webapp only sees the canonical shape.
 */

import { fetchLiveConnections } from '../hostStates';
import { rosNumber, rosString } from '../routerosClient';
import type { ActionContext, ActionDescriptor } from './types';

type Row = Record<string, unknown>;

const RULE_TABLES: Array<{ table: string; kind: 'filter' | 'nat' }> = [
  { table: '/ip/firewall/filter', kind: 'filter' },
  { table: '/ip/firewall/nat', kind: 'nat' },
];

/** Normalizes one raw rule row to the unified shape. */
function normalizeRule(row: Row, kind: 'filter' | 'nat'): Record<string, unknown> {
  return {
    ruleId: rosString(row, ['.id']) ?? null,
    table: kind,
    chain: rosString(row, ['chain']) ?? null,
    action: rosString(row, ['action']) ?? null,
    protocol: rosString(row, ['protocol']) ?? '',
    srcAddress: rosString(row, ['src-address', 'src-address-list']) ?? '',
    dstAddress: rosString(row, ['dst-address', 'dst-address-list']) ?? '',
    srcPort: rosString(row, ['src-port']) ?? '',
    dstPort: rosString(row, ['dst-port']) ?? '',
    inInterface: rosString(row, ['in-interface']) ?? '',
    outInterface: rosString(row, ['out-interface']) ?? '',
    toAddresses: rosString(row, ['to-addresses']) ?? '',
    toPorts: rosString(row, ['to-ports']) ?? '',
    comment: rosString(row, ['comment']) ?? '',
    disabled: rosString(row, ['disabled']) === 'true',
  };
}

/** Finds a rule by .id or (unique) comment across both tables.
 *  Note: `findRule` resolves by comment only when `ruleId` is empty — for
 *  rename-in-place operations callers should always pass a `ruleId`. */
async function findRule(ctx: ActionContext, ruleId?: string, comment?: string): Promise<{ row: Row; table: string; kind: 'filter' | 'nat' } | null> {
  for (const { table, kind } of RULE_TABLES) {
    const rows = await ctx.client.get<Row[]>(table).catch(() => [] as Row[]);
    if (ruleId) {
      const hit = rows.find((r) => rosString(r, ['.id']) === ruleId);
      if (hit) return { row: hit, table, kind };
    } else if (comment) {
      const hits = rows.filter((r) => rosString(r, ['comment']) === comment);
      if (hits.length >= 1) return { row: hits[0], table, kind };
    }
  }
  return null;
}

// --- firewall.rules.read ---------------------------------------------------------------------------

export const firewallRulesReadAction: ActionDescriptor = {
  id: 'firewall.rules.read',
  label: 'Read firewall rules (filter + NAT)',
  description: "Lists all filter and NAT rules (/ip/firewall/filter, /ip/firewall/nat) with matchers, actions and enabled state.",
  module: 'Firewall',
  riskLevel: 'read',
  deviceCount: 1,
  inputSchema: {},
  execute: async (ctx) => {
    const results = await Promise.all(RULE_TABLES.map(({ table }) => ctx.client.get<Row[]>(table).catch(() => [] as Row[])));
    const rules: Array<Record<string, unknown>> = [];
    results.forEach((rows, i) => {
      for (const r of rows) rules.push(normalizeRule(r, RULE_TABLES[i].kind));
    });
    return { success: true, details: { rules } };
  },
};

// --- firewall.rule.add -------------------------------------------------------------------------------

export const firewallRuleAddAction: ActionDescriptor = {
  id: 'firewall.rule.add',
  label: 'Add a firewall rule (filter or NAT)',
  description: "Adds one filter or NAT rule. The `description` is REQUIRED — RouterOS firewall rules have no name field, so the description is written as the rule's `comment` (the rule's identity). Idempotent — an existing rule with the same comment is left untouched; new rules are appended at the END of the chain.",
  module: 'Firewall',
  riskLevel: 'write',
  deviceCount: 1,
  inputSchema: {
    table: { type: 'string', required: true, enum: ['filter', 'nat'], description: "Which firewall — `filter` (packet filter) or `nat`" },
    scope: { type: 'string', required: true, description: "Chain name (filter: input/forward/output; nat: prerouting/dstnat/srcnat/postrouting)" },
    action: { type: 'string', required: true, description: "Action — accept | drop | reject | dst-nat | src-nat | ..." },
    description: { type: 'string', required: true, minLength: 1, maxLength: 256, description: "Rule identity — unique per device; written as `comment`" },
    enabled: { type: 'boolean', description: 'Enabled (default: true — omit to create an enabled rule)' },
    protocol: { type: 'string', description: "Protocol (tcp/udp/icmp or number)" },
    sourceIp: { type: 'string', description: "Source address/CIDR or address-list name" },
    destIp: { type: 'string', description: "Destination address/CIDR or address-list name" },
    sourcePort: { type: 'string', description: "Source port(s)" },
    destPort: { type: 'string', description: "Destination port(s)" },
    inInterface: { type: 'string', description: "Incoming interface (filter only)" },
    outInterface: { type: 'string', description: "Outgoing interface (filter only)" },
    toAddresses: { type: 'string', description: "NAT target address(es) (dst-nat/src-nat, REQUIRED for dst-nat)" },
    toPorts: { type: 'string', description: "NAT target port(s) (dst-nat only)" },
  },
  execute: async (ctx, input) => {
    const table = String(input.table ?? '').trim();
    const entry = RULE_TABLES.find((t) => t.kind === table);
    if (!entry) return { success: false, error: "`table` must be 'filter' or 'nat'." };

    const comment = String(input.description ?? '').trim();
    if (!comment) return { success: false, error: '`description` is required — RouterOS firewall rules have no name field; the description is written as the rule\'s `comment` identity.' };

    const body: Record<string, unknown> = {
      chain: String(input.scope ?? '').trim(),
      action: String(input.action ?? '').trim(),
      comment,
    };
    if (!body.chain) return { success: false, error: '`scope` (the chain) is required.' };
    if (!body.action) return { success: false, error: '`action` is required.' };

    // NAT sanity — dst-nat needs a target.
    if (body.action === 'dst-nat' && !input.toAddresses) return { success: false, error: "NAT action `dst-nat` requires `toAddresses`." };
    if (body.action === 'src-nat' && input.toPorts) return { success: false, error: '`toPorts` is only valid for dst-nat rules.' };

    const rosFields: Array<[string, string]> = [
      ['protocol', 'protocol'],
      ['sourceIp', 'src-address'],
      ['destIp', 'dst-address'],
      ['sourcePort', 'src-port'],
      ['destPort', 'dst-port'],
      ['inInterface', 'in-interface'],
      ['outInterface', 'out-interface'],
      ['toAddresses', 'to-addresses'],
      ['toPorts', 'to-ports'],
    ];
    for (const [key, rosKey] of rosFields) {
      const v = typeof input[key] === 'string' ? (input[key] as string).trim() : '';
      if (v) body[rosKey] = v;
    }

    // Enabled defaults to true — an explicit `enabled: false` writes disabled: true.
    if (input.enabled === false) body['disabled'] = true;

    // Idempotency — same comment already exists.
    const rows = await ctx.client.get<Row[]>(entry.table).catch(() => [] as Row[]);
    const existing = rows.find((r) => rosString(r, ['comment']) === comment);
    if (existing) {
      return { success: true, applied: false, verified: true, details: { skipped: `rule with comment "${comment}" already exists (${entry.table} .id ${rosString(existing, ['.id'])})` } };
    }

    try {
      await ctx.client.put(entry.table, body);
    } catch (e) {
      return { success: false, error: `Adding firewall rule failed: ${e instanceof Error ? e.message : String(e)}` };
    }

    const after = (await ctx.client.get<Row[]>(entry.table).catch(() => [] as Row[])).find((r) => rosString(r, ['comment']) === comment);
    if (!after) return { success: false, error: `Verification failed — rule "${comment}" not present after create.` };
    return { success: true, applied: true, verified: true, details: normalizeRule(after, entry.kind) } as const;
  },
};

// --- firewall.rule.update -------------------------------------------------------------------------------

export const firewallRuleUpdateAction: ActionDescriptor = {
  id: 'firewall.rule.update',
  label: 'Update a firewall rule',
  description: "Updates an existing filter/NAT rule's matchers, action or enabled state. Identify the rule by `vendorRuleId` (from firewall.rules.read). Only the fields you provide are changed — a partial patch. Renaming the rule means changing its `description` (comment); do that deliberately.",
  module: 'Firewall',
  riskLevel: 'write',
  deviceCount: 1,
  inputSchema: {
    vendorRuleId: { type: 'string', required: true, minLength: 1, maxLength: 128, description: "Rule .id (from firewall.rules.read)" },
    description: { type: 'string', description: "New rule identity — maps to the rule's `comment` (rename)" },
    enabled: { type: 'boolean', description: "New enabled state — omit to leave it unchanged" },
    action: { type: 'string', description: "New action" },
    protocol: { type: 'string', description: "New protocol matcher" },
    sourceIp: { type: 'string', description: "New source matcher" },
    destIp: { type: 'string', description: "New destination matcher" },
    sourcePort: { type: 'string', description: "New source port matcher" },
    destPort: { type: 'string', description: "New destination port matcher" },
    scope: { type: 'string', description: "New chain (filter: input/forward/output; nat: …)" },
    inInterface: { type: 'string', description: "New incoming interface matcher (filter only)" },
    outInterface: { type: 'string', description: "New outgoing interface matcher (filter only)" },
    toAddresses: { type: 'string', description: "New NAT target address(es) (dst-nat/src-nat)" },
    toPorts: { type: 'string', description: "New NAT target port(s) (dst-nat only)" },
  },
  execute: async (ctx, input) => {
    const vendorRuleId = typeof input.vendorRuleId === 'string' && input.vendorRuleId.trim() ? input.vendorRuleId.trim() : undefined;
    if (!vendorRuleId) return { success: false, error: "Identify the rule by `vendorRuleId` (from firewall.rules.read)." };

    const found = await findRule(ctx, vendorRuleId);
    if (!found) return { success: false, error: `No firewall rule found (vendorRuleId=${vendorRuleId}) — run firewall.rules.read to list them.` };

    const body: Record<string, unknown> = {};
    const rosFields: Array<[string, string]> = [
      ['action', 'action'],
      ['protocol', 'protocol'],
      ['sourceIp', 'src-address'],
      ['destIp', 'dst-address'],
      ['sourcePort', 'src-port'],
      ['destPort', 'dst-port'],
      ['inInterface', 'in-interface'],
      ['outInterface', 'out-interface'],
      ['toAddresses', 'to-addresses'],
      ['toPorts', 'to-ports'],
    ];
    for (const [key, rosKey] of rosFields) {
      const v = typeof input[key] === 'string' ? (input[key] as string).trim() : '';
      if (v) body[rosKey] = v;
    }
    if (typeof input.scope === 'string' && input.scope.trim()) body['chain'] = input.scope.trim();
    if (typeof input.description === 'string' && input.description.trim()) body['comment'] = input.description.trim();
    if (typeof input.enabled === 'boolean') body['disabled'] = !input.enabled;
    if (Object.keys(body).length === 0) return { success: false, error: 'Nothing to update — provide at least one field.' };

    const id = rosString(found.row, ['.id']);
    if (!id) return { success: false, error: `Rule has no .id — cannot update it.` };
    try {
      await ctx.client.patch(`${found.table}/${id}`, body);
    } catch (e) {
      return { success: false, error: `Updating firewall rule failed: ${e instanceof Error ? e.message : String(e)}` };
    }

    const after = (await ctx.client.get<Row[]>(found.table).catch(() => [] as Row[])).find((r) => rosString(r, ['.id']) === id);
    if (!after) return { success: false, error: 'Verification failed — rule vanished after update.' };
    for (const [key, rosKey] of rosFields) {
      const v = body[rosKey];
      if (typeof v === 'string' && rosString(after, [rosKey]) !== v) {
        return { success: false, error: `Verification failed — ${rosKey} is "${rosString(after, [rosKey])}" after update.` };
      }
    }
    if (typeof body['chain'] === 'string' && rosString(after, ['chain']) !== body['chain']) {
      return { success: false, error: `Verification failed — chain is "${rosString(after, ['chain'])}" after update.` };
    }
    if (typeof body['disabled'] === 'boolean' && (rosString(after, ['disabled']) === 'true') !== body['disabled']) {
      return { success: false, error: `Verification failed — enabled state is wrong after update.` };
    }
    if (typeof body['comment'] === 'string' && rosString(after, ['comment']) !== body['comment']) {
      return { success: false, error: `Verification failed — comment is "${rosString(after, ['comment'])}" after update.` };
    }
    return { success: true, applied: true, verified: true, details: normalizeRule(after, found.kind) } as const;
  },
};

// --- firewall.rule.toggle -------------------------------------------------------------------------------

export const firewallRuleToggleAction: ActionDescriptor = {
  id: 'firewall.rule.toggle',
  label: "Enable/disable a firewall rule",
  description: "Toggles the `disabled` flag of one filter/NAT rule (identified by `vendorRuleId`). Idempotent — an already-disabled/enabled rule is left untouched.",
  module: 'Firewall',
  riskLevel: 'write',
  deviceCount: 1,
  inputSchema: {
    vendorRuleId: { type: 'string', required: true, minLength: 1, maxLength: 128, description: "Rule .id (from firewall.rules.read)" },
    enabled: { type: 'boolean', required: true, description: 'true = enable the rule, false = disable it' },
  },
  execute: async (ctx, input) => {
    const vendorRuleId = typeof input.vendorRuleId === 'string' && input.vendorRuleId.trim() ? input.vendorRuleId.trim() : undefined;
    if (!vendorRuleId) return { success: false, error: "Identify the rule by `vendorRuleId` (from firewall.rules.read)." };

    const found = await findRule(ctx, vendorRuleId);
    if (!found) return { success: false, error: `No firewall rule found (vendorRuleId=${vendorRuleId}) — run firewall.rules.read to list them.` };

    const wantDisabled = input.enabled === false;
    const currentlyDisabled = rosString(found.row, ['disabled']) === 'true';
    if (currentlyDisabled === wantDisabled) {
      return { success: true, applied: false, verified: true, details: { skipped: `rule already ${wantDisabled ? 'disabled' : 'enabled'}`, vendorRuleId: rosString(found.row, ['.id']) } };
    }

    const id = rosString(found.row, ['.id']);
    if (!id) return { success: false, error: `Rule has no .id — cannot toggle it.` };
    try {
      await ctx.client.patch(`${found.table}/${id}`, { disabled: wantDisabled });
    } catch (e) {
      return { success: false, error: `Toggling firewall rule failed: ${e instanceof Error ? e.message : String(e)}` };
    }

    const after = (await ctx.client.get<Row[]>(found.table).catch(() => [] as Row[])).find((r) => rosString(r, ['.id']) === id);
    if (!after || rosString(after, ['disabled']) === 'true' !== wantDisabled) {
      return { success: false, error: 'Verification failed — rule state unchanged.' };
    }
    return { success: true, applied: true, verified: true, details: normalizeRule(after, found.kind) } as const;
  },
};

// --- firewall.rule.delete -------------------------------------------------------------------------------

export const firewallRuleDeleteAction: ActionDescriptor = {
  id: 'firewall.rule.delete',
  label: 'Delete a firewall rule',
  description: "Removes one filter/NAT rule by `vendorRuleId`. Idempotent — an unknown rule is a no-op.",
  module: 'Firewall',
  riskLevel: 'write',
  deviceCount: 1,
  inputSchema: {
    vendorRuleId: { type: 'string', required: true, minLength: 1, maxLength: 128, description: "Rule .id (from firewall.rules.read)" },
  },
  execute: async (ctx, input) => {
    const vendorRuleId = typeof input.vendorRuleId === 'string' && input.vendorRuleId.trim() ? input.vendorRuleId.trim() : undefined;
    if (!vendorRuleId) return { success: false, error: "Identify the rule by `vendorRuleId` (from firewall.rules.read)." };

    const found = await findRule(ctx, vendorRuleId);
    if (!found) return { success: true, applied: false, verified: true, details: { skipped: `no firewall rule (vendorRuleId=${vendorRuleId})` } };

    const id = rosString(found.row, ['.id']);
    if (!id) return { success: false, error: `Rule has no .id — cannot remove it.` };
    try {
      await ctx.client.delete(`${found.table}/${id}`);
    } catch (e) {
      return { success: false, error: `Deleting firewall rule failed: ${e instanceof Error ? e.message : String(e)}` };
    }

    const after = (await ctx.client.get<Row[]>(found.table).catch(() => [] as Row[])).find((r) => rosString(r, ['.id']) === id);
    if (after) return { success: false, error: 'Verification failed — rule still present.' };
    return { success: true, applied: true, verified: true, details: { deleted: vendorRuleId, table: found.kind } };
  },
};

// --- firewall aliases (/ip/firewall/address-list) -----------------------------------------------------------

export const firewallAliasesReadAction: ActionDescriptor = {
  id: 'firewall.aliases.read',
  label: 'Read address lists (aliases)',
  description: "Lists all firewall address lists (/ip/firewall/address-list) — name → member addresses.",
  module: 'Firewall',
  riskLevel: 'read',
  deviceCount: 1,
  inputSchema: {},
  execute: async (ctx) => {
    const rows = await ctx.client.get<Row[]>('/ip/firewall/address-list').catch(() => [] as Row[]);
    const lists: Record<string, string[]> = {};
    for (const r of rows) {
      const listName = rosString(r, ['list']) ?? '';
      const addr = rosString(r, ['address']) ?? '';
      if (!listName || !addr) continue;
      (lists[listName] ??= []).push(addr);
    }
    return { success: true, details: { lists } };
  },
};

// --- firewall.sessions.read ----------------------------------------------------------------------------

export const firewallSessionsReadAction: ActionDescriptor = {
  id: 'firewall.sessions.read',
  label: 'Read live connections (state table)',
  description: "Lists active connections from /ip/firewall/connection — the router's live stateful-connection table. On-demand snapshot only; never part of the polling path.",
  module: 'Firewall',
  riskLevel: 'read',
  deviceCount: 1,
  inputSchema: { limit: { type: 'number', default: 100, min: 1, max: 500 } },
  execute: async (ctx, input) => {
    const n = Number(input.limit);
    const limit = Math.min(500, Math.max(1, Number.isFinite(n) ? Math.trunc(n) : 100));
    const rows = await fetchLiveConnections(ctx.client, limit);
    if (rows === null) {
      return { success: false, error: 'Could not read the live connection table (/ip/firewall/connection unavailable).' };
    }
    return { success: true, details: { count: rows.length, rows } };
  },
};

/**
 * RouterOS stores an IPv4 `/32` entry as the BARE host (the prefix is dropped —
 * verified live on 7.21 LTS), so exact-string comparisons against stored rows
 * must normalize both sides or every /32 add "fails verification" and its
 * delete can never find it.
 */
function normalizeAddressListEntry(addr: string): string {
  const t = addr.trim();
  return /^(\d{1,3}(?:\.\d{1,3}){3})\/32$/.test(t) ? t.slice(0, -3) : t;
}

export const firewallAliasAddAction: ActionDescriptor = {
  id: 'firewall.alias.add',
  label: "Add an address to a list (alias)",
  description: "Adds one address to a named firewall address list (/ip/firewall/address-list) — the RouterOS equivalent of an alias. Idempotent — an identical entry is left untouched.",
  module: 'Firewall',
  riskLevel: 'write',
  deviceCount: 1,
  inputSchema: {
    name: { type: 'string', required: true, minLength: 1, maxLength: 64, description: "List (alias) name — created on first use" },
    address: { type: 'string', required: true, description: "Address or CIDR to add (e.g. 10.0.0.5/32)" },
  },
  execute: async (ctx, input) => {
    const name = String(input.name ?? '').trim();
    const address = normalizeAddressListEntry(String(input.address ?? ''));

    const rows = await ctx.client.get<Row[]>('/ip/firewall/address-list').catch(() => [] as Row[]);
    if (rows.some((r) => rosString(r, ['list']) === name && normalizeAddressListEntry(rosString(r, ['address']) ?? '') === address)) {
      return { success: true, applied: false, verified: true, details: { skipped: `${name} already contains ${address}` } };
    }

    try {
      await ctx.client.put('/ip/firewall/address-list', { list: name, address });
    } catch (e) {
      return { success: false, error: `Adding ${address} to "${name}" failed: ${e instanceof Error ? e.message : String(e)}` };
    }

    const after = (await ctx.client.get<Row[]>('/ip/firewall/address-list').catch(() => [] as Row[])).find((r) => rosString(r, ['list']) === name && normalizeAddressListEntry(rosString(r, ['address']) ?? '') === address);
    if (!after) return { success: false, error: `Verification failed — ${address} not in "${name}" after add.` };
    return { success: true, applied: true, verified: true, details: { list: name, added: address } };
  },
};

export const firewallAliasDeleteAction: ActionDescriptor = {
  id: 'firewall.alias.delete',
  label: "Remove an address from a list (alias)",
  description: "Removes one address from a named firewall address list. Idempotent — nothing matching is a no-op.",
  module: 'Firewall',
  riskLevel: 'write',
  deviceCount: 1,
  inputSchema: {
    name: { type: 'string', required: true, minLength: 1, maxLength: 64, description: "List (alias) name" },
    address: { type: 'string', required: true, description: "Address or CIDR to remove" },
  },
  execute: async (ctx, input) => {
    const name = String(input.name ?? '').trim();
    const address = normalizeAddressListEntry(String(input.address ?? ''));

    const rows = await ctx.client.get<Row[]>('/ip/firewall/address-list').catch(() => [] as Row[]);
    const mine = rows.filter((r) => rosString(r, ['list']) === name && normalizeAddressListEntry(rosString(r, ['address']) ?? '') === address);
    if (mine.length === 0) return { success: true, applied: false, verified: true, details: { skipped: `${name} does not contain ${address}` } };

    let removed = 0;
    for (const r of mine) {
      const id = rosString(r, ['.id']);
      if (!id) continue;
      await ctx.client.delete(`/ip/firewall/address-list/${id}`).catch(() => undefined);
      removed += 1;
    }

    const after = (await ctx.client.get<Row[]>('/ip/firewall/address-list').catch(() => [] as Row[])).filter((r) => rosString(r, ['list']) === name && normalizeAddressListEntry(rosString(r, ['address']) ?? '') === address);
    if (after.length > 0) return { success: false, error: `Verification failed — ${address} still in "${name}".` };
    return { success: true, applied: true, verified: true, details: { list: name, removed } };
  },
};

export const firewallActions: ActionDescriptor[] = [
  firewallRulesReadAction,
  firewallRuleAddAction,
  firewallRuleUpdateAction,
  firewallRuleToggleAction,
  firewallRuleDeleteAction,
  firewallAliasesReadAction,
  firewallSessionsReadAction,
  firewallAliasAddAction,
  firewallAliasDeleteAction,
];
