import { pollUntil } from '@unm/plugin-sdk';
import * as fw from '../client/firewall';
import type { NatOps } from '../client/firewall';
import { fetchLiveSessions } from '../client/hostStates';
import { ActionResult, ActionContext, ActionDescriptor } from './types';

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

// --- Verification (config re-read) ---------------------------------------------
//
// OPNsense answers HTTP 200 with {result:'failed'} on validation errors, and a
// staged write can silently not take — so `success` alone never proves the
// change landed. The helpers below re-read the rule list and report `verified`
// honestly. Two invariants: a failed search read is NEVER "state absent"
// (absence requires an affirmative ok read), and every poll is bounded.

/** Bounded re-read window. Staged config writes are synchronous — the first
 *  probe normally confirms; the window only absorbs transient read errors. */
const VERIFY_OPTS = { timeoutMs: 10_000, intervalMs: 1_000 };

/** All current filter-rule rows — same source as firewall.rules.read.
 *  Returns null when the search read itself fails (NOT "no rules"). */
async function ruleRows(ctx: ActionContext): Promise<Record<string, unknown>[] | null> {
  const res = await fw.searchFilterRules(ctx.client);
  return res.ok ? rowsOf(res as { ok: boolean; data: unknown }) : null;
}

function findRow(rows: Record<string, unknown>[], uuid: string): Record<string, unknown> | null {
  return rows.find((r) => String(r['uuid'] ?? '') === uuid) ?? null;
}

/** True when every non-empty written key matches the row (string-normalized).
 *  Empty/undefined written values are skipped — they were not written. */
function matchesWritten(row: Record<string, unknown>, written: Record<string, unknown>): boolean {
  return Object.entries(written).every(([k, v]) => {
    if (v === undefined || v === null || v === '') return true;
    return String(row[k] ?? '') === String(v);
  });
}

/** Bounded confirm: rule present AND written fields match. The probe yields a
 *  boolean "confirmed"; the SDK pollUntil's isDone predicate is identity on it. */
function confirmRuleWritten(ctx: ActionContext, uuid: string, written: Record<string, unknown>) {
  return pollUntil(
    async () => {
      const rows = await ruleRows(ctx);
      if (rows === null) return false;
      const row = findRow(rows, uuid);
      return row !== null && matchesWritten(row, written);
    },
    (confirmed) => confirmed,
    VERIFY_OPTS,
  );
}

/** Bounded confirm: rule ABSENT. Requires an affirmative ok search — a failed
 *  read returns false (not "absent"), so an API error never fakes verification. */
function confirmRuleAbsent(ctx: ActionContext, uuid: string) {
  return pollUntil(
    async () => {
      const rows = await ruleRows(ctx);
      return rows !== null && findRow(rows, uuid) === null;
    },
    (confirmed) => confirmed,
    VERIFY_OPTS,
  );
}

/** Pre/post uuid-set integrity for apply-class actions. null = read failed/unavailable. */
async function snapshotRuleUuids(ctx: ActionContext): Promise<string[] | null> {
  const rows = await ruleRows(ctx);
  return rows === null ? null : rows.map((r) => String(r['uuid'] ?? '')).filter(Boolean);
}

/** Order-independent uuid-set equality: apply confirms the rule SET is
 *  unchanged, not its row ordering — a concurrent reorder must not fail a
 *  plan that applied. */
function sameUuidSet(a: string[], b: string[]): boolean {
  return [...a].sort().join('\u0001') === [...b].sort().join('\u0001');
}

// --- Alias verification (same invariants, alias config source) ----------------
//
// Alias rows carry `uuid` just like rule rows, so findRow/matchesWritten/
// rowsOf are reused as-is — only the search endpoint differs.

/** All current alias rows — same source as firewall.aliases.read.
 *  Returns null when the search read itself fails (NOT "no aliases"). */
async function aliasRows(ctx: ActionContext): Promise<Record<string, unknown>[] | null> {
  const res = await fw.searchAliases(ctx.client);
  return res.ok ? rowsOf(res as { ok: boolean; data: unknown }) : null;
}

/** Bounded confirm: alias present AND written fields match. */
function confirmAliasWritten(ctx: ActionContext, uuid: string, written: Record<string, unknown>) {
  return pollUntil(
    async () => {
      const rows = await aliasRows(ctx);
      if (rows === null) return false;
      const row = findRow(rows, uuid);
      return row !== null && matchesWritten(row, written);
    },
    (confirmed) => confirmed,
    VERIFY_OPTS,
  );
}

/** Bounded confirm: alias ABSENT. Requires an affirmative ok search — a failed
 *  read returns false (not "absent"), so an API error never fakes verification. */
function confirmAliasAbsent(ctx: ActionContext, uuid: string) {
  return pollUntil(
    async () => {
      const rows = await aliasRows(ctx);
      return rows !== null && findRow(rows, uuid) === null;
    },
    (confirmed) => confirmed,
    VERIFY_OPTS,
  );
}

/** Pre/post alias-uuid-set integrity for reconfigure-class actions.
 *  null = read failed/unavailable. */
async function snapshotAliasUuids(ctx: ActionContext): Promise<string[] | null> {
  const rows = await aliasRows(ctx);
  return rows === null ? null : rows.map((r) => String(r['uuid'] ?? '')).filter(Boolean);
}

/** Shared success return for confirmed staged mutations: { success:true,
 *  applied:false, verified:true, details:{…data, uuid} }. Extracted once for
 *  the alias family (and reusable by the rule family) instead of repeating
 *  the shape at every call site. */
function mutationVerified(data: Record<string, unknown>, uuid: string): ActionResult {
  return { success: true, applied: false, verified: true, details: { ...data, uuid } };
}

// --- NAT verification (same invariants, per-kind config source) -----------------
//
// The four NAT families (dNat/sourceNat/oneToOne/npt) share one CRUD shape, so
// a single parameterized helper set covers all 16 generated write actions. NAT
// rows carry `uuid` just like rule/alias rows, so findRow/matchesWritten/rowsOf
// are reused as-is — only the search endpoint (the per-kind NatOps) differs.

/** All rows of one NAT family — same source as firewall.${kind}.read.
 *  Returns null when the search read itself fails (NOT "no rules"). */
async function natRows(ops: NatOps, ctx: ActionContext): Promise<Record<string, unknown>[] | null> {
  const res = await ops.search(ctx.client);
  return res.ok ? rowsOf(res as { ok: boolean; data: unknown }) : null;
}

/** Bounded confirm: NAT rule present AND written fields match. */
function confirmNatWritten(ops: NatOps, ctx: ActionContext, uuid: string, written: Record<string, unknown>) {
  return pollUntil(
    async () => {
      const rows = await natRows(ops, ctx);
      if (rows === null) return false;
      const row = findRow(rows, uuid);
      return row !== null && matchesWritten(row, written);
    },
    (confirmed) => confirmed,
    VERIFY_OPTS,
  );
}

/** Bounded confirm: NAT rule ABSENT. Requires an affirmative ok search — a
 *  failed read returns false (not "absent"), so an API error never fakes
 *  verification. */
function confirmNatAbsent(ops: NatOps, ctx: ActionContext, uuid: string) {
  return pollUntil(
    async () => {
      const rows = await natRows(ops, ctx);
      return rows !== null && findRow(rows, uuid) === null;
    },
    (confirmed) => confirmed,
    VERIFY_OPTS,
  );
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
      const vendorRule = opnsenseRuleFromCanonical(input);
      const res = await fw.addFilterRule(ctx.client, vendorRule);
      if (!res.ok) return { success: false, applied: false, details: dataOf(res) ?? {} };
      const data = dataOf(res) ?? {};
      const uuid = typeof data['uuid'] === 'string' ? (data['uuid'] as string) : undefined;
      if (!uuid) {
        return {
          success: false, applied: false, details: data,
          error: 'Verification failed — add response carried no uuid; cannot re-read the new rule.',
        };
      }
      const wait = await confirmRuleWritten(ctx, uuid, vendorRule);
      if (!wait.ok) {
        return {
          success: false, applied: false, details: { ...data, uuid },
          error: `Verification failed — rule ${uuid} not confirmed in the firewall config after create.`,
        };
      }
      return { success: true, applied: false, verified: true, details: { ...data, uuid } };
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
      const id = String(input.vendorRuleId);
      const vendorRule = opnsenseRuleFromCanonical(input);
      const res = await fw.setFilterRule(ctx.client, id, vendorRule);
      if (!res.ok) return { success: false, applied: false, details: dataOf(res) ?? {} };
      const data = dataOf(res) ?? {};
      const wait = await confirmRuleWritten(ctx, id, vendorRule);
      if (!wait.ok) {
        return {
          success: false, applied: false, details: { ...data, uuid: id },
          error: `Verification failed — rule ${id} fields not confirmed after update.`,
        };
      }
      return { success: true, applied: false, verified: true, details: { ...data, uuid: id } };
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
      const id = String(input.vendorRuleId);
      const enabled = Boolean(input.enabled);
      const res = await fw.toggleFilterRule(ctx.client, id, enabled);
      if (!res.ok) return { success: false, applied: false, details: dataOf(res) ?? {} };
      const data = dataOf(res) ?? {};
      const wait = await confirmRuleWritten(ctx, id, { disabled: enabled ? '0' : '1' });
      if (!wait.ok) {
        return {
          success: false, applied: false, details: { ...data, uuid: id },
          error: `Verification failed — rule ${id} enabled state not confirmed after toggle.`,
        };
      }
      return { success: true, applied: false, verified: true, details: { ...data, uuid: id } };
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
      const id = String(input.vendorRuleId);
      const res = await fw.deleteFilterRule(ctx.client, id);
      if (!res.ok) return { success: false, applied: false, details: dataOf(res) ?? {} };
      const data = dataOf(res) ?? {};
      const wait = await confirmRuleAbsent(ctx, id);
      if (!wait.ok) {
        return {
          success: false, applied: false, details: { ...data, uuid: id },
          error: `Verification failed — rule ${id} still present after delete.`,
        };
      }
      return { success: true, applied: false, verified: true, details: { ...data, uuid: id } };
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
      // Best-effort pre-capture BEFORE the apply; the post-capture proves the
      // rule SET survived the reload. Apply-class is SOFT-verified: a concurrent
      // edit must not fail a plan that applied — report verified:false + a note.
      const pre = await snapshotRuleUuids(ctx);
      const res = await fw.applyFilter(ctx.client);
      const data = dataOf(res) ?? {};
      if (!res.ok) return { success: false, applied: false, details: data };
      const post = await snapshotRuleUuids(ctx);
      const verified = res.ok && post !== null && (pre === null || sameUuidSet(pre, post));
      if (!verified) {
        return {
          success: true,
          applied: res.ok,
          verified: false,
          details: {
            ...data,
            before: { uuids: pre },
            after: { uuids: post },
            verification: 'rule set changed during/after apply (or read unavailable) — possible concurrent edit',
          },
        };
      }
      return {
        success: true,
        applied: res.ok,
        verified: true,
        details: { ...data, before: { uuids: pre }, after: { uuids: post } },
      };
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
      const item = (input.item as Record<string, unknown>) ?? {};
      const res = await fw.addAlias(ctx.client, item);
      if (!res.ok) return { success: false, applied: false, details: dataOf(res) ?? {} };
      const data = dataOf(res) ?? {};
      const uuid = typeof data['uuid'] === 'string' ? (data['uuid'] as string) : undefined;
      if (!uuid) {
        return {
          success: false, applied: false, details: data,
          error: 'Verification failed — add response carried no uuid; cannot re-read the new alias.',
        };
      }
      const wait = await confirmAliasWritten(ctx, uuid, item);
      if (!wait.ok) {
        return {
          success: false, applied: false, details: { ...data, uuid },
          error: `Verification failed — alias ${uuid} not confirmed in the firewall config after create.`,
        };
      }
      return mutationVerified(data, uuid);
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
      const id = String(input.uuid);
      const item = (input.item as Record<string, unknown>) ?? {};
      const res = await fw.setAlias(ctx.client, id, item);
      if (!res.ok) return { success: false, applied: false, details: dataOf(res) ?? {} };
      const data = dataOf(res) ?? {};
      const wait = await confirmAliasWritten(ctx, id, item);
      if (!wait.ok) {
        return {
          success: false, applied: false, details: { ...data, uuid: id },
          error: `Verification failed — alias ${id} fields not confirmed after update.`,
        };
      }
      return mutationVerified(data, id);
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
      const id = String(input.uuid);
      const res = await fw.deleteAlias(ctx.client, id);
      if (!res.ok) return { success: false, applied: false, details: dataOf(res) ?? {} };
      const data = dataOf(res) ?? {};
      const wait = await confirmAliasAbsent(ctx, id);
      if (!wait.ok) {
        return {
          success: false, applied: false, details: { ...data, uuid: id },
          error: `Verification failed — alias ${id} still present after delete.`,
        };
      }
      return mutationVerified(data, id);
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
      // Best-effort pre-capture BEFORE the reconfigure; the post-capture
      // proves the alias SET survived. Reconfigure-class is SOFT-verified:
      // a concurrent edit must not fail a plan that applied — report
      // verified:false + a note (same contract as firewall.apply).
      const pre = await snapshotAliasUuids(ctx);
      const res = await fw.reconfigureAliases(ctx.client);
      const data = dataOf(res) ?? {};
      if (!res.ok) return { success: false, applied: false, details: data };
      const post = await snapshotAliasUuids(ctx);
      const verified = res.ok && post !== null && (pre === null || sameUuidSet(pre, post));
      if (!verified) {
        return {
          success: true,
          applied: res.ok,
          verified: false,
          details: {
            ...data,
            before: { uuids: pre },
            after: { uuids: post },
            verification: 'alias set changed during/after reconfigure (or read unavailable) — possible concurrent edit',
          },
        };
      }
      return {
        success: true,
        applied: res.ok,
        verified: true,
        details: { ...data, before: { uuids: pre }, after: { uuids: post } },
      };
    },
  },

  // --- NAT (port forwards / source nat / one-to-one / npt) ---------------------------

  ...(['dNat', 'sourceNat', 'oneToOne', 'npt'] as const).flatMap((kind): ActionDescriptor[] => {
    const ops = kind === 'dNat' ? fw.dNat : kind === 'sourceNat' ? fw.sourceNat : kind === 'oneToOne' ? fw.oneToOne : fw.npt;
    const label = kind === 'dNat' ? 'Port forward (DNAT)' : kind === 'sourceNat' ? 'Source NAT' : kind === 'oneToOne' ? 'One-to-one NAT' : 'NPT';
    // Every write is verified by re-reading the per-kind config (natRows →
    // confirmNatWritten/confirmNatAbsent): a failed search read is never
    // "state absent", and every poll is bounded (VERIFY_OPTS). Toggle compares
    // the field the device ACTUALLY writes — dNat rows carry `disabled`
    // (DNatController::toggleRuleAction writes the URL segment straight onto
    // it), the other three carry `enabled` (toggleBase) — with the
    // segment-sent value. (For dNat the client's generic segment is inverted
    // relative to intent — a pre-existing client bug, flagged not fixed.)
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
          const rule = (input.rule as Record<string, unknown>) ?? {};
          const res = await ops.add(ctx.client, rule);
          if (!res.ok) return { success: false, applied: false, details: dataOf(res) ?? {} };
          const data = dataOf(res) ?? {};
          const uuid = typeof data['uuid'] === 'string' ? (data['uuid'] as string) : undefined;
          if (!uuid) {
            return {
              success: false, applied: false, details: data,
              error: 'Verification failed — add response carried no uuid; cannot re-read the new rule.',
            };
          }
          const wait = await confirmNatWritten(ops, ctx, uuid, rule);
          if (!wait.ok) {
            return {
              success: false, applied: false, details: { ...data, uuid },
              error: `Verification failed — ${kind} rule ${uuid} not confirmed after create.`,
            };
          }
          return mutationVerified(data, uuid);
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
          const id = String(input.uuid);
          const rule = (input.rule as Record<string, unknown>) ?? {};
          const res = await ops.set(ctx.client, id, rule);
          if (!res.ok) return { success: false, applied: false, details: dataOf(res) ?? {} };
          const data = dataOf(res) ?? {};
          const wait = await confirmNatWritten(ops, ctx, id, rule);
          if (!wait.ok) {
            return {
              success: false, applied: false, details: { ...data, uuid: id },
              error: `Verification failed — ${kind} rule ${id} fields not confirmed after update.`,
            };
          }
          return mutationVerified(data, id);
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
          const id = String(input.uuid);
          const enabled = Boolean(input.enabled);
          const res = await ops.toggle(ctx.client, id, enabled);
          if (!res.ok) return { success: false, applied: false, details: dataOf(res) ?? {} };
          const data = dataOf(res) ?? {};
          // R7: the device writes the URL segment straight onto the per-kind
          // flag field — dNat rows carry `disabled`, the other three `enabled`.
          // Compare the field that is actually written, value = segment sent.
          const flag = kind === 'dNat' ? 'disabled' : 'enabled';
          const wait = await confirmNatWritten(ops, ctx, id, { [flag]: enabled ? '1' : '0' });
          if (!wait.ok) {
            return {
              success: false, applied: false, details: { ...data, uuid: id },
              error: `Verification failed — ${kind} rule ${id} enabled state not confirmed after toggle.`,
            };
          }
          return mutationVerified(data, id);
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
          const id = String(input.uuid);
          const res = await ops.del(ctx.client, id);
          if (!res.ok) return { success: false, applied: false, details: dataOf(res) ?? {} };
          const data = dataOf(res) ?? {};
          const wait = await confirmNatAbsent(ops, ctx, id);
          if (!wait.ok) {
            return {
              success: false, applied: false, details: { ...data, uuid: id },
              error: `Verification failed — ${kind} rule ${id} still present after delete.`,
            };
          }
          return mutationVerified(data, id);
        },
      },
    ];
  }),
];
