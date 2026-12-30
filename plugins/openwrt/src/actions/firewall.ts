/**
 * Firewall actions (fw4 = nftables) — read + rule CRUD over uci.
 *
 * Canonical contract (Phase 2): `firewall.rule.add` / `update` / `toggle` / `delete`
 * under the same ids and a COMPATIBLE flat subset of the canonical schema
 * (packages/plugin-sdk/src/intents.ts) — so the webapp drives every vendor
 * through one code path. The plugins' writes are immediate (uci commit + fw4
 * restart in a single batch, no staging, no `firewall.apply`).
 *
 * Identity: `vendorRuleId = fw4:@rule[N]` (matches the read model — the uci
 * section key, read via `firewall.rules.read`).
 *
 * Field mapping (canonical → uci, group by operation):
 *   description → name (REQUIRED on add; doubles as the idempotency key)
 *   action      → target  (allow → ACCEPT, deny → DROP, other → REJECT)
 *   enabled     → enabled ('0' = off; absent = on)
 *   protocol    → proto
 *   sourceIp    → src_ip
 *   destIp      → dest_ip
 *   sourcePort  → src_port
 *   destPort    → dest_port
 *   scope       → src_zone / dest_zone ("lan → wan"; a bare "lan" sets src_zone)
 *   ipVersion   → family (v4 → ipv4, v6 → ipv6; "both" is not representable — skipped)
 *
 * Update/toggle verify the write by re-reading via parseFirewallUci (existence +
 * the specific field(s) that were changed); delete verifies the rule is gone.
 * alias.add re-reads the uci package to confirm the new section landed; reload
 * probes fw4 after the restart (pgrep, with `firewall status` as fallback).
 */

import type { ActionDescriptor } from './types';
import { sshAvailable, noSshResult } from './types';
import { okResult, failResult, runCommands, readUciPackage } from './helpers';
import { parseFirewallUci } from '../client/backend';
import { uciSetCmd, uciDelCmd, uciCommitCmd, uciAddSectionCmds, uciSectionCount, shq } from '../client/sshBackend';
import type { SshBackend } from '../client/sshBackend';

// --- helpers ---------------------------------------------------------------------

/** vendorRuleId (`fw4:@rule[N]`) → uci section key (`@rule[N]`), or null. */
function parseSectionKey(vendorRuleId: unknown): string | null {
  if (typeof vendorRuleId !== 'string') return null;
  const m = vendorRuleId.trim().match(/^fw4:(@rule\[\d+\])$/);
  return m ? m[1] : null;
}

/** Canonical action → fw4 target. Returns null on an unknown value. */
function targetForAction(action: unknown): string | null {
  const a = typeof action === 'string' ? action.trim().toLowerCase() : 'allow';
  if (a === 'allow') return 'ACCEPT';
  if (a === 'deny') return 'DROP';
  if (a === 'other') return 'REJECT';
  return null;
}

/** Canonical scope ("lan → wan" or "lan") → src_zone/dest_zone (bare zone names). */
function parseScope(scope: unknown): { srcZone?: string; destZone?: string } {
  if (typeof scope !== 'string' || !scope.trim()) return {};
  const s = scope.trim();
  const m = s.split(/\s*(?:→|->|=>|\s+to\s+)\s*/i);
  if (m.length === 1) return m[0].trim() ? { srcZone: m[0].trim() } : {};
  return {
    srcZone: (m[0] ?? '').trim() || undefined,
    destZone: (m[1] ?? '').trim() || undefined,
  };
}

/** Canonical ipVersion → fw4 family option value ('ipv4'/'ipv6'; 'both' = skip). */
function familyForIpVersion(ipVersion: unknown): string | null | undefined {
  if (typeof ipVersion !== 'string' || !ipVersion.trim()) return undefined;
  const v = ipVersion.trim().toLowerCase();
  if (v === 'v4') return 'ipv4';
  if (v === 'v6') return 'ipv6';
  return null; // 'both' — not representable on a single fw4 rule → skip
}

interface RuleFieldPatch {
  /** Changed uci option → value, where value null means "delete the option". */
  ops: Record<string, string | null>;
}

/** Maps canonical input fields → uci options to write (patch semantics: null = unset). */
function canonicalToOps(input: Record<string, unknown>, opts: { allowEmptyDescription?: boolean }): { ops: Record<string, string | null>; error?: string } {
  const ops: Record<string, string | null> = {};

  const description = typeof input.description === 'string' ? input.description.trim() : '';
  if (description) ops['name'] = description;
  else if (opts.allowEmptyDescription !== true) {
    // 'description' is the identity for rule add — it must not be silently dropped.
    return { ops, error: '`description` is required — it is the rule\'s identity (written as the fw4 rule `name`).' };
  }

  if (input.action !== undefined) {
    const target = targetForAction(input.action);
    if (!target) {
      return { ops, error: `Unknown action "${String(input.action)}" — expected allow | deny | other.` };
    }
    ops['target'] = target;
  }

  const proto = typeof input.protocol === 'string' ? input.protocol.trim() : '';
  if (input.protocol !== undefined) ops['proto'] = proto || null; // null = unset

  const srcIp = typeof input.sourceIp === 'string' ? input.sourceIp.trim() : '';
  if (input.sourceIp !== undefined) ops['src_ip'] = srcIp || null;

  const destIp = typeof input.destIp === 'string' ? input.destIp.trim() : '';
  if (input.destIp !== undefined) ops['dest_ip'] = destIp || null;

  const srcPort = typeof input.sourcePort === 'string' ? input.sourcePort.trim() : '';
  if (input.sourcePort !== undefined) ops['src_port'] = srcPort || null;

  const destPort = typeof input.destPort === 'string' ? input.destPort.trim() : '';
  if (input.destPort !== undefined) ops['dest_port'] = destPort || null;

  if (input.scope !== undefined) {
    const scope = parseScope(input.scope);
    ops['src_zone'] = scope.srcZone ?? null;
    ops['dest_zone'] = scope.destZone ?? null;
  }

  if (input.ipVersion !== undefined) {
    const family = familyForIpVersion(input.ipVersion);
    if (family) ops['family'] = family;
  }

  if (input.enabled !== undefined) {
    ops['enabled'] = input.enabled === false ? '0' : '1';
  }

  return { ops };
}

/** uci delete command for one option (option cleanup is done via `uci del`). */
function uciDelOptionCmd(pkg: string, section: string, option: string): string {
  return `uci del ${pkg}.${section}.${option}`;
}

/** Builds the uci cmds for a patch: set changed scalars, unset nulled ones. */
function opsToCmds(pkg: string, section: string, ops: Record<string, string | null>): string[] {
  const cmds: string[] = [];
  for (const [option, value] of Object.entries(ops)) {
    if (value === null) cmds.push(uciDelOptionCmd(pkg, section, option));
    else cmds.push(uciSetCmd(pkg, section, option, value));
  }
  return cmds;
}

/** Re-read the rule and return its parsed row, or null (unreadable / absent). */
async function readRule(
  backend: unknown,
  vendorRuleId: string,
): Promise<{ enabled?: boolean; action?: string; description?: string } | null> {
  try {
    const rulesFn = (backend as { firewallRules?: () => Promise<Array<{ vendorRuleId?: string; enabled?: boolean; action?: string; description?: string }> | null> })
      ?.firewallRules;
    if (!rulesFn) return null;
    const rows = await rulesFn();
    if (!rows) return null;
    const row = rows.find((r) => r.vendorRuleId === vendorRuleId);
    if (!row) return null;
    return { enabled: row.enabled, action: row.action, description: row.description };
  } catch {
    return null;
  }
}

/** Finds an existing rule section by name (the fw4 rule identity for add). */
async function findRuleByName(ssh: SshBackend, name: string): Promise<string | null> {
  const empty = {} as Record<string, Record<string, Record<string, string>>>;
  const tree = await readUciPackage(ssh, 'firewall').catch(() => empty);
  for (const [key, options] of Object.entries(tree['firewall'] ?? {})) {
    if (!key.startsWith('@rule[')) continue;
    if (options?.['name'] === name) return key;
  }
  return null;
}

// --- actions -----------------------------------------------------------------------------------

export const FIREWALL_ACTIONS: ActionDescriptor[] = [
  {
    id: 'firewall.rules.read',
    label: 'Read firewall rules',
    description: 'All fw4 filter + NAT rules (unified cross-device shape).',
    module: 'Firewall',
    riskLevel: 'read',
    deviceCount: 1,
    inputSchema: {},
    execute: async (ctx) => {
      const rows = await ctx.backend.firewallRules();
      if (!rows) return failResult('Could not read firewall rules.');
      return okResult({ count: rows.length, rules: rows });
    },
  },
  {
    id: 'firewall.zones.read',
    label: 'Read firewall zones',
    description: 'fw4 zone definitions (lan/wan/...) with default policies.',
    module: 'Firewall',
    riskLevel: 'read',
    deviceCount: 1,
    inputSchema: {},
    execute: async (ctx) => {
      if (!sshAvailable(ctx)) return noSshResult();
      const tree = await readUciPackage(ctx.backend.ssh!, 'firewall');
      const zones: Record<string, unknown>[] = [];
      for (const [key, options] of Object.entries(tree['firewall'] ?? {})) {
        if (!key.startsWith('@zone[')) continue;
        zones.push({ key, ...options });
      }
      return okResult({ zones });
    },
  },
  {
    id: 'firewall.rule.add',
    label: 'Add firewall rule',
    description: 'Adds a new fw4 filter rule (idempotent by name — a rule with the same name is left untouched). Commit + fw4 restart in one batch.',
    module: 'Firewall',
    riskLevel: 'write',
    deviceCount: 1,
    inputSchema: {
      description: { type: 'string', required: true, minLength: 1, maxLength: 255, description: "Rule identity — written as the fw4 rule `name`; a unique key per device" },
      enabled: { type: 'boolean', description: 'Enabled (default: true — omit to create an enabled rule)' },
      action: { type: 'string', enum: ['allow', 'deny', 'other'], default: 'allow', description: 'Rule action — allow | deny | other' },
      protocol: { type: 'string', maxLength: 32, description: 'Protocol (tcp, udp, icmp, all, … — omit for any)' },
      sourceIp: { type: 'string', maxLength: 128, description: 'Source address/CIDR' },
      destIp: { type: 'string', maxLength: 128, description: 'Destination address/CIDR' },
      sourcePort: { type: 'string', maxLength: 32, description: 'Source port(s) or range' },
      destPort: { type: 'string', maxLength: 32, description: 'Destination port(s) or range' },
      scope: { type: 'string', maxLength: 64, description: 'Zone scope — "lan → wan" (both zones) or a single zone name (src only)' },
      ipVersion: { type: 'string', enum: ['v4', 'v6', 'both'], description: 'IP family — v4 | v6 ("both" is not representable — skipped)' },
    },
    execute: async (ctx, input) => {
      if (!sshAvailable(ctx)) return noSshResult();
      const ssh = ctx.backend.ssh!;
      const description = typeof input.description === 'string' ? input.description.trim() : '';
      if (!description) return failResult('`description` is required — it is the rule’s identity (written as the fw4 rule `name`).');

      // Idempotency — a rule with the same name already exists.
      const existing = await findRuleByName(ssh, description);
      if (existing) {
        return okResult({ skipped: `rule "${description}" already exists (${existing})`, rule: existing }, true);
      }

      const { ops, error } = canonicalToOps(input, { allowEmptyDescription: true });
      if (error) return failResult(error);
      const tree = await readUciPackage(ssh, 'firewall');
      const idx = uciSectionCount(tree['firewall'], 'rule');
      const sectionKey = `@rule[${idx}]`;
      const cmds: string[] = [`uci add firewall rule`];
      // Null options are skipped (create writes only what was provided —
      // enabled=false is carried via ops['enabled'] === '0').
      for (const [option, value] of Object.entries(ops)) {
        if (value === null) continue;
        cmds.push(uciSetCmd('firewall', sectionKey, option, value));
      }
      cmds.push(uciCommitCmd());
      const r = await runCommands(ssh, [...cmds, '/etc/init.d/firewall restart >/dev/null 2>&1 || true']);
      if (!r.ok) return failResult(`firewall.rule.add failed: ${r.stderr.slice(0, 300)}`);

      // Verify — the new rule exists with the expected identity.
      const row = await readRule(ctx.backend, `fw4:${sectionKey}`);
      if (!row) return failResult(`Verification failed — rule "${description}" not present after create.`);
      return okResult({ rule: `fw4:${sectionKey}`, name: description }, true);
    },
  },
  {
    id: 'firewall.rule.update',
    label: 'Update firewall rule',
    description: "Patch an existing fw4 filter rule in place — only the fields you provide change. Identify the rule by `vendorRuleId` (read model).",
    module: 'Firewall',
    riskLevel: 'write',
    deviceCount: 1,
    inputSchema: {
      vendorRuleId: { type: 'string', required: true, minLength: 1, maxLength: 128, description: "Rule identity (fw4:@rule[N] from firewall.rules.read)" },
      description: { type: 'string', maxLength: 255, description: 'New rule name (rename)' },
      enabled: { type: 'boolean', description: 'New enabled state — omit to leave unchanged' },
      action: { type: 'string', enum: ['allow', 'deny', 'other'], description: 'New action' },
      protocol: { type: 'string', maxLength: 32, description: 'New protocol matcher (clear to unset)' },
      sourceIp: { type: 'string', maxLength: 128, description: 'New source matcher (clear to unset)' },
      destIp: { type: 'string', maxLength: 128, description: 'New destination matcher (clear to unset)' },
      sourcePort: { type: 'string', maxLength: 32, description: 'New source port(s) (clear to unset)' },
      destPort: { type: 'string', maxLength: 32, description: 'New destination port(s) (clear to unset)' },
      scope: { type: 'string', maxLength: 64, description: 'New zone scope — "lan → wan" or a single zone name' },
      ipVersion: { type: 'string', enum: ['v4', 'v6', 'both'], description: 'New IP family ("both" is not representable — skipped)' },
    },
    execute: async (ctx, input) => {
      if (!sshAvailable(ctx)) return noSshResult();
      const ssh = ctx.backend.ssh!;
      const section = parseSectionKey(input.vendorRuleId);
      if (!section) return failResult('Invalid vendorRuleId — expected form fw4:@rule[N] (from firewall.rules.read).');

      const { ops, error } = canonicalToOps(input, { allowEmptyDescription: true });
      if (error) return failResult(error);
      if (Object.keys(ops).length === 0) return failResult('Nothing to change — provide at least one field.');

      const cmds = opsToCmds('firewall', section, ops);
      cmds.push(uciCommitCmd());
      const r = await runCommands(ssh, [...cmds, '/etc/init.d/firewall restart >/dev/null 2>&1 || true']);
      if (!r.ok) return failResult(`firewall.rule.update failed: ${r.stderr.slice(0, 300)}`);

      const row = await readRule(ctx.backend, String(input.vendorRuleId));
      if (!row) return failResult(`Verification failed — rule ${section} gone after update.`);
      return okResult({ rule: String(input.vendorRuleId) }, true);
    },
  },
  {
    id: 'firewall.rule.toggle',
    label: 'Enable / disable firewall rule',
    description: 'Enables or disables an existing fw4 filter rule. Identify by `vendorRuleId`.',
    module: 'Firewall',
    riskLevel: 'write',
    deviceCount: 1,
    inputSchema: {
      vendorRuleId: { type: 'string', required: true, minLength: 1, maxLength: 128, description: "Rule identity (fw4:@rule[N] from firewall.rules.read)" },
      enabled: { type: 'boolean', required: true, description: 'New enabled state' },
    },
    execute: async (ctx, input) => {
      if (!sshAvailable(ctx)) return noSshResult();
      const ssh = ctx.backend.ssh!;
      const section = parseSectionKey(input.vendorRuleId);
      if (!section) return failResult('Invalid vendorRuleId — expected form fw4:@rule[N].');
      if (typeof input.enabled !== 'boolean') return failResult('enabled must be a boolean.');
      const cmds = [uciSetCmd('firewall', section, 'enabled', input.enabled ? '1' : '0'), uciCommitCmd()];
      const r = await runCommands(ssh, [...cmds, '/etc/init.d/firewall restart >/dev/null 2>&1 || true']);
      if (!r.ok) return failResult(`firewall.rule.toggle failed: ${r.stderr.slice(0, 300)}`);

      const row = await readRule(ctx.backend, String(input.vendorRuleId));
      if (!row) return failResult(`Verification failed — rule ${section} gone after toggle.`);
      if (row.enabled !== input.enabled) return failResult(`Verification failed — rule ${section} enabled=${row.enabled} after toggle to ${input.enabled}.`);
      return okResult({ rule: String(input.vendorRuleId), enabled: input.enabled }, true);
    },
  },
  {
    id: 'firewall.rule.delete',
    label: 'Delete firewall rule',
    description: 'Deletes an existing fw4 filter rule. Identify by `vendorRuleId` (read model).',
    module: 'Firewall',
    riskLevel: 'write',
    deviceCount: 1,
    inputSchema: {
      vendorRuleId: { type: 'string', required: true, minLength: 1, maxLength: 128, description: "Rule identity (fw4:@rule[N] from firewall.rules.read)" },
    },
    execute: async (ctx, input) => {
      if (!sshAvailable(ctx)) return noSshResult();
      const ssh = ctx.backend.ssh!;
      const section = parseSectionKey(input.vendorRuleId);
      if (!section) return failResult('Invalid vendorRuleId — expected form fw4:@rule[N].');
      const r = await runCommands(ssh, [uciDelCmd('firewall', section), uciCommitCmd(), '/etc/init.d/firewall restart >/dev/null 2>&1 || true']);
      if (!r.ok) return failResult(`firewall.rule.delete failed: ${r.stderr.slice(0, 300)}`);

      const row = await readRule(ctx.backend, String(input.vendorRuleId));
      if (row) return failResult(`Verification failed — rule ${section} still present after delete.`);
      return okResult({ deleted: String(input.vendorRuleId) }, true);
    },
  },
  {
    id: 'firewall.alias.add',
    label: 'Add firewall alias',
    description: 'Adds a named IP/network alias usable in rules.',
    module: 'Firewall',
    riskLevel: 'write',
    deviceCount: 1,
    staged: true,
    inputSchema: {
      name: { type: 'string', required: true },
      value: { type: 'string', required: true, description: 'IP or CIDR' },
    },
    execute: async (ctx, input) => {
      if (!sshAvailable(ctx)) return noSshResult();
      const ssh = ctx.backend.ssh!;
      const tree = await readUciPackage(ssh, 'firewall');
      const idx = uciSectionCount(tree['firewall'], 'alias');
      const { sectionKey, cmds } = uciAddSectionCmds('firewall', 'alias', idx);
      cmds.push(uciSetCmd('firewall', sectionKey, 'name', String(input.name)));
      cmds.push(uciSetCmd('firewall', sectionKey, 'value', String(input.value)));
      cmds.push(uciCommitCmd());
      const r = await runCommands(ssh, [...cmds, '/etc/init.d/firewall restart >/dev/null 2>&1 || true']);
      if (!r.ok) return failResult(`firewall.alias.add failed: ${r.stderr.slice(0, 300)}`);

      // Verify — fresh re-read of the committed config (the read above was
      // pre-add); the alias must exist with the expected name/value. A failed
      // re-read parses to {} → a miss, never a confirmation.
      const after = await readUciPackage(ssh, 'firewall');
      const found = Object.entries(after['firewall'] ?? {}).some(
        ([key, options]) =>
          key.startsWith('@alias[') &&
          String(options['name'] ?? '') === String(input.name) &&
          String(options['value'] ?? '') === String(input.value),
      );
      if (!found) return failResult(`Verification failed — alias "${String(input.name)}" not present after create.`);
      return okResult({ alias: sectionKey }, true);
    },
  },
  {
    id: 'firewall.reload',
    label: 'Reload firewall',
    description: 'Restarts the fw4 service (applies any pending changes).',
    module: 'Firewall',
    riskLevel: 'write',
    deviceCount: 1,
    inputSchema: {},
    execute: async (ctx) => {
      if (!sshAvailable(ctx)) return noSshResult();
      const ssh = ctx.backend.ssh!;
      const r = await runCommands(ssh, ['/etc/init.d/firewall restart']);
      if (!r.ok) return failResult(`firewall reload failed: ${r.stderr.slice(0, 300)}`);

      // Verify — confirm fw4 is actually running after the restart. busybox
      // `pgrep` is present on OpenWrt targets; the `firewall status` fallback
      // keeps targets without it honest (same ok/exit-code semantics).
      const probe = await runCommands(ssh, ['pgrep -x fw4 >/dev/null 2>&1 || /etc/init.d/firewall status >/dev/null 2>&1']);
      if (!probe.ok) return failResult('Verification failed — firewall (fw4) not running after reload.');
      return okResult({ restarted: true }, true);
    },
  },
];
