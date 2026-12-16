/**
 * Canonical firewall-rule write actions — `firewall.rule.add` /
 * `firewall.rule.update` / `firewall.rule.delete` (plan D3–D10).
 *
 * These let generic-ssh devices join the cross-device Firewall page: the read
 * model (../firewallRules/) emits `firewallRules` rows with plugin-owned
 * vendorRuleIds, and these actions mutate the SAME ruleset through the plan
 * workflow (firewall:write permission + 2FA, enforced by the API — nothing
 * here bypasses it).
 *
 * Gating (D3): every action first checks the per-device setting
 * `firewallRulesEnabled` (default OFF — most appliances have a safer dedicated
 * plugin). Devices behind ufw/firewalld are refused for writes: those
 * frontends regenerate the ruleset and would clobber direct edits.
 *
 * Drift safety (D4): update/delete re-read the live ruleset and locate the
 * target by fingerprint (content-addressed). A rule edited on the device since
 * it was read no longer matches → the write is refused ("refresh and retry").
 * The stored position inside the vendorRuleId may be stale and is ignored —
 * the live row's RAW chain position (extra.rawPosition) is used instead.
 *
 * Backend write models:
 *  - nftables: ADD = validated append batch; UPDATE/DELETE = atomic per-chain
 *    rebuild (flush + re-add verbatim). Side effect: the rebuilt chain's
 *    per-rule counters reset to zero. An edited rule is rebuilt from its
 *    VISIBLE fields — matches the table does not show (connection-state,
 *    logging, rate limits) are not carried over.
 *  - iptables: ADD = -A, UPDATE = -R CHAIN POS, DELETE = -D CHAIN POS, in a
 *    single set -e exec; verified by re-read.
 *
 * No `firewall.rule.toggle` and no `firewall.apply` are advertised: Linux
 * backends have no per-rule disabled state, and writes take effect
 * immediately (D5). The webapp hides the toggle button accordingly.
 */

import type { ActionContext } from './types';
import type { ActionResult } from '@unm/plugin-sdk';
import { failResult, okResult } from './types';
import type { ActionDescriptor } from './types';
import { detectFirewallBackend } from '../firewallRules/detect';
import {
  listNftHookedChains,
  parseIptablesSave,
  parseNftRuleset,
  parseVendorRuleId,
} from '../firewallRules/parse';
import type { ParsedVendorRuleId } from '../firewallRules/types';
import type { FirewallRuleBackend, FirewallRuleRow } from '../firewallRules/types';
import {
  buildIptCommand,
  buildNftAddScript,
  buildNftRebuildScript,
  buildNftSpec,
  currentActionOf,
  currentTargetOf,
  findLiveRow,
  IPT_BUILTIN_CHAINS,
  MARK_APPLIED,
  MARK_APPLY_FAILED,
  MARK_CHECK_FAILED,
  MARK_TARGET_NOT_FOUND,
  normalizeWriteSpec,
  rowMatchesSpec,
} from '../firewallRules/write';
import type { WriteSpec } from '../firewallRules/write';

/** D3 refusal message — verbatim from the plan. */
export const DISABLED_MSG =
  "Firewall rule support is disabled for this device — enable 'Firewall rules' in the generic-ssh plugin settings.";

const WRITE_TIMEOUT_MS = 60_000;
const READ_TIMEOUT_MS = 20_000;

// --- Settings + backend preparation ----------------------------------------------------

interface SettingsView {
  enabled: boolean;
  backendOverride: string;
  maxRows: number;
}

function settingsOf(ctx: ActionContext): SettingsView {
  const s = ctx.settings ?? {};
  const raw = s['firewallRulesMaxRows'];
  const maxRows = typeof raw === 'number' && Number.isFinite(raw) && raw > 0 ? raw : 500;
  return {
    enabled: s['firewallRulesEnabled'] === true,
    backendOverride: typeof s['firewallRulesBackend'] === 'string' ? s['firewallRulesBackend'] : 'auto',
    maxRows,
  };
}

interface LiveRead {
  text: string;
  rows: FirewallRuleRow[];
}

/** Read + parse the live ruleset. Returns {error} on transport/parse failure. */
async function readLive(
  ctx: ActionContext,
  backend: FirewallRuleBackend,
  settings: SettingsView,
): Promise<LiveRead | { error: string }> {
  const cmd = backend === 'nftables' ? 'nft -j list ruleset 2>/dev/null' : 'iptables-save 2>/dev/null';
  const r = await ctx.backend.exec(cmd, READ_TIMEOUT_MS).catch(() => null);
  if (!r || r.code !== 0) {
    return { error: `Could not read the live firewall ruleset (exit ${r?.code ?? 'unknown'}). The host needs root or passwordless sudo.` };
  }
  const text = r.stdout ?? '';
  const parsed = backend === 'nftables'
    ? parseNftRuleset(text, { maxRows: settings.maxRows })
    : parseIptablesSave(text, { maxRows: settings.maxRows });
  if (parsed === null) {
    return { error: 'The live firewall ruleset is unreadable or oversized — check the host manually.' };
  }
  return { text, rows: parsed.rows };
}

type Prep =
  | { ok: true; backend: FirewallRuleBackend; settings: SettingsView }
  | { ok: false; error: string };

/** D3 gate + backend detection + ufw/firewalld write refusal. */
async function prepare(ctx: ActionContext): Promise<Prep> {
  const settings = settingsOf(ctx);
  if (!settings.enabled) return { ok: false, error: DISABLED_MSG };

  const det = await detectFirewallBackend(ctx.host, ctx.backend, { override: settings.backendOverride })
    .catch(() => null);
  if (!det) return { ok: false, error: 'Could not probe the firewall backend on this host (SSH error).' };

  const managed = [det.ufw ? 'ufw' : null, det.firewalld ? 'firewalld' : null].filter((s): s is string => s !== null);
  if (managed.length > 0) {
    return {
      ok: false,
      error: `This device runs ${managed.join(' + ')}, which regenerates the ruleset — direct rule writes would be clobbered and are refused. Manage this firewall through its dedicated integration instead.`,
    };
  }
  if (det.backend === null) {
    return { ok: false, error: `No nftables/iptables firewall backend found on this host (${det.reason}).` };
  }
  return { ok: true, backend: det.backend, settings };
}

// --- Script outcome mapping ---------------------------------------------------------------

function scriptOutcome(r: { code: number; stdout: string; stderr: string } | null): { failed?: string; ok?: boolean } {
  const out = r?.stdout ?? '';
  const err = (r?.stderr ?? '').trim().slice(0, 300);
  if (out.includes(MARK_CHECK_FAILED)) {
    const detail = out.split('\n').filter((l) => l.trim() !== '' && !l.includes(MARK_CHECK_FAILED)).slice(0, 3).join(' | ');
    return { failed: `The generated ruleset change failed validation — NOTHING was applied.${detail ? ` ${detail}` : ''}` };
  }
  if (out.includes(MARK_APPLY_FAILED)) {
    return { failed: 'The validated ruleset change failed to apply — check the host manually.' };
  }
  if (out.includes(MARK_TARGET_NOT_FOUND) || err.includes(MARK_TARGET_NOT_FOUND)) {
    return { failed: 'The target rule no longer exists at that position — the ruleset changed since it was read. Refresh the page and try again.' };
  }
  if (!r || r.code !== 0) {
    return { failed: `Could not modify the firewall (exit ${r?.code ?? 'unknown'}).${err ? ` ${err}` : ''} The host needs root or passwordless sudo.` };
  }
  if (!out.includes(MARK_APPLIED)) {
    return { failed: 'The firewall command produced no completion marker — check the host manually before retrying.' };
  }
  return { ok: true };
}

// --- Chain coordinate helpers -----------------------------------------------------------------

/**
 * NOT-FOUND semantics (update/delete): when the fingerprint no longer matches
 * anything live, the rule was EITHER deleted OR edited on the device since the
 * read — and the stored vendorRuleId carries no description, so the two cannot
 * be told apart. Both get the same honest refusal ("refresh and try again").
 * A silent no-op would be unsafe here: it could mask an edited rule.
 */
const NOT_FOUND_MSG =
  'The rule no longer exists on the device, or was modified since it was read — refresh the page and try again.';

function rawPositionOf(row: FirewallRuleRow): number | null {
  const p = row.extra['rawPosition'];
  return typeof p === 'number' && Number.isFinite(p) && p >= 1 ? p : null;
}

// --- ADD ----------------------------------------------------------------------------------------

async function executeAdd(ctx: ActionContext, input: Record<string, unknown>): Promise<ActionResult> {
  const prep = await prepare(ctx);
  if (!prep.ok) return failResult(prep.error);
  const { backend, settings } = prep;

  const norm = normalizeWriteSpec(input, { op: 'add' });
  if (!norm.spec) return failResult(norm.error ?? 'Invalid input.');
  const spec = norm.spec;

  const live = await readLive(ctx, backend, settings);
  if ('error' in live) return failResult(live.error);

  // Resolve the target chain.
  let family = '';
  let tableName = '';
  if (backend === 'iptables') {
    if (!IPT_BUILTIN_CHAINS[spec.table].has(spec.scope)) {
      return failResult(`The iptables ${spec.table} table has no built-in chain "${spec.scope}" — use one of: ${[...IPT_BUILTIN_CHAINS[spec.table]].join(', ')}.`);
    }
    tableName = spec.table;
  } else {
    const chains = listNftHookedChains(live.text);
    if (chains === null) return failResult('Could not read the nftables ruleset for chain resolution.');
    let candidates = chains.filter((c) => c.chain === spec.scope && c.type === spec.table);
    if (spec.nftTable !== '') candidates = candidates.filter((c) => c.table === spec.nftTable);
    if (candidates.length === 0) {
      return failResult(
        `No ${spec.table} chain named "${spec.scope}" found on this host.` +
        (spec.nftTable !== '' ? ` (within table "${spec.nftTable}")` : '') +
        ' Chain names are case-sensitive.',
      );
    }
    if (candidates.length > 1) {
      const where = candidates.map((c) => `${c.family} ${c.table}`).join(', ');
      return failResult(`Chain "${spec.scope}" exists in ${candidates.length} tables (${where}) — set the "nftTable" option to pick one.`);
    }
    const t = candidates[0];
    if (t === undefined) return failResult('Chain resolution failed unexpectedly.');
    family = t.family;
    tableName = t.table;
  }

  // Idempotency (D6): same description + identical content → no-op.
  const inTarget = (r: FirewallRuleRow): boolean => r.scope === spec.scope && String(r.extra['table'] ?? '') === tableName
    && (backend !== 'nftables' || String(r.extra['family'] ?? '') === family);
  const existing = live.rows.find((r) => inTarget(r) && r.description === spec.description);
  if (existing !== undefined) {
    if (rowMatchesSpec(existing, spec)) {
      return {
        success: true,
        applied: false,
        verified: true,
        details: { skipped: `A rule "${spec.description}" with identical content already exists in ${spec.scope} — nothing to do.` },
      };
    }
    return failResult(`A rule with description "${spec.description}" already exists in ${spec.scope} but with different content — edit it or choose another description.`);
  }

  // NAT sanity that depends on the resolved spec (normalizeWriteSpec covers most).
  if ((spec.action === 'dst-nat' || spec.action === 'src-nat') && spec.toAddresses === '') {
    return failResult(`NAT action "${spec.action}" requires toAddresses (the translation target).`);
  }

  let ruleSpec: string;
  try {
    ruleSpec = buildNftSpec(spec);
  } catch (e) {
    return failResult(e instanceof Error ? e.message : String(e));
  }

  if (backend === 'nftables') {
    const r = await ctx.backend.exec(buildNftAddScript(family, tableName, spec.scope, ruleSpec), WRITE_TIMEOUT_MS).catch(() => null);
    const outcome = scriptOutcome(r);
    if (outcome.failed !== undefined) return failResult(outcome.failed);
  } else {
    const cmd = buildIptCommand(spec, 'A', spec.scope);
    const r = await ctx.backend.exec(`set -e\n${cmd}`, WRITE_TIMEOUT_MS).catch(() => null);
    if (!r || r.code !== 0) {
      return failResult(`iptables refused the rule (exit ${r?.code ?? 'unknown'}): ${(r?.stderr ?? '').trim().slice(0, 300) || 'no error output'}. The host needs root or passwordless sudo.`);
    }
  }

  // Verify by re-read.
  const live2 = await readLive(ctx, backend, settings);
  if ('error' in live2) {
    return okResult({ note: 'Rule applied, but the verification read failed — confirm on the host.' }, false);
  }
  const found = live2.rows.find((r) => inTarget(r) && rowMatchesSpec(r, spec));
  if (found === undefined) {
    return okResult({ note: 'Rule applied, but the verification re-read did not find it — confirm on the host.' }, false);
  }
  return okResult({
    applied: `Rule "${spec.description}" added to ${spec.table} chain ${spec.scope}.`,
    vendorRuleId: found.vendorRuleId,
  }, true);
}

// --- UPDATE ---------------------------------------------------------------------------------------

/**
 * Merge the live row with the edit input: fields present in the input replace
 * (empty string clears a match); absent fields keep the live value. NAT
 * targets: absent/empty = keep the current translation (D7 — the edit dialog
 * does not prefill `extra`).
 */
function mergeUpdateSpec(live: FirewallRuleRow, input: Record<string, unknown>): { spec?: WriteSpec; error?: string } {
  const table: 'filter' | 'nat' = live.ruleType === 'filter' ? 'filter' : 'nat';
  const cur = currentActionOf(live);
  const tgt = currentTargetOf(live);

  const rawAction = typeof input['action'] === 'string' ? input['action'].trim() : '';
  let action: string;
  if (table === 'filter') {
    if (rawAction === '' || rawAction === cur) action = cur;
    else if (rawAction === 'allow' || rawAction === 'deny') action = rawAction;
    else return { error: "`action` must be 'allow' or 'deny' for filter rules." };
  } else {
    if (rawAction === '' || rawAction === 'other') action = cur; // keep the current translation
    else if (rawAction === 'dst-nat' || rawAction === 'src-nat' || rawAction === 'masquerade') action = rawAction;
    else return { error: "`action` must be dst-nat, src-nat or masquerade ('other' keeps the current translation)." };
  }

  const pick = (key: string, curVal: string): string => (typeof input[key] === 'string' ? input[key].trim() : curVal);
  const mergedInput: Record<string, unknown> = {
    table,
    scope: live.scope,
    action,
    protocol: pick('protocol', live.protocol).toLowerCase(),
    sourceIp: pick('sourceIp', live.sourceIp),
    destIp: pick('destIp', live.destIp),
    sourcePort: pick('sourcePort', live.sourcePort ?? ''),
    destPort: pick('destPort', live.destPort ?? ''),
    // NAT targets only meaningful for their verbs; keep-current when absent.
    toAddresses: (action === 'dst-nat' || action === 'src-nat')
      ? (typeof input['toAddresses'] === 'string' && input['toAddresses'].trim() !== '' ? input['toAddresses'].trim() : tgt.toAddresses)
      : '',
    toPorts: action === 'dst-nat'
      ? (typeof input['toPorts'] === 'string' && input['toPorts'].trim() !== '' ? input['toPorts'].trim() : tgt.toPorts)
      : '',
  };
  const desc = typeof input['description'] === 'string' ? input['description'].trim() : '';
  if (desc !== '') mergedInput['description'] = desc;
  else if (live.description !== '') mergedInput['description'] = live.description;

  return normalizeWriteSpec(mergedInput, { op: 'update', table, scope: live.scope });
}

async function executeUpdate(ctx: ActionContext, input: Record<string, unknown>): Promise<ActionResult> {
  const prep = await prepare(ctx);
  if (!prep.ok) return failResult(prep.error);
  const { backend, settings } = prep;

  const idRaw = typeof input['vendorRuleId'] === 'string' ? input['vendorRuleId'].trim() : '';
  if (idRaw === '') return failResult('vendorRuleId is required — the identity of the rule to edit.');
  const ref = parseVendorRuleId(idRaw);
  if (ref === null) return failResult(`Unrecognized vendorRuleId "${idRaw.slice(0, 80)}" — refresh the page.`);
  if (ref.backend !== backend) {
    return failResult(`This rule belongs to the ${ref.backend} backend, but this device is managed via ${backend} — refresh the page.`);
  }

  const live = await readLive(ctx, backend, settings);
  if ('error' in live) return failResult(live.error);

  // Drift check (D4): fingerprint-addressed lookup — the stored position may be stale.
  const target = findLiveRow(live.rows, ref);
  if (target === undefined) return failResult(NOT_FOUND_MSG);

  const merged = mergeUpdateSpec(target, input);
  if (!merged.spec) return failResult(merged.error ?? 'Invalid input.');
  const spec = merged.spec;
  if ((spec.action === 'dst-nat' || spec.action === 'src-nat') && spec.toAddresses === '') {
    return failResult(`NAT action "${spec.action}" requires toAddresses (the translation target).`);
  }

  const rawPos = rawPositionOf(target);
  if (rawPos === null) {
    return failResult('The live ruleset does not report a chain position for this rule — refresh the page and try again.');
  }

  if (backend === 'nftables') {
    let ruleSpec: string;
    try {
      ruleSpec = buildNftSpec(spec);
    } catch (e) {
      return failResult(e instanceof Error ? e.message : String(e));
    }
    const script = buildNftRebuildScript({
      family: ref.backend === 'nftables' ? ref.family : '',
      table: ref.table,
      chain: ref.chain,
      mode: 'replace',
      position: rawPos,
      newSpec: ruleSpec,
    });
    const r = await ctx.backend.exec(script, WRITE_TIMEOUT_MS).catch(() => null);
    const outcome = scriptOutcome(r);
    if (outcome.failed !== undefined) return failResult(outcome.failed);
  } else {
    const cmd = buildIptCommand(spec, 'R', ref.chain, rawPos);
    const r = await ctx.backend.exec(`set -e\n${cmd}`, WRITE_TIMEOUT_MS).catch(() => null);
    if (!r || r.code !== 0) {
      return failResult(`iptables refused the change (exit ${r?.code ?? 'unknown'}): ${(r?.stderr ?? '').trim().slice(0, 300) || 'no error output'}. The host needs root or passwordless sudo.`);
    }
  }

  // Verify by re-read: the row with the new content must exist in the chain.
  const live2 = await readLive(ctx, backend, settings);
  if ('error' in live2) {
    return okResult({ note: 'Rule updated, but the verification read failed — confirm on the host.' }, false);
  }
  const found = live2.rows.find((r) => r.scope === ref.chain && String(r.extra['table'] ?? '') === ref.table && rowMatchesSpec(r, spec));
  if (found === undefined) {
    return okResult({ note: 'Rule updated, but the verification re-read did not confirm the new content — confirm on the host.' }, false);
  }
  return okResult({
    applied: `Rule "${spec.description || '(unnamed)'}" updated in ${spec.table} chain ${spec.scope}.`,
    vendorRuleId: found.vendorRuleId,
    note: backend === 'nftables' ? 'The rebuilt chain\'s per-rule packet counters reset to zero.' : undefined,
  }, true);
}

// --- DELETE -----------------------------------------------------------------------------------------

async function executeDelete(ctx: ActionContext, input: Record<string, unknown>): Promise<ActionResult> {
  const prep = await prepare(ctx);
  if (!prep.ok) return failResult(prep.error);
  const { backend, settings } = prep;

  const idRaw = typeof input['vendorRuleId'] === 'string' ? input['vendorRuleId'].trim() : '';
  if (idRaw === '') return failResult('vendorRuleId is required — the identity of the rule to delete.');
  const ref = parseVendorRuleId(idRaw);
  if (ref === null) return failResult(`Unrecognized vendorRuleId "${idRaw.slice(0, 80)}" — refresh the page.`);
  if (ref.backend !== backend) {
    return failResult(`This rule belongs to the ${ref.backend} backend, but this device is managed via ${backend} — refresh the page.`);
  }

  const live = await readLive(ctx, backend, settings);
  if ('error' in live) return failResult(live.error);

  const target = findLiveRow(live.rows, ref);
  if (target === undefined) return failResult(NOT_FOUND_MSG);

  const rawPos = rawPositionOf(target);
  if (rawPos === null) {
    return failResult('The live ruleset does not report a chain position for this rule — refresh the page and try again.');
  }

  if (backend === 'nftables') {
    const script = buildNftRebuildScript({
      family: ref.backend === 'nftables' ? ref.family : '',
      table: ref.table,
      chain: ref.chain,
      mode: 'delete',
      position: rawPos,
    });
    const r = await ctx.backend.exec(script, WRITE_TIMEOUT_MS).catch(() => null);
    const outcome = scriptOutcome(r);
    if (outcome.failed !== undefined) return failResult(outcome.failed);
  } else {
    // Position-based delete needs no match arguments.
    const args = ['-D', ref.chain, String(rawPos)];
    const cmd = ['iptables', ...(ref.table === 'nat' ? ['-t', 'nat'] : []), ...args].join(' ');
    const r = await ctx.backend.exec(`set -e\n${cmd}`, WRITE_TIMEOUT_MS).catch(() => null);
    if (!r || r.code !== 0) {
      return failResult(`iptables refused the delete (exit ${r?.code ?? 'unknown'}): ${(r?.stderr ?? '').trim().slice(0, 300) || 'no error output'}. The host needs root or passwordless sudo.`);
    }
  }

  // Verify by re-read: the fingerprint must be gone.
  const live2 = await readLive(ctx, backend, settings);
  if ('error' in live2) {
    return okResult({ note: 'Rule deleted, but the verification read failed — confirm on the host.' }, false);
  }
  const still = findLiveRow(live2.rows, ref);
  if (still !== undefined) {
    // Identical duplicates collapse into one row in the read model — the delete
    // removed one instance, an identical sibling remains.
    return okResult({
      applied: `Rule "${target.description || '(unnamed)'}" deleted from ${ref.chain}.`,
      note: 'An identical rule remains (the table view collapses duplicates) — delete it the same way to remove it too.',
    }, true);
  }
  return okResult({
    applied: `Rule "${target.description || '(unnamed)'}" deleted from ${ref.chain}.`,
    note: backend === 'nftables' ? 'The rebuilt chain\'s per-rule packet counters reset to zero.' : undefined,
  }, true);
}

// --- Descriptors ------------------------------------------------------------------------------------

export const FIREWALL_RULES_ACTIONS: ActionDescriptor[] = [
  {
    id: 'firewall.rule.add',
    label: 'Add a firewall rule (filter or NAT)',
    description:
      'Adds one filter or NAT rule to this device\'s nftables/iptables ruleset and appends it at the END of the chain. ' +
      'The `description` is REQUIRED — it is written as the rule\'s "UNM-FW" comment (the rule\'s identity) and makes the action idempotent: ' +
      're-running with the same description and identical content is a no-op. ' +
      'The chain (`scope`) must already exist; for nftables it is resolved by name (set `nftTable` when several tables share the name). ' +
      'Requires the "Firewall rules" option enabled for this device, root or passwordless sudo, and the firewall:write permission + 2FA through the plan workflow. ' +
      'Rules behind ufw/firewalld are refused (those frontends regenerate the ruleset).',
    module: 'Firewall',
    riskLevel: 'write',
    deviceCount: 1,
    timeoutMs: 90_000,
    inputSchema: {
      table: { type: 'string', required: true, enum: ['filter', 'nat'], description: 'Which firewall — filter (packet filter) or nat (translation)' },
      scope: {
        type: 'string',
        required: true,
        minLength: 1,
        maxLength: 64,
        description:
          'Chain name (case-sensitive). nftables: input/forward/output (filter), prerouting/postrouting/input/output (nat). ' +
          'iptables: INPUT/FORWARD/OUTPUT (filter), PREROUTING/POSTROUTING/INPUT/OUTPUT (nat).',
      },
      action: {
        type: 'string',
        required: true,
        description: 'filter: allow | deny · nat: dst-nat | src-nat | masquerade',
      },
      description: {
        type: 'string',
        required: true,
        minLength: 1,
        maxLength: 255,
        description: 'Rule identity — unique per device; written as the rule\'s UNM-FW comment',
      },
      protocol: { type: 'string', description: 'tcp | udp | icmp | icmpv6 | sctp | gre | esp | ah (numeric protocols are not supported)' },
      sourceIp: { type: 'string', maxLength: 128, description: 'Source address or CIDR (empty = any)' },
      destIp: { type: 'string', maxLength: 128, description: 'Destination address or CIDR (empty = any)' },
      sourcePort: { type: 'string', maxLength: 32, description: 'Source port(s): 80 | 8000-9000 | 80,443 (requires protocol tcp/udp)' },
      destPort: { type: 'string', maxLength: 32, description: 'Destination port(s), same syntax' },
      toAddresses: { type: 'string', maxLength: 128, description: 'NAT translation target address (required for dst-nat/src-nat)' },
      toPorts: { type: 'string', maxLength: 32, description: 'NAT translation target port (dst-nat only)' },
      nftTable: { type: 'string', maxLength: 64, description: 'Optional (nftables only) — table name when several tables have a chain of that name' },
    },
    execute: executeAdd,
  },
  {
    id: 'firewall.rule.update',
    label: 'Edit a firewall rule',
    description:
      'Edits an existing rule in place. Fields you send replace the current values (an empty string clears a match); fields you omit keep their ' +
      'current values. NAT translation targets: omitting toAddresses/toPorts keeps the current translation. ' +
      'The rule is located by content fingerprint — if it was changed on the device since the page was loaded, the edit is REFUSED (refresh and retry). ' +
      'On nftables the rule\'s chain is rebuilt atomically (validated first); side effects: the rebuilt chain\'s per-rule counters reset to zero, and ' +
      'matches the table does not show (connection-state, logging, rate limits) are NOT carried over to the edited rule. ' +
      'Requires the "Firewall rules" option enabled for this device, root or passwordless sudo, and firewall:write + 2FA through the plan workflow.',
    module: 'Firewall',
    riskLevel: 'write',
    deviceCount: 1,
    timeoutMs: 90_000,
    inputSchema: {
      vendorRuleId: { type: 'string', required: true, description: 'Identity of the rule to edit (from the Firewall page row)' },
      description: { type: 'string', maxLength: 255, description: 'New rule identity (comment). Empty = keep the current one.' },
      action: {
        type: 'string',
        description: 'filter: allow | deny · nat: dst-nat | src-nat | masquerade | other (other = keep the current translation)',
      },
      protocol: { type: 'string', description: 'tcp | udp | icmp | icmpv6 | sctp | gre | esp | ah. Empty = no protocol match.' },
      sourceIp: { type: 'string', maxLength: 128, description: 'Source address/CIDR. Empty = clear the match (any).' },
      destIp: { type: 'string', maxLength: 128, description: 'Destination address/CIDR. Empty = clear the match (any).' },
      sourcePort: { type: 'string', maxLength: 32, description: 'Source port(s). Empty = clear the match.' },
      destPort: { type: 'string', maxLength: 32, description: 'Destination port(s). Empty = clear the match.' },
      toAddresses: { type: 'string', maxLength: 128, description: 'New NAT translation target (dst-nat/src-nat). Empty = keep the current one.' },
      toPorts: { type: 'string', maxLength: 32, description: 'New NAT translation target port (dst-nat). Empty = keep the current one.' },
    },
    execute: executeUpdate,
  },
  {
    id: 'firewall.rule.delete',
    label: 'Delete a firewall rule',
    description:
      'Deletes one rule. The rule is located by content fingerprint — if it cannot be found (deleted OR edited on the device since the page was loaded), ' +
      'the delete is REFUSED with a "refresh and try again" error; there is deliberately no silent no-op, because a missing fingerprint could mean an ' +
      'edited rule rather than a deleted one. ' +
      'On nftables the rule\'s chain is rebuilt atomically (validated first); side effect: the rebuilt chain\'s per-rule counters reset to zero. ' +
      'Chain definitions (hook, priority, policy) are never touched. ' +
      'Requires the "Firewall rules" option enabled for this device, root or passwordless sudo, and firewall:write + 2FA through the plan workflow.',
    module: 'Firewall',
    riskLevel: 'write',
    deviceCount: 1,
    timeoutMs: 90_000,
    inputSchema: {
      vendorRuleId: { type: 'string', required: true, description: 'Identity of the rule to delete (from the Firewall page row)' },
    },
    execute: executeDelete,
  },
];