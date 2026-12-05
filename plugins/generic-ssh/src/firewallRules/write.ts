/**
 * Firewall-rule WRITE path (plan D6–D10) — pure builders + validation.
 *
 * Two backends, two write models:
 *
 *  - nftables: the CLI cannot insert/replace/update a rule at a position in ANY
 *    version (verified live on 1.0.6 / 1.1.3 — see actions/firewallLog.ts).
 *    ADD appends via a validated batch (`nft -c -f` then `nft -f`); UPDATE and
 *    DELETE use an atomic per-chain rebuild (`flush chain` + re-add every rule
 *    verbatim, the target replaced/skipped) — same mechanism the log twins use.
 *    Side effect: per-rule counters on the rebuilt chain reset to zero.
 *
 *  - iptables: ADD appends (`-A`), UPDATE replaces in place (`-R CHAIN POS`),
 *    DELETE removes (`-D CHAIN POS`) — positions are RAW chain indices
 *    (`extra.rawPosition` from the parser), which is what `-R`/`-D` address.
 *    A single `set -e` exec; verification is a re-read.
 *
 * Identity + drift (D4): every write first re-reads the live ruleset and locates
 * the target row by (backend, family?, table, chain, fingerprint) — the stored
 * POSITION in the vendorRuleId may be stale (rules added/removed since the read)
 * but the fingerprint is content-addressed, so a rule edited on the device no
 * longer matches and the write is refused ("refresh and retry").
 *
 * Identity marker (D6): rules carry `comment "UNM-FW:<description>"` (nft) /
 * `-m comment --comment "UNM-FW:<description>"` (iptables). ADD is idempotent
 * on that marker: an existing rule with the same description AND identical
 * content is a no-op; same description, different content is refused.
 *
 * Everything here is PURE (no I/O, no clock) — the action layer (../actions/
 * firewallRules.ts) owns exec, detection and settings gating.
 */

import type { FirewallRuleRow, ParsedVendorRuleId } from './types';
import { parseVendorRuleId, UNM_COMMENT_PREFIX } from './parse';
import { isSafeName, isV4Cidr, shq } from '../actions/types';

// --- Script markers (parsed by the action layer) ---------------------------------

export const MARK_APPLIED = 'UNM_FW_APPLIED_OK';
export const MARK_CHECK_FAILED = 'UNM_FW_CHECK_FAILED';
export const MARK_APPLY_FAILED = 'UNM_FW_APPLY_FAILED';
export const MARK_TARGET_NOT_FOUND = 'UNM_FW_TARGET_NOT_FOUND';

// --- Input spec --------------------------------------------------------------------

export interface WriteSpec {
  table: 'filter' | 'nat';
  /** Chain name — nft: as-is (case-sensitive); iptables: built-in name. */
  scope: string;
  /** filter: allow|deny · nat: dst-nat|src-nat|masquerade ('other' = keep current, update-only). */
  action: string;
  description: string;
  protocol: string;
  sourceIp: string;
  destIp: string;
  sourcePort: string;
  destPort: string;
  /** NAT translation target address (dst-nat/src-nat). */
  toAddresses: string;
  /** NAT translation target port(s) (dst-nat only). */
  toPorts: string;
  /** Optional explicit nft table name (ADD on nftables when several tables share a chain name). */
  nftTable: string;
}

const PROTOCOLS = new Set(['tcp', 'udp', 'icmp', 'icmpv6', 'sctp', 'gre', 'esp', 'ah']);
const FILTER_ACTIONS = new Set(['allow', 'deny']);
const NAT_ACTIONS = new Set(['dst-nat', 'src-nat', 'masquerade']);
/** v4 address or CIDR, or a v6 address (no zone id, no brackets). */
const ADDR_V6 = /^[0-9a-fA-F:]{2,64}$/;

function isAddr(v: string): boolean {
  return isV4Cidr(v) || (ADDR_V6.test(v) && v.includes(':') && !v.includes('['));
}

/** Port list: '80' | '8000-9000' | '80,443' | mixed. Each part 0-65535, start ≤ end. */
function isPortList(v: string): boolean {
  if (!/^[0-9,\-]{1,64}$/.test(v)) return false;
  return v.split(',').every((part) => {
    const m = part.match(/^(\d{1,5})(?:-(\d{1,5}))?$/);
    if (!m) return false;
    const a = Number(m[1]);
    const b = m[2] === undefined ? a : Number(m[2]);
    return a <= 65535 && b <= 65535 && a <= b;
  });
}

function isSinglePort(v: string): boolean {
  return /^\d{1,5}$/.test(v) && Number(v) <= 65535;
}

/** Description → safe UNM-FW comment body. Rejects shell/awk/nft-breaking chars. */
function validateDescription(v: string): string | null {
  const t = v.trim();
  if (t.length === 0 || t.length > 255) return null;
  // eslint-disable-next-line no-control-regex
  if (/[\""\\\x00-\x1f\x7f]/.test(t)) return null; // quotes, backslash, control chars
  return t;
}

function str(input: Record<string, unknown>, key: string): string {
  const v = input[key];
  return typeof v === 'string' ? v.trim() : '';
}

function has(input: Record<string, unknown>, key: string): boolean {
  return typeof input[key] === 'string';
}

/**
 * Validate + normalize a raw action input into a WriteSpec.
 * Returns the spec, or an error message (never throws).
 */
export function normalizeWriteSpec(
  input: Record<string, unknown>,
  opts: { op: 'add' | 'update'; table?: 'filter' | 'nat'; scope?: string },
): { spec?: WriteSpec; error?: string } {
  const table = (opts.table ?? str(input, 'table')) as 'filter' | 'nat' | '';
  if (table !== 'filter' && table !== 'nat') {
    return { error: "`table` must be 'filter' or 'nat'." };
  }

  const scope = (opts.scope ?? str(input, 'scope')).trim();
  if (!scope || !isSafeName(scope)) {
    return { error: "`scope` (the chain name) is required and must be a plain name (letters, digits, . _ @ : -)." };
  }

  const rawAction = str(input, 'action');
  const allowed = table === 'filter' ? FILTER_ACTIONS : new Set([...NAT_ACTIONS, ...(opts.op === 'update' ? ['other'] : [])]);
  if (!allowed.has(rawAction)) {
    return {
      error: table === 'filter'
        ? "`action` must be 'allow' or 'deny' for filter rules."
        : "`action` must be one of: dst-nat, src-nat, masquerade.",
    };
  }

  // Description: ADD requires it (identity); UPDATE keeps the current one when
  // absent/empty. Validated charset either way.
  let description = '';
  if (has(input, 'description')) {
    const raw = String(input['description'] ?? '');
    if (raw.trim() !== '') {
      const d = validateDescription(raw);
      if (d === null) {
        return { error: '`description` must be 1-255 chars and must not contain quotes, backslashes or control characters.' };
      }
      description = d;
    }
  }
  if (opts.op === 'add' && description === '') {
    return { error: "`description` is required — it is written as the rule's UNM-FW comment (the rule's identity)." };
  }

  const protocol = str(input, 'protocol').toLowerCase();
  if (protocol !== '' && !PROTOCOLS.has(protocol)) {
    return { error: `protocol must be one of: ${[...PROTOCOLS].join(', ')} (numeric protocols are not supported in this version).` };
  }
  if ((str(input, 'sourcePort') !== '' || str(input, 'destPort') !== '') && protocol !== 'tcp' && protocol !== 'udp') {
    return { error: 'sourcePort/destPort require protocol tcp or udp.' };
  }

  const sourceIp = str(input, 'sourceIp');
  const destIp = str(input, 'destIp');
  for (const [name, v] of [['sourceIp', sourceIp], ['destIp', destIp]] as const) {
    if (v !== '' && !isAddr(v)) {
      return { error: `${name} must be an IPv4 address/CIDR or an IPv6 address.` };
    }
  }

  const sourcePort = str(input, 'sourcePort');
  const destPort = str(input, 'destPort');
  for (const [name, v] of [['sourcePort', sourcePort], ['destPort', destPort]] as const) {
    if (v !== '' && !isPortList(v)) {
      return { error: `${name} must be a port, a range (8000-9000) or a list (80,443).` };
    }
  }

  let toAddresses = str(input, 'toAddresses');
  let toPorts = str(input, 'toPorts');
  if (rawAction === 'dst-nat' || rawAction === 'src-nat') {
    if (toAddresses !== '' && !isAddr(toAddresses)) {
      return { error: 'toAddresses must be a single IPv4 or IPv6 address (use toPorts for the port).' };
    }
    if (toAddresses.includes(':') && toPorts !== '') {
      return { error: 'port translation (toPorts) for IPv6 targets is not supported in this version.' };
    }
    if (toPorts !== '' && !isPortList(toPorts)) {
      return { error: 'toPorts must be a port, a range or a list.' };
    }
  }
  if (toPorts !== '' && rawAction !== 'dst-nat') {
    return { error: 'toPorts is only valid for dst-nat rules.' };
  }

  const nftTable = str(input, 'nftTable');
  if (nftTable !== '' && !isSafeName(nftTable)) {
    return { error: 'nftTable must be a plain table name.' };
  }

  return {
    spec: {
      table,
      scope,
      action: rawAction,
      description,
      protocol,
      sourceIp,
      destIp,
      sourcePort,
      destPort,
      toAddresses,
      toPorts,
      nftTable,
    },
  };
}

// --- nftables spec + scripts ---------------------------------------------------------

/** Address-family keyword for a match/translation target ('ip6' for v6). */
function afFor(addr: string, v6Forced: boolean): 'ip' | 'ip6' {
  if (addr.includes(':')) return 'ip6';
  return v6Forced ? 'ip6' : 'ip';
}

/**
 * Build one nft rule spec (everything after `add rule <fam> <table> <chain>`).
 * Validate-first is the caller's job (`nft -c -f`) — this only assembles.
 */
export function buildNftSpec(spec: WriteSpec, opts: { v6Forced?: boolean } = {}): string {
  const parts: string[] = [];
  const v6 = opts.v6Forced ?? false;
  if (spec.protocol !== '') parts.push(`meta l4proto ${spec.protocol}`);
  if (spec.sourceIp !== '') parts.push(`${afFor(spec.sourceIp, v6)} saddr ${spec.sourceIp}`);
  if (spec.destIp !== '') parts.push(`${afFor(spec.destIp, v6)} daddr ${spec.destIp}`);
  if (spec.protocol === 'tcp' || spec.protocol === 'udp') {
    if (spec.sourcePort !== '') parts.push(`${spec.protocol} sport ${spec.sourcePort}`);
    if (spec.destPort !== '') parts.push(`${spec.protocol} dport ${spec.destPort}`);
  }
  if (spec.table === 'filter') {
    parts.push(spec.action === 'allow' ? 'accept' : 'drop');
  } else if (spec.action === 'dst-nat') {
    if (!/^\d/.test(spec.toAddresses) && !spec.toAddresses.includes('.') && !spec.toAddresses.includes(':')) {
      throw new Error('dst-nat requires toAddresses');
    }
    const port = spec.toPorts !== '' ? `:${spec.toPorts}` : '';
    parts.push(`dnat ${afFor(spec.toAddresses, v6)} to ${spec.toAddresses}${port}`);
  } else if (spec.action === 'src-nat') {
    parts.push(`snat ${afFor(spec.toAddresses, v6)} to ${spec.toAddresses}`);
  } else if (spec.action === 'masquerade') {
    parts.push('masquerade');
  } else {
    throw new Error(`unsupported nat action "${spec.action}"`);
  }
  if (spec.description !== '') parts.push(`comment "${UNM_COMMENT_PREFIX}${spec.description}"`);
  return parts.join(' ');
}

/**
 * ADD script: one `add rule` batch, validated first. Markers:
 * MARK_CHECK_FAILED / MARK_APPLY_FAILED / MARK_APPLIED_OK.
 */
export function buildNftAddScript(family: string, table: string, chain: string, ruleSpec: string): string {
  // The batch file needs the FULL `add rule <fam> <table> <chain> <spec>`
  // statement — a bare spec is not valid nft syntax. shq() single-quotes the
  // whole statement, so embedded quotes in the comment/spec stay inert.
  const statement = `add rule ${family} ${table} ${chain} ${ruleSpec}`;
  return [
    `TMPF=$(mktemp) || exit 1`,
    `CHKF=$(mktemp) || { rm -f "$TMPF"; exit 1; }`,
    `printf '%s\\n' ${shq(statement)} > "$TMPF"`,
    `if ! nft -c -f "$TMPF" >"$CHKF" 2>&1; then head -8 "$CHKF"; echo ${MARK_CHECK_FAILED}; rm -f "$TMPF" "$CHKF"; exit 1; fi`,
    `nft -f "$TMPF" || { echo ${MARK_APPLY_FAILED}; rm -f "$TMPF" "$CHKF"; exit 1; }`,
    `rm -f "$TMPF" "$CHKF"`,
    `echo ${MARK_APPLIED}`,
  ].join('\n');
}

/**
 * UPDATE/DELETE script: atomic per-chain rebuild of ONE chain — every rule is
 * re-emitted verbatim (handles stripped, live counters collapsed) with the
 * target rule replaced (mode 'replace', `newSpec`) or skipped (mode 'delete').
 * The chain definition (hook, priority, policy) is never touched.
 *
 * `position` is the RAW 1-based chain index (extra.rawPosition) — the only
 * order nft rebuilds can address. If the chain holds fewer rules than that,
 * the script fails with MARK_TARGET_NOT_FOUND and applies NOTHING.
 *
 * Side effect (documented): per-rule counters on the rebuilt chain reset.
 */
export function buildNftRebuildScript(opts: {
  family: string;
  table: string;
  chain: string;
  mode: 'replace' | 'delete';
  position: number;
  newSpec?: string;
}): string {
  const { family, table, chain, mode, position } = opts;
  const newSpec = opts.newSpec ?? '';
  if (!isSafeName(family) || !isSafeName(table) || !isSafeName(chain)) {
    throw new Error('invalid chain coordinates for rebuild');
  }
  return [
    `TMPF=$(mktemp) || exit 1`,
    `CHKF=$(mktemp) || { rm -f "$TMPF"; exit 1; }`,
    `nft -a list ruleset 2>/dev/null | awk -v TFAM=${shq(family)} -v TTAB=${shq(table)} -v TCHAIN=${shq(chain)} -v MODE=${shq(mode)} -v POS=${position} -v NEWSPEC=${shq(newSpec)} '`,
    // Track the current `table <fam> <name>` / chain block. nft indents chain
    // lines with TABS (tables sit at column 0) — accept both (firewallLog.ts).
    `  /^table /{ fam=$2; tname=$3; inChain=0; next }`,
    `  /^[ \\t]*chain /{`,
    `    cname=$2; inChain=1; n=0; found=0; nr=0; sel=0`,
    `    if (fam==TFAM && tname==TTAB && cname==TCHAIN) sel=1`,
    `    next`,
    `  }`,
    `  !sel { next }`,
    // Rule lines: two leading whitespace chars + trailing "# handle N".
    `  inChain && /^[ \\t][ \\t]/ && /# handle/ {`,
    `    n++`,
    `    line=$0; sub(/^[ \\t]+/, "", line); sub(/ *# handle [0-9]+$/, "", line)`,
    // `-a` embeds live counter values which the CLI rejects as spec input.
    `    gsub(/counter packets [0-9]+ bytes [0-9]+/, "counter", line)`,
    `    if (n==POS) { found=1; if (MODE=="replace") rules[++nr]=NEWSPEC }`,
    `    else rules[++nr]=line`,
    `    next`,
    `  }`,
    // Chain close (one leading whitespace char + "}"): emit this chain's batch.
    // The `}` is load-bearing — without it this fires on the chain's `type ...`
    // line (also tab-indented) and the rebuild never sees the rules.
    `  inChain && /^[ \\t]}/ {`,
    `    if (sel) {`,
    `      if (!found) { print "${MARK_TARGET_NOT_FOUND}" > "/dev/stderr"; exit 2 }`,
    `      print "flush chain " fam " " tname " " cname`,
    `      for (i=1; i<=nr; i++) print "add rule " fam " " tname " " cname " " rules[i]`,
    `    }`,
    `    inChain=0; n=0; nr=0; sel=0`,
    `    next`,
    `  }`,
    `' > "$TMPF" || { echo ${MARK_TARGET_NOT_FOUND}; rm -f "$TMPF" "$CHKF"; exit 1; }`,
    // Validate the WHOLE batch first — on failure nft prints the offending line
    // and applies NOTHING (atomic).
    `if ! nft -c -f "$TMPF" >"$CHKF" 2>&1; then head -8 "$CHKF"; echo ${MARK_CHECK_FAILED}; rm -f "$TMPF" "$CHKF"; exit 1; fi`,
    `nft -f "$TMPF" || { echo ${MARK_APPLY_FAILED}; rm -f "$TMPF" "$CHKF"; exit 1; }`,
    `rm -f "$TMPF" "$CHKF"`,
    `echo ${MARK_APPLIED}`,
  ].join('\n');
}

// --- iptables ------------------------------------------------------------------------

/** iptables built-in chain names per table (case-sensitive). */
export const IPT_BUILTIN_CHAINS: Record<'filter' | 'nat', ReadonlySet<string>> = {
  filter: new Set(['INPUT', 'FORWARD', 'OUTPUT']),
  nat: new Set(['PREROUTING', 'INPUT', 'OUTPUT', 'POSTROUTING']),
};

/** Port string for iptables: '-' ranges become ':' (multiport syntax). */
function iptPorts(v: string): string {
  return v.split(',').map((p) => (p.includes('-') ? p.replace('-', ':') : p)).join(',');
}

/**
 * Build the iptables argument list for one rule (WITHOUT the binary name).
 * op 'A' appends; 'R' replaces at `position`; 'D' deletes at `position`.
 */
export function buildIptArgs(spec: WriteSpec, op: 'A' | 'R' | 'D', chain: string, position?: number): string[] {
  const args: string[] = [];
  if (spec.table === 'nat') args.push('-t', 'nat');
  if (op === 'A') {
    args.push('-A', chain);
  } else {
    if (position === undefined || position < 1) throw new Error('position required for -R/-D');
    args.push(op === 'R' ? '-R' : '-D', chain, String(position));
  }
  if (op === 'D') {
    // Position-based deletes need no match arguments — `iptables -D CHAIN POS`.
    return args;
  }
  if (spec.protocol !== '') args.push('-p', spec.protocol);
  if (spec.sourceIp !== '') args.push('-s', spec.sourceIp);
  if (spec.destIp !== '') args.push('-d', spec.destIp);
  if (spec.protocol === 'tcp' || spec.protocol === 'udp') {
    if (spec.sourcePort !== '') {
      if (/[,\-]/.test(spec.sourcePort)) args.push('-m', 'multiport', '--sports', iptPorts(spec.sourcePort));
      else args.push('--sport', spec.sourcePort);
    }
    if (spec.destPort !== '') {
      if (/[,\-]/.test(spec.destPort)) args.push('-m', 'multiport', '--dports', iptPorts(spec.destPort));
      else args.push('--dport', spec.destPort);
    }
  }
  if (spec.description !== '') args.push('-m', 'comment', '--comment', `${UNM_COMMENT_PREFIX}${spec.description}`);
  if (spec.table === 'filter') {
    args.push('-j', spec.action === 'allow' ? 'ACCEPT' : 'DROP');
  } else if (spec.action === 'dst-nat') {
    const target = spec.toPorts !== '' ? `${spec.toAddresses}:${spec.toPorts}` : spec.toAddresses;
    args.push('-j', 'DNAT', '--to-destination', target);
  } else if (spec.action === 'src-nat') {
    args.push('-j', 'SNAT', '--to-source', spec.toAddresses);
  } else if (spec.action === 'masquerade') {
    args.push('-j', 'MASQUERADE');
  } else {
    throw new Error(`unsupported nat action "${spec.action}"`);
  }
  return args;
}

/** Tokens made only of shell-inert characters stay bare (clean command lines);
 *  anything else (spaces, quotes, metacharacters) is single-quoted. All args
 *  come from validated fields — this is defense in depth, not the only gate. */
const SAFE_TOKEN = /^[A-Za-z0-9_@:.\/,-]+$/;

/** Full iptables command line (shell-quoted args). */
export function buildIptCommand(spec: WriteSpec, op: 'A' | 'R' | 'D', chain: string, position?: number): string {
  const args = buildIptArgs(spec, op, chain, position);
  return ['iptables', ...args.map((a) => (SAFE_TOKEN.test(a) ? a : shq(a)))].join(' ');
}

// --- Live-row matching (drift check + verify-by-re-read) -------------------------------

/**
 * Locate a live row for a stored vendorRuleId — by (backend, family?, table,
 * chain, FINGERPRINT). The stored position may be stale (rules added/removed
 * since the read); the fingerprint is content-addressed, so a rule edited on
 * the device simply does not match → the caller refuses ("refresh and retry").
 */
export function findLiveRow(rows: FirewallRuleRow[], ref: ParsedVendorRuleId): FirewallRuleRow | undefined {
  return rows.find((r) => {
    const p = parseVendorRuleId(r.vendorRuleId);
    if (!p || p.fp !== ref.fp || p.table !== ref.table || p.chain !== ref.chain) return false;
    if (ref.backend === 'nftables') {
      return p.backend === 'nftables' && p.family === ref.family;
    }
    return p.backend === 'iptables';
  });
}

/** Does a live row match the content described by `spec` (for verify-by-re-read)? */
export function rowMatchesSpec(row: FirewallRuleRow, spec: WriteSpec): boolean {
  const expectedType = spec.table === 'filter' ? 'filter' : spec.action === 'dst-nat' ? 'dnat' : 'snat';
  if (row.ruleType !== expectedType) return false;
  if (row.protocol !== spec.protocol) return false;
  if (row.sourceIp !== spec.sourceIp) return false;
  if (row.destIp !== spec.destIp) return false;
  if ((row.sourcePort ?? '') !== spec.sourcePort) return false;
  if ((row.destPort ?? '') !== spec.destPort) return false;
  if (spec.description !== '' && row.description !== spec.description) return false;
  if (spec.table === 'filter') {
    return row.action === (spec.action === 'allow' ? 'allow' : 'deny');
  }
  if (spec.action === 'dst-nat') {
    if (row.extra['forwardTo'] !== spec.toAddresses) return false;
    const livePort = row.extra['forwardPort'];
    return spec.toPorts === '' ? livePort === undefined : String(livePort ?? '') === spec.toPorts;
  }
  if (spec.action === 'src-nat') {
    return row.extra['snatAddress'] === spec.toAddresses;
  }
  return row.extra['snatAddress'] === 'masquerade'; // masquerade
}

/**
 * Derive the effective action verb of an existing NAT row (for updates that
 * keep the translation): dnat → dst-nat; snat address 'masquerade' →
 * masquerade; otherwise → src-nat. Filter rows map allow/deny → allow/deny.
 */
export function currentActionOf(row: FirewallRuleRow): string {
  if (row.ruleType === 'filter') return row.action === 'deny' ? 'deny' : 'allow';
  if (row.ruleType === 'dnat') return 'dst-nat';
  return row.extra['snatAddress'] === 'masquerade' ? 'masquerade' : 'src-nat';
}

/** Current NAT translation target of a live row (empty when none/masquerade). */
export function currentTargetOf(row: FirewallRuleRow): { toAddresses: string; toPorts: string } {
  if (row.ruleType === 'dnat') {
    const addr = typeof row.extra['forwardTo'] === 'string' ? (row.extra['forwardTo'] as string) : '';
    const port = row.extra['forwardPort'];
    return { toAddresses: addr, toPorts: port === undefined ? '' : String(port) };
  }
  if (row.ruleType === 'snat') {
    const addr = typeof row.extra['snatAddress'] === 'string' ? (row.extra['snatAddress'] as string) : '';
    return { toAddresses: addr === 'masquerade' || addr === 'auto' ? '' : addr, toPorts: '' };
  }
  return { toAddresses: '', toPorts: '' };
}