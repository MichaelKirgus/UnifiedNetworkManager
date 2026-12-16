/**
 * Pure parsers: Linux firewall ruleset dumps → unified FirewallRuleRow[].
 *
 * Two sources, one row shape:
 *   - parseNftRuleset()    — `nft -j list ruleset` JSON (nftables ≥ 0.9.x)
 *   - parseIptablesSave()  — `iptables-save` text (legacy + nf_tables backends)
 *
 * Scope rules (plan D7/D10):
 *   - FILTER rows: only chains the kernel actually hooks (nft: chains with
 *     type=filter; iptables: built-in INPUT/FORWARD/OUTPUT) and only rules with
 *     a verdict (ACCEPT/DROP/REJECT). Log twins, limits, counters-only and
 *     custom-chain rules are NOT rows.
 *   - NAT rows: nft `type nat` chains / iptables nat table; ruleType is decided
 *     PER RULE by the translation statement (dnat → 'dnat', snat/masquerade →
 *     'snat') — verdict-only rules inside nat chains are skipped. Custom nat
 *     chains are out of scope in v1.
 *   - ufw-/docket-prefixed chains are skipped defensively (they are untyped
 *     regular chains anyway); ufw/firewalld hosts are refused at WRITE time.
 *   - ip6tables is out of scope (nft covers v6 via inet/ip6 families).
 *
 * Both parsers are pure (no I/O, no clock) so tests run against committed
 * fixtures captured from a real container netns (test/fixtures/).
 */

import { createHash } from 'node:crypto';
import type { FirewallRuleRow, ParsedRuleset, ParsedVendorRuleId } from './types';

/** Ruleset dumps larger than this are never parsed (caller omits the metric key). */
export const MAX_RULESET_TEXT_BYTES = 2_000_000;

/** Comment marker UNM writes its own rules with (idempotency + description). */
export const UNM_COMMENT_PREFIX = 'UNM-FW:';

export interface ParseOpts {
  /** Hard cap on emitted rows (truncated flag tells the caller the rest was dropped). */
  maxRows: number;
}

// --- shared helpers -----------------------------------------------------------

/** 12-hex-char content fingerprint (stable, counter-free). */
export function fp12(canonical: string): string {
  return createHash('sha256').update(canonical).digest('hex').slice(0, 12);
}

/** Description = comment with the UNM-FW: marker stripped (raw stays in extra). */
export function stripUnmPrefix(comment: string): string {
  const c = comment.trim();
  return c.startsWith(UNM_COMMENT_PREFIX) ? c.slice(UNM_COMMENT_PREFIX.length).trim() : c;
}

/** Parse one of our vendorRuleIds back into its parts; null when not ours. */
export function parseVendorRuleId(id: string): ParsedVendorRuleId | null {
  if (typeof id !== 'string') return null;
  let m = id.match(/^nft:([^:]+):([^:]+):([^:]+):(\d+):([0-9a-f]{12})$/);
  if (m) {
    return { backend: 'nftables', family: m[1] as string, table: m[2] as string, chain: m[3] as string, position: Number(m[4]), fp: m[5] as string };
  }
  m = id.match(/^ipt:([^:]+):([^:]+):(\d+):([0-9a-f]{12})$/);
  if (m) {
    return { backend: 'iptables', table: m[1] as string, chain: m[2] as string, position: Number(m[3]), fp: m[4] as string };
  }
  return null;
}

function asStr(v: unknown): string | null {
  return typeof v === 'string' ? v : null;
}

function asNum(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? v : null;
}

// --- nftables -------------------------------------------------------------------

interface NftChainMeta {
  type?: string;
  hook?: string;
}

interface NftMatchInfo {
  protocol: string;
  sourceIp: string | null;
  destIp: string | null;
  sourcePort: string | null;
  destPort: string | null;
  tokens: string[];
}

interface NftRuleAnalysis extends NftMatchInfo {
  verdict: 'allow' | 'deny' | 'other' | null;
  nat: { kind: 'dnat' | 'snat' | 'masquerade'; addr?: string; port?: number } | null;
  packets: number | null;
  bytes: number | null;
}

const NFT_FAMILY_VERSION: Record<string, 'v4' | 'v6' | 'both'> = {
  ip: 'v4',
  arp: 'v4',
  ip6: 'v6',
  inet: 'both',
  inet6: 'both',
  bridge: 'both',
  netdev: 'both',
};

/** Compact right-hand-side rendering for match tokens (fp canonicalisation). */
function fmtNftRight(right: unknown): string {
  if (typeof right === 'string') return right;
  if (typeof right === 'number') return String(right);
  if (right && typeof right === 'object') {
    const o = right as Record<string, unknown>;
    if (o['prefix'] && typeof o['prefix'] === 'object') {
      const p = o['prefix'] as Record<string, unknown>;
      return `${String(p['addr'] ?? '')}/${String(p['len'] ?? '')}`;
    }
    if (Array.isArray(o['range'])) return (o['range'] as unknown[]).map((x) => String(x)).join('-');
    if (Array.isArray(right)) return (right as unknown[]).map((x) => String(x)).join(',');
  }
  return JSON.stringify(right);
}

/** Port rendering: 22 → '22', {range:[443,445]} → '443-445', set → 'a,b'. */
function fmtNftPort(right: unknown): string | null {
  if (typeof right === 'number') return String(right);
  if (typeof right === 'string' && /^\d+$/.test(right)) return right;
  if (right && typeof right === 'object' && !Array.isArray(right)) {
    const o = right as Record<string, unknown>;
    if (Array.isArray(o['range']) && o['range'].length === 2) {
      return `${String(o['range'][0])}-${String(o['range'][1])}`;
    }
  }
  if (Array.isArray(right)) {
    const parts = right.map((x) => (typeof x === 'number' ? String(x) : fmtNftRight(x))).filter((s) => s !== '');
    return parts.length > 0 ? parts.join(',') : null;
  }
  return null;
}

/** Address rendering: '10.0.0.5' → '10.0.0.5', {prefix} → '192.168.1.0/24'. */
function fmtNftAddr(right: unknown): string | null {
  if (typeof right === 'string') return right;
  if (right && typeof right === 'object') {
    const o = right as Record<string, unknown>;
    if (o['prefix'] && typeof o['prefix'] === 'object') {
      const p = o['prefix'] as Record<string, unknown>;
      return `${String(p['addr'] ?? '')}/${String(p['len'] ?? '')}`;
    }
  }
  return null;
}

const L4_PROTO_NUMBERS: Record<string, string> = { '1': 'icmp', '6': 'tcp', '17': 'udp', '58': 'icmpv6' };

function analyzeNftMatch(matchRaw: unknown, info: NftRuleAnalysis): void {
  if (!matchRaw || typeof matchRaw !== 'object') return;
  const m = matchRaw as Record<string, unknown>;
  const left = m['left'] && typeof m['left'] === 'object' ? (m['left'] as Record<string, unknown>) : null;
  const right = m['right'];
  if (!left) return;

  if (left['payload'] && typeof left['payload'] === 'object') {
    const p = left['payload'] as Record<string, unknown>;
    const proto = typeof p['protocol'] === 'string' ? (p['protocol'] as string).toLowerCase() : '';
    const field = typeof p['field'] === 'string' ? (p['field'] as string) : '';
    if (proto === 'tcp' || proto === 'udp' || proto === 'sctp' || proto === 'dccp') {
      if (!info.protocol) info.protocol = proto;
      if (field === 'dport') {
        const v = fmtNftPort(right);
        if (v !== null) {
          info.destPort = v;
          info.tokens.push(`${proto}.dport=${v}`);
        }
      } else if (field === 'sport') {
        const v = fmtNftPort(right);
        if (v !== null) {
          info.sourcePort = v;
          info.tokens.push(`${proto}.sport=${v}`);
        }
      } else {
        info.tokens.push(`${proto}.${field}=${fmtNftRight(right)}`);
      }
    } else if (proto === 'ip' || proto === 'ip6') {
      if (field === 'saddr') {
        const v = fmtNftAddr(right);
        if (v !== null) {
          info.sourceIp = v;
          info.tokens.push(`${proto}.saddr=${v}`);
        }
      } else if (field === 'daddr') {
        const v = fmtNftAddr(right);
        if (v !== null) {
          info.destIp = v;
          info.tokens.push(`${proto}.daddr=${v}`);
        }
      } else {
        info.tokens.push(`${proto}.${field}=${fmtNftRight(right)}`);
      }
    } else if (proto === 'icmp' || proto === 'icmpv6') {
      if (!info.protocol) info.protocol = proto;
      info.tokens.push(`${proto}.${field}=${fmtNftRight(right)}`);
    } else if (proto !== '') {
      info.tokens.push(`${proto}.${field}=${fmtNftRight(right)}`);
    }
    return;
  }

  if (left['meta'] && typeof left['meta'] === 'object') {
    const key = asStr((left['meta'] as Record<string, unknown>)['key']) ?? '';
    if (key === 'l4proto') {
      const v = typeof right === 'number' ? (L4_PROTO_NUMBERS[String(right)] ?? String(right)) : fmtNftRight(right);
      if (v) {
        if (!info.protocol) info.protocol = v.toLowerCase();
        info.tokens.push(`meta.l4proto=${v.toLowerCase()}`);
      }
    } else {
      info.tokens.push(`meta.${key}=${fmtNftRight(right)}`);
    }
    return;
  }

  if (left['ct'] && typeof left['ct'] === 'object') {
    const key = asStr((left['ct'] as Record<string, unknown>)['key']) ?? '';
    info.tokens.push(`ct.${key}=${fmtNftRight(right)}`);
  }
}

function analyzeNftExpr(exprs: unknown[]): NftRuleAnalysis {
  const info: NftRuleAnalysis = {
    protocol: '',
    sourceIp: null,
    destIp: null,
    sourcePort: null,
    destPort: null,
    tokens: [],
    verdict: null,
    nat: null,
    packets: null,
    bytes: null,
  };
  for (const raw of exprs) {
    if (!raw || typeof raw !== 'object') continue;
    const e = raw as Record<string, unknown>;
    if ('match' in e) {
      analyzeNftMatch(e['match'], info);
    } else if ('counter' in e) {
      const c = e['counter'];
      if (c && typeof c === 'object') {
        info.packets = asNum((c as Record<string, unknown>)['packets']);
        info.bytes = asNum((c as Record<string, unknown>)['bytes']);
      }
    } else if ('accept' in e) {
      info.verdict = 'allow';
    } else if ('drop' in e) {
      info.verdict = 'deny';
    } else if ('reject' in e) {
      info.verdict = 'other';
    } else if ('dnat' in e) {
      const d = e['dnat'];
      const addr = d && typeof d === 'object' ? asStr((d as Record<string, unknown>)['addr']) ?? undefined : undefined;
      const port = d && typeof d === 'object' ? asNum((d as Record<string, unknown>)['port']) ?? undefined : undefined;
      info.nat = { kind: 'dnat', addr, port };
      info.tokens.push(`dnat=${addr ?? ''}${port !== undefined ? ':' + port : ''}`);
    } else if ('snat' in e) {
      const d = e['snat'];
      const addr = d && typeof d === 'object' ? asStr((d as Record<string, unknown>)['addr']) ?? undefined : undefined;
      info.nat = { kind: 'snat', addr };
      info.tokens.push(`snat=${addr ?? ''}`);
    } else if ('masquerade' in e) {
      info.nat = { kind: 'masquerade' };
      info.tokens.push('masquerade');
    }
    // log / limit / verdict-extension / unknown statements: intentionally ignored.
  }
  return info;
}

/** Parse `nft -j list ruleset` output. null = oversized or malformed. */
export function parseNftRuleset(text: string, opts: ParseOpts): ParsedRuleset | null {
  if (typeof text !== 'string' || text.length > MAX_RULESET_TEXT_BYTES) return null;
  let doc: { nftables?: unknown };
  try {
    doc = JSON.parse(text) as { nftables?: unknown };
  } catch {
    return null;
  }
  if (!doc || !Array.isArray(doc['nftables'])) return null;
  const items = doc['nftables'] as unknown[];

  // Chain metadata pass (chains are listed before their rules).
  const chains = new Map<string, NftChainMeta>();
  for (const item of items) {
    const c = (item as { chain?: Record<string, unknown> } | null)?.chain;
    if (c && typeof c['name'] === 'string' && typeof c['table'] === 'string') {
      chains.set(`${String(c['family'] ?? '')}:${String(c['table'])}:${String(c['name'])}`, {
        type: typeof c['type'] === 'string' ? (c['type'] as string) : undefined,
        hook: typeof c['hook'] === 'string' ? (c['hook'] as string) : undefined,
      });
    }
  }

  const rows: FirewallRuleRow[] = [];
  let truncated = false;
  const posByChain = new Map<string, number>();
  const rawPosByChain = new Map<string, number>();
  const fpSeen = new Set<string>();

  for (const item of items) {
    const r = (item as { rule?: Record<string, unknown> } | null)?.rule;
    if (!r || typeof r['table'] !== 'string' || typeof r['chain'] !== 'string') continue;
    const family = typeof r['family'] === 'string' ? (r['family'] as string) : '';
    const table = r['table'] as string;
    const chain = r['chain'] as string;
    const chainKey = `${family}:${table}:${chain}`;
    const meta = chains.get(chainKey);
    // Only hooked kernel chains: type filter / type nat. Untyped (regular/custom)
    // chains — docker, ufw-*, user chains — are not rows.
    if (!meta || (meta.type !== 'filter' && meta.type !== 'nat')) continue;
    if (/^(ufw|docket)-/i.test(chain)) continue; // defensive (they are untyped anyway)

    // Raw chain index — counts EVERY rule of this hooked chain, including the
    // verdict-less / non-translation / duplicate rules the row model skips or
    // collapses below. The write path needs it: nft chain rebuilds address
    // rules by raw chain order, not by emitted-row order.
    const rawPosition = (rawPosByChain.get(chainKey) ?? 0) + 1;
    rawPosByChain.set(chainKey, rawPosition);

    const exprs = Array.isArray(r['expr']) ? (r['expr'] as unknown[]) : [];
    const a = analyzeNftExpr(exprs);
    const rawComment = typeof r['comment'] === 'string' ? (r['comment'] as string) : '';

    let ruleType: FirewallRuleRow['ruleType'];
    if (meta.type === 'filter') {
      if (a.verdict === null) continue; // log twins / counters / limit-only rules
      ruleType = 'filter';
    } else {
      if (a.nat === null) continue; // verdict-only rules in nat chains are not translations
      ruleType = a.nat.kind === 'dnat' ? 'dnat' : 'snat';
    }

    // Fingerprint: content only — NO counter values, NO handle, NO position.
    const canonical = [
      'nft',
      family,
      table,
      chain,
      a.verdict ?? '',
      a.nat ? `${a.nat.kind}${a.nat.addr ? ':' + a.nat.addr : ''}${a.nat.port !== undefined ? ':' + a.nat.port : ''}` : '',
      a.tokens.slice().sort().join(','),
      rawComment,
    ].join('|');
    const fp = fp12(canonical);
    const dupKey = `${chainKey}|${fp}`;
    if (fpSeen.has(dupKey)) continue; // identical rules collapse (idempotency)
    fpSeen.add(dupKey);

    if (rows.length >= opts.maxRows) {
      truncated = true;
      continue; // keep scanning so `truncated` reflects reality
    }

    const position = (posByChain.get(chainKey) ?? 0) + 1;
    posByChain.set(chainKey, position);

    const extra: Record<string, unknown> = {
      backend: 'nftables',
      family,
      table,
      comment: rawComment,
      // Raw 1-based index within the chain (write path: chain rebuilds).
      rawPosition,
    };
    const handle = asNum(r['handle']);
    if (handle !== null) extra['handle'] = handle;
    if (ruleType === 'dnat' && a.nat) {
      extra['forwardTo'] = a.nat.addr ?? '';
      if (a.nat.port !== undefined) extra['forwardPort'] = a.nat.port;
    } else if (ruleType === 'snat' && a.nat) {
      // OPNsense-compatible extra keys (webapp renders these for NAT rows).
      extra['snatAddress'] = a.nat.kind === 'masquerade' ? 'masquerade' : (a.nat.addr ?? 'auto');
    }

    rows.push({
      ruleType,
      vendorRuleId: `nft:${family}:${table}:${chain}:${position}:${fp}`,
      position,
      protocol: a.protocol,
      sourceIp: a.sourceIp ?? '',
      destIp: a.destIp ?? '',
      sourcePort: a.sourcePort,
      destPort: a.destPort,
      action: ruleType === 'filter'
        ? (a.verdict === 'allow' ? 'allow' : a.verdict === 'deny' ? 'deny' : 'other')
        : 'other',
      enabled: true,
      description: stripUnmPrefix(rawComment),
      scope: chain,
      ipVersion: NFT_FAMILY_VERSION[family] ?? 'v4',
      packets: a.packets,
      bytes: a.bytes,
      states: null,
      extra,
    });
  }

  return { rows, truncated };
}

// --- nftables chain resolution (write path) -------------------------------------------

export interface NftHookedChainRef {
  family: string;
  table: string;
  chain: string;
  type: 'filter' | 'nat';
}

/**
 * Hooked filter/nat chains in an `nft -j list ruleset` document — used by the
 * write path to resolve a bare `scope` (chain name) to family+table on ADD,
 * where the vendorRuleId does not exist yet. Same scope rules as the parser:
 * hooked type filter/nat chains only, ufw-/docket- names excluded.
 * null = oversized or malformed (same contract as parseNftRuleset).
 */
export function listNftHookedChains(text: string): NftHookedChainRef[] | null {
  if (typeof text !== 'string' || text.length > MAX_RULESET_TEXT_BYTES) return null;
  let doc: { nftables?: unknown };
  try {
    doc = JSON.parse(text) as { nftables?: unknown };
  } catch {
    return null;
  }
  if (!doc || !Array.isArray(doc['nftables'])) return null;
  const out: NftHookedChainRef[] = [];
  const seen = new Set<string>();
  for (const item of doc['nftables']) {
    const c = (item as { chain?: Record<string, unknown> } | null)?.chain;
    if (!c || typeof c['name'] !== 'string' || typeof c['table'] !== 'string') continue;
    const type = typeof c['type'] === 'string' ? (c['type'] as string) : undefined;
    if (type !== 'filter' && type !== 'nat') continue;
    const name = c['name'] as string;
    if (/^(ufw|docket)-/i.test(name)) continue;
    const family = typeof c['family'] === 'string' ? (c['family'] as string) : '';
    const key = `${family}:${String(c['table'])}:${name}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push({ family, table: String(c['table']), chain: name, type });
  }
  return out;
}

// --- iptables -------------------------------------------------------------------

const IPT_FILTER_CHAINS = new Set(['INPUT', 'FORWARD', 'OUTPUT']);
const IPT_NAT_CHAINS = new Set(['PREROUTING', 'INPUT', 'OUTPUT', 'POSTROUTING']);

/** Quote-aware line tokenizer (comments may contain spaces + escaped quotes). */
export function tokenizeIptablesLine(line: string): string[] {
  const out: string[] = [];
  let cur = '';
  let inQuote = false;
  let hasToken = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i] as string;
    if (inQuote) {
      if (ch === '\\' && i + 1 < line.length) {
        cur += line[i + 1] as string;
        i++;
      } else if (ch === '"') {
        inQuote = false;
      } else {
        cur += ch;
      }
    } else if (ch === '"') {
      inQuote = true;
      hasToken = true;
    } else if (ch === ' ' || ch === '\t') {
      if (hasToken || cur !== '') out.push(cur);
      cur = '';
      hasToken = false;
    } else {
      cur += ch;
    }
  }
  if (hasToken || cur !== '') out.push(cur);
  return out;
}

interface IptRule {
  chain: string;
  protocol: string;
  sourceIp: string | null;
  destIp: string | null;
  sourcePort: string | null;
  destPort: string | null;
  target: string;
  toDestination: string | null;
  toSource: string | null;
  comment: string;
  tokens: string[];
}

/** iptables-save normalises bare hosts to /32 (v4) or /128 (v6) — strip for display. */
function stripHostPrefix(v: string): string {
  return (v.endsWith('/32') || v.endsWith('/128')) ? v.slice(0, -3) : v;
}

/** '80' → '80', '8000:9000' → '8000-9000', multiport lists normalised element-wise. */
function fmtIptPorts(v: string): string {
  return v
    .split(',')
    .map((p) => (p.includes(':') ? p.replace(':', '-') : p))
    .join(',');
}

function parseIptRuleTokens(toks: string[]): IptRule | null {
  const r: IptRule = {
    chain: '',
    protocol: '',
    sourceIp: null,
    destIp: null,
    sourcePort: null,
    destPort: null,
    target: '',
    toDestination: null,
    toSource: null,
    comment: '',
    tokens: [],
  };
  for (let i = 0; i < toks.length; i++) {
    const t = toks[i] as string;
    switch (t) {
      case '-s': {
        const v = toks[++i];
        if (v !== undefined) {
          r.sourceIp = stripHostPrefix(v);
          r.tokens.push(`s=${r.sourceIp}`);
        }
        break;
      }
      case '-d': {
        const v = toks[++i];
        if (v !== undefined) {
          r.destIp = stripHostPrefix(v);
          r.tokens.push(`d=${r.destIp}`);
        }
        break;
      }
      case '-p': {
        const v = toks[++i];
        if (v !== undefined) {
          r.protocol = v.toLowerCase();
          r.tokens.push(`p=${r.protocol}`);
        }
        break;
      }
      case '-i': {
        const v = toks[++i];
        if (v !== undefined) r.tokens.push(`iif=${v}`);
        break;
      }
      case '-o': {
        const v = toks[++i];
        if (v !== undefined) r.tokens.push(`iof=${v}`);
        break;
      }
      case '-j': {
        const v = toks[++i];
        if (v !== undefined) {
          r.target = v;
          r.tokens.push(`j=${v}`);
        }
        break;
      }
      case '-m':
        i++; // module name (tcp/udp/comment/multiport/…) — its flags follow as --flags
        break;
      case '--dport': {
        const v = toks[++i];
        if (v !== undefined) {
          r.destPort = fmtIptPorts(v);
          r.tokens.push(`dp=${r.destPort}`);
        }
        break;
      }
      case '--sport': {
        const v = toks[++i];
        if (v !== undefined) {
          r.sourcePort = fmtIptPorts(v);
          r.tokens.push(`sp=${r.sourcePort}`);
        }
        break;
      }
      case '--dports': {
        const v = toks[++i];
        if (v !== undefined) {
          r.destPort = fmtIptPorts(v);
          r.tokens.push(`dp=${r.destPort}`);
        }
        break;
      }
      case '--sports': {
        const v = toks[++i];
        if (v !== undefined) {
          r.sourcePort = fmtIptPorts(v);
          r.tokens.push(`sp=${r.sourcePort}`);
        }
        break;
      }
      case '--to-destination': {
        const v = toks[++i];
        if (v !== undefined) {
          r.toDestination = v;
          r.tokens.push(`td=${v}`);
        }
        break;
      }
      case '--to-source': {
        const v = toks[++i];
        if (v !== undefined) {
          r.toSource = v;
          r.tokens.push(`ts=${v}`);
        }
        break;
      }
      case '--reject-with': {
        const v = toks[++i];
        if (v !== undefined) r.tokens.push(`rw=${v}`);
        break;
      }
      case '--comment': {
        const v = toks[++i];
        if (v !== undefined) r.comment = v;
        break;
      }
      default:
        break; // unknown flags ignored (forward-compatible)
    }
  }
  return r;
}

/** Split '192.168.1.10:80' into address + port (last colon wins). */
function splitHostPort(v: string): { addr: string; port?: number } {
  const idx = v.lastIndexOf(':');
  if (idx <= 0) return { addr: v };
  const port = Number(v.slice(idx + 1));
  return Number.isFinite(port) ? { addr: v.slice(0, idx), port } : { addr: v };
}

/** Parse `iptables-save` text. null = oversized. */
export function parseIptablesSave(text: string, opts: ParseOpts): ParsedRuleset | null {
  if (typeof text !== 'string' || text.length > MAX_RULESET_TEXT_BYTES) return null;

  const rows: FirewallRuleRow[] = [];
  let truncated = false;
  let table: string | null = null;
  const posByChain = new Map<string, number>();
  const rawPosByChain = new Map<string, number>();
  const fpSeen = new Set<string>();

  for (const rawLine of text.split('\n')) {
    const line = rawLine.trim();
    if (line === '' || line.startsWith('#')) continue;
    if (line.startsWith('*')) {
      table = line.slice(1).trim().toLowerCase();
      continue;
    }
    if (line.toUpperCase() === 'COMMIT') {
      table = null;
      continue;
    }
    // Chain policy declarations (:INPUT ACCEPT [0:0]), chain creation (-N),
    // flushes (-F/-X/-Z): not rules.
    if (line.startsWith(':') || line.startsWith('-N') || line.startsWith('-X') || line.startsWith('-Z')) continue;
    if (table !== 'filter' && table !== 'nat') continue; // mangle/raw/security out of scope
    if (!line.startsWith('-A')) continue;

    const toks = tokenizeIptablesLine(line);
    const chain = toks[1] ?? '';
    if (!chain) continue;
    // Built-in chains only — custom chains (user jumps) are out of scope in v1.
    if (table === 'filter' && !IPT_FILTER_CHAINS.has(chain)) continue;
    if (table === 'nat' && !IPT_NAT_CHAINS.has(chain)) continue;

    // Raw chain index — counts EVERY -A rule of this built-in chain, including
    // the custom-jump / MARK / LOG rules the row model skips below. The write
    // path needs it: `iptables -R/-D CHAIN <pos>` addresses raw chain order.
    const chainKey = `${table}:${chain}`;
    const rawPosition = (rawPosByChain.get(chainKey) ?? 0) + 1;
    rawPosByChain.set(chainKey, rawPosition);

    const r = parseIptRuleTokens(toks.slice(2));
    if (!r) continue;
    r.chain = chain;

    let ruleType: FirewallRuleRow['ruleType'];
    if (table === 'filter') {
      if (r.target !== 'ACCEPT' && r.target !== 'DROP' && r.target !== 'REJECT') continue; // custom jumps, MARK, LOG…
      ruleType = 'filter';
    } else {
      if (r.target !== 'DNAT' && r.target !== 'SNAT' && r.target !== 'MASQUERADE') continue;
      ruleType = r.target === 'DNAT' ? 'dnat' : 'snat';
    }

    // Fingerprint: content only (counters never appear on iptables-save rule lines).
    const canonical = ['ipt', table, chain, r.target, r.tokens.slice().sort().join(','), r.comment].join('|');
    const fp = fp12(canonical);
    const dupKey = `${table}:${chain}|${fp}`;
    if (fpSeen.has(dupKey)) continue;
    fpSeen.add(dupKey);

    if (rows.length >= opts.maxRows) {
      truncated = true;
      continue;
    }

    const position = (posByChain.get(chainKey) ?? 0) + 1;
    posByChain.set(chainKey, position);

    const extra: Record<string, unknown> = {
      backend: 'iptables',
      table,
      comment: r.comment,
      // Raw 1-based index within the chain (write path: iptables -R/-D).
      rawPosition,
    };
    if (ruleType === 'dnat' && r.toDestination) {
      const hp = splitHostPort(r.toDestination);
      extra['forwardTo'] = hp.addr;
      if (hp.port !== undefined) extra['forwardPort'] = hp.port;
    } else if (ruleType === 'snat') {
      extra['snatAddress'] = r.target === 'MASQUERADE' ? 'masquerade' : (r.toSource ?? 'auto');
    }

    rows.push({
      ruleType,
      vendorRuleId: `ipt:${table}:${chain}:${position}:${fp}`,
      position,
      protocol: r.protocol,
      sourceIp: r.sourceIp ?? '',
      destIp: r.destIp ?? '',
      sourcePort: r.sourcePort,
      destPort: r.destPort,
      action: ruleType !== 'filter'
        ? 'other'
        : r.target === 'ACCEPT' ? 'allow' : r.target === 'DROP' ? 'deny' : 'other',
      enabled: true,
      description: stripUnmPrefix(r.comment),
      scope: chain,
      ipVersion: 'v4',
      packets: null,
      bytes: null,
      states: null,
      extra,
    });
  }

  return { rows, truncated };
}