/**
 * Firewall rule collection for the cross-device Firewall page.
 *
 * OPNsense exposes firewall rules through five separate search endpoints —
 * filter rules plus four NAT rule sets (destination/source/one-to-one/NPT) —
 * each returning an un-normalized `rows[]` array in its own field layout. This
 * module fetches all of them (with pagination, since the appliance's default
 * page size would otherwise silently truncate large rule sets), resolves alias
 * names to their real networks for display context, and maps every row onto ONE
 * unified shape so OPNsense rules can share a table with RouterOS rules on the
 * Firewall page. The API stores that shape verbatim (see api firewallRules
 * ingestion); vendor-specific leftovers go into `extra`.
 *
 * Alias resolution is delegated to the shared, vendor-neutral resolver in
 * `@unm/plugin-sdk` (createAliasResolver) so OPNsense rules expand the same way
 * every other vendor's do. OPNsense's interface-address aliases (`wanip`,
 * `opt15ip`, …) are not returned by `alias/search_item`; they are synthesized
 * from the appliance's interface list (see buildAliasDefsFromRows).
 */

import type { AxiosInstance } from 'axios';
import { createAliasResolver, pickString } from '@unm/plugin-sdk';
import type { AliasDef, AliasResolver } from '@unm/plugin-sdk';
import { OpnsenseApiResult } from './client/http';
import { get } from './client/http';
import { searchFilterRules, dNat, sourceNat, oneToOne, npt, searchAliases } from './client/firewall';
import { getInterfacesInfo } from './client/interfaces';

/** One unified firewall rule row as emitted into `metrics['firewallRules']`. */
export interface FirewallRuleRow {
  ruleType: 'filter' | 'dnat' | 'snat' | 'one-to-one' | 'npt';
  vendorRuleId: string;
  position: number;
  protocol: string;
  sourceIp: string;
  destIp: string;
  sourcePort: string | null;
  destPort: string | null;
  action: 'allow' | 'deny' | 'other';
  enabled: boolean;
  description: string;
  scope: string;
  /** IP family the rule applies to — v4 / v6 / both. */
  ipVersion: 'v4' | 'v6' | 'both';
  /** Per-rule policy routing — OPNsense filter rules only; '' = unset/default. */
  gateway?: string;
  /** Reply-to gateway override — OPNsense filter rules only; '' = unset. */
  replyTo?: string;
  /** Live pf hit counters (filter rules only; null when not reported). */
  packets?: number | null;
  bytes?: number | null;
  states?: number | null;
  extra: Record<string, unknown>;
}

/** Page size for the search endpoints — large enough to be one request on most boxes. */
const PAGE_SIZE = 500;
/** Hard safety cap so a misbehaving endpoint can't loop forever (100k rows). */
const MAX_PAGES = 200;

type SearchFn = (query?: Record<string, unknown>) => Promise<OpnsenseApiResult>;

/** Extracts the `rows[]` array from an OPNsense search response payload. */
function rowsOf(res: OpnsenseApiResult): Record<string, unknown>[] {
  if (!res.ok || !res.data || typeof res.data !== 'object') return [];
  const d = res.data as Record<string, unknown>;
  return Array.isArray(d['rows']) ? (d['rows'] as Record<string, unknown>[]) : [];
}

/**
 * Fetches ALL rows from a paginated search endpoint. OPNsense's recordset
 * endpoints honor `current`/`rowCount`; we page until a short page comes back.
 * A failing first request yields [] (best-effort — one dead NAT set must not
 * sink the whole firewall snapshot).
 */
async function fetchAllRows(search: SearchFn): Promise<Record<string, unknown>[]> {
  const out: Record<string, unknown>[] = [];
  let current = 1;
  for (;;) {
    let res: OpnsenseApiResult;
    try {
      res = await search({ current, rowCount: PAGE_SIZE });
    } catch {
      break; // transport/auth failure — stop, keep what we have
    }
    const rows = rowsOf(res);
    out.push(...rows);
    if (rows.length < PAGE_SIZE) break; // last page (or empty)
    current += 1;
    if (current > MAX_PAGES) break;
  }
  return out;
}

/** Reads a string field, trimmed; '' when absent/non-string. */
function str(row: Record<string, unknown>, key: string): string {
  const v = row[key];
  return typeof v === 'string' ? v.trim() : '';
}

/**
 * Whether a rule is enabled. OPNsense encodes booleans inconsistently across
 * models: filter/dnat rows carry `disabled` as the strings "0"/"1", while
 * source_nat rows carry an `enabled` field instead. An explicit `enabled`
 * wins; otherwise fall back to `disabled`; absent both = enabled.
 */
function isEnabled(row: Record<string, unknown>): boolean {
  const e = row['enabled'];
  if (e !== undefined) return !(e === false || e === 'false' || e === '0' || e === 0);
  const d = row['disabled'];
  if (d !== undefined) return !(d === true || d === 'true' || d === '1' || d === 1);
  return true;
}

/** Normalizes a protocol token to lowercase ('any'/'' → ''). */
function normProtocol(v: string): string {
  const p = v.trim().toLowerCase();
  return p === '' || p === 'any' ? '' : p;
}

/** Maps an OPNsense family token to the unified ipVersion.
 * Live appliances use `inet` / `inet6` / `inet46` (dual-stack) — older docs
 * say `any`, so accept both. Absent/unknown → null (caller falls back). */
function normIpVersion(raw: unknown): 'v4' | 'v6' | 'both' | null {
  const v = typeof raw === 'string' ? raw.trim().toLowerCase() : '';
  if (v === 'inet') return 'v4';
  if (v === 'inet6') return 'v6';
  if (v === 'any' || v === 'inet46') return 'both';
  return null; // absent/unknown → caller derives from the address text
}

/** Derives the IP family from raw rule-address text. OPNsense rows sometimes
 * carry NO `ipprotocol` at all — then only the addresses reveal the family.
 * Handles comma lists ("fe80::/10,ff02::/16"); unresolvable alias names are
 * neutral and never force a family. null = no literal addresses found. */
function deriveFamilyFromText(src: string, dst: string): 'v4' | 'v6' | 'both' | null {
  const parts = [src, dst].flatMap((s) => s.split(',')).map((p) => p.trim()).filter(Boolean);
  let v4 = false;
  let v6 = false;
  for (const p of parts) {
    if (p === 'any' || p === '*' || p.includes('.')) continue; // any/alias — neutral
    const addr = p.split('/')[0];
    if (addr.includes(':')) v6 = true;
    else v4 = true;
  }
  if (v4 && v6) return 'both';
  if (v6) return 'v6';
  if (v4) return 'v4';
  return null; // no literal addresses — family unknown
}

/** Resolves the unified ipVersion for a rule: explicit `ipprotocol` wins,
 * otherwise derive from the address text, else the given default (v4). */
function resolveIpVersion(
  row: Record<string, unknown>,
  srcKey: string,
  dstKey: string,
  fallback: 'v4' | 'v6' = 'v4'
): 'v4' | 'v6' | 'both' {
  const explicit = normIpVersion(row['ipprotocol'] ?? row['family']);
  if (explicit) return explicit;
  return deriveFamilyFromText(str(row, srcKey), str(row, dstKey)) ?? fallback;
}

/** Live per-rule pf counters from `filter_util/rule_stats` — keyed by the rule's
 * OWN uuid (live-verified on multiple appliances; NOT opaque hashes). Returns an
 * empty map when stats are disabled or the endpoint is unavailable. */
export async function fetchFilterRuleStats(client: AxiosInstance): Promise<Map<string, { packets: number | null; bytes: number | null; states: number | null }>> {
  const out = new Map<string, { packets: number | null; bytes: number | null; states: number | null }>();
  try {
    const res = await get(client, '/api/firewall/filter_util/rule_stats');
    if (!res.ok || !res.data || typeof res.data !== 'object') return out;
    const stats = (res.data as Record<string, unknown>)['stats'];
    if (!stats || typeof stats !== 'object') return out;
    for (const [uuid, s] of Object.entries(stats as Record<string, unknown>)) {
      if (!s || typeof s !== 'object') continue;
      const o = s as Record<string, unknown>;
      const num = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) ? Math.trunc(v) : null);
      out.set(uuid, { packets: num(o['packets']), bytes: num(o['bytes']), states: num(o['states']) });
    }
  } catch {
    // best-effort — stats are display-only enrichment
  }
  return out;
}

/** Maps an OPNsense alias `type` token onto the vendor-neutral AliasDef type.
 * The resolver IGNORES `type` — this mapping is documentation only. */
function aliasDefType(raw: string): AliasDef['type'] {
  switch (raw) {
    case 'host':
      return 'hosts';
    case 'network':
    case 'networkgroup':
      return 'networks';
    case 'port':
      return 'ports';
    case 'urltable':
    case 'url':
    case 'urltable_json':
      return 'urltable';
    default:
      return 'unknown'; // incl. OPNsense's `internal` and anything unrecognized
  }
}

/** Pure: alias rows + interface names → AliasDef[] (incl. synthetic `<iface>ip`
 * defs). Exported for tests.
 *
 * The alias body is `content` on modern appliances (older releases used
 * `address`) — a newline-separated member list. Built-in aliases (bogons,
 * wanip, …) often carry NO content at all; such rows register their name but
 * produce no def, and the resolver passes those refs through unchanged (the
 * prod-verified shape).
 *
 * Synthetic interface-address defs (Review Focus #1, prod-verified): OPNsense
 * rules and port-forwards reference interface addresses as `<iface>ip`
 * (`wanip`, `opt15ip`, …); these are NOT returned by `alias/search_item`
 * (prod: `bogons`/`wanip` never resolve), and enrichment already resolves
 * bare interface tokens to subnet + appliance-self hosts. A real alias with
 * the same name always wins: its name is registered before the synthetic
 * pass, and the resolver keeps the FIRST definition for a name. */
export function buildAliasDefsFromRows(aliasRows: Record<string, unknown>[], interfaceNames: string[]): AliasDef[] {
  const defs: AliasDef[] = [];
  const names = new Set<string>();
  for (const row of aliasRows) {
    const name = str(row, 'name');
    if (!name) continue;
    names.add(name.toLowerCase()); // register even when content is empty — real wins
    const content = str(row, 'content') || str(row, 'address');
    if (!content) continue; // built-in / empty alias — resolver passes refs through
    defs.push({
      name,
      members: content.split('\n').map((m) => m.trim()).filter(Boolean),
      type: aliasDefType(str(row, 'type')),
    });
  }
  for (const iface of interfaceNames) {
    const n = iface.trim();
    if (!n) continue;
    const synth = `${n}ip`;
    if (names.has(synth.toLowerCase())) continue; // real alias with that name wins
    names.add(synth.toLowerCase());
    defs.push({ name: synth, members: [n], type: 'networks' });
  }
  return defs;
}

/** Extracts interface names from an interfaces_info payload. Mirrors the
 * ifEntries parsing in index.ts (recordset {rows:[…]}, bare array, or an
 * object keyed by interface name). `identifier` is the field the appliance
 * uses for the interface name (parseNetworkRows: "the identifier wins over
 * any other name field"); the rest are fallbacks for other row shapes. */
function interfaceNamesFromInfo(data: Record<string, unknown>): string[] {
  const entries: Record<string, unknown>[] = [];
  if (Array.isArray(data['rows'])) {
    for (const e of data['rows'] as unknown[]) if (e && typeof e === 'object') entries.push(e as Record<string, unknown>);
  } else if (Array.isArray(data)) {
    for (const e of data as unknown[]) if (e && typeof e === 'object') entries.push(e as Record<string, unknown>);
  } else {
    for (const v of Object.values(data)) {
      if (v && typeof v === 'object' && !Array.isArray(v)) entries.push(v as Record<string, unknown>);
    }
  }
  const names: string[] = [];
  const seen = new Set<string>();
  for (const e of entries) {
    const n = pickString(e, ['identifier', 'if_descr', 'interface', 'intf', 'if']);
    if (!n) continue;
    const key = n.trim().toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    names.push(n.trim());
  }
  return names;
}

/** Collects the alias defs for the resolver: all aliases (paginated, like the
 * rule sets) + the appliance's interface names for the synthetic <iface>ip
 * defs. Fully best-effort — a failing aliases OR interfaces endpoint yields
 * [] for that half and the other half still resolves (real aliases resolve
 * without interface names; synthetic defs never appear), never sinking the
 * firewall snapshot. */
async function buildAliasDefs(client: AxiosInstance): Promise<AliasDef[]> {
  let aliasRows: Record<string, unknown>[] = [];
  let interfaceNames: string[] = [];
  try {
    aliasRows = await fetchAllRows((q) => searchAliases(client, q));
  } catch {
    // best-effort — alias resolution is display-only context
  }
  try {
    const res = await getInterfacesInfo(client);
    if (res.ok && res.data && typeof res.data === 'object') {
      interfaceNames = interfaceNamesFromInfo(res.data as Record<string, unknown>);
    }
  } catch {
    // best-effort — no interface names → no synthetic defs; real aliases still resolve
  }
  return buildAliasDefsFromRows(aliasRows, interfaceNames);
}

/** Sets extra[key] to the resolved alias text — but only when resolution
 * actually changed the value (unknown refs pass through unchanged), matching
 * the old resolveAlias semantics so consumers never see no-op resolved* keys. */
const setResolved = (extra: Record<string, unknown>, key: 'resolvedSource' | 'resolvedDest', value: string, resolver: AliasResolver): void => {
  if (!value) return;
  const resolved = resolver.resolveRef(value);
  if (resolved !== value) extra[key] = resolved; // only when it actually changed (matches old semantics)
};

/** Maps one OPNsense filter-rule row onto the unified shape. */
export function mapFilterRule(
  row: Record<string, unknown>,
  position: number,
  resolver: AliasResolver,
  stats?: Map<string, { packets: number | null; bytes: number | null; states: number | null }>
): FirewallRuleRow | null {
  const uuid = str(row, 'uuid');
  if (!uuid) return null;
  const actionRaw = str(row, 'action').toLowerCase();
  const sourceIp = str(row, 'source_net');
  const destIp = str(row, 'destination_net');
  const extra: Record<string, unknown> = { uuid };
  for (const k of ['family', 'direction', 'log', 'tag', 'quick', 'state']) {
    if (row[k] !== undefined && row[k] !== '') extra[k] = row[k];
  }
  setResolved(extra, 'resolvedSource', sourceIp, resolver);
  setResolved(extra, 'resolvedDest', destIp, resolver);
  return {
    ruleType: 'filter',
    vendorRuleId: uuid,
    position,
    protocol: normProtocol(str(row, 'protocol')),
    sourceIp,
    destIp,
    sourcePort: str(row, 'source_port') || null,
    destPort: str(row, 'destination_port') || null,
    action: actionRaw === 'pass' ? 'allow' : actionRaw === '' ? 'other' : 'deny', // block/synproxy/… → deny
    enabled: isEnabled(row),
    description: str(row, 'description'),
    scope: str(row, 'interface'),
    ipVersion: resolveIpVersion(row, 'source_net', 'destination_net'),
    // Per-rule policy routing (OPNsense filter rules): vendor keys `gateway` /
    // `replyto` (JsonKeyValueStore fields — gateway or gateway-group name).
    // Defensive: non-string shapes across firmware fall back to '' (unset),
    // never a broken cell. NAT rules have no upstream gateway field.
    gateway: typeof row['gateway'] === 'string' ? (row['gateway'] as string).trim() : '',
    replyTo: typeof row['replyto'] === 'string' ? (row['replyto'] as string).trim() : '',
    ...(stats?.get(uuid) ?? { packets: null, bytes: null, states: null }),
    extra,
  };
}

/** Maps one OPNsense DNAT (port-forward) row. This model uses FLAT dotted keys
 * (`source.network`, `destination.port`, …); the forwarded-to server is `target`
 * (+ hyphenated `local-port`). */
export function mapDnatRule(row: Record<string, unknown>, position: number, resolver: AliasResolver): FirewallRuleRow | null {
  const uuid = str(row, 'uuid');
  if (!uuid) return null;
  // Combine the network + address parts (either may be empty).
  const sourceIp = [str(row, 'source.network'), str(row, 'source.address')].filter(Boolean).join(' ');
  const destIp = [str(row, 'destination.network'), str(row, 'destination.address')].filter(Boolean).join(' ');
  const extra: Record<string, unknown> = { uuid };
  setResolved(extra, 'resolvedSource', sourceIp, resolver);
  setResolved(extra, 'resolvedDest', destIp, resolver);
  // The forwarded-to server (IP or alias) + its port — the heart of a port forward.
  // Aliases (incl. synthetic <iface>ip) expand in place: 'opt15ip' → 'opt15'.
  const target = str(row, 'target');
  if (target) {
    const rt = resolver.resolveRef(target);
    extra['forwardTo'] = rt !== target ? rt : target;
  }
  const localPort = str(row, 'local-port');
  if (localPort) extra['forwardPort'] = localPort;
  return {
    ruleType: 'dnat',
    vendorRuleId: uuid,
    position,
    protocol: normProtocol(str(row, 'protocol')),
    sourceIp,
    destIp,
    sourcePort: str(row, 'source.port') || null,
    destPort: str(row, 'destination.port') || null,
    action: 'other', // NAT rules have no allow/deny verdict
    enabled: isEnabled(row),
    description: str(row, 'descr'),
    scope: str(row, 'interface'),
    ipVersion: resolveIpVersion({ ...row, source_net: sourceIp, destination_net: destIp }, 'source_net', 'destination_net'),
    extra,
  };
}

/** Maps one OPNsense source-NAT row (flat fields; uses `enabled`, not `disabled`). */
export function mapSourceNatRule(row: Record<string, unknown>, position: number, resolver: AliasResolver): FirewallRuleRow | null {
  const uuid = str(row, 'uuid');
  if (!uuid) return null;
  const extra: Record<string, unknown> = { uuid };
  setResolved(extra, 'resolvedSource', str(row, 'source_net'), resolver);
  setResolved(extra, 'resolvedDest', str(row, 'destination_net'), resolver);
  // The translated source address ('wanip'/'*' = auto/masquerade) — aliases
  // (incl. synthetic <iface>ip) expand in place: 'wanip' → 'wan'.
  const target = str(row, 'target');
  if (target) extra['snatAddress'] = target === '*' ? 'auto' : resolver.resolveRef(target);
  return {
    ruleType: 'snat',
    vendorRuleId: uuid,
    position,
    protocol: normProtocol(str(row, 'protocol')),
    sourceIp: str(row, 'source_net'),
    destIp: str(row, 'destination_net'),
    sourcePort: str(row, 'source_port') || null,
    destPort: str(row, 'destination_port') || null,
    action: 'other',
    enabled: isEnabled(row),
    description: str(row, 'description'),
    scope: str(row, 'interface'),
    ipVersion: resolveIpVersion(row, 'source_net', 'destination_net'),
    extra,
  };
}

/** Maps one OPNsense one-to-one NAT row (external IP ↔ internal host). */
export function mapOneToOneRule(row: Record<string, unknown>, position: number, resolver: AliasResolver): FirewallRuleRow | null {
  const uuid = str(row, 'uuid');
  if (!uuid) return null;
  const extra: Record<string, unknown> = { uuid };
  if (row['no_rdr'] !== undefined && row['no_rdr'] !== '') extra['noRdr'] = row['no_rdr'];
  setResolved(extra, 'resolvedSource', str(row, 'external'), resolver);
  setResolved(extra, 'resolvedDest', str(row, 'internal'), resolver);
  return {
    ruleType: 'one-to-one',
    vendorRuleId: uuid,
    position,
    protocol: normProtocol(str(row, 'protocol')),
    sourceIp: str(row, 'external'),
    destIp: str(row, 'internal'),
    sourcePort: null,
    destPort: null,
    action: 'other',
    enabled: isEnabled(row),
    description: '',
    scope: str(row, 'interface'),
    ipVersion: resolveIpVersion(row, 'external', 'internal'),
    extra,
  };
}

/** Maps one OPNsense NPT (IPv6 prefix translation) row. */
export function mapNptRule(row: Record<string, unknown>, position: number, resolver: AliasResolver): FirewallRuleRow | null {
  const uuid = str(row, 'uuid');
  if (!uuid) return null;
  const extra: Record<string, unknown> = { uuid };
  setResolved(extra, 'resolvedSource', str(row, 'external'), resolver);
  setResolved(extra, 'resolvedDest', str(row, 'internal'), resolver);
  return {
    ruleType: 'npt',
    vendorRuleId: uuid,
    position,
    protocol: normProtocol(str(row, 'protocol')),
    sourceIp: str(row, 'external'),
    destIp: str(row, 'internal'),
    sourcePort: null,
    destPort: null,
    action: 'other',
    enabled: isEnabled(row),
    description: '',
    scope: str(row, 'interface'),
    ipVersion: resolveIpVersion(row, 'external', 'internal', 'v6'), // NPT is inherently IPv6
    extra,
  };
}

/**
 * Collects the full firewall rule set for one appliance. Each of the five rule
 * sets is fetched independently and best-effort — a failing NAT endpoint yields
 * an empty contribution rather than sinking the whole snapshot. `stats` (live pf
 * counters keyed by uuid, see fetchFilterRuleStats) enriches filter rows when
 * provided. Throws only on unexpected internal errors (callers still wrap in
 * try/catch).
 */
export async function collectFirewallRules(
  client: AxiosInstance,
  stats?: Map<string, { packets: number | null; bytes: number | null; states: number | null }>
): Promise<FirewallRuleRow[]> {
  // Vendor-neutral alias resolution via the SDK resolver: real aliases (from
  // alias/search_item) + synthetic <iface>ip defs (from interfaces_info).
  // Both halves are best-effort — a failing endpoint degrades to pass-through,
  // never sinks the snapshot (see buildAliasDefs).
  const resolver = createAliasResolver(await buildAliasDefs(client));

  // Fetch all five rule sets in parallel; each is independent.
  const [filterRes, dnatRes, snatRes, o2oRes, nptRes] = await Promise.allSettled([
    fetchAllRows((q) => searchFilterRules(client, q)),
    fetchAllRows((q) => dNat.search(client, q)),
    fetchAllRows((q) => sourceNat.search(client, q)),
    fetchAllRows((q) => oneToOne.search(client, q)),
    fetchAllRows((q) => npt.search(client, q)),
  ]);

  const rows: FirewallRuleRow[] = [];
  const pushSet = (res: PromiseSettledResult<Record<string, unknown>[]>, map: (r: Record<string, unknown>, i: number) => FirewallRuleRow | null) => {
    if (res.status !== 'fulfilled') return; // best-effort — skip a failed set
    res.value.forEach((row, i) => {
      const mapped = map(row, i);
      if (mapped) rows.push(mapped);
    });
  };

  pushSet(filterRes, (r, i) => mapFilterRule(r, i, resolver, stats));
  pushSet(dnatRes, (r, i) => mapDnatRule(r, i, resolver));
  pushSet(snatRes, (r, i) => mapSourceNatRule(r, i, resolver));
  pushSet(o2oRes, (r, i) => mapOneToOneRule(r, i, resolver));
  pushSet(nptRes, (r, i) => mapNptRule(r, i, resolver));

  return rows;
}
