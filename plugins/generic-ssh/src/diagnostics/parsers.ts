/**
 * Pure parsers over real device tool output (Task 2, network diagnostics).
 * Every fixture in parsers.test.ts mirrors actual tool output (iputils
 * traceroute, BIND dig, iproute2 `ip route get` / `ip neigh`, glibc getent),
 * so the parsers are pinned against reality, not against my regexes.
 *
 * None of these throw on garbage input: a diagnostic that came back
 * unparseable yields empty/zero-shaped results, never an exception.
 */

import type { DiagnosticsTracerouteHop } from '@unm/plugin-sdk';

export interface TracerouteParseResult {
  hops: DiagnosticsTracerouteHop[];
  completed: boolean;
}

export interface DigParseResult {
  addresses: string[];
  serversUsed: string[];
}

export interface IpRouteGetFields {
  interface?: string;
  gateway?: string;
  source?: string;
}

export interface IpNeighFields {
  ip: string;
  interface?: string;
  mac: string | null;
}

const IP_V4_RE = /^\d{1,3}(?:\.\d{1,3}){3}$/;
const IP_V6_RE = /^[0-9a-fA-F:]+$/;

function isIpLike(value: string): boolean {
  return IP_V4_RE.test(value) || (value.includes(':') && IP_V6_RE.test(value));
}

/** `1  name (ip)  t ms …` / `1  ip  t ms …` / `2  * * *` / `2  *` (-q 1). */
const TRACEROUTE_HOP_RE = /^\s*(\d+)\s+(.*)$/;

function parseTracerouteHop(rest: string): { ip: string | null; rttMs: DiagnosticsTracerouteHop['rttMs'] } {
  const times: number[] = [];
  for (const m of rest.matchAll(/(\d+(?:\.\d+)?)\s*ms/g)) {
    times.push(Number(m[1]));
  }
  // No RTT samples = no reply for this hop (`*` lines), star markers or not.
  if (times.length === 0) {
    return { ip: null, rttMs: null };
  }
  // Strip the time tokens, then look for the address: `name (ip)` form first,
  // else a bare IPv4/IPv6 token (`traceroute -n`).
  const withoutTimes = rest.replace(/(\d+(?:\.\d+)?)\s*ms/g, ' ').trim();
  const paren = withoutTimes.match(/\(([^)]+)\)/);
  let ip: string | null = paren ? paren[1] : null;
  if (ip === null) {
    const first = withoutTimes.split(/\s+/)[0];
    if (first !== undefined && isIpLike(first)) {
      ip = first;
    }
  }
  // -q 1 (our own command) yields ONE sample per hop: repeat it into the
  // min/avg/max tuple so the result shape stays stable.
  const tuple: [number, number, number] =
    times.length === 1
      ? [times[0], times[0], times[0]]
      : times.length === 2
        ? [times[0], times[1], times[1]]
        : [times[0], times[1], times[2]];
  return { ip, rttMs: tuple };
}

/**
 * Parse `traceroute -n -q 1` output into hops + a completed flag.
 *
 * completed = the last parsed hop answered (the final-response marker) OR the
 * hop budget (maxHops) was reached — i.e. the trace ran to its limit. All-star
 * output that stopped short of the budget is NOT completed. Hops are capped at
 * maxHops.
 */
export function parseTracerouteOutput(stdout: string, maxHops: number): TracerouteParseResult {
  const hops: DiagnosticsTracerouteHop[] = [];
  for (const line of stdout.split('\n')) {
    if (hops.length >= maxHops) {
      break;
    }
    const m = line.match(TRACEROUTE_HOP_RE);
    if (!m) {
      continue;
    }
    const { ip, rttMs } = parseTracerouteHop(m[2]);
    hops.push({ hop: Number(m[1]), ip, rttMs });
  }
  if (hops.length === 0) {
    return { hops: [], completed: false };
  }
  const last = hops[hops.length - 1];
  const completed = last.ip !== null || last.rttMs !== null || hops.length >= maxHops;
  return { hops, completed };
}

/**
 * Parse `dig <name> +noall +answer +stats` output.
 *
 * Answer lines are `name. ttl IN <A|AAAA> value` (tab separated); CNAME and
 * other types are skipped and A/AAAA are kept in FILE order (no sorting — the
 * order dig returned is the order the resolver preferred).
 *
 * serversUsed lists the server(s) from the `;; SERVER:` stats line, but ONLY
 * when at least one address came back: a no-answer (NXDOMAIN) reply reports no
 * server, mirroring the getent fallback, which never yields one.
 */
export function parseDigOutput(stdout: string): DigParseResult {
  const addresses: string[] = [];
  for (const line of stdout.split('\n')) {
    if (line.startsWith(';')) {
      continue; // comments + stats trailer
    }
    const cols = line.trim().split(/\s+/);
    if (cols.length >= 5 && (cols[3] === 'A' || cols[3] === 'AAAA')) {
      addresses.push(cols[4]);
    }
  }
  const servers: string[] = [];
  for (const m of stdout.matchAll(/;;\s*SERVER:\s*([^\s#]+)/g)) {
    if (!servers.includes(m[1])) {
      servers.push(m[1]);
    }
  }
  return { addresses, serversUsed: addresses.length > 0 ? servers : [] };
}

/**
 * Parse `getent ahostsv4 <name>` output (`<addr>\tSTREAM <name>` per line):
 * unique addresses in first-seen order. Empty output (getent exit 2 = no such
 * name) yields [].
 */
export function parseGetentOutput(stdout: string): string[] {
  const addresses: string[] = [];
  for (const line of stdout.split('\n')) {
    const first = line.trim().split(/\s+/)[0];
    if (first === undefined || !IP_V4_RE.test(first)) {
      continue;
    }
    if (!addresses.includes(first)) {
      addresses.push(first);
    }
  }
  return addresses;
}

/**
 * Parse `ip route get <target>`: `dev <if>`, `via <gw>` (absent for
 * directly-connected routes), `src <addr>`. Empty/unparseable output → null.
 */
export function parseIpRouteGetOutput(stdout: string): IpRouteGetFields | null {
  const tokens = stdout.trim().split(/\s+/).filter(Boolean);
  if (tokens.length === 0) {
    return null;
  }
  const fields: IpRouteGetFields = {};
  for (let i = 0; i < tokens.length - 1; i++) {
    if (tokens[i] === 'dev') {
      fields.interface = tokens[i + 1];
    } else if (tokens[i] === 'via') {
      fields.gateway = tokens[i + 1];
    } else if (tokens[i] === 'src') {
      fields.source = tokens[i + 1];
    }
  }
  if (fields.interface === undefined && fields.gateway === undefined && fields.source === undefined) {
    return null;
  }
  return fields;
}

/**
 * Parse `ip neigh show [<target>]`: `<ip> dev <if> lladdr <mac> <STATE>`.
 * Entries without an lladdr (FAILED/INCOMPLETE) get mac null; a missing state
 * keyword is fine. Lines that don't start with an address are skipped.
 */
export function parseIpNeighOutput(stdout: string): IpNeighFields[] {
  const entries: IpNeighFields[] = [];
  for (const line of stdout.split('\n')) {
    const tokens = line.trim().split(/\s+/).filter(Boolean);
    if (tokens.length === 0 || !isIpLike(tokens[0])) {
      continue;
    }
    let iface: string | undefined;
    let mac: string | null = null;
    for (let i = 1; i < tokens.length - 1; i++) {
      if (tokens[i] === 'dev') {
        iface = tokens[i + 1];
      } else if (tokens[i] === 'lladdr') {
        mac = tokens[i + 1];
      }
    }
    entries.push(iface !== undefined ? { ip: tokens[0], interface: iface, mac } : { ip: tokens[0], mac });
  }
  return entries;
}

// --- capture summary (Task 3) --------------------------------------------------------------------

export interface CaptureTextStats {
  packetCount: number;
  topTalkers: { ip: string; count: number }[];
  protocols: { proto: string; count: number }[];
}

/** One packet line of `tcpdump -nn -r` output (optional date prefix on newer builds). */
const TCPDUMP_PACKET_LINE_RE = /^(?:\d{4}-\d{2}-\d{2} )?\d{2}:\d{2}:\d{2}(?:\.\d+)?\s+(\S.*)$/;
/** `IP <src> > <dst>:` / `IP6 <src> > <dst>:` — the endpoint pair of a packet line. */
const TCPDUMP_IP_LINE_RE = /^IP6?\s+(\S+)\s+>\s+(\S+):/;
/** A trailing `.<port>` tcpdump -nn appends to endpoints. */
const TCPDUMP_TRAILING_PORT_RE = /(.+)\.(\d+)$/;

/**
 * Strips the `.<port>` suffix tcpdump -nn appends to endpoints
 * (`192.168.1.10.443` → `192.168.1.10`, `fe80::1.22` → `fe80::1`) WITHOUT
 * touching bare addresses (`10.0.0.1`, `2001:db8::1`, `::ffff:10.0.0.1`):
 * the part before the last dot must itself be IP-like. Best-effort by design.
 */
function stripTcpdumpHostPort(token: string): string {
  const m = TCPDUMP_TRAILING_PORT_RE.exec(token);
  if (!m || !m[1]) return token;
  return isIpLike(m[1]) ? m[1] : token;
}

/**
 * Protocol bucket for one packet line — best effort, because `tcpdump -nn`
 * does not always name the transport:
 *   `Flags [` → tcp · ICMP/ICMP6 → icmp · leading `ARP` → arp · `UDP` → udp
 *   IP/IP6 line with ported endpoints → udp (best effort: ported IP traffic
 *   without TCP flags is UDP in overwhelming majority; ESP/GRE/VRRP have no
 *   ports and fall through) · otherwise → other.
 */
function detectTcpdumpProtocol(line: string): string {
  if (/Flags\s*\[/.test(line)) return 'tcp';
  if (/\bICMP6?\b/.test(line)) return 'icmp';
  if (/^ARP\b/.test(line)) return 'arp';
  if (/\bUDP\b/.test(line)) return 'udp';
  const ip = TCPDUMP_IP_LINE_RE.exec(line);
  if (ip && stripTcpdumpHostPort(ip[1]) !== ip[1] && stripTcpdumpHostPort(ip[2]) !== ip[2]) return 'udp';
  return 'other';
}

/**
 * Parses `tcpdump -nn -r` text output into capture-summary stats (Task 3).
 * Pure + total: garbage/empty input yields zeros, never throws (house rule).
 * packetCount counts timestamped packet lines — the `reading from file`
 * header and any stats footer are skipped. Talkers = source IPs of IP/IP6
 * lines (ARP lines carry no endpoint pair). Top 5 of each, by count desc
 * then key asc (deterministic ordering for the summary).
 */
export function parseTcpdumpTextOutput(stdout: string): CaptureTextStats {
  const talkers = new Map<string, number>();
  const protos = new Map<string, number>();
  let packetCount = 0;
  for (const rawLine of stdout.split('\n')) {
    const m = TCPDUMP_PACKET_LINE_RE.exec(rawLine.trim());
    if (!m) continue;
    packetCount += 1;
    const body = m[1];
    const proto = detectTcpdumpProtocol(body);
    protos.set(proto, (protos.get(proto) ?? 0) + 1);
    const ip = TCPDUMP_IP_LINE_RE.exec(body);
    if (ip) {
      const src = stripTcpdumpHostPort(ip[1]);
      talkers.set(src, (talkers.get(src) ?? 0) + 1);
    }
  }
  const topTalkers = [...talkers.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, 5)
    .map(([ip, count]) => ({ ip, count }));
  const protocols = [...protos.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, 5)
    .map(([proto, count]) => ({ proto, count }));
  return { packetCount, topTalkers, protocols };
}