/**
 * ipInCidr / isValidIp / isValidCidr — pure IPv4/IPv6 containment helpers for
 * security-finding suppression rules (api/src/securitySuppressions.ts).
 *
 * Decision pins (spec §2 + plan Task 1):
 *  - Never throws; every invalid input degrades to false.
 *  - Families never mix: a v4 address never matches a v6 CIDR and vice versa
 *    (IPv4-mapped v6 like ::ffff:192.168.1.1 parses as v6).
 *  - Host bits in the CIDR are masked off — containment is network-based.
 *  - Leading-zero octets (010.1.1.1) are rejected (octal ambiguity).
 *  - v6 is case-insensitive and accepts any :: compression.
 */

export interface ParsedIp {
  family: 4 | 6;
  bits: bigint;
}

/** Strict dotted-quad: 4 octets 0-255, no leading zeros, no spaces. */
const V4_OCTET = '(0|[1-9]\\d{0,2})';
const V4_RE = new RegExp(`^${V4_OCTET}(\\.${V4_OCTET}){3}$`);
const HEX_GROUP_RE = /^[0-9a-fA-F]{1,4}$/;

function parseIpv4(s: string): bigint | null {
  if (!V4_RE.test(s)) return null;
  const parts = s.split('.').map(Number);
  if (parts.some((n) => n > 255)) return null;
  return (
    (BigInt(parts[0]) << 24n) |
    (BigInt(parts[1]) << 16n) |
    (BigInt(parts[2]) << 8n) |
    BigInt(parts[3])
  );
}

function parseIpv6(s: string): bigint | null {
  let text = s;
  // Embedded IPv4 tail ("::ffff:192.168.1.1"): exactly one dotted quad, in the
  // final group position — rewrite it as two hex groups, then parse as pure v6.
  if (text.includes('.')) {
    const lastColon = text.lastIndexOf(':');
    if (lastColon < 0) return null;
    const v4Part = text.slice(lastColon + 1);
    if (v4Part.includes(':')) return null;
    const v4 = parseIpv4(v4Part);
    if (v4 === null) return null;
    if (text.slice(0, lastColon).includes('.')) return null; // dots before the tail
    text = `${text.slice(0, lastColon)}:${((v4 >> 16n) & 0xffffn).toString(16)}:${(v4 & 0xffffn).toString(16)}`;
  }

  const dcIndex = text.indexOf('::');
  if (dcIndex >= 0) {
    if (text.indexOf('::', dcIndex + 1) >= 0) return null; // at most one '::'
    const left = text.slice(0, dcIndex);
    const right = text.slice(dcIndex + 2);
    const leftGroups = left ? left.split(':') : [];
    const rightGroups = right ? right.split(':') : [];
    if (leftGroups.length + rightGroups.length > 7) return null;
    let l = 0n;
    for (const g of leftGroups) {
      if (!HEX_GROUP_RE.test(g)) return null;
      l = (l << 16n) | BigInt(parseInt(g, 16));
    }
    let r = 0n;
    for (const g of rightGroups) {
      if (!HEX_GROUP_RE.test(g)) return null;
      r = (r << 16n) | BigInt(parseInt(g, 16));
    }
    const zeros = 8 - leftGroups.length - rightGroups.length;
    return (l << BigInt(16 * (zeros + rightGroups.length))) | r;
  }

  const groups = text.split(':');
  if (groups.length !== 8) return null;
  let bits = 0n;
  for (const g of groups) {
    if (!HEX_GROUP_RE.test(g)) return null;
    bits = (bits << 16n) | BigInt(parseInt(g, 16));
  }
  return bits;
}

function parseIpStrict(s: string): ParsedIp | null {
  const t = s.trim();
  if (!t) return null;
  if (t.includes(':')) {
    const bits = parseIpv6(t);
    return bits === null ? null : { family: 6, bits };
  }
  const bits = parseIpv4(t);
  return bits === null ? null : { family: 4, bits };
}

function parseCidrStrict(s: string): { ip: ParsedIp; prefix: number } | null {
  const slash = s.indexOf('/');
  if (slash < 0) return null;
  if (s.indexOf('/', slash + 1) >= 0) return null; // no '/…/…'
  const ip = parseIpStrict(s.slice(0, slash));
  if (!ip) return null;
  const p = s.slice(slash + 1);
  if (!/^\d{1,3}$/.test(p)) return null;
  const prefix = Number(p);
  const max = ip.family === 4 ? 32 : 128;
  if (prefix > max) return null;
  return { ip, prefix };
}

/** True when `s` is a strictly valid IPv4 or IPv6 literal. */
export function isValidIp(s: string): boolean {
  return parseIpStrict(s) !== null;
}

/** True when `s` is `<ip>/<prefix>` with a family-consistent prefix (v4 ≤32, v6 ≤128). */
export function isValidCidr(s: string): boolean {
  return parseCidrStrict(s) !== null;
}

/**
 * Network containment: the high `prefix` bits of both addresses must be equal.
 * Families must match (v4 never matches a v6 CIDR); host bits in the CIDR are
 * ignored. Any invalid input → false.
 */
export function ipInCidr(ip: string, cidr: string): boolean {
  const a = parseIpStrict(ip);
  const b = parseCidrStrict(cidr);
  if (!a || !b || a.family !== b.ip.family) return false;
  const total = a.family === 4 ? 32 : 128;
  const mask = b.prefix === 0 ? 0n : ((1n << BigInt(b.prefix)) - 1n) << BigInt(total - b.prefix);
  return (a.bits & mask) === (b.ip.bits & mask);
}