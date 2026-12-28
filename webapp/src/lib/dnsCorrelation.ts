/**
 * Split-horizon correlation (DNS page Zones tab, decision 3 — 2026-12-28).
 *
 * Joins the INTERNAL view (device static-DNS entries, `GET /dns`) against the
 * PUBLIC zone view (authoritative records ingested from DNS-provider plugins,
 * `GET /dns/zones/:domain/records`) by full name. With split-horizon DNS the
 * two sides are EXPECTED to differ: local clients intentionally resolve
 * services to DMZ addresses instead of the public zone IPs. A `mismatch` is
 * therefore INFORMATIONAL — never an error signal.
 *
 * Pure functions only — no fetch, no React. FQDN normalization mirrors the
 * ingest contract: lowercase, trailing dot stripped; '@' denotes the zone
 * apex.
 */

export type CorrelationState = 'match' | 'mismatch' | 'internal-only' | 'public-only';

/** One internal resolver entry (already grouped by name — see GET /dns DnsRow). */
export interface InternalDnsEntry {
  /** Normalized FQDN (see internalFqdns for building it from a DnsRow). */
  fqdn: string;
  /** All addresses the internal side resolves for this name. */
  ips: string[];
}

/** One public zone record (A/AAAA only — the types that carry an IP). */
export interface PublicDnsRecord {
  /** Normalized FQDN (see publicFqdn for building it from a zone record). */
  fqdn: string;
  /** The record's destination (an IP literal). */
  ip: string;
}

export interface CorrelationRow {
  fqdn: string;
  internalIps: string[];
  publicIps: string[];
  state: CorrelationState;
}

/** Lowercase + strip the trailing dot — the ingest/lookup normalization. */
export function normalizeFqdn(raw: string): string {
  return String(raw ?? '').trim().toLowerCase().replace(/\.$/, '');
}

/**
 * FQDNs an internal DnsRow resolves under. A row with no domain suffix is
 * already a full name; a row with suffixes produces one FQDN per suffix.
 * '@' names are apex entries (the domain alone).
 */
export function internalFqdns(row: { name: string; domains?: string[] }): string[] {
  const name = String(row.name ?? '').trim();
  if (!name) return [];
  const domains = (row.domains ?? []).map(normalizeFqdn).filter(Boolean);
  if (domains.length === 0) return [normalizeFqdn(name)];
  // Dedupe — case/trailing-dot variants normalize to the same FQDN.
  return [...new Set(domains.map((d) => (name === '@' ? d : `${normalizeFqdn(name)}.${d}`)))];
}

/** FQDN a public zone record resolves under ('@' = zone apex). */
export function publicFqdn(zoneDomain: string, hostname: string): string {
  const zone = normalizeFqdn(zoneDomain);
  const host = String(hostname ?? '').trim();
  if (!zone) return normalizeFqdn(host);
  return host === '@' || host === '' ? zone : `${normalizeFqdn(host)}.${zone}`;
}

/**
 * Join internal entries and public records by FQDN. Every FQDN present on
 * EITHER side produces a row (public-only names are the "not yet internal"
 * set, internal-only the "not yet public" set). `match` = the IP sets
 * intersect; `mismatch` = both sides hold the name but no shared address —
 * informational (split-horizon), NOT an error. Sorted by FQDN.
 */
export function correlateDns(
  internal: InternalDnsEntry[],
  publicRecords: PublicDnsRecord[],
): CorrelationRow[] {
  const publicByFqdn = new Map<string, Set<string>>();
  for (const rec of publicRecords) {
    const fqdn = normalizeFqdn(rec.fqdn);
    if (!fqdn) continue;
    let ips = publicByFqdn.get(fqdn);
    if (!ips) {
      ips = new Set();
      publicByFqdn.set(fqdn, ips);
    }
    const ip = String(rec.ip ?? '').trim();
    if (ip) ips.add(ip.toLowerCase());
  }

  const internalByFqdn = new Map<string, string[]>();
  for (const entry of internal) {
    const fqdn = normalizeFqdn(entry.fqdn);
    if (!fqdn) continue;
    const prev = internalByFqdn.get(fqdn) ?? [];
    prev.push(...(entry.ips ?? []).map((ip) => String(ip ?? '').trim().toLowerCase()).filter(Boolean));
    internalByFqdn.set(fqdn, prev);
  }

  const fqdns = new Set<string>([...internalByFqdn.keys(), ...publicByFqdn.keys()]);
  const rows: CorrelationRow[] = [];
  for (const fqdn of fqdns) {
    const internalIps = internalByFqdn.get(fqdn) ?? [];
    const publicIps = [...(publicByFqdn.get(fqdn) ?? [])];
    let state: CorrelationState;
    if (internalIps.length === 0 && publicIps.length === 0) continue; // degenerate — skip
    if (internalIps.length === 0) state = 'public-only';
    else if (publicIps.length === 0) state = 'internal-only';
    else {
      const publicSet = new Set(publicIps);
      state = internalIps.some((ip) => publicSet.has(ip)) ? 'match' : 'mismatch';
    }
    rows.push({ fqdn, internalIps, publicIps, state });
  }
  return rows.sort((a, b) => a.fqdn.localeCompare(b.fqdn));
}