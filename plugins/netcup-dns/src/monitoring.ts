/**
 * Pure monitoring logic for netcup-dns — no server side effects, fully testable.
 *
 * Policy (agreed with the user, see the implementation plan):
 *   - TTL cache (default 15 min): the telemetry worker beats /monitoring every
 *     ~30 s, but netcup's legacy CCP endpoint is only hit when the cache
 *     expires. Politeness first — zone data is near-static inventory.
 *   - Zone serial as change token: `infoDnsZone` is cheap and returns the SOA
 *     serial netcup bumps on every record change. Serial unchanged → reuse the
 *     cached records (no `infoDnsRecords` call). Serial moved/absent → re-read.
 *   - Failure policy: transient failure + existing snapshot → serve it (stale);
 *     transient + no snapshot → throw (caller reports critical); auth failure →
 *     always throw (credentials need attention, even with a snapshot).
 *   - Per-domain 5028 (not found): skip that domain, keep ingesting the rest.
 *   - `logout` always runs (finally), even on mid-poll failure.
 */

import type { RecordData, ZoneData } from './client/netcupDnsClient';

// Re-exported so consumers (and tests) can type against the monitoring surface
// without reaching into the client module.
export type { RecordData, ZoneData };

/** The subset of the API client this module needs (faked in tests). */
export interface DnsApiClient {
  login(): Promise<string>;
  logout(sessionId: string): Promise<void>;
  infoDnsZone(sessionId: string, domain: string): Promise<ZoneData>;
  infoDnsRecords(sessionId: string, domain: string): Promise<RecordData[]>;
}

/** Metric row for `netcup.dns.zones` (one per ingested domain). */
export interface ZoneRow {
  domain: string;
  serial: string;
  ttl: string;
  refresh: string;
  retry: string;
  expire: string;
  dnssec: boolean;
}

/** Metric row for `netcup.dns.records` (write-path fields excluded). */
export interface RecordRowOut {
  domain: string;
  id: string;
  hostname: string;
  type: string;
  priority: string;
  destination: string;
  state: string;
}

export interface DnsSnapshot {
  zones: ZoneRow[];
  records: RecordRowOut[];
  /** Per-domain records, kept for the serial-skip reuse on the next poll. */
  recordsByDomain: Record<string, RecordRowOut[]>;
  /** Per-domain zone serials, the change token for the serial-skip. */
  serials: Record<string, string>;
  collectedAt: string;
}

export interface CacheEntry {
  at: number; // epoch ms when stored
  snapshot: DnsSnapshot;
}

export type SnapshotCache = Map<string, CacheEntry>;

export interface CollectResult {
  zones: ZoneRow[];
  records: RecordRowOut[];
  /** True when served from the TTL cache (no netcup traffic this poll). */
  cached: boolean;
  /** True when the cache had to serve a stale snapshot after a transient failure. */
  stale: boolean;
  /** Domains netcup answered 5028 (not in this account) — skipped this poll. */
  skippedDomains: string[];
  /** Age of the served snapshot in ms (cache hits and stale serves only). */
  snapshotAgeMs?: number;
  collectedAt: string;
}

export function buildZoneRow(domain: string, zone: ZoneData): ZoneRow {
  return {
    domain,
    serial: zone.serial,
    ttl: zone.ttl,
    refresh: zone.refresh,
    retry: zone.retry,
    expire: zone.expire,
    dnssec: zone.dnssecstatus,
  };
}

export function buildRecordRows(domain: string, records: RecordData[]): RecordRowOut[] {
  return records.map((r) => ({
    domain,
    id: r.id,
    hostname: r.hostname,
    type: r.type,
    priority: r.priority,
    destination: r.destination,
    state: r.state,
  }));
}

// --- Canonical rows for the core telemetry ingest (DNS page Zones tab) ----------
// The core worker reads the canonical `dnsZones` / `dnsRecords` metric keys and
// upserts them into device_dns_zones / device_dns_records. Domain normalization
// (lowercase, trailing dot strip) happens in the ingest — the plugin passes the
// vendor values through. The wire format renders SOA/record numerics as STRINGS
// (and the dnssec flag as a boolean), so coerce here into the typed shapes the
// ingest expects (numbers / null / 'signed'|'unsigned' text).

export interface CanonicalZoneRow {
  domain: string;
  serial: string | null;
  ttl: number | null;
  refresh: number | null;
  retry: number | null;
  expire: number | null;
  dnssec: string | null;
}

export interface CanonicalRecordRow {
  domain: string;
  hostname: string;
  type: string;
  priority: number | null;
  destination: string;
  /** netcup has no per-record TTL — always null (the zone TTL applies). */
  ttl: number | null;
  state: string | null;
  /** Opaque vendor record id (netcup record `id`) — precise identity for the dnszone write actions. */
  vendorRecordId: string | null;
}

function canonNum(v: string): number | null {
  const t = String(v ?? '').trim();
  if (t === '') return null;
  const n = Number(t);
  return Number.isFinite(n) ? Math.trunc(n) : null;
}

function canonText(v: string): string | null {
  const t = String(v ?? '').trim();
  return t === '' ? null : t;
}

/**
 * Device-metrics rollup: record counts per record type (A, AAAA, MX, …) for a
 * compact "what's in these zones" summary. Sorted by count desc, then type asc
 * for a stable table. Types are uppercased so `a`/`A` merge; blank/missing
 * types land in a '?' bucket.
 */
export function buildRecordsByTypeRows(records: RecordRowOut[]): { type: string; count: number }[] {
  const counts = new Map<string, number>();
  for (const r of records) {
    const type = (r.type ?? '').trim().toUpperCase() || '?';
    counts.set(type, (counts.get(type) ?? 0) + 1);
  }
  return Array.from(counts, ([type, count]) => ({ type, count })).sort(
    (a, b) => b.count - a.count || a.type.localeCompare(b.type),
  );
}

export function buildCanonicalDnsRows(zones: ZoneRow[], records: RecordRowOut[]): {
  dnsZones: CanonicalZoneRow[];
  dnsRecords: CanonicalRecordRow[];
} {
  return {
    dnsZones: zones.map((z) => ({
      domain: z.domain,
      serial: canonText(z.serial),
      ttl: canonNum(z.ttl),
      refresh: canonNum(z.refresh),
      retry: canonNum(z.retry),
      expire: canonNum(z.expire),
      dnssec: z.dnssec ? 'signed' : 'unsigned',
    })),
    dnsRecords: records.map((r) => ({
      domain: r.domain,
      hostname: r.hostname,
      type: r.type,
      priority: canonNum(r.priority),
      destination: r.destination,
      ttl: null, // netcup records carry no per-record TTL
      state: canonText(r.state),
      vendorRecordId: canonText(r.id),
    })),
  };
}

/**
 * Error shape thrown by the client (NetcupDnsApiError) — structurally typed
 * here so monitoring.ts stays decoupled from the client module.
 */
interface ClassifiedError extends Error {
  kind?: 'auth' | 'notfound' | 'transient';
}

function kindOf(err: unknown): 'auth' | 'notfound' | 'transient' {
  const k = (err as ClassifiedError)?.kind;
  return k === 'auth' || k === 'notfound' || k === 'transient' ? k : 'transient';
}

/**
 * Collect one snapshot for the configured domains, honoring the TTL cache and
 * the serial-skip. Throws on auth failure or on transient failure without a
 * servable snapshot — the caller maps those to device health.
 */
export async function collectDnsSnapshot(opts: {
  client: DnsApiClient;
  domains: string[];
  cacheKey: string;
  cache: SnapshotCache;
  intervalSec: number;
  nowMs: number;
}): Promise<CollectResult> {
  const { client, domains, cacheKey, cache, intervalSec, nowMs } = opts;
  const hit = cache.get(cacheKey);

  // 1. Fresh cache hit → zero netcup traffic.
  if (hit && nowMs - hit.at < intervalSec * 1000) {
    return {
      zones: hit.snapshot.zones,
      records: hit.snapshot.records,
      cached: true,
      stale: false,
      skippedDomains: [],
      snapshotAgeMs: nowMs - hit.at,
      collectedAt: hit.snapshot.collectedAt,
    };
  }

  // 2. Cache miss / expired → hit netcup.
  try {
    const sessionId = await client.login();
    try {
      const zones: ZoneRow[] = [];
      const records: RecordRowOut[] = [];
      const recordsByDomain: Record<string, RecordRowOut[]> = {};
      const serials: Record<string, string> = {};
      const skippedDomains: string[] = [];

      for (const domain of domains) {
        try {
          const zone = await client.infoDnsZone(sessionId, domain);
          zones.push(buildZoneRow(domain, zone));
          serials[domain] = zone.serial;

          const prevSerial = hit?.snapshot.serials[domain];
          if (prevSerial !== undefined && prevSerial === zone.serial && hit?.snapshot.recordsByDomain[domain]) {
            // Serial unchanged → reuse cached records (no infoDnsRecords call).
            const cached = hit.snapshot.recordsByDomain[domain];
            records.push(...cached);
            recordsByDomain[domain] = cached;
          } else {
            const recs = await client.infoDnsRecords(sessionId, domain);
            const rows = buildRecordRows(domain, recs);
            records.push(...rows);
            recordsByDomain[domain] = rows;
          }
        } catch (err) {
          const kind = kindOf(err);
          if (kind === 'notfound') {
            // Domain not in this account (5028) — skip it, keep the rest.
            skippedDomains.push(domain);
            continue;
          }
          // auth/transient mid-poll → abort the whole poll (auth: caller →
          // critical; transient: fall through to the stale-snapshot path below).
          throw err;
        }
      }

      const snapshot: DnsSnapshot = {
        zones,
        records,
        recordsByDomain,
        serials,
        collectedAt: new Date(nowMs).toISOString(),
      };
      cache.set(cacheKey, { at: nowMs, snapshot });
      return {
        zones,
        records,
        cached: false,
        stale: false,
        skippedDomains,
        collectedAt: snapshot.collectedAt,
      };
    } finally {
      await client.logout(sessionId); // always — even on mid-poll failure
    }
  } catch (err) {
    const kind = kindOf(err);
    if (kind === 'auth') throw err; // credentials broken → always surface
    // Transient (or login failure): serve the last-good snapshot if we have one.
    if (hit) {
      return {
        zones: hit.snapshot.zones,
        records: hit.snapshot.records,
        cached: true,
        stale: true,
        skippedDomains: [],
        snapshotAgeMs: nowMs - hit.at,
        collectedAt: hit.snapshot.collectedAt,
      };
    }
    throw err; // nothing to serve → caller reports critical
  }
}

/**
 * Device health from the collection outcome.
 *   - auth failure            → critical (user must fix the secret)
 *   - no snapshot at all      → critical (nothing to show, collection failing)
 *   - snapshot older than 24 h → warning (stale but servable)
 *   - otherwise               → ok
 */
export function healthVerdict(opts: {
  authFailed: boolean;
  hasSnapshot: boolean;
  snapshotAgeMs?: number;
}): 'ok' | 'warning' | 'critical' {
  if (opts.authFailed) return 'critical';
  if (!opts.hasSnapshot) return 'critical';
  if ((opts.snapshotAgeMs ?? 0) > 24 * 3600 * 1000) return 'warning';
  return 'ok';
}
