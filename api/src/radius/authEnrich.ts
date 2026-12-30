/**
 * authEnrich — shared inventory-enrichment helper for RADIUS auth diagnostics.
 *
 * Read-time join of RADIUS auth rows (and failure-notification text) against
 * UNM inventory: documented hosts, live hosts, WiFi client certs, NAS clients.
 * See docs/superpowers/plans/2026-12-15-radius-auth-enrichment.md (Task 1).
 *
 * Contract:
 * - Batched lookups only — never per-row queries.
 * - Every query runs in its own try/catch: on failure, warn and treat as empty.
 *   `enrichAuthRows` never throws; assembly is pure JS.
 * - Join priority is first-match-wins: documented host > live host (with
 *   hostname) > client cert. NAS name is resolved independently.
 * - CamelCase identifiers are double-quoted in SQL (Postgres folds unquoted).
 */

import { pool } from '../db';

export type ClientKind = 'documented-host' | 'live-host' | 'cert';

/** Public enrichment shape — exactly what API responses carry. */
export interface AuthEnrichment {
  clientName: string | null;
  clientKind: ClientKind | null;
  clientDetail: string | null;
  nasName: string | null;
}

/** Internal extras for notification text assembly (NOT sent to clients; routes strip). */
export interface AuthMatch extends AuthEnrichment {
  site: string | null; // resolved site name (documented + live hosts)
  source: string | null; // live-host discovery source (arp|ndp|dhcp|wlan|mac)
  deviceName: string | null; // live-host device name
}

/** Minimal row shape the enricher needs; preserved verbatim in the output. */
export interface EnrichableRow {
  username?: string | null;
  calledStationId?: string | null;
  callingStationId?: string | null;
}

export interface RejectNotificationParts {
  username: string;
  calledStationId: string | null;
  callingStationId: string | null;
  authdateText: string; // caller-formatted: ISO for local scan, String(authdate) for slave
  enrichment: AuthMatch;
  slaveName?: string | null; // set => slave variant
}

/** Aggregated "same client keeps failing" alert (reject-burst job, see radius/rejectBurst.ts). */
export interface RejectBurstNotificationParts {
  clientKey: string; // 'mac:...' | 'user:...' — the dedupe identity, not display text
  rejects: number;
  windowMinutes: number;
  firstRejectAt: string; // caller-formatted ISO
  lastRejectAt: string;
  calledStationId: string | null;
  callingStationId: string | null;
  username: string | null;
  enrichment: AuthMatch;
}

interface DocRec {
  id: string;
  friendlyName: string | null;
  dnsNames: string[];
  description: string | null;
  siteId: string | null;
  tags: string[];
  macs: string[];
  isActive: boolean;
}

interface LiveHostRec {
  hostname: string | null;
  ip: string | null;
  source: string;
  deviceId: string | null;
}

/**
 * Normalize a client MAC to lowercase colon form. Tolerates the shapes
 * different NAS/AP firmware reports as station ids: 6 pairs separated by
 * `:` or `-`, Cisco dot notation (0212.3456.789a), bare 12-hex (bounded by
 * a separator or end-of-string), and trailing junk like an SSID suffix —
 * the leading MAC wins. Returns null for anything that is not a MAC
 * (unbounded hex runs, short runs, IPs, hostnames).
 */
export function normalizeClientMac(value: string | null | undefined): string | null {
  if (!value) return null;
  const pairs = value.match(/([0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}/)?.[0];
  if (pairs) return pairs.toLowerCase().replace(/-/g, ':');
  const dotted = value.match(/([0-9a-fA-F]{4}\.){2}[0-9a-fA-F]{4}/)?.[0];
  if (dotted) return regroupHexPairs(dotted.replace(/\./g, ''));
  const bare = value.match(/(?<![0-9a-fA-F])[0-9a-fA-F]{12}(?=[:.\-\s]|$)/)?.[0];
  if (bare) return regroupHexPairs(bare);
  return null;
}

/** 12 raw hex chars -> lowercase colon pairs ("02123456789a" -> "02:12:34:56:78:9a"). */
function regroupHexPairs(hex12: string): string | null {
  const pairs = hex12.match(/.{2}/g);
  return pairs ? pairs.join(':').toLowerCase() : null;
}

/** Cap on BSSIDs per NAS client — tri-band × multi-SSID + headroom. */
const MAX_NAS_BSSIDS = 16;

/**
 * Validate the NAS-client bssids field (mutations.ts write path). A
 * multi-radio AP (tri-band: one BSSID per band for the same SSID) lists
 * every radio here. Accepts an ARRAY of the MAC shapes AP firmware reports
 * as Called-Station-Id — 6 pairs separated by `:` or `-`, Cisco dot notation
 * (0212.3456.789a), bare 12-hex — the same shapes normalizeClientMac parses
 * (trailing junk like an SSID suffix is tolerated). Entries are stored as
 * entered; matched normalized, so separator and case differences between
 * config and wire never matter. Duplicate entries (equal after
 * normalization, e.g. mixed spelling styles) collapse to the first
 * spelling; empty/whitespace entries are skipped (split artifacts); more
 * than 16 entries throws. null/undefined/[] clear to null; a non-array or
 * malformed entry throws a field-named error (IPs, unbounded hex runs,
 * wrong group counts, non-strings).
 */
export function parseNasBssids(value: unknown): string[] | null {
  if (value === null || value === undefined) return null;
  if (!Array.isArray(value)) {
    throw new Error('"bssids" must be an array of MAC-like strings or null');
  }
  const out: string[] = [];
  const seen = new Set<string>();
  for (const entry of value) {
    if (typeof entry !== 'string') {
      throw new Error('"bssids" entries must be strings (MAC-like: 00:11:22:33:44:55, 00-11-22-33-44-55, 0011.2233.4455 or 001122334455)');
    }
    const trimmed = entry.trim();
    if (!trimmed) continue; // empty token — split artifact, skip
    const normalized = normalizeClientMac(trimmed);
    if (!normalized) {
      throw new Error('"bssids" entries must look like a MAC address (00:11:22:33:44:55, 00-11-22-33-44-55, 0011.2233.4455 or 001122334455)');
    }
    if (seen.has(normalized)) continue; // duplicate spelling — keep the first
    seen.add(normalized);
    out.push(trimmed.slice(0, 64));
    if (out.length > MAX_NAS_BSSIDS) {
      throw new Error(`"bssids" accepts at most ${MAX_NAS_BSSIDS} entries`);
    }
  }
  return out.length > 0 ? out : null;
}

/** Parse a JSON string-array column; bad/missing values degrade to []. */
function parseJsonArray(value: unknown): string[] {
  if (typeof value !== 'string' || value.trim() === '') return [];
  try {
    const parsed = JSON.parse(value);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((x): x is string => typeof x === 'string');
  } catch {
    return [];
  }
}

/** Read-side parse of the stored `bssids` JSON column; bad/missing → []. */
export function parseStoredBssids(value: unknown): string[] {
  return parseJsonArray(value);
}

/**
 * Enrich RADIUS auth rows with inventory identity. Input rows are returned
 * unchanged plus the enrichment fields (first-match-wins join). Never throws:
 * each inventory query is individually guarded and degrades to "no data".
 */
export async function enrichAuthRows<T extends EnrichableRow>(rows: T[]): Promise<Array<T & AuthMatch>> {
  // ---- input sets (deduplicated) ----
  const macs = new Set<string>();
  const usernames = new Set<string>();
  const calledStationIds = new Set<string>();
  for (const row of rows) {
    const macNorm = normalizeClientMac(row.callingStationId);
    if (macNorm) macs.add(macNorm);
    if (row.username) usernames.add(row.username.toLowerCase());
    if (row.calledStationId) calledStationIds.add(row.calledStationId.toLowerCase());
  }

  // ---- 1. documented hosts (full load — user-curated, bounded) ----
  const docById = new Map<string, DocRec>();
  const docByMac = new Map<string, DocRec>();
  if (macs.size > 0) {
    try {
      const { rows: docRows } = await pool.query(
        `SELECT id, "friendlyName", "dnsNames", description, "siteId", tags, macs, "isActive" FROM documented_hosts`
      );
      for (const r of docRows) {
        const rec: DocRec = {
          id: r.id,
          friendlyName: r.friendlyName ?? null,
          dnsNames: parseJsonArray(r.dnsNames),
          description: r.description ?? null,
          siteId: r.siteId ?? null,
          tags: parseJsonArray(r.tags),
          macs: parseJsonArray(r.macs),
          isActive: r.isActive !== false,
        };
        docById.set(rec.id, rec);
        for (const m of rec.macs) {
          const mn = normalizeClientMac(m);
          if (mn) docByMac.set(mn, rec);
        }
      }
    } catch (err) {
      console.warn('authEnrich: documented_hosts lookup failed; treating as empty', err);
    }
  }

  // ---- 2. documented host IPs (full load) — applied after #1; ips rows win
  // collisions (more specific) ----
  if (docById.size > 0) {
    try {
      const { rows: ipRows } = await pool.query(
        `SELECT "hostId", mac FROM documented_host_ips WHERE mac IS NOT NULL`
      );
      for (const r of ipRows) {
        const doc = docById.get(r.hostId);
        const mn = normalizeClientMac(r.mac);
        if (doc && mn) docByMac.set(mn, doc);
      }
    } catch (err) {
      console.warn('authEnrich: documented_host_ips lookup failed; treating as empty', err);
    }
  }

  // ---- 3. live hosts by MAC (form-agnostic expression; bounded by 24h sweep) ----
  const liveByMac = new Map<string, LiveHostRec>();
  const deviceIds = new Set<string>();
  if (macs.size > 0) {
    try {
      const { rows: hostRows } = await pool.query(
        `SELECT mac, hostname, ip, source, "deviceId" FROM hosts WHERE lower(replace(mac, '-', ':')) = ANY($1::text[])`,
        [[...macs]]
      );
      for (const r of hostRows) {
        const mn = normalizeClientMac(r.mac);
        if (!mn) continue;
        liveByMac.set(mn, {
          hostname: r.hostname ?? null,
          ip: r.ip ?? null,
          source: r.source,
          deviceId: r.deviceId ?? null,
        });
        if (r.deviceId) deviceIds.add(r.deviceId);
      }
    } catch (err) {
      console.warn('authEnrich: hosts lookup failed; treating as empty', err);
    }
  }

  // ---- 4. devices for the live hosts ----
  const devById = new Map<string, { name: string; siteId: string | null }>();
  if (deviceIds.size > 0) {
    try {
      const { rows: devRows } = await pool.query(
        `SELECT id, name, "siteId" FROM devices WHERE id = ANY($1::text[])`,
        [[...deviceIds]]
      );
      for (const r of devRows) {
        devById.set(r.id, { name: r.name, siteId: r.siteId ?? null });
      }
    } catch (err) {
      console.warn('authEnrich: devices lookup failed; treating as empty', err);
    }
  }

  // ---- 5. sites referenced by documented hosts and devices ----
  const siteIds = new Set<string>();
  for (const doc of docById.values()) if (doc.siteId) siteIds.add(doc.siteId);
  for (const dev of devById.values()) if (dev.siteId) siteIds.add(dev.siteId);
  const siteById = new Map<string, { name: string }>();
  if (siteIds.size > 0) {
    try {
      const { rows: siteRows } = await pool.query(`SELECT id, name FROM sites WHERE id = ANY($1::text[])`, [
        [...siteIds],
      ]);
      for (const r of siteRows) {
        siteById.set(r.id, { name: r.name });
      }
    } catch (err) {
      console.warn('authEnrich: sites lookup failed; treating as empty', err);
    }
  }

  // ---- 6. WiFi client certs by username (cn or name) ----
  // name entries set first, then cn entries (cn wins collisions)
  const certByName = new Map<string, { name: string; status: string }>();
  if (usernames.size > 0) {
    try {
      const { rows: certRows } = await pool.query(
        `SELECT cn, name, status FROM wifi_client_certs WHERE lower(cn) = ANY($1::text[]) OR lower(name) = ANY($1::text[])`,
        [[...usernames]]
      );
      for (const r of certRows) {
        if (r.name) certByName.set(String(r.name).toLowerCase(), { name: r.name, status: r.status });
      }
      for (const r of certRows) {
        if (r.cn) certByName.set(String(r.cn).toLowerCase(), { name: r.name, status: r.status });
      }
    } catch (err) {
      console.warn('authEnrich: wifi_client_certs lookup failed; treating as empty', err);
    }
  }

  // ---- 7. NAS clients (full load — few rows) ----
  const nasByIp = new Map<string, string>();
  const nasByName = new Map<string, string>();
  const nasByBssid = new Map<string, string>();
  if (calledStationIds.size > 0) {
    try {
      const { rows: nasRows } = await pool.query(`SELECT name, ip, bssids FROM radius_nas_clients`);
      for (const r of nasRows) {
        if (!r.name) continue; // null names skipped
        if (r.ip) nasByIp.set(String(r.ip).toLowerCase(), r.name);
        nasByName.set(String(r.name).toLowerCase(), r.name);
        // APs that report Called-Station-Id as BSSID:SSID instead of their
        // address: normalize every configured BSSID exactly like the join
        // normalizes calledStationId, so separators/case never matter.
        // Multi-band APs (tri-band: one BSSID per radio band) list all of
        // theirs — every entry joins.
        for (const b of parseStoredBssids(r.bssids)) {
          const nb = normalizeClientMac(b);
          if (nb) nasByBssid.set(nb, r.name);
        }
      }
    } catch (err) {
      console.warn('authEnrich: radius_nas_clients lookup failed; treating as empty', err);
    }
  }

  // ---- join per row (first match wins) ----
  return rows.map((row) => {
    let clientName: string | null = null;
    let clientKind: ClientKind | null = null;
    let clientDetail: string | null = null;
    let site: string | null = null;
    let source: string | null = null;
    let deviceName: string | null = null;

    const macNorm = normalizeClientMac(row.callingStationId);

    // 1. documented host
    if (macNorm) {
      const doc = docByMac.get(macNorm);
      if (doc) {
        const name = doc.friendlyName || doc.dnsNames[0] || null;
        if (name) {
          clientName = name;
          clientKind = 'documented-host';
          site = doc.siteId ? (siteById.get(doc.siteId)?.name ?? null) : null;
          clientDetail =
            [
              doc.description,
              site ? `Site: ${site}` : null,
              doc.tags.length ? doc.tags.join(', ') : null,
              doc.isActive === false ? 'retired' : null,
            ]
              .filter(Boolean)
              .join(' · ') || null;
        }
      }
    }

    // 2. live host (only when it has a hostname; else fall through to cert)
    if (!clientKind && macNorm) {
      const live = liveByMac.get(macNorm);
      if (live && live.hostname) {
        clientName = live.hostname;
        clientKind = 'live-host';
        const dev = live.deviceId ? devById.get(live.deviceId) : undefined;
        deviceName = dev?.name ?? null;
        site = dev?.siteId ? (siteById.get(dev.siteId)?.name ?? null) : null;
        source = live.source;
        clientDetail =
          [
            `via ${live.source}${deviceName ? ` on ${deviceName}` : ''}`,
            site ? `Site: ${site}` : null,
          ]
            .filter(Boolean)
            .join(' · ') || null;
      }
    }

    // 3. client cert by username
    if (!clientKind && row.username) {
      const uname = row.username.toLowerCase();
      const cert = certByName.get(uname);
      if (cert) {
        clientName = cert.name;
        clientKind = 'cert';
        clientDetail = cert.status === 'revoked' ? 'enrolled — REVOKED' : 'enrolled';
      }
    }

    // 4. NAS name — independent of the client match. Address-shaped ids hit
    // the ip/name maps; BSSID-shaped ones (prod APs report "BSSID:SSID") hit
    // the bssid map via the same normalization on both sides.
    const csKey = row.calledStationId?.toLowerCase();
    let nasName = csKey ? (nasByIp.get(csKey) ?? nasByName.get(csKey) ?? null) : null;
    if (!nasName && row.calledStationId) {
      const bssidKey = normalizeClientMac(row.calledStationId);
      if (bssidKey) nasName = nasByBssid.get(bssidKey) ?? null;
    }

    return { ...row, clientName, clientKind, clientDetail, nasName, site, source, deviceName };
  });
}

/** Short human-readable summary of a match, e.g. `"kiris-laptop" [documented host, Office]`. */
export function enrichmentSummary(e: AuthMatch): string | null {
  if (!e.clientName || !e.clientKind) return null;
  if (e.clientKind === 'documented-host') {
    return `"${e.clientName}" [documented host${e.site ? `, ${e.site}` : ''}]`;
  }
  if (e.clientKind === 'live-host') {
    return `"${e.clientName}" [discovered host${e.source ? `, via ${e.source}${e.deviceName ? ` on ${e.deviceName}` : ''}` : ''}]`;
  }
  return `"${e.clientName}" [client cert]`;
}

/**
 * Build the reject-notification title/message for a failed EAP-TLS login.
 * Shared by the local scan worker and the slave log shipper so both variants
 * stay identical apart from the failover-slave annotations.
 */
export function buildRejectNotification(p: RejectNotificationParts): { title: string; message: string } {
  const summary = enrichmentSummary(p.enrichment);
  const nasName = p.enrichment.nasName;
  const title = p.slaveName
    ? `Failed RADIUS login on slave "${p.slaveName}": ${p.username}`
    : `Failed RADIUS login: ${p.username}`;
  const message =
    'EAP-TLS authentication was REJECTED' +
    (p.calledStationId ? ` from NAS ${p.calledStationId}${nasName ? ` "${nasName}"` : ''}` : '') +
    (p.callingStationId ? ` (client ${p.callingStationId}${summary ? ` → ${summary}` : ''})` : '') +
    ` at ${p.authdateText}` +
    (p.slaveName ? ` on failover slave "${p.slaveName}"` : '') +
    '. Repeated rejects for the same user are deduplicated.';
  return { title, message };
}

/**
 * Build the AGGREGATED burst-alert title/message: one client rejected
 * `rejects` times inside `windowMinutes` (reject-burst job). Human identity:
 * enriched name > client MAC > username ('unknown' carries no information —
 * EAP-TLS failures often fail before the identity is extracted) > raw key.
 */
export function buildRejectBurstNotification(p: RejectBurstNotificationParts): { title: string; message: string } {
  const summary = enrichmentSummary(p.enrichment);
  const nasName = p.enrichment.nasName;
  const ident =
    p.enrichment.clientName ??
    p.callingStationId ??
    (p.username && p.username !== 'unknown' ? p.username : null) ??
    p.clientKey;
  const title = `Repeated RADIUS login failures: ${ident}`;
  const client = p.callingStationId ? `${p.callingStationId}${summary ? ` → ${summary}` : ''}` : ident;
  const message =
    `Client ${client} was REJECTED ${p.rejects} times in the last ${p.windowMinutes} minutes ` +
    `(first ${p.firstRejectAt}, last ${p.lastRejectAt})` +
    (p.calledStationId ? ` from NAS ${p.calledStationId}${nasName ? ` "${nasName}"` : ''}` : '') +
    '. Resolves when the client authenticates successfully or the burst falls out of the window.';
  return { title, message };
}