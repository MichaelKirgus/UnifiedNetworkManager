/**
 * Shared hostname enrichment for security notifications.
 *
 * Every security worker (flowSecurity, threatIntel, dnsSecurity, logRules)
 * resolves display names for the IPs it is about to notify on through this
 * module, so all four notification families render hosts consistently:
 *
 *   1. documented_hosts (curated names) — wins over everything;
 *   2. hosts (live inventory) — newest lease wins;
 *   3. reverse DNS via the existing resolveHostnames pipeline — cache-first,
 *      gated by `rdnsEnabled`, bounded budget, negative results cached.
 *
 * BEST-EFFORT CONTRACT: every stage is individually fault-isolated. A failing
 * lookup degrades to fewer names — never to a thrown error — so a notification
 * (and the worker beat emitting it) can never be broken by enrichment. Where
 * no name resolves, callers render the bare IP; never `undefined`/`null` text.
 */

import net from 'node:net';

import { pool } from '../db';
import { resolveHostnames } from './reverseDns';

/** Where a resolved display name came from (preference order, best first). */
export type NotificationHostnameSource = 'documented-host' | 'hosts' | 'reverse-dns';

export interface NotificationHostname {
  hostname: string;
  source: NotificationHostnameSource;
}

/**
 * Hard cap on IPs resolved per notification — a notification names at most a
 * handful of endpoints, and this bounds the worst-case rDNS wire traffic per
 * emit (the budget knob of resolveHostnames sits on top of it).
 */
const MAX_IPS = 8;

/** First usable name of a documented host: dnsNames[0], else friendlyName. */
function documentedName(dnsNames: unknown, friendlyName: unknown): string | null {
  try {
    const parsed = JSON.parse(String(dnsNames ?? '[]'));
    if (Array.isArray(parsed)) {
      for (const entry of parsed) {
        const name = typeof entry === 'string' ? entry.trim() : '';
        if (name) return name;
      }
    }
  } catch {
    // Malformed JSON — fall through to friendlyName.
  }
  const friendly = typeof friendlyName === 'string' ? friendlyName.trim() : '';
  return friendly || null;
}

/**
 * Resolves display hostnames for a batch of IPs. Sources, in preference order:
 * documented_hosts > hosts > reverse DNS. Duplicates collapse, empty/invalid
 * literals are dropped, and at most {@link MAX_IPS} unique IPs are processed
 * (callers should pass the most important sides first). The rDNS stage only
 * performs wire traffic when `rdnsEnabled` is on; with it off the map simply
 * carries inventory names (or is empty).
 */
export async function resolveNotificationHostnames(
  ips: string[],
  opts?: { budget?: number },
): Promise<Map<string, NotificationHostname>> {
  const result = new Map<string, NotificationHostname>();
  const unique: string[] = [];
  const seen = new Set<string>();
  for (const raw of ips) {
    const ip = String(raw ?? '').trim();
    if (!ip || seen.has(ip)) continue;
    if (net.isIP(ip) === 0) continue; // not an IP literal (CIDRs, hostnames) — skip
    seen.add(ip);
    unique.push(ip);
  }
  if (unique.length === 0) return result;
  const candidates = unique.slice(0, MAX_IPS);

  // Stage 1 — documented hosts (curated names win over live inventory).
  const unresolved = new Set(candidates);
  try {
    const res = await pool.query(
      `SELECT hip.address, dh."dnsNames", dh."friendlyName"
       FROM documented_host_ips hip
       JOIN documented_hosts dh ON dh.id = hip."hostId"
       WHERE hip.address = ANY($1::text[])`,
      [candidates],
    );
    for (const row of res.rows) {
      const address = String(row.address);
      if (!unresolved.has(address)) continue;
      const name = documentedName(row.dnsNames, row.friendlyName);
      if (name) {
        result.set(address, { hostname: name, source: 'documented-host' });
        unresolved.delete(address);
      }
    }
  } catch (err) {
    // eslint-disable-next-line no-console
    console.warn('[notification-hostnames] documented-host lookup failed (degraded):', (err as Error).message);
  }

  // Stage 2 — live inventory (hosts table), newest lease first.
  if (unresolved.size > 0) {
    try {
      const res = await pool.query(
        `SELECT ip, hostname FROM hosts
         WHERE ip = ANY($1::text[]) AND hostname IS NOT NULL AND hostname <> ''
         ORDER BY "lastSeenAt" DESC`,
        [[...unresolved]],
      );
      for (const row of res.rows) {
        const ip = String(row.ip);
        if (!unresolved.has(ip) || result.has(ip)) continue;
        const hostname = String(row.hostname).trim();
        if (hostname) {
          result.set(ip, { hostname, source: 'hosts' });
          unresolved.delete(ip);
        }
      }
    } catch (err) {
      // eslint-disable-next-line no-console
      console.warn('[notification-hostnames] hosts lookup failed (degraded):', (err as Error).message);
    }
  }

  // Stage 3 — reverse DNS for the remainder (cache-first; no-op when disabled).
  if (unresolved.size > 0) {
    try {
      const budget = opts?.budget ?? Math.min(unresolved.size, MAX_IPS);
      const rdns = await resolveHostnames([...unresolved], budget);
      for (const [ip, hostname] of rdns) {
        if (!hostname) continue; // null = negative/over-budget — no name to show
        if (!unresolved.has(ip)) continue;
        result.set(ip, { hostname, source: 'reverse-dns' });
        unresolved.delete(ip);
      }
    } catch (err) {
      // eslint-disable-next-line no-console
      console.warn('[notification-hostnames] reverse-DNS lookup failed (degraded):', (err as Error).message);
    }
  }

  return result;
}

/**
 * Merges resolved names into a finding's context under `srcHostname`/
 * `dstHostname` (+ `*HostnameSource` tags). Sides absent from `resolved` keep
 * whatever the caller seeded (e.g. flow_agg pass-through) — enrichment only
 * overwrites when it actually resolved a name for that side.
 */
export function applyHostnamesToContext(
  context: Record<string, unknown>,
  resolved: Map<string, NotificationHostname>,
  sides: { srcIp?: string | null; dstIp?: string | null },
): void {
  if (sides.srcIp) {
    const hit = resolved.get(String(sides.srcIp).trim());
    if (hit) {
      context.srcHostname = hit.hostname;
      context.srcHostnameSource = hit.source;
    }
  }
  if (sides.dstIp) {
    const hit = resolved.get(String(sides.dstIp).trim());
    if (hit) {
      context.dstHostname = hit.hostname;
      context.dstHostnameSource = hit.source;
    }
  }
}

/**
 * One-call enrichment seam for emitters: resolves names for the finding's
 * src/dst sides (plus optional extra IPs such as threat-intel hit addresses),
 * merges them into `context`, and returns ready-made display labels:
 * `srcLabel` subject-style (hostname beats IP) and `dstLabel` ip-style
 * (`ip (hostname)`). Unresolved sides fall back to the bare IP / seeded value.
 */
export async function enrichNotificationNames(
  context: Record<string, unknown>,
  srcIp: string | null,
  dstIp: string | null,
  extraIps: string[] = [],
): Promise<{ srcLabel: string; dstLabel: string; resolved: Map<string, NotificationHostname> }> {
  const ips = [srcIp, dstIp, ...extraIps].filter((ip): ip is string => Boolean(ip && String(ip).trim()));
  const resolved = ips.length > 0 ? await resolveNotificationHostnames(ips) : new Map<string, NotificationHostname>();
  applyHostnamesToContext(context, resolved, { srcIp, dstIp });
  const src = srcIp ? String(srcIp).trim() : '';
  const dst = dstIp ? String(dstIp).trim() : '';
  return {
    srcLabel: src ? formatSubjectLabel(src, (context.srcHostname as string | undefined) ?? null) : '',
    dstLabel: dst ? formatIpLabel(dst, (context.dstHostname as string | undefined) ?? null) : '',
    resolved,
  };
}

/** Destination-side label: `ip (hostname)` when a name is known, else the bare IP. */
export function formatIpLabel(ip: string, hostname: string | null | undefined): string {
  const name = hostname && String(hostname).trim() ? String(hostname).trim() : '';
  return name ? `${ip} (${name})` : ip;
}

/** Subject-side label: the hostname when known, else the bare IP (matches the historical srcLabel style). */
export function formatSubjectLabel(ip: string, hostname: string | null | undefined): string {
  const name = hostname && String(hostname).trim() ? String(hostname).trim() : '';
  return name || ip;
}

/**
 * Label for a client identifier that may itself be a hostname (DNS/log views):
 * hostnames pass through untouched; IP literals become `ip (hostname)` when a
 * name is known.
 */
export function formatClientLabel(client: string, hostname: string | null | undefined): string {
  return net.isIP(client) === 0 ? client : formatIpLabel(client, hostname);
}