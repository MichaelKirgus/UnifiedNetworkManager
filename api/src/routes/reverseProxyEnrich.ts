/**
 * Pure enrichment for reverse-proxy hosts (plan Task 8 / design 2026-12-29 §3).
 *
 * DB-free by construction: resolveUpstream / dnsCheckFor take a pre-loaded
 * EnrichCtx and never touch the database. The route (routes/reverseProxy.ts)
 * loads the ctx and attaches `resolvedUpstream` + `dnsCheck` per row.
 *
 * resolveUpstream — which application / device / documented-host a host's
 *   forwardHost points at, via the six-rung ladder:
 *   published-port → container-ip → ambiguous → device → documented-host → unknown.
 * dnsCheckFor — per proxied domain, does a DNS record point at this proxy's
 *   ingress addresses? (ok / no-record / points-elsewhere / not-in-zones / wildcard)
 */
import { isIP } from 'node:net';
import * as schema from '../db/schema';
import { readStringArray } from '../utils/stringArrays';
import type { ReverseProxyHostRow } from './reverseProxy';

type DeviceRow = typeof schema.devices.$inferSelect;
type DeviceIpRow = typeof schema.deviceIps.$inferSelect;
type ContainerRow = typeof schema.containers.$inferSelect;
type ApplicationRow = typeof schema.applications.$inferSelect;
type DocumentedHostRow = typeof schema.documentedHosts.$inferSelect;
type DnsZoneRow = typeof schema.deviceDnsZones.$inferSelect;
type DnsRecordRow = typeof schema.deviceDnsRecords.$inferSelect;
type FirewallRuleRow = typeof schema.firewallRules.$inferSelect;

/** Pre-loaded rows the pure enrichment functions read. Route loads these. */
export interface EnrichCtx {
  devices: DeviceRow[];
  deviceIps: DeviceIpRow[];
  containers: ContainerRow[];
  applications: ApplicationRow[];
  documentedHosts: DocumentedHostRow[];
  dnsZones: DnsZoneRow[];
  dnsRecords: DnsRecordRow[];
  firewallRules: FirewallRuleRow[];
}

export interface ResolvedUpstream {
  kind: 'application' | 'device' | 'documented-host' | 'ambiguous' | 'unknown';
  applicationId?: string;
  appName?: string;
  appStatus?: string;
  deviceName?: string;
  /** Multi-device / device-rung candidates — listed, never auto-picked (Review Focus 2). */
  candidates?: { deviceName: string; appName?: string }[];
  basis?: 'published-port' | 'container-ip' | 'device-ip' | 'documented-host';
}

export interface DnsCheckEntry {
  /** The domain exactly as proxied (original casing/whitespace). */
  domain: string;
  status: 'ok' | 'no-record' | 'points-elsewhere' | 'not-in-zones' | 'wildcard';
  /** Record hostname relative to the zone apex; '@' for the apex itself. */
  hostname?: string;
  zoneDomain?: string;
  vendorRecordId?: string;
  destination?: string;
  suggestedType?: 'A' | 'AAAA';
  /** Zone-serving DNS device (NEVER the proxy device) — the update-fix target. */
  targetDeviceId?: string;
  targetPluginId?: string;
}

// --- helpers ---------------------------------------------------------------

/** House idiom for TEXT-JSON columns: try/catch JSON.parse + safe object fallback. */
function parseJsonObject(raw: string | null | undefined): Record<string, unknown> {
  if (raw == null) return {};
  try {
    const v: unknown = JSON.parse(raw);
    return v !== null && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

/** Coerce a JSON array to trimmed non-empty strings (numeric entries stringified). */
function toStringArray(v: unknown): string[] {
  if (!Array.isArray(v)) return [];
  const out: string[] = [];
  for (const x of v) {
    if (typeof x === 'string') {
      const t = x.trim();
      if (t) out.push(t);
    } else if (typeof x === 'number') {
      out.push(String(x));
    }
  }
  return out;
}

function norm(s: string | null | undefined): string {
  return (s ?? '').trim().toLowerCase();
}

/**
 * A device's full address set: primary `managementAddress` + secondary
 * `deviceIps`. deviceIps is secondary-only by design (deviceIps.ts header), so
 * the primary must be folded in or the device's main address never matches.
 * Returned lowercased for case-insensitive membership tests; non-IP entries
 * (DNS names) are tolerated — they simply never satisfy an IP family check.
 */
function deviceAddressSet(deviceId: string, ctx: EnrichCtx): Set<string> {
  const addrs = new Set<string>();
  const dev = ctx.devices.find((d) => d.id === deviceId);
  if (dev) {
    const mgmt = dev.managementAddress?.trim();
    if (mgmt) addrs.add(mgmt.toLowerCase());
  }
  for (const ip of ctx.deviceIps) {
    if (ip.deviceId === deviceId) {
      const a = ip.address?.trim();
      if (a) addrs.add(a.toLowerCase());
    }
  }
  return addrs;
}

/** containers(name) ↔ applications(sourceDeviceId, sourcePluginId, sourceLocator). */
function findApp(c: ContainerRow, ctx: EnrichCtx): ApplicationRow | undefined {
  return ctx.applications.find(
    (a) => a.sourceDeviceId === c.deviceId && a.sourcePluginId === c.pluginId && a.sourceLocator === c.name,
  );
}

function containerParts(c: ContainerRow): { ips: string[]; ports: string[]; exposedPorts: string[] } {
  const ex = parseJsonObject(c.extra);
  return { ips: toStringArray(ex.ips), ports: toStringArray(ex.ports), exposedPorts: toStringArray(ex.exposedPorts) };
}

// --- resolveUpstream -------------------------------------------------------

export function resolveUpstream(row: ReverseProxyHostRow, ctx: EnrichCtx): ResolvedUpstream {
  const fwd = norm(row.forwardHost);
  if (!fwd) return { kind: 'unknown' };

  const proxyAddrs = deviceAddressSet(row.deviceId, ctx);

  // Rung 1 — published-port: forwardHost is the proxy device's own address AND
  // forwardPort is a published port of a container ON the proxy device.
  if (proxyAddrs.has(fwd) && row.forwardPort > 0) {
    const port = String(row.forwardPort);
    const c = ctx.containers.find((k) => k.deviceId === row.deviceId && containerParts(k).ports.includes(port));
    const app = c ? findApp(c, ctx) : undefined;
    if (app) {
      return { kind: 'application', applicationId: app.id, appName: app.name, appStatus: app.status, basis: 'published-port' };
    }
  }

  // Rung 2/3 — container-ip: forwardHost matches a container's raw IP.
  const ipMatches = ctx.containers.filter((k) => containerParts(k).ips.some((ip) => norm(ip) === fwd));
  if (ipMatches.length > 0) {
    const deviceIds = [...new Set(ipMatches.map((k) => k.deviceId))];
    if (deviceIds.length === 1) {
      // Single device → application join. exposedPorts corroboration is
      // informational (raw container IPs are the primary signal, ~78% fleet fill).
      const app = findApp(ipMatches[0], ctx);
      if (app) {
        return { kind: 'application', applicationId: app.id, appName: app.name, appStatus: app.status, basis: 'container-ip' };
      }
    } else {
      // Multi-device → ambiguous; enumerate per-device candidates, never auto-pick.
      const candidates = deviceIds.map((deviceId) => {
        const dev = ctx.devices.find((d) => d.id === deviceId);
        const c = ipMatches.find((k) => k.deviceId === deviceId);
        const app = c ? findApp(c, ctx) : undefined;
        return { deviceName: dev?.name ?? deviceId, appName: app?.name };
      });
      return { kind: 'ambiguous', candidates };
    }
  }

  // Rung 4 — device: forwardHost is some device's address.
  for (const dev of ctx.devices) {
    if (deviceAddressSet(dev.id, ctx).has(fwd)) {
      const candidates = ctx.applications
        .filter((a) => a.sourceDeviceId === dev.id)
        .map((a) => ({ deviceName: dev.name, appName: a.name }));
      return { kind: 'device', deviceName: dev.name, candidates, basis: 'device-ip' };
    }
  }

  // Rung 5 — documented-host: forwardHost is a documented host's FQDN (content match).
  for (const dh of ctx.documentedHosts) {
    if (readStringArray(dh.dnsNames).some((n) => n.toLowerCase() === fwd)) {
      return { kind: 'documented-host', basis: 'documented-host' };
    }
  }

  // Rung 6 — unknown.
  return { kind: 'unknown' };
}

// --- dnsCheckFor -----------------------------------------------------------

/**
 * Ingress address set for a proxy host: the proxy device's own addresses
 * (primary + secondary) ∪ the public destinations of dNat rules whose redirect
 * target maps back to the proxy device. Returned lowercased.
 */
function ingressAddresses(row: ReverseProxyHostRow, ctx: EnrichCtx): Set<string> {
  const ingress = new Set<string>();
  for (const a of deviceAddressSet(row.deviceId, ctx)) ingress.add(a);
  for (const rule of ctx.firewallRules) {
    if (rule.ruleType !== 'dnat') continue;
    const ex = parseJsonObject(rule.extra);
    // Redirect target: OPNsense `forwardTo` / RouterOS `to-addresses` (already
    // alias-expanded at ingest). If it lands on the proxy device, this rule's
    // effective destinations (destIp + alias expansion) are ingress addresses.
    const targets = [ex.forwardTo, ex['to-addresses']]
      .filter((t): t is string => typeof t === 'string')
      .flatMap((t) => t.split(/[,\s]+/))
      .map((t) => t.trim().toLowerCase())
      .filter(Boolean);
    if (!targets.some((t) => ingress.has(t))) continue;
    // Effective destination set - mirrors networks.ts's effective-dest fold
    // (destIp + aliasExpansion(resolvedDest) + listAddresses(dstAddressLists)).
    // destIp / resolvedDest may hold an address ALIAS name (e.g. 'WAN_VIPS') whose
    // collection-time expansion lives in resolvedDest (comma-joined text); a
    // literal alias never matches a record IP and is harmlessly inert in the set.
    // dstAddressLists is { listName: string[] } (RouterOS). Interface-group aliases
    // can resolve to INTERFACE NAMES - those simply won't match record IPs and stay
    // inert. Same split/lowercase treatment as the redirect-target side.
    const listVal = ex.dstAddressLists;
    const destRaw: unknown[] = [
      rule.destIp,
      typeof ex.resolvedDest === 'string' ? ex.resolvedDest : '',
      ...(listVal && typeof listVal === 'object'
        ? Object.values(listVal as Record<string, unknown>).flat()
        : []),
    ];
    for (const d of destRaw) {
      if (typeof d !== 'string') continue;
      for (const part of d.split(/[,\s]+/)) {
        const p = part.trim().toLowerCase();
        if (p) ingress.add(p);
      }
    }
  }
  return ingress;
}

export function dnsCheckFor(row: ReverseProxyHostRow, ctx: EnrichCtx): DnsCheckEntry[] {
  const ingress = ingressAddresses(row, ctx);
  const suggestedType: 'A' | 'AAAA' = [...ingress].some((a) => isIP(a) === 4) ? 'A' : 'AAAA';

  const out: DnsCheckEntry[] = [];
  for (const rawDomain of row.domains) {
    const domain = (rawDomain ?? '').trim();
    if (!domain) continue;

    // Wildcard — informational only, no fix fields (Review Focus 3).
    if (domain.startsWith('*')) {
      out.push({ domain: rawDomain, status: 'wildcard' });
      continue;
    }

    const fqdn = domain.toLowerCase();

    // Longest zone-apex suffix match (case-insensitive).
    let zone: DnsZoneRow | undefined;
    let zoneLen = -1;
    for (const z of ctx.dnsZones) {
      const zd = z.domain?.toLowerCase();
      if (!zd) continue;
      if ((fqdn === zd || fqdn.endsWith('.' + zd)) && zd.length > zoneLen) {
        zone = z;
        zoneLen = zd.length;
      }
    }
    if (!zone) {
      out.push({ domain: rawDomain, status: 'not-in-zones' });
      continue;
    }

    const zoneDomain = zone.domain.toLowerCase();
    const hostname = fqdn === zoneDomain ? '@' : fqdn.slice(0, fqdn.length - zoneDomain.length - 1);

    const records = ctx.dnsRecords.filter(
      (r) =>
        r.domain?.toLowerCase() === zoneDomain &&
        r.hostname?.toLowerCase() === hostname &&
        (r.type === 'A' || r.type === 'AAAA'),
    );
    if (records.length === 0) {
      out.push({
        domain: rawDomain,
        status: 'no-record',
        hostname,
        zoneDomain,
        suggestedType,
        targetDeviceId: zone.deviceId,
        targetPluginId: zone.pluginId,
      });
      continue;
    }

    const okRec = records.find((r) => ingress.has(norm(r.destination)));
    const rec = okRec ?? records[0];
    out.push({
      domain: rawDomain,
      status: okRec ? 'ok' : 'points-elsewhere',
      hostname,
      zoneDomain,
      vendorRecordId: rec.vendorRecordId ?? undefined,
      destination: rec.destination,
      ...(okRec ? {} : { suggestedType, targetDeviceId: zone.deviceId, targetPluginId: zone.pluginId }),
    });
  }
  return out;
}
