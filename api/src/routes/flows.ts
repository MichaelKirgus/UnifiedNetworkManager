import { Router, Request, Response } from 'express';
import { isIP } from 'node:net';
import {pool, poolTelemetry} from '../db';
import { requireAuth, requirePermission } from '../auth/middleware';
import { pluginAxios } from '../utils/pluginHttp';
import { resolveOne } from '../utils/reverseDns';
import { lookupGeoIp } from '../utils/geoIp';
import { getFlowIngestStats } from '../workers/flows';
import { getDnsSecurityStats } from '../workers/dnsSecurity';
import { getFlowSecurityStats, resetFlowSecurityBaseline, FLOW_SECURITY_KINDS } from '../workers/flowSecurity';
import {
  createSuppression,
  deleteSuppression,
  listSuppressions,
  reloadSuppressions,
  reconcileSuppressions,
  updateSuppression,
  validateSuppressionInput,
  type SuppressionRuleInput,
} from '../securitySuppressions';
import { getEffectiveValues, getEffectiveSettingValue, invalidateSystemSettingsCache } from '../systemSettings';
import { getRepoFile, openRepoFile } from '../fileRepo';
import { readMapBasemapStatus } from '../workers/mapBasemap';
import { countryForPoint } from '../utils/countryLookup';
import { COUNTRY_BY_ISO } from '../data/countries';
import { mergeNetworkRows } from './networks';
import type { MergedNetwork } from './networks';
import { ipInCidr } from '@unm/plugin-sdk';
import { cachedFlowsRoute } from '../responseCache';

/**
 * Flows page routes (sFlow/NetFlow traffic visibility).
 *
 * All queries hit the AGGREGATE tables only (flow_agg_5m / flow_agg_1h) — the
 * raw flow_micro tier is worker-internal. The 5-minute table serves ranges up
 * to its retention window; anything older auto-falls back to the hourly table.
 * Bucketing/aggregation happens in SQL (GROUP BY on the bucket column) — this
 * is the first time-series aggregation feature in the API; existing history
 * endpoints return raw rows with small LIMITs and no SQL grouping.
 */

const router = Router();

/** Parse an ISO date param into epoch ms, or null when absent/invalid. */
function parseTimeParam(v: unknown): number | null {
  if (typeof v !== 'string' || !v.trim()) return null;
  const t = Date.parse(v);
  return Number.isFinite(t) ? t : null;
}

/** Resolved query window: [fromMs, toMs), clamped to sane bounds. */
function resolveWindow(q: Record<string, unknown>): { fromMs: number; toMs: number } {
  const now = Date.now();
  let toMs = parseTimeParam(q.to) ?? now;
  let fromMs = parseTimeParam(q.from) ?? toMs - 3600_000; // default: last hour
  if (fromMs >= toMs) fromMs = toMs - 3600_000;
  const MAX_RANGE_MS = 400 * 86_400_000; // hard cap — the hourly table's retention ceiling
  if (toMs - fromMs > MAX_RANGE_MS) fromMs = toMs - MAX_RANGE_MS;
  return { fromMs, toMs };
}

/**
 * Aggregate table for a resolved window: the 5-minute table serves ranges up
 * to its 31-day retention window; anything wider falls back to the hourly
 * table. Every flows endpoint picks its table this way.
 */
export function pickFlowTable(fromMs: number, toMs: number): 'flow_agg_5m' | 'flow_agg_1h' {
  return toMs - fromMs <= 31 * 86_400_000 ? 'flow_agg_5m' : 'flow_agg_1h';
}

function parseLimit(v: unknown, fallback: number, max: number): number {
  const n = Number(v);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(1, Math.min(max, Math.floor(n)));
}

/** Device display info for enrichment columns (id → name). */
async function loadDeviceNames(deviceIds: string[]): Promise<Map<string, string>> {
  const map = new Map<string, string>();
  if (deviceIds.length === 0) return map;
  const res = await pool.query(`SELECT id, name FROM devices WHERE id = ANY($1::text[])`, [deviceIds]);
  for (const r of res.rows) map.set(String(r.id), String(r.name));
  return map;
}

/**
 * Resolves a `?siteId=` query param into a SQL fragment for flow queries.
 * Same pattern as /networks, /tunnels & co.: the site's (enabled) device ids
 * are bound as one text[] parameter and matched against the stored
 * srcDeviceId/dstDeviceId enrichment columns.
 *
 *   - no `siteId` param → { kind: 'none' } (no filtering)
 *   - unknown site id   → { kind: 'unknown' } (caller answers 400)
 *   - otherwise         → { kind: 'ok', clause, empty }: the ids are appended
 *     to `params` and `clause` is the AND-fragment. `empty` is true when the
 *     site has no devices — callers should short-circuit with empty results
 *     instead of running a query that matches nothing.
 *
 * `both` = match rows where EITHER endpoint belongs to the site (top talkers,
 * pairs); otherwise only the SOURCE device must belong to it (internet egress
 * and timeseries are about traffic FROM this site).
 */
async function resolveSiteFilter(
  params: unknown[],
  q: Record<string, unknown>,
  both: boolean,
): Promise<{ kind: 'none' } | { kind: 'unknown' } | { kind: 'ok'; clause: string; empty: boolean }> {
  const siteId = typeof q.siteId === 'string' ? q.siteId : '';
  if (!siteId) return { kind: 'none' };
  const site = await pool.query(`SELECT id FROM sites WHERE id = $1`, [siteId]);
  if (!site.rows.length) return { kind: 'unknown' };
  const res = await pool.query(`SELECT id FROM devices WHERE "siteId" = $1 AND enabled = TRUE`, [siteId]);
  const deviceIds = res.rows.map((r) => String(r.id));
  params.push(deviceIds);
  const n = params.length;
  const clause = both
    ? ` AND ("srcDeviceId" = ANY($${n}::text[]) OR "dstDeviceId" = ANY($${n}::text[]))`
    : ` AND "srcDeviceId" = ANY($${n}::text[])`;
  return { kind: 'ok', clause, empty: deviceIds.length === 0 };
}

/**
 * GET /v1/flows/top-talkers?from&to&limit — top source AND destination IPs by
 * estimated bytes over the window. Auto-picks flow_agg_5m (range ≤ its data)
 * or falls back to flow_agg_1h for older ranges.
 */
router.get('/flows/top-talkers', requireAuth, requirePermission('flows:read'), cachedFlowsRoute('top-talkers', async (req: Request, res: Response) => {
  const q = req.query as Record<string, unknown>;
  const { fromMs, toMs } = resolveWindow(q);
  const limit = parseLimit(q.limit, 20, 100);

  try {
    // Prefer the finer tier when it plausibly covers the whole window.
    const table = pickFlowTable(fromMs, toMs);

    // Site filter: either endpoint may belong to the site (a talker is
    // interesting when it talks TO or FROM this site).
    const params: unknown[] = [new Date(fromMs).toISOString(), new Date(toMs).toISOString()];
    const site = await resolveSiteFilter(params, q, true);
    if (site.kind === 'unknown') return res.status(400).json({ error: `Unknown site id: ${String(q.siteId)}` });

    let srcRes: { rows: any[] };
    let dstRes: { rows: any[] };
    if (site.kind === 'ok' && site.empty) {
      srcRes = { rows: [] };
      dstRes = { rows: [] };
    } else {
      const siteClause = site.kind === 'ok' ? site.clause : '';
      [srcRes, dstRes] = await Promise.all([
        poolTelemetry.query(
          `SELECT "srcIp" AS ip, SUM("estBytes")::bigint AS est_bytes, SUM(bytes)::bigint AS reported_bytes,
                  MAX("srcDeviceId") AS device_id, BOOL_OR("srcClass" = 'internal') AS is_internal,
                  MAX("srcNetworkName") AS network_name, MAX("srcVlanId") AS vlan_id,
                  MAX("srcHostname") AS hostname,
                  -- Hostname attribution: an inventory name anywhere in the window wins.
                  CASE WHEN BOOL_OR("srcHostnameSource" = 'inventory') THEN 'inventory' ELSE MAX("srcHostnameSource") END AS hostname_source,
                  -- Stored country (GeoIP for internet; site/local attribution for internal).
                  MAX("srcCountryCode") AS country_code,
                  -- Multi-exporter dedup: how many distinct exporters observed
                  -- this IP's flows (0/NULL = pre-dedup data or single exporter).
                  GREATEST(MAX(COALESCE("agentCount", 0)), 0)::int AS agent_count
           FROM ${table} WHERE bucket >= $1 AND bucket < $2${siteClause}
           GROUP BY "srcIp" ORDER BY est_bytes DESC LIMIT $${params.length + 1}`,
          [...params, limit]
        ),
        poolTelemetry.query(
          `SELECT "dstIp" AS ip, SUM("estBytes")::bigint AS est_bytes, SUM(bytes)::bigint AS reported_bytes,
                  MAX("dstDeviceId") AS device_id, BOOL_OR("dstClass" = 'internal') AS is_internal,
                  MAX("dstNetworkName") AS network_name, MAX("dstVlanId") AS vlan_id,
                  MAX("dstHostname") AS hostname,
                  CASE WHEN BOOL_OR("dstHostnameSource" = 'inventory') THEN 'inventory' ELSE MAX("dstHostnameSource") END AS hostname_source,
                  -- Stored country (GeoIP for internet; site/local attribution for internal).
                  MAX("dstCountryCode") AS country_code,
                  GREATEST(MAX(COALESCE("agentCount", 0)), 0)::int AS agent_count
           FROM ${table} WHERE bucket >= $1 AND bucket < $2${siteClause}
           GROUP BY "dstIp" ORDER BY est_bytes DESC LIMIT $${params.length + 1}`,
          [...params, limit]
        ),
      ]);
    }

    const deviceIds = [...new Set([
      ...srcRes.rows.map((r) => r.device_id),
      ...dstRes.rows.map((r) => r.device_id),
    ].filter(Boolean))];
    const names = await loadDeviceNames(deviceIds);

    const shape = (rows: any[]) => rows.map((r): {
      ip: string; estBytes: number; reportedBytes: number; deviceId: string | null; deviceName: string | null;
      internal: boolean; hostname: string | null; hostnameSource: 'inventory' | 'reverse-dns' | null;
      networkName: string | null; vlanId: number | null; observedBy: number;
      countryCode: string | null; countryName: string | null; city: string | null;
    } => ({
      ip: String(r.ip),
      estBytes: Number(r.est_bytes),
      reportedBytes: Number(r.reported_bytes),
      deviceId: r.device_id ? String(r.device_id) : null,
      deviceName: r.device_id ? names.get(String(r.device_id)) ?? null : null,
      internal: Boolean(r.is_internal),
      // >1 = the same flows were exported by several devices on the path and
      // deduplicated to a single best observation (see workers/flows.ts).
      observedBy: Number(r.agent_count ?? 0),
      // Stored hostname (hosts inventory or PTR — the source tag says which).
      // External talkers without a stored name are filled below via one live
      // (cached) lookup through the configured resolver.
      hostname: r.hostname !== null && r.hostname !== undefined ? String(r.hostname) : null,
      hostnameSource: r.hostname !== null && r.hostname !== undefined
        ? (r.hostname_source === 'inventory' ? 'inventory' as const : 'reverse-dns' as const)
        : null,
      networkName: r.network_name !== null && r.network_name !== undefined ? String(r.network_name) : null,
      vlanId: r.vlan_id === null || r.vlan_id === undefined ? null : Number(r.vlan_id),
      // Stored country (attribution at rollup time: GeoIP for internet; site /
      // localTrafficCountry for internal). External talkers without a stored value
      // are still filled below via the active GeoIP database.
      countryCode: r.country_code !== null && r.country_code !== undefined ? String(r.country_code) : null,
      countryName: r.country_code !== null && r.country_code !== undefined
        ? COUNTRY_BY_ISO.get(String(r.country_code))?.name ?? null
        : null,
      city: null,
    }));

    const sources = shape(srcRes.rows);
    const destinations = shape(dstRes.rows);

    // Best-effort reverse DNS for EXTERNAL talkers WITHOUT a stored name —
    // internal IPs are already identified by their hosts-inventory hostname.
    // Gated by the rdnsEnabled master switch (off = no DNS traffic at all);
    // every lookup goes through the shared engine, so results come from the
    // persistent per-IP cache first and only truly fresh IPs hit the wire.
    const LIVE_LOOKUP_CAP = 50; // bound request-path DNS bursts — the rest fill in via backfill
    const allRows = [...sources, ...destinations];
    if ((await getEffectiveSettingValue('rdnsEnabled')) === true) {
      const externalIps = new Set(allRows.filter((r) => !r.internal && !r.deviceId && !r.hostname).map((r) => r.ip));
      if (externalIps.size > 0) {
        const hostnames = await Promise.all(
          [...externalIps].slice(0, LIVE_LOOKUP_CAP).map(async (ip) => [ip, await resolveOne(ip)] as const),
        );
        const byIp = new Map(hostnames);
        for (const row of allRows) {
          if (!row.hostname && !row.internal && !row.deviceId) {
            const h = byIp.get(row.ip) ?? null;
            row.hostname = h;
            if (h) row.hostnameSource = 'reverse-dns';
          }
        }
      }
    }

    // Best-effort GeoIP for EXTERNAL talkers — country/city from the active
    // database file (Settings → GeoIP). lookupGeoIp is a no-op returning null
    // while geoipEnabled=false or no active file, so this block degrades to
    // all-null fields when the feature is off. Results are cached per IP 10 min.
    const externalTalkers = new Set(allRows.filter((r) => !r.internal && !r.deviceId).map((r) => r.ip));
    if (externalTalkers.size > 0) {
      const geos = await Promise.all(
        [...externalTalkers].map(async (ip) => [ip, await lookupGeoIp(ip)] as const),
      );
      const geoByIp = new Map(geos);
      for (const row of allRows) {
        if (!row.internal && !row.deviceId) {
          // Live lookup wins when it has data; the stored value is the fallback
          // (e.g. GeoIP disabled or a database miss). Internal rows keep their
          // stored site/local attribution untouched.
          const g = geoByIp.get(row.ip) ?? null;
          row.countryCode = g?.countryCode ?? row.countryCode ?? null;
          row.countryName = g?.countryName ?? row.countryName ?? null;
          row.city = g?.city ?? null;
        }
      }
    }

    res.status(200).json({ fromMs, toMs, table, sources, destinations });
  } catch (error) {
    console.error('Error querying top talkers:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
}));

/**
 * GET /v1/flows/internet?deviceId=&from&to — per-device egress to the internet
 * (dstClass='internet') + the total. `deviceId` filters to one device's traffic.
 */
router.get('/flows/internet', requireAuth, requirePermission('flows:read'), cachedFlowsRoute('internet', async (req: Request, res: Response) => {
  const q = req.query as Record<string, unknown>;
  const { fromMs, toMs } = resolveWindow(q);
  const deviceId = typeof q.deviceId === 'string' && q.deviceId ? q.deviceId : null;

  try {
    const table = pickFlowTable(fromMs, toMs);

    const params: unknown[] = [new Date(fromMs).toISOString(), new Date(toMs).toISOString()];
    let deviceClause = '';
    if (deviceId) {
      params.push(deviceId);
      deviceClause = `AND "srcDeviceId" = $${params.length}`;
    }
    // Site filter: egress FROM this site → the source device must belong to it.
    const site = await resolveSiteFilter(params, q, false);
    if (site.kind === 'unknown') return res.status(400).json({ error: `Unknown site id: ${String(q.siteId)}` });

    let perDevice;
    let totalRes;
    let perCountry = { rows: [] as any[] };
    if (site.kind === 'ok' && site.empty) {
      perDevice = { rows: [] };
      totalRes = { rows: [{ est_bytes: 0, distinct_destinations: 0 }] };
    } else {
      const siteClause = site.kind === 'ok' ? site.clause : '';
      [perDevice, totalRes, perCountry] = await Promise.all([
        poolTelemetry.query(
          `SELECT "srcDeviceId", SUM("estBytes")::bigint AS est_bytes, COUNT(DISTINCT "dstIp")::int AS distinct_destinations
           FROM ${table}
           WHERE bucket >= $1 AND bucket < $2 AND "dstClass" = 'internet' AND "srcDeviceId" IS NOT NULL ${deviceClause}${siteClause}
           GROUP BY "srcDeviceId" ORDER BY est_bytes DESC LIMIT 50`,
          params
        ),
        poolTelemetry.query(
          `SELECT COALESCE(SUM("estBytes"), 0)::bigint AS est_bytes, COUNT(DISTINCT "dstIp")::int AS distinct_destinations
           FROM ${table}
           WHERE bucket >= $1 AND bucket < $2 AND "dstClass" = 'internet' ${deviceClause}${siteClause}`,
          params
        ),
        // Country aggregation — GROUP BY the STORED dstCountryCode (filled at
        // rollup + backfilled by the geoip worker), so this is a plain index/BRIN
        // scan with no per-row lookups. NULL = external destinations not yet
        // resolved by GeoIP (no database, or CSV source without that IP).
        poolTelemetry.query(
          `SELECT "dstCountryCode" AS country_code, SUM("estBytes")::bigint AS est_bytes, COUNT(DISTINCT "dstIp")::int AS distinct_destinations
           FROM ${table}
           WHERE bucket >= $1 AND bucket < $2 AND "dstClass" = 'internet' ${deviceClause}${siteClause}
           GROUP BY "dstCountryCode" ORDER BY est_bytes DESC LIMIT 50`,
          params
        ),
      ]);
    }

    const deviceIds = perDevice.rows.map((r) => String(r.src_device_id ?? r.srcDeviceId));
    const names = await loadDeviceNames(deviceIds);

    res.status(200).json({
      fromMs,
      toMs,
      table,
      total: { estBytes: Number(totalRes.rows[0]?.est_bytes ?? 0), distinctDestinations: Number(totalRes.rows[0]?.distinct_destinations ?? 0) },
      perDevice: perDevice.rows.map((r) => {
        const id = String(r.src_device_id ?? r.srcDeviceId);
        return { deviceId: id, deviceName: names.get(id) ?? null, estBytes: Number(r.est_bytes), distinctDestinations: Number(r.distinct_destinations) };
      }),
      perCountry: perCountry.rows.map((r) => ({
        countryCode: r.country_code != null ? String(r.country_code) : null,
        estBytes: Number(r.est_bytes),
        distinctDestinations: Number(r.distinct_destinations),
      })),
    });
  } catch (error) {
    console.error('Error querying internet egress:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
}));

/**
 * GET /v1/flows/pairs?from&to&limit — top internal device-to-device pairs by
 * estimated bytes (both endpoints classified internal with a known device).
 */
router.get('/flows/pairs', requireAuth, requirePermission('flows:read'), cachedFlowsRoute('pairs', async (req: Request, res: Response) => {
  const q = req.query as Record<string, unknown>;
  const { fromMs, toMs } = resolveWindow(q);
  const limit = parseLimit(q.limit, 20, 100);

  try {
    const table = pickFlowTable(fromMs, toMs);

    // Site filter: a pair is interesting when EITHER endpoint belongs to the site.
    const params: unknown[] = [new Date(fromMs).toISOString(), new Date(toMs).toISOString()];
    const site = await resolveSiteFilter(params, q, true);
    if (site.kind === 'unknown') return res.status(400).json({ error: `Unknown site id: ${String(q.siteId)}` });

    let res2;
    let topRes = { rows: [] as any[] };
    if (site.kind === 'ok' && site.empty) {
      res2 = { rows: [] };
    } else {
      const siteClause = site.kind === 'ok' ? site.clause : '';
      [res2, topRes] = await Promise.all([
        poolTelemetry.query(
          `SELECT "srcDeviceId", "dstDeviceId", SUM("estBytes")::bigint AS est_bytes, COUNT(DISTINCT ("srcIp" || '|' || "dstIp"))::int AS distinct_pairs
           FROM ${table}
           WHERE bucket >= $1 AND bucket < $2
             AND "srcClass" = 'internal' AND "dstClass" = 'internal'
             AND "srcDeviceId" IS NOT NULL AND "dstDeviceId" IS NOT NULL
             AND "srcDeviceId" <> "dstDeviceId"${siteClause}
           GROUP BY "srcDeviceId", "dstDeviceId" ORDER BY est_bytes DESC LIMIT $${params.length + 1}`,
          [...params, limit]
        ),
        // The single busiest IP on each side of every pair — the actual host
        // (container/VM) behind the device-level rollup. Same filters as above;
        // ranked per (srcDeviceId, dstDeviceId) by estBytes.
        poolTelemetry.query(
          `WITH ranked AS (
             SELECT "srcDeviceId", "dstDeviceId", "srcIp", "dstIp",
                    SUM("estBytes")::bigint AS pair_bytes,
                    MAX("srcHostname") AS src_hostname, MAX("dstHostname") AS dst_hostname,
                    ROW_NUMBER() OVER (PARTITION BY "srcDeviceId", "dstDeviceId" ORDER BY SUM("estBytes") DESC) AS rn
             FROM ${table}
             WHERE bucket >= $1 AND bucket < $2
               AND "srcClass" = 'internal' AND "dstClass" = 'internal'
               AND "srcDeviceId" IS NOT NULL AND "dstDeviceId" IS NOT NULL
               AND "srcDeviceId" <> "dstDeviceId"${siteClause}
             GROUP BY "srcDeviceId", "dstDeviceId", "srcIp", "dstIp"
           )
           SELECT * FROM ranked WHERE rn = 1`,
          params
        ),
      ]);
    }

    const deviceIds = [...new Set(res2.rows.flatMap((r) => [String(r.src_device_id ?? r.srcDeviceId), String(r.dst_device_id ?? r.dstDeviceId)]))];
    const names = await loadDeviceNames(deviceIds);

    // Top-IP lookup keyed by (srcDeviceId|dstDeviceId).
    const topByPair = new Map<string, any>();
    for (const t of topRes.rows) {
      topByPair.set(`${String(t.src_device_id ?? t.srcDeviceId)}|${String(t.dst_device_id ?? t.dstDeviceId)}`, t);
    }

    res.status(200).json({
      fromMs,
      toMs,
      table,
      pairs: res2.rows.map((r) => {
        const s = String(r.src_device_id ?? r.srcDeviceId);
        const d = String(r.dst_device_id ?? r.dstDeviceId);
        const t = topByPair.get(`${s}|${d}`);
        return {
          srcDeviceId: s, dstDeviceId: d, srcName: names.get(s) ?? null, dstName: names.get(d) ?? null,
          estBytes: Number(r.est_bytes), distinctPairs: Number(r.distinct_pairs),
          // The busiest host on each side — "which container/VM actually talks".
          srcTopIp: t ? String(t.src_ip ?? t.srcIp) : null,
          srcTopHost: t && (t.src_hostname ?? t.srcHostname) != null ? String(t.src_hostname ?? t.srcHostname) : null,
          dstTopIp: t ? String(t.dst_ip ?? t.dstIp) : null,
          dstTopHost: t && (t.dst_hostname ?? t.dstHostname) != null ? String(t.dst_hostname ?? t.dstHostname) : null,
        };
      }),
    });
  } catch (error) {
    console.error('Error querying device pairs:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
}));

/**
 * GET /v1/flows/devices?from&to&siteId — per-device TOTAL traffic over the
 * window (bytes where the device is source OR destination, internal-classified
 * endpoints only). Feeds node sizing on the topology page: /flows/pairs alone
 * would undercount a device's internet egress (dstDeviceId NULL there).
 */
router.get('/flows/devices', requireAuth, requirePermission('flows:read'), cachedFlowsRoute('devices', async (req: Request, res: Response) => {
  const q = req.query as Record<string, unknown>;
  const { fromMs, toMs } = resolveWindow(q);

  try {
    const table = pickFlowTable(fromMs, toMs);

    // Site filter: a device is interesting when EITHER endpoint belongs to the site.
    const params: unknown[] = [new Date(fromMs).toISOString(), new Date(toMs).toISOString()];
    const site = await resolveSiteFilter(params, q, true);
    if (site.kind === 'unknown') return res.status(400).json({ error: `Unknown site id: ${String(q.siteId)}` });

    let res2 = { rows: [] as any[] };
    if (!(site.kind === 'ok' && site.empty)) {
      const siteClause = site.kind === 'ok' ? site.clause : '';
      // Two GROUP BYs in one pass via UNION ALL would double-count the join;
      // instead aggregate per endpoint role and merge on the device id.
      res2 = await poolTelemetry.query(
        `WITH src AS (
           SELECT "srcDeviceId" AS device_id, SUM("estBytes")::bigint AS bytes
           FROM ${table}
           WHERE bucket >= $1 AND bucket < $2
             AND "srcClass" = 'internal' AND "srcDeviceId" IS NOT NULL${siteClause}
           GROUP BY "srcDeviceId"
         ), dst AS (
           SELECT "dstDeviceId" AS device_id, SUM("estBytes")::bigint AS bytes
           FROM ${table}
           WHERE bucket >= $1 AND bucket < $2
             AND "dstClass" = 'internal' AND "dstDeviceId" IS NOT NULL${siteClause}
           GROUP BY "dstDeviceId"
         )
         SELECT COALESCE(s.device_id, d.device_id) AS device_id,
                COALESCE(s.bytes, 0)::bigint AS src_bytes,
                COALESCE(d.bytes, 0)::bigint AS dst_bytes
         FROM src s FULL OUTER JOIN dst d ON s.device_id = d.device_id`,
        params
      );
    }

    const deviceIds = res2.rows.map((r) => String(r.device_id));
    const names = await loadDeviceNames(deviceIds);

    res.status(200).json({
      fromMs,
      toMs,
      table,
      devices: res2.rows.map((r) => {
        const id = String(r.device_id);
        return {
          deviceId: id,
          deviceName: names.get(id) ?? null,
          srcEstBytes: Number(r.src_bytes),
          dstEstBytes: Number(r.dst_bytes),
          estBytes: Number(r.src_bytes) + Number(r.dst_bytes),
        };
      }),
    });
  } catch (error) {
    console.error('Error querying per-device flow totals:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
}));

/**
 * GET /v1/flows/timeseries?from&to&bucket=5m|1h&deviceId=&class=internet|internal —
 * bucketed estimated-bytes series for charts. `class` filters on the DESTINATION
 * classification (e.g. "internet" = total egress to the internet over time).
 */
router.get('/flows/timeseries', requireAuth, requirePermission('flows:read'), cachedFlowsRoute('timeseries', async (req: Request, res: Response) => {
  const q = req.query as Record<string, unknown>;
  const { fromMs, toMs } = resolveWindow(q);
  const bucket = q.bucket === '1h' ? '1h' : '5m';
  const table = bucket === '1h' ? 'flow_agg_1h' : 'flow_agg_5m';
  const deviceId = typeof q.deviceId === 'string' && q.deviceId ? q.deviceId : null;
  const cls = q.class === 'internet' || q.class === 'internal' ? String(q.class) : null;

  try {
    const params: unknown[] = [new Date(fromMs).toISOString(), new Date(toMs).toISOString()];
    let whereExtra = '';
    if (deviceId) { params.push(deviceId); whereExtra += ` AND "srcDeviceId" = $${params.length}`; }
    if (cls) { params.push(cls); whereExtra += ` AND "dstClass" = $${params.length}`; }
    // Site filter: traffic FROM this site → the source device must belong to it.
    const site = await resolveSiteFilter(params, q, false);
    if (site.kind === 'unknown') return res.status(400).json({ error: `Unknown site id: ${String(q.siteId)}` });

    let points: { bucket: string; estBytes: number }[];
    const stepMs = bucket === '1h' ? 3600_000 : 300_000;
    if (site.kind === 'ok' && site.empty) {
      // Site has no devices — return a zero-filled series so the chart stays continuous.
      points = [];
      for (let t = Math.ceil(fromMs / stepMs) * stepMs; t < toMs; t += stepMs) {
        points.push({ bucket: new Date(t).toISOString(), estBytes: 0 });
      }
    } else {
      const siteClause = site.kind === 'ok' ? site.clause : '';
      const res2 = await poolTelemetry.query(
        `SELECT bucket, SUM("estBytes")::bigint AS est_bytes FROM ${table}
         WHERE bucket >= $1 AND bucket < $2${whereExtra}${siteClause} GROUP BY bucket ORDER BY bucket`,
        params
      );

      // Fill gaps with zeros so the chart's x-axis is continuous.
      const byBucket = new Map<number, number>();
      for (const r of res2.rows) {
        // timestamptz normally arrives as a JS Date — but drizzle's pool setup can
        // leave pg-types returning the raw text in this process, so accept both.
        const b: unknown = r.bucket;
        const d: Date = b instanceof Date ? b : new Date(String(b));
        if (Number.isNaN(d.getTime())) continue;
        byBucket.set(Math.floor(d.getTime() / stepMs) * stepMs, Number(r.est_bytes));
      }
      points = [];
      for (let t = Math.ceil(fromMs / stepMs) * stepMs; t < toMs; t += stepMs) {
        points.push({ bucket: new Date(t).toISOString(), estBytes: byBucket.get(t) ?? 0 });
      }
    }

    res.status(200).json({ fromMs, toMs, table, bucket, points });
  } catch (error) {
    console.error('Error querying flow timeseries:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
}));

/**
 * GET /v1/flows/ports?from&to&limit&ip=&siteId= — top L4 ports by estimated
 * bytes, separately for SOURCE and DESTINATION ports. `ip` drills down to one
 * host (its outgoing source ports + incoming destination ports). Port 0 means
 * "no transport header" (ICMP etc.) and is included so totals add up.
 */
router.get('/flows/ports', requireAuth, requirePermission('flows:read'), cachedFlowsRoute('ports', async (req: Request, res: Response) => {
  const q = req.query as Record<string, unknown>;
  const { fromMs, toMs } = resolveWindow(q);
  const limit = parseLimit(q.limit, 20, 100);
  const ip = typeof q.ip === 'string' && q.ip ? q.ip : null;

  try {
    const table = pickFlowTable(fromMs, toMs);

    // Shared params (window + site filter) — both direction queries reference
    // them. The ip drilldown param is pushed into a PER-QUERY array: one shared
    // array would leave an unreferenced bind parameter in each query ("could
    // not determine data type of parameter $N").
    const params: unknown[] = [new Date(fromMs).toISOString(), new Date(toMs).toISOString()];
    if (ip) {
      try {
        // Validate early — an invalid inet literal would fail deep in the query.
        await pool.query(`SELECT $1::inet`, [ip]);
      } catch {
        return res.status(400).json({ error: `Invalid ip: ${ip}` });
      }
    }

    const site = await resolveSiteFilter(params, q, true);
    if (site.kind === 'unknown') return res.status(400).json({ error: `Unknown site id: ${String(q.siteId)}` });

    let srcRes;
    let dstRes;
    if (site.kind === 'ok' && site.empty) {
      srcRes = { rows: [] };
      dstRes = { rows: [] };
    } else {
      const siteClause = site.kind === 'ok' ? site.clause : '';
      const srcParams = ip ? [...params, ip] : params;
      const dstParams = ip ? [...params, ip] : params;
      const ipClauseSrc = ip ? ` AND "srcIp" = $${srcParams.length}::inet` : '';
      const ipClauseDst = ip ? ` AND "dstIp" = $${dstParams.length}::inet` : '';
      [srcRes, dstRes] = await Promise.all([
        poolTelemetry.query(
          `SELECT "srcPort"::int AS port, proto, SUM("estBytes")::bigint AS est_bytes, SUM(bytes)::bigint AS reported_bytes
           FROM ${table} WHERE bucket >= $1 AND bucket < $2${ipClauseSrc}${siteClause}
           GROUP BY 1, 2 ORDER BY est_bytes DESC LIMIT $${srcParams.length + 1}`,
          [...srcParams, limit]
        ),
        poolTelemetry.query(
          `SELECT "dstPort"::int AS port, proto, SUM("estBytes")::bigint AS est_bytes, SUM(bytes)::bigint AS reported_bytes
           FROM ${table} WHERE bucket >= $1 AND bucket < $2${ipClauseDst}${siteClause}
           GROUP BY 1, 2 ORDER BY est_bytes DESC LIMIT $${dstParams.length + 1}`,
          [...dstParams, limit]
        ),
      ]);
    }

    const shape = (rows: any[]) => rows.map((r) => ({
      port: Number(r.port),
      proto: Number(r.proto),
      estBytes: Number(r.est_bytes),
      reportedBytes: Number(r.reported_bytes),
    }));

    res.status(200).json({ fromMs, toMs, table, ip: ip ?? undefined, sourcePorts: shape(srcRes.rows), destinationPorts: shape(dstRes.rows) });
  } catch (error) {
    console.error('Error querying flow ports:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
}));

/**
 * GET /v1/flows/ip-history?ip&from&to&peerIp&direction&proto&limit&siteId —
 * connection history for a single IP: raw rows at bucket × endpoint-pair ×
 * proto granularity from flow_agg_5m (range ≤ 31 days) or flow_agg_1h
 * (longer), newest bucket first. Built for abuse-notice triage: "what did
 * this IP talk to, when, how much, and which device owns it".
 *
 * The (srcIp/dstIp, bucket) btree indexes (db.ts) serve the side-equality +
 * bucket range + ORDER BY bucket DESC. `direction` narrows the side predicate
 * to one side; `peerIp` pins an exact pair (either orientation). Direction is
 * computed in SQL (CASE on an inet equality) rather than in JS so it stays
 * correct for IPv6, where the stored/normalized form can differ from the
 * client's literal spelling.
 */
export async function flowsIpHistoryHandler(req: Request, res: Response): Promise<void> {
  const q = req.query as Record<string, unknown>;
  const ip = typeof q.ip === 'string' ? q.ip.trim() : '';
  if (!ip || isIP(ip) === 0) {
    res.status(400).json({ error: ip ? `Invalid ip: ${ip}` : 'ip query parameter is required' });
    return;
  }
  const direction = typeof q.direction === 'string' ? q.direction : '';
  if (direction && direction !== 'in' && direction !== 'out') {
    res.status(400).json({ error: `Invalid direction: ${direction} (use 'in' or 'out')` });
    return;
  }
  const peerIp = typeof q.peerIp === 'string' ? q.peerIp.trim() : '';
  if (peerIp && isIP(peerIp) === 0) {
    res.status(400).json({ error: `Invalid peerIp: ${peerIp}` });
    return;
  }
  let proto: number | null = null;
  if (q.proto !== undefined && q.proto !== '') {
    const n = Number(q.proto);
    if (!Number.isInteger(n) || n < 0 || n > 255) {
      res.status(400).json({ error: `Invalid proto: ${String(q.proto)}` });
      return;
    }
    proto = n;
  }

  const { fromMs, toMs } = resolveWindow(q);
  const limit = parseLimit(q.limit, 100, 500);
  // Same tier convention as every other flows route: the 5m table serves
  // ranges up to its retention; anything older falls back to the hourly tier.
  const table = pickFlowTable(fromMs, toMs);

  const params: unknown[] = [new Date(fromMs).toISOString(), new Date(toMs).toISOString(), ip];
  const ipIdx = params.length; // $3 — always the queried IP
  // Side predicate: direction narrows to one side, otherwise either side matches.
  const sideClause =
    direction === 'out'
      ? `"srcIp" = $${ipIdx}::inet`
      : direction === 'in'
        ? `"dstIp" = $${ipIdx}::inet`
        : `("srcIp" = $${ipIdx}::inet OR "dstIp" = $${ipIdx}::inet)`;

  let peerClause = '';
  if (peerIp) {
    params.push(peerIp); // $4
    const peerIdx = params.length;
    peerClause =
      ` AND (("srcIp" = $${ipIdx}::inet AND "dstIp" = $${peerIdx}::inet)` +
      ` OR ("srcIp" = $${peerIdx}::inet AND "dstIp" = $${ipIdx}::inet))`;
  }

  let protoClause = '';
  if (proto !== null) {
    params.push(proto);
    protoClause = ` AND proto = $${params.length}`;
  }

  try {
    const site = await resolveSiteFilter(params, q, true);
    if (site.kind === 'unknown') {
      res.status(400).json({ error: `Unknown site id: ${String(q.siteId)}` });
      return;
    }
    if (site.kind === 'ok' && site.empty) {
      // Site with no devices — short-circuit instead of querying a predicate
      // that cannot match (same convention as the other flows routes).
      res.status(200).json({ fromMs, toMs, table, ip, rows: [] });
      return;
    }
    const siteClause = site.kind === 'ok' ? site.clause : '';

    const result = await poolTelemetry.query(
      `SELECT bucket, "srcIp", "dstIp", proto, bytes, "estBytes", packets,
              "srcPort", "dstPort", "srcHostname", "dstHostname",
              "srcCountryCode", "dstCountryCode", "srcDeviceId", "dstDeviceId",
              CASE WHEN "srcIp" = $${ipIdx}::inet THEN 'out' ELSE 'in' END AS direction
       FROM ${table}
       WHERE bucket >= $1 AND bucket < $2
         AND ${sideClause}${peerClause}${protoClause}${siteClause}
       ORDER BY bucket DESC
       LIMIT $${params.length + 1}`,
      [...params, limit],
    );

    const deviceIds = [
      ...new Set(
        result.rows
          .flatMap((r: any) => [r.srcDeviceId, r.dstDeviceId])
          .filter((v: unknown) => v != null)
          .map((v: unknown) => String(v)),
      ),
    ];
    const names = await loadDeviceNames(deviceIds);

    const rows = result.rows.map((r: any) => ({
      bucket: r.bucket instanceof Date ? r.bucket.toISOString() : String(r.bucket),
      direction: r.direction === 'out' ? 'out' : 'in',
      srcIp: String(r.srcIp),
      dstIp: String(r.dstIp),
      proto: Number(r.proto),
      // BIGINT columns arrive from pg as strings — normalize to numbers.
      bytes: Number(r.bytes),
      estBytes: Number(r.estBytes),
      packets: Number(r.packets),
      srcPort: Number(r.srcPort ?? 0),
      dstPort: Number(r.dstPort ?? 0),
      srcHostname: r.srcHostname != null ? String(r.srcHostname) : null,
      dstHostname: r.dstHostname != null ? String(r.dstHostname) : null,
      srcCountryCode: r.srcCountryCode != null ? String(r.srcCountryCode) : null,
      dstCountryCode: r.dstCountryCode != null ? String(r.dstCountryCode) : null,
      srcDeviceId: r.srcDeviceId != null ? String(r.srcDeviceId) : null,
      dstDeviceId: r.dstDeviceId != null ? String(r.dstDeviceId) : null,
      srcDeviceName: r.srcDeviceId != null ? (names.get(String(r.srcDeviceId)) ?? null) : null,
      dstDeviceName: r.dstDeviceId != null ? (names.get(String(r.dstDeviceId)) ?? null) : null,
    }));

    res.status(200).json({ fromMs, toMs, table, ip, rows });
  } catch (error) {
    console.error('Error querying flow ip history:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
}
router.get(
  '/flows/ip-history',
  requireAuth,
  requirePermission('flows:read'),
  cachedFlowsRoute('ip-history', flowsIpHistoryHandler),
);

/** One logical network group with its subnets + VLANs (for flow mapping). */
interface FlowNetworkGroup {
  /** Display label — the group's NAMED interface when one exists (e.g.
   *  "NET_DMZ_WAN01"), else the canonical subnet, else "VLAN <id>". Physical
   *  port names (optN/ensN/ethN/wlan) are deliberately not used as labels. */
  label: string;
  vlanId: number | null; // single-VLAN groups only
  subnets: { cidr: string; prefixLen: number }[];
}

/** Physical interface names that carry no meaning for a traffic summary. */
const PHYSICAL_IF_RE = /^(opt\d+|ens\w+|eth\d+|enp\S*|wl[a-z]*\d*|lo|vnet\d+)$/i;

/** The group's preferred display name: first non-physical member interface. */
function preferredLabel(g: MergedNetwork): string {
  for (const d of g.devices) {
    for (const ifc of d.interfaces) {
      if (ifc && !PHYSICAL_IF_RE.test(ifc)) return ifc;
    }
  }
  return g.name; // canonical subnet / "VLAN <id>" / physical name
}

/**
 * Builds the logical-network index used by /flows/networks — the SAME grouping
 * as GET /networks (mergeNetworkRows: subnet + VLAN-bridge + union-find over
 * shared subnets), so "Traffic per network" summarizes per LOGICAL network
 * instead of per physical interface (opt19 on 10.100.0.0/16 shows up under
 * NET_DMZ_WAN01, not as its own row). Cached for 30 s — inventory changes are
 * slow and this route is polled by the page.
 */
let flowNetIndex: { at: number; groups: FlowNetworkGroup[]; vlanToLabel: Map<number, string> } | null = null;
async function loadFlowNetworkGroups(): Promise<FlowNetworkGroup[]> {
  if (flowNetIndex && Date.now() - flowNetIndex.at < 30_000) return flowNetIndex.groups;
  // ORDER BY mirrors GET /networks' drizzle orderBy — mergeNetworkRows is order-
  // dependent (VLAN→subnet bridging is first-wins), so the grouping must be fed
  // identically-ordered rows to stay consistent with the Networks page.
  const res = await pool.query(
    `SELECT "deviceId", "pluginId", name, ip, prefix, version, "vlanId", mac, status, "collectedAt"
     FROM networks ORDER BY "deviceId", name`
  );
  // ALL rows — exactly what GET /networks feeds mergeNetworkRows. IP-less
  // named interfaces (e.g. a router's tagged port with only a VLAN id) are
  // essential: they bridge VLAN→subnet in pass 2 and supply the group's label.
  const merged = mergeNetworkRows(res.rows as any[]) as MergedNetwork[];
  const groups: FlowNetworkGroup[] = merged.map((g) => ({
    label: preferredLabel(g),
    vlanId: g.vlanId,
    subnets: g.subnets.map((cidr) => ({ cidr, prefixLen: Number(cidr.split('/')[1] ?? 0) })),
  }));
  // VLAN → label index for the fallback match (single-VLAN groups only).
  const vlanToLabel = new Map<number, string>();
  for (const g of groups) if (g.vlanId !== null) vlanToLabel.set(g.vlanId, g.label);
  flowNetIndex = { at: Date.now(), groups, vlanToLabel };
  return groups;
}

/**
 * Maps one endpoint IP to its logical network label. Longest-prefix match over
 * ALL subnets of all groups (family-agnostic — a merged dual-stack group
 * carries both v4 and v6 CIDRs); falls back to the stored VLAN id when no
 * subnet matches. Returns null → "(unknown)".
 */
function mapIpToLogicalNetwork(ip: string, vlanId: number | null, groups: FlowNetworkGroup[]): string | null {
  let best: { label: string; prefixLen: number } | null = null;
  for (const g of groups) {
    for (const s of g.subnets) {
      if (!ipInCidr(ip, s.cidr)) continue;
      if (!best || s.prefixLen > best.prefixLen) best = { label: g.label, prefixLen: s.prefixLen };
    }
  }
  if (best) return best.label;
  // VLAN fallback — the rollup stored the interface's vlanId even when its
  // name was unknown; a group keyed on that VLAN is still the right bucket.
  if (vlanId !== null && vlanId > 0 && flowNetIndex?.vlanToLabel.has(vlanId)) {
    return flowNetIndex.vlanToLabel.get(vlanId)!;
  }
  return null;
}

/**
 * GET /v1/flows/networks?from&to&limit&siteId= — traffic per LOGICAL network
 * (the same grouping as the Networks page: several interfaces on one subnet /
 * VLAN collapse into one row), split by direction. Endpoints classified as
 * 'internet' aggregate under "(external)"; internal endpoints without a match
 * fall back to "(unknown)".
 */
router.get('/flows/networks', requireAuth, requirePermission('flows:read'), cachedFlowsRoute('networks', async (req: Request, res: Response) => {
  const q = req.query as Record<string, unknown>;
  const { fromMs, toMs } = resolveWindow(q);
  const limit = parseLimit(q.limit, 20, 100);

  try {
    const table = pickFlowTable(fromMs, toMs);

    const params: unknown[] = [new Date(fromMs).toISOString(), new Date(toMs).toISOString()];
    const site = await resolveSiteFilter(params, q, true);
    if (site.kind === 'unknown') return res.status(400).json({ error: `Unknown site id: ${String(q.siteId)}` });

    // Aggregate per ENDPOINT IP (not per stored interface name) — the mapping
    // into logical network groups happens in JS below. Distinct IPs over a
    // window stay small enough for an in-memory pass; SQL still does the heavy
    // lifting (window + site filter + SUM).
    let srcRes;
    let dstRes;
    if (site.kind === 'ok' && site.empty) {
      srcRes = { rows: [] };
      dstRes = { rows: [] };
    } else {
      const siteClause = site.kind === 'ok' ? site.clause : '';
      [srcRes, dstRes] = await Promise.all([
        poolTelemetry.query(
          `SELECT host("srcIp") AS ip, MAX("srcVlanId")::int AS vlan_id,
                  MAX("srcClass") AS ip_class, SUM("estBytes")::bigint AS est_bytes
           FROM ${table} WHERE bucket >= $1 AND bucket < $2${siteClause}
           GROUP BY 1 ORDER BY est_bytes DESC LIMIT 50000`,
          params
        ),
        poolTelemetry.query(
          `SELECT host("dstIp") AS ip, MAX("dstVlanId")::int AS vlan_id,
                  MAX("dstClass") AS ip_class, SUM("estBytes")::bigint AS est_bytes
           FROM ${table} WHERE bucket >= $1 AND bucket < $2${siteClause}
           GROUP BY 1 ORDER BY est_bytes DESC LIMIT 50000`,
          params
        ),
      ]);
    }

    // Map every endpoint IP to its logical network (Networks-page grouping).
    // Endpoints the rollup classified as 'internet' are not part of any
    // internal network — they aggregate under "(external)".
    const groups = await loadFlowNetworkGroups();
    const byNet = new Map<string, { name: string; srcEstBytes: number; dstEstBytes: number }>();
    const add = (ip: unknown, vlanId: unknown, ipClass: unknown, bytes: unknown, dir: 's' | 'd') => {
      const label = ipClass === 'internet'
        ? '(external)'
        : mapIpToLogicalNetwork(String(ip), vlanId === null || vlanId === undefined ? null : Number(vlanId), groups) ?? '(unknown)';
      let row = byNet.get(label);
      if (!row) {
        row = { name: label, srcEstBytes: 0, dstEstBytes: 0 };
        byNet.set(label, row);
      }
      const v = Number(bytes);
      if (dir === 's') row.srcEstBytes += v; else row.dstEstBytes += v;
    };
    for (const r of srcRes.rows) add(r.ip, r.vlan_id, r.ip_class, r.est_bytes, 's');
    for (const r of dstRes.rows) add(r.ip, r.vlan_id, r.ip_class, r.est_bytes, 'd');

    // Attach the group's subnets + single VLAN id to each row.
    const byLabel = new Map(groups.map((g) => [g.label, g] as const));
    const networks = [...byNet.values()]
      .map((r) => {
        const g = r.name === '(unknown)' || r.name === '(external)' ? null : byLabel.get(r.name);
        return {
          name: r.name,
          vlanId: g?.vlanId ?? null,
          subnets: g ? g.subnets.map((s) => s.cidr) : [],
          srcEstBytes: r.srcEstBytes,
          dstEstBytes: r.dstEstBytes,
          estBytes: r.srcEstBytes + r.dstEstBytes,
        };
      })
      .sort((a, b) => b.estBytes - a.estBytes)
      .slice(0, limit);

    res.status(200).json({ fromMs, toMs, table, networks });
  } catch (error) {
    console.error('Error querying flow networks:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
}));

/**
 * GET /v1/flows/inventory?from&to — traffic statistics keyed the way the
 * Hosts and Networks pages already present their rows, so those pages can
 * render a "Traffic (24h)" column without running flow queries themselves:
 *   - perIp: estimated bytes sent/received per endpoint IP over the window.
 *     The webapp sums these across each host's addresses client-side.
 *   - perNetwork: the same split keyed by the LOGICAL network's canonical
 *     identity (subnet:<cidr> / vlan:<id> / name:<interface>) — exactly the
 *     `key` field GET /networks returns for its rows, so joining is trivial.
 * Endpoints classified as 'internet' are excluded from perNetwork (they belong
 * to no inventoried network) but stay in perIp. No limit param: distinct
 * endpoints over a window stay small and the pages need complete data.
 */
router.get('/flows/inventory', requireAuth, requirePermission('flows:read'), cachedFlowsRoute('inventory', async (req: Request, res: Response) => {
  const q = req.query as Record<string, unknown>;
  const { fromMs, toMs } = resolveWindow(q);

  try {
    const table = pickFlowTable(fromMs, toMs);

    const params: unknown[] = [new Date(fromMs).toISOString(), new Date(toMs).toISOString()];
    const site = await resolveSiteFilter(params, q, true);
    if (site.kind === 'unknown') return res.status(400).json({ error: `Unknown site id: ${String(q.siteId)}` });

    let srcRes;
    let dstRes;
    if (site.kind === 'ok' && site.empty) {
      srcRes = { rows: [] };
      dstRes = { rows: [] };
    } else {
      const siteClause = site.kind === 'ok' ? site.clause : '';
      [srcRes, dstRes] = await Promise.all([
        poolTelemetry.query(
          `SELECT host("srcIp") AS ip, MAX("srcVlanId")::int AS vlan_id,
                  MAX("srcClass") AS ip_class, SUM("estBytes")::bigint AS est_bytes
           FROM ${table} WHERE bucket >= $1 AND bucket < $2${siteClause}
           GROUP BY 1 ORDER BY est_bytes DESC LIMIT 50000`,
          params
        ),
        poolTelemetry.query(
          `SELECT host("dstIp") AS ip, MAX("dstVlanId")::int AS vlan_id,
                  MAX("dstClass") AS ip_class, SUM("estBytes")::bigint AS est_bytes
           FROM ${table} WHERE bucket >= $1 AND bucket < $2${siteClause}
           GROUP BY 1 ORDER BY est_bytes DESC LIMIT 50000`,
          params
        ),
      ]);
    }

    // Per-endpoint totals — the Hosts page sums these across each host's addresses.
    const perIp = new Map<string, { ip: string; srcEstBytes: number; dstEstBytes: number }>();
    for (const r of srcRes.rows) {
      const ip = String(r.ip);
      let row = perIp.get(ip);
      if (!row) { row = { ip, srcEstBytes: 0, dstEstBytes: 0 }; perIp.set(ip, row); }
      row.srcEstBytes += Number(r.est_bytes);
    }
    for (const r of dstRes.rows) {
      const ip = String(r.ip);
      let row = perIp.get(ip);
      if (!row) { row = { ip, srcEstBytes: 0, dstEstBytes: 0 }; perIp.set(ip, row); }
      row.dstEstBytes += Number(r.est_bytes);
    }

    // Per logical network — the SAME grouping as GET /networks (mergeNetworkRows),
    // keyed by its canonical identity so the webapp joins on `key`. Longest-prefix
    // subnet match per endpoint, VLAN fallback when no subnet matches. The ORDER
    // BY must mirror GET /networks' drizzle orderBy: mergeNetworkRows is order-
    // dependent (VLAN→subnet bridging is first-wins), so differently-ordered input
    // rows would produce different group keys and break the webapp's join.
    const netRes = await pool.query(
      `SELECT "deviceId", "pluginId", name, ip, prefix, version, "vlanId", mac, status, "collectedAt"
       FROM networks ORDER BY "deviceId", name`
    );
    const merged = mergeNetworkRows(netRes.rows as any[]);
    const subnetToKey: { cidr: string; len: number; key: string }[] = [];
    for (const g of merged) {
      for (const s of g.subnets ?? []) subnetToKey.push({ cidr: s, len: Number(s.split('/')[1] ?? 0), key: g.key });
    }
    const vlanToKey = new Map<number, string>();
    for (const g of merged) if (g.vlanId !== null && g.vlanId !== undefined) vlanToKey.set(g.vlanId, g.key);

    const matchKey = (ip: string, vlanId: number | null): string | null => {
      let best: { len: number; key: string } | null = null;
      for (const s of subnetToKey) {
        if (!ipInCidr(ip, s.cidr)) continue;
        if (!best || s.len > best.len) best = { len: s.len, key: s.key };
      }
      if (best) return best.key;
      if (vlanId !== null && vlanId > 0) return vlanToKey.get(vlanId) ?? null;
      return null;
    };

    const perNetwork = new Map<string, { srcEstBytes: number; dstEstBytes: number }>();
    const addNet = (key: string | null, bytes: number, dir: 's' | 'd') => {
      if (!key) return; // internet-classified or unmatched — no inventoried network
      let row = perNetwork.get(key);
      if (!row) { row = { srcEstBytes: 0, dstEstBytes: 0 }; perNetwork.set(key, row); }
      if (dir === 's') row.srcEstBytes += bytes; else row.dstEstBytes += bytes;
    };
    for (const r of srcRes.rows) {
      if (r.ip_class === 'internet') continue;
      addNet(matchKey(String(r.ip), r.vlan_id === null || r.vlan_id === undefined ? null : Number(r.vlan_id)), Number(r.est_bytes), 's');
    }
    for (const r of dstRes.rows) {
      if (r.ip_class === 'internet') continue;
      addNet(matchKey(String(r.ip), r.vlan_id === null || r.vlan_id === undefined ? null : Number(r.vlan_id)), Number(r.est_bytes), 'd');
    }

    res.status(200).json({
      fromMs, toMs, table,
      perIp: [...perIp.values()],
      perNetwork: Array.from(perNetwork.entries()).map(([key, v]) => ({ key, ...v, estBytes: v.srcEstBytes + v.dstEstBytes })),
    });
  } catch (error) {
    console.error('Error querying flow inventory stats:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
}));

/**
 * GET /v1/flow-collectors — per-collector ingest stats. Combines the flows
 * worker's in-process queue counters (this replica) with each flow-collector
 * plugin's latest self-metrics sample (push rate, drops, queue depth).
 */
router.get('/flow-collectors', requireAuth, requirePermission('flows:read'), async (_req: Request, res: Response) => {
  try {
    const ingest = getFlowIngestStats();

    // Flow collectors are the plugins whose base uuid is the flow-collector one
    // (multi-instance ids carry a ":<instanceId>" suffix). Their custom gauges
    // ride on GET /metrics (SDK selfMetricsExtra) but are NOT persisted in
    // plugin_metrics — so fetch them live from each collector.
    const pluginsRes = await pool.query(
      `SELECT p.id, p.name, p.endpoint FROM plugins p WHERE split_part(p.id, ':', 1) = '00000000-0000-4000-8000-0000000012'`
    );

    const collectors: unknown[] = [];
    for (const p of pluginsRes.rows) {
      let live: Record<string, unknown> = {};
      try {
        const mres = await pluginAxios(p.endpoint).get<Record<string, unknown>>('/metrics', { timeout: 3000 });
        live = mres.data ?? {};
      } catch {
        // Collector unreachable — report it with zeroed gauges rather than failing the page.
      }
      collectors.push({
        id: p.id,
        name: p.name,
        reachable: Object.keys(live).length > 0,
        samplesPerSec: Number(live.flowSamplesPerSec ?? 0),
        tuplesPerSec: Number(live.flowTuplesPerSec ?? 0),
        droppedTuplesTotal: Number(live.flowDroppedTuplesTotal ?? 0),
        queueDepth: Number(live.flowQueueDepth ?? 0),
        pushesTotal: Number(live.flowPushesTotal ?? 0),
        pushFailuresTotal: Number(live.flowPushFailuresTotal ?? 0),
      });
    }

    res.status(200).json({ ingest, collectors });
  } catch (error) {
    console.error('Error querying flow collectors:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

/**
 * GET /v1/flows/collectors/sources — per-exporter source statistics.
 *
 * Answers "which IPs send flow data to which collector, how much, and when did
 * they last speak". Queries flow_micro directly (NOT the agg tiers) because
 * the aggregate tables intentionally drop collector identity — per-exporter
 * dedup merges rows across collectors, so only the raw tier can attribute a
 * tuple to a specific (collectorId, agentIp) pair. The window is therefore
 * clamped to the raw tier's retention (flowMicroRetentionDays). Rows without
 * an exporter identity (older collector versions) are excluded — they cannot
 * be attributed to a source. Est. bytes expand each row by its sample rate.
 */
router.get(
  '/flows/collectors/sources',
  requireAuth,
  requirePermission('flows:read'),
  cachedFlowsRoute('collectors-sources', async (req: Request, res: Response) => {
    try {
      const q = req.query as Record<string, unknown>;
      const now = Date.now();
      let toMs = parseTimeParam(q.to) ?? now;
      let fromMs = parseTimeParam(q.from) ?? toMs - 86_400_000; // default: last 24h
      if (fromMs >= toMs) fromMs = toMs - 86_400_000;

      // Clamp to the raw tier's retention — older rows are gone.
      const retentionDays = Math.max(1, Number(await getEffectiveSettingValue('flowMicroRetentionDays')) || 7);
      const maxWindowMs = retentionDays * 86_400_000;
      if (toMs - fromMs > maxWindowMs) fromMs = toMs - maxWindowMs;

      const result = await poolTelemetry.query(
        `SELECT "collectorId", "agentIp", COUNT(*)::bigint AS tuples,
                COALESCE(SUM(bytes * GREATEST("sampleRate", 1)), 0)::bigint AS "estBytes",
                (EXTRACT(EPOCH FROM MAX("ts")) * 1000)::bigint AS "lastSeenMs"
         FROM flow_micro
         WHERE "ts" >= to_timestamp($1 / 1000.0) AND "ts" < to_timestamp($2 / 1000.0)
           AND COALESCE("agentIp", '') <> ''
         GROUP BY "collectorId", "agentIp"`,
        [fromMs, toMs]
      );

      const sources = result.rows.map((r) => ({
        collectorId: String(r.collectorId),
        agentIp: String(r.agentIp),
        tuples: Number(r.tuples),
        estBytes: Number(r.estBytes),
        lastSeenMs: Number(r.lastSeenMs),
      }));
      sources.sort((a, b) => b.estBytes - a.estBytes || b.tuples - a.tuples);

      // Collector display names (one batched query).
      const collectorIds = [...new Set(sources.map((s) => s.collectorId))];
      const collectorNames = new Map<string, string>();
      if (collectorIds.length > 0) {
        const cRes = await pool.query(`SELECT id, name FROM plugins WHERE id = ANY($1::text[])`, [collectorIds]);
        for (const r of cRes.rows) collectorNames.set(String(r.id), String(r.name));
      }

      // Best-effort device attribution: match the exporter IP against registered
      // devices (primary managementAddress + secondary IPs).
      const agentIps = [...new Set(sources.map((s) => s.agentIp))];
      const ipToDevice = new Map<string, { deviceId: string; name: string }>();
      if (agentIps.length > 0) {
        const dRes = await pool.query(
          `SELECT address, d.id AS "deviceId", d.name FROM (
             SELECT "managementAddress" AS address, id AS "deviceId" FROM devices WHERE "managementAddress" IS NOT NULL
             UNION ALL
             SELECT address, "deviceId" AS "deviceId" FROM device_ips
           ) all_ips
           JOIN devices d ON d.id = all_ips."deviceId"
           WHERE all_ips.address = ANY($1::text[])`,
          [agentIps]
        );
        for (const r of dRes.rows) {
          const ip = String(r.address);
          if (!ipToDevice.has(ip)) ipToDevice.set(ip, { deviceId: String(r.deviceId), name: String(r.name) });
        }
      }

      res.status(200).json({
        fromMs,
        toMs,
        totalTuples: sources.reduce((sum, s) => sum + s.tuples, 0),
        totalEstBytes: sources.reduce((sum, s) => sum + s.estBytes, 0),
        sources: sources.map((s) => ({
          ...s,
          collectorName: collectorNames.get(s.collectorId) ?? null,
          deviceId: ipToDevice.get(s.agentIp)?.deviceId ?? null,
          deviceName: ipToDevice.get(s.agentIp)?.name ?? null,
        })),
      });
    } catch (error) {
      console.error('Error querying flow collector sources:', error);
      res.status(500).json({ error: 'Internal server error' });
    }
  })
);

/**
 * GET /v1/flows/security — security findings from the flow tiers + DNS logs.
 *
 * Rows written by workers/flowSecurity.ts (new-destination, port-scan,
 * egress-baseline and beaconing detectors), workers/threatIntel.ts
 * ('ioc-hit'/'dns-ioc-hit'), workers/dnsSecurity.ts ('dga'/'dns-tunnel') and
 * workers/logRules.ts ('log-rule'): one row per distinct condition while
 * active, auto-resolved 24 h after last observation. `status` filters open vs
 * resolved rows; `kind` narrows to one detector.
 */
router.get('/flows/security', requireAuth, requirePermission('flows:read'), async (req: Request, res: Response) => {
  const q = req.query as Record<string, unknown>;
  const limit = parseLimit(q.limit, 50, 200);
  const kind = typeof q.kind === 'string' && (FLOW_SECURITY_KINDS as readonly string[]).includes(q.kind) ? q.kind : null;
  const status = q.status === 'resolved' || q.status === 'all' ? String(q.status) : 'open';
  // Suppression visibility (design 2026-12-28): default excludes rows hidden
  // by a rule; `include` shows everything; `only` shows just the suppressed.
  const suppressed = q.suppressed === 'include' || q.suppressed === 'only' ? String(q.suppressed) : 'exclude';

  try {
    const params: unknown[] = [];
    const clauses: string[] = [];
    if (kind) {
      params.push(kind);
      clauses.push(`kind = $${params.length}`);
    }
    if (status !== 'all') {
      params.push(status);
      clauses.push(`status = $${params.length}`);
    }
    if (suppressed === 'exclude') clauses.push('"suppressedBy" IS NULL');
    else if (suppressed === 'only') clauses.push('"suppressedBy" IS NOT NULL');
    const where = clauses.length ? ` WHERE ${clauses.join(' AND ')}` : '';
    const resRows = await pool.query(
      `SELECT id, kind, severity, "srcIp", "dstIp", detail, context, "deviceId",
              "firstSeenAt", "lastSeenAt", occurrences, status, "suppressedBy"
       FROM flow_security_findings${where}
       ORDER BY "lastSeenAt" DESC LIMIT $${params.length + 1}`,
      [...params, limit]
    );

    // Device names for the source column — one batched query.
    const deviceIds = [...new Set(resRows.rows.map((r: { deviceId: string | null }) => r.deviceId).filter(Boolean))];
    const names = await loadDeviceNames(deviceIds as string[]);

    res.status(200).json({
      findings: resRows.rows.map((r) => ({
        id: String(r.id),
        kind: String(r.kind),
        severity: String(r.severity),
        // Quoted DDL column names keep their case in pg result rows (r.srcIp, not r.srcip).
        srcIp: String(r.srcIp),
        dstIp: r.dstIp === null ? null : String(r.dstIp),
        detail: String(r.detail ?? ''),
        context: safeParseContext(String(r.context ?? '{}')),
        deviceId: r.deviceId ? String(r.deviceId) : null,
        deviceName: r.deviceId ? (names.get(String(r.deviceId)) ?? null) : null,
        firstSeenAt: String(r.firstSeenAt),
        lastSeenAt: String(r.lastSeenAt),
        occurrences: Number(r.occurrences ?? 1),
        status: String(r.status),
        suppressedBy: typeof r.suppressedBy === 'string' ? r.suppressedBy : null,
      })),
      worker: {
        enabled: (await getEffectiveSettingValue('flowSecurityEnabled')) === true,
        ...getFlowSecurityStats(),
      },
      // DNS heuristic detectors (workers/dnsSecurity.ts) — same findings table,
      // separate watermark-based scan of dns_query_events.
      dnsHeuristics: {
        enabled: (await getEffectiveSettingValue('dnsSecurityEnabled')) === true,
        ...getDnsSecurityStats(),
      },
    });
  } catch (error) {
    console.error('Error querying flow security findings:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

/**
 * POST /v1/flows/security/baseline/reset — rebuild the flow-security worker's
 * seen-destination baseline from current aggregate data.
 *
 * The baseline is loaded lazily once per process boot; anything written to the
 * agg tiers after that load counts as "known". Resetting right before new rows
 * appear (E2E seeding) or after backfills/retention changes makes
 * new-destination detection deterministic again.
 */
router.post('/flows/security/baseline/reset', requireAuth, requirePermission('system:write'), async (_req: Request, res: Response) => {
  try {
    const result = await resetFlowSecurityBaseline();
    if (!result.reloaded) {
      res.status(503).json({ error: 'baseline reload failed — see API logs' });
      return;
    }
    res.status(200).json(result);
  } catch (error) {
    console.error('Error resetting flow security baseline:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// ── Security-finding suppressions (design 2026-12-28) ─────────────────────
// Rules declare known-good devices (Tor relays, snowflake proxies, zabbix
// agents…) fine so their findings stop alerting. Every mutation reloads the
// worker rule cache and THEN reconciles all open findings in the same
// request — that is what makes the "Suppress…" bridge hide its originating
// row immediately (reconcile reads the cache, so reload comes first).

router.get('/flows/security/suppressions', requireAuth, requirePermission('flows:read'), async (_req: Request, res: Response) => {
  try {
    const suppressions = await listSuppressions();
    res.status(200).json({ suppressions });
  } catch (error) {
    console.error('Error listing security suppressions:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

router.post('/flows/security/suppressions', requireAuth, requirePermission('flows:write'), async (req: Request, res: Response) => {
  const validation = validateSuppressionInput(req.body as SuppressionRuleInput);
  if (!validation.ok) {
    res.status(400).json({ error: validation.error });
    return;
  }
  try {
    const suppression = await createSuppression(validation.rule);
    await reloadSuppressions();
    await reconcileSuppressions();
    res.status(201).json({ suppression });
  } catch (error) {
    console.error('Error creating security suppression:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

router.put('/flows/security/suppressions/:id', requireAuth, requirePermission('flows:write'), async (req: Request, res: Response) => {
  const validation = validateSuppressionInput(req.body as SuppressionRuleInput);
  if (!validation.ok) {
    res.status(400).json({ error: validation.error });
    return;
  }
  try {
    const suppression = await updateSuppression(String(req.params.id), validation.rule);
    if (!suppression) {
      res.status(404).json({ error: 'suppression not found' });
      return;
    }
    await reloadSuppressions();
    await reconcileSuppressions();
    res.status(200).json({ suppression });
  } catch (error) {
    console.error('Error updating security suppression:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

router.delete('/flows/security/suppressions/:id', requireAuth, requirePermission('flows:write'), async (req: Request, res: Response) => {
  try {
    const deleted = await deleteSuppression(String(req.params.id));
    if (!deleted) {
      res.status(404).json({ error: 'suppression not found' });
      return;
    }
    await reloadSuppressions();
    await reconcileSuppressions();
    res.status(200).json({ deleted: true });
  } catch (error) {
    console.error('Error deleting security suppression:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

/** Parses a JSON TEXT column into an object (null on malformed input). */
function safeParseContext(s: string): Record<string, unknown> | null {
  if (!s || s === '{}') return null;
  try {
    const v = JSON.parse(s);
    return v && typeof v === 'object' ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

/** All sites with their WGS84 coordinates (map markers + country derivation). */
interface MapSite { id: string; name: string; latitude: number | null; longitude: number | null }

async function loadMapSites(): Promise<MapSite[]> {
  const res = await pool.query(`SELECT id, name, latitude, longitude FROM sites ORDER BY name`);
  return res.rows.map((r) => ({
    id: String(r.id),
    name: String(r.name),
    latitude: r.latitude != null ? Number(r.latitude) : null,
    longitude: r.longitude != null ? Number(r.longitude) : null,
  }));
}

/**
 * GET /v1/flows/map?from&to&siteId — traffic pairs for the world-map tab.
 *
 * International pairs are COUNTRY→COUNTRY; national pairs are SITE→SITE:
 *   - external→external rows carry stored GeoIP codes on both sides (transit);
 *   - internal↔external rows carry a device id on one side — that endpoint's
 *     country is derived from the site coordinates via point-in-polygon against
 *     the stored basemap (countryLookup), so no external service is needed;
 *   - internal→internal rows between two devices become a site pair when both
 *     devices belong to sites.
 */
router.get('/flows/map', requireAuth, requirePermission('flows:read'), cachedFlowsRoute('map', async (req: Request, res: Response) => {
  const q = req.query as Record<string, unknown>;
  const { fromMs, toMs } = resolveWindow(q);

  try {
    const table = pickFlowTable(fromMs, toMs);

    const params: unknown[] = [new Date(fromMs).toISOString(), new Date(toMs).toISOString()];
    // Map view: traffic INVOLVING the site (either endpoint), like /flows/pairs.
    const site = await resolveSiteFilter(params, q, true);
    if (site.kind === 'unknown') return res.status(400).json({ error: `Unknown site id: ${String(q.siteId)}` });

    const sites = await loadMapSites();
    if (site.kind === 'ok' && site.empty) {
      res.status(200).json({ fromMs, toMs, table, international: [], national: [], unplacedInternationalBytes: 0, sites });
      return;
    }

    const siteClause = site.kind === 'ok' ? site.clause : '';
    const [extExt, intExt, extInt, nat] = await Promise.all([
      // External→external (transit): both endpoints have stored GeoIP codes.
      pool.query(
        `SELECT "srcCountryCode" AS src_country, "dstCountryCode" AS dst_country, SUM("estBytes")::bigint AS est_bytes
         FROM ${table}
         WHERE bucket >= $1 AND bucket < $2 AND "srcClass" = 'internet' AND "dstClass" = 'internet'
           AND "srcCountryCode" IS NOT NULL AND "dstCountryCode" IS NOT NULL${siteClause}
         GROUP BY 1, 2 ORDER BY est_bytes DESC LIMIT 500`,
        params
      ),
      // Internal→external: source is a device on a site (country from its location).
      pool.query(
        `SELECT "srcDeviceId" AS src_device, "dstCountryCode" AS dst_country, SUM("estBytes")::bigint AS est_bytes
         FROM ${table}
         WHERE bucket >= $1 AND bucket < $2 AND "srcClass" = 'internal' AND "dstClass" = 'internet'
           AND "srcDeviceId" IS NOT NULL AND "dstCountryCode" IS NOT NULL${siteClause}
         GROUP BY 1, 2 ORDER BY est_bytes DESC LIMIT 500`,
        params
      ),
      // External→internal: mirror of the above.
      pool.query(
        `SELECT "srcCountryCode" AS src_country, "dstDeviceId" AS dst_device, SUM("estBytes")::bigint AS est_bytes
         FROM ${table}
         WHERE bucket >= $1 AND bucket < $2 AND "srcClass" = 'internet' AND "dstClass" = 'internal'
           AND "dstDeviceId" IS NOT NULL AND "srcCountryCode" IS NOT NULL${siteClause}
         GROUP BY 1, 2 ORDER BY est_bytes DESC LIMIT 500`,
        params
      ),
      // Internal→internal between two devices (national traffic).
      pool.query(
        `SELECT "srcDeviceId" AS src_device, "dstDeviceId" AS dst_device, SUM("estBytes")::bigint AS est_bytes
         FROM ${table}
         WHERE bucket >= $1 AND bucket < $2 AND "srcClass" = 'internal' AND "dstClass" = 'internal'
           AND "srcDeviceId" IS NOT NULL AND "dstDeviceId" IS NOT NULL AND "srcDeviceId" <> "dstDeviceId"${siteClause}
         GROUP BY 1, 2 ORDER BY est_bytes DESC LIMIT 500`,
        params
      ),
    ]);

    // Device → site resolution for every device id that appeared above.
    const deviceIds = [
      ...intExt.rows.map((r) => String(r.src_device)),
      ...extInt.rows.map((r) => String(r.dst_device)),
      ...nat.rows.flatMap((r) => [String(r.src_device), String(r.dst_device)]),
    ];
    const deviceSite = new Map<string, string>();
    if (deviceIds.length > 0) {
      const res = await pool.query(`SELECT id, "siteId" FROM devices WHERE id = ANY($1::text[]) AND "siteId" IS NOT NULL`, [Array.from(new Set(deviceIds))]);
      for (const r of res.rows) deviceSite.set(String(r.id), String(r.siteid ?? r.siteId));
    }

    const siteById = new Map(sites.map((s) => [s.id, s]));
    // Site → country is stable within a request; memoize the async lookup.
    const siteCountryCache = new Map<string, string | null>();
    const siteCountry = async (siteId: string): Promise<string | null> => {
      if (!siteCountryCache.has(siteId)) {
        const s = siteById.get(siteId);
        siteCountryCache.set(siteId, s?.latitude != null && s.longitude != null ? await countryForPoint(s.latitude, s.longitude) : null);
      }
      return siteCountryCache.get(siteId)!;
    };

    // Merge the three international sources into ordered country pairs.
    const pairBytes = new Map<string, number>();
    let unplacedInternationalBytes = 0;
    const addPair = (src: string | null, dst: string | null, bytes: number): void => {
      if (!src || !dst) { unplacedInternationalBytes += bytes; return; } // endpoint without a resolvable country
      pairBytes.set(`${src}->${dst}`, (pairBytes.get(`${src}->${dst}`) ?? 0) + bytes);
    };
    for (const r of extExt.rows) addPair(String(r.src_country), String(r.dst_country), Number(r.est_bytes));
    for (const r of intExt.rows) {
      const s = siteById.get(deviceSite.get(String(r.src_device)) ?? '');
      if (!s || s.latitude == null || s.longitude == null) { unplacedInternationalBytes += Number(r.est_bytes); continue; }
      addPair(await siteCountry(s.id), String(r.dst_country), Number(r.est_bytes));
    }
    for (const r of extInt.rows) {
      const s = siteById.get(deviceSite.get(String(r.dst_device)) ?? '');
      if (!s || s.latitude == null || s.longitude == null) { unplacedInternationalBytes += Number(r.est_bytes); continue; }
      addPair(String(r.src_country), await siteCountry(s.id), Number(r.est_bytes));
    }

    // National pairs: device pair → site pair (both devices must sit on sites).
    const national: Array<{ srcSiteId: string; srcSiteName: string; srcLatitude: number | null; srcLongitude: number | null; dstSiteId: string; dstSiteName: string; dstLatitude: number | null; dstLongitude: number | null; estBytes: number; unplaced: boolean }> = [];
    for (const r of nat.rows) {
      const a = siteById.get(deviceSite.get(String(r.src_device)) ?? '');
      const b = siteById.get(deviceSite.get(String(r.dst_device)) ?? '');
      if (!a || !b) continue; // device without a site — not part of the site-to-site view
      national.push({
        srcSiteId: a.id, srcSiteName: a.name, srcLatitude: a.latitude, srcLongitude: a.longitude,
        dstSiteId: b.id, dstSiteName: b.name, dstLatitude: b.latitude, dstLongitude: b.longitude,
        estBytes: Number(r.est_bytes),
        unplaced: a.latitude == null || a.longitude == null || b.latitude == null || b.longitude == null,
      });
    }

    res.status(200).json({
      fromMs,
      toMs,
      table,
      international: [...pairBytes.entries()]
        .map(([k, estBytes]) => { const [srcCountry, dstCountry] = k.split('->'); return { srcCountry, dstCountry, estBytes }; })
        .sort((x, y) => y.estBytes - x.estBytes),
      national: national.sort((x, y) => y.estBytes - x.estBytes),
      unplacedInternationalBytes,
      sites,
    });
  } catch (error) {
    console.error('Error querying map pairs:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
}));

/**
 * GET /v1/flows/map/basemap — worker status + the stored GeoJSON world map.
 * The client refetches this while a build is in progress (progress "N/M").
 */
router.get('/flows/map/basemap', requireAuth, requirePermission('flows:read'), async (_req: Request, res: Response) => {
  try {
    const status = await readMapBasemapStatus();
    const values = await getEffectiveValues();
    const fileId = String(values.mapBasemapFileId ?? '').trim() || null;
    const source = String(values.mapBasemapCustomUrl ?? '').trim() ? 'custom' : 'osm';

    let geojson: unknown = null;
    if (fileId) {
      try {
        const entry = await getRepoFile(fileId);
        if (entry) {
          const opened = await openRepoFile(entry.id);
          if (opened) {
            const chunks: Buffer[] = [];
            for await (const chunk of opened.stream) chunks.push(chunk as Buffer);
            geojson = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          }
        }
      } catch (err) {
        console.warn('[flows/map] could not read basemap file:', (err as Error).message);
      }
    }

    res.status(200).json({ ...status, fileId, source, geojson });
  } catch (error) {
    console.error('Error reading map basemap:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

/**
 * POST /v1/flows/map/fetch-basemap — "Fetch now" button on the Map tab.
 * Sets the managed flag consumed by the next worker beat (≤60 s later).
 */
router.post('/flows/map/fetch-basemap', requireAuth, requirePermission('system:write'), async (_req: Request, res: Response) => {
  try {
    await pool.query(
      `INSERT INTO system_settings ("key", value, "updatedAt") VALUES ('mapBasemapBuildRequested', 'true', $1)
       ON CONFLICT ("key") DO UPDATE SET value = EXCLUDED.value, "updatedAt" = EXCLUDED."updatedAt"`,
      [new Date().toISOString()]
    );
    invalidateSystemSettingsCache();
    const status = await readMapBasemapStatus();
    res.status(200).json({ requested: true, ...status });
  } catch (error) {
    console.error('Error requesting basemap fetch:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
});

export default router;
