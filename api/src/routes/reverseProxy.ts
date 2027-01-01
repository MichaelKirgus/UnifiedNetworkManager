import { Router, Response } from 'express';
import { asc, eq } from 'drizzle-orm';
import { db } from '../db';
import * as schema from '../db/schema';
import { requireAuth, requirePermission } from '../auth/middleware';
import { buildDeviceScopeFilter } from '../utils/deviceScope';
import { decorateRows, type RowDecoration } from '../utils/deviceViews';
import { resolveUpstream, dnsCheckFor, type EnrichCtx } from './reverseProxyEnrich';

const router = Router();

/**
 * Row shape served by GET /reverse-proxy-hosts — the reverse_proxy_hosts table
 * columns (drizzle-inferred; `collectedAt` is a DB-side TIMESTAMPTZ → Date,
 * serialized to an ISO string on the wire) plus the four display fields
 * decorateRows stamps. Consumers (dnsCheck enrichment, the webapp mirror)
 * build on this base shape.
 */
export type ReverseProxyHostRow = typeof schema.reverseProxyHosts.$inferSelect & RowDecoration;

/**
 * Load the enrichment context for the route. The dnsCheck rules match DNS
 * zones/records by domain suffix — the zone-serving device is never the proxy
 * device — and the upstream ladder resolves containers/applications across
 * devices, so those tables load whole; firewallRules is narrowed to the dNat
 * rows the ingress-address rule reads. The enrichment functions themselves stay
 * DB-free (reverseProxyEnrich.ts); this is the route's only extra fan-out.
 */
async function loadEnrichCtx(): Promise<EnrichCtx> {
  const [devices, deviceIps, containers, applications, documentedHosts, dnsZones, dnsRecords, firewallRules] =
    await Promise.all([
      db.query.devices.findMany(),
      db.query.deviceIps.findMany(),
      db.query.containers.findMany(),
      db.query.applications.findMany(),
      db.query.documentedHosts.findMany(),
      db.query.deviceDnsZones.findMany(),
      db.query.deviceDnsRecords.findMany(),
      db.query.firewallRules.findMany({ where: eq(schema.firewallRules.ruleType, 'dnat') }),
    ]);
  return { devices, deviceIps, containers, applications, documentedHosts, dnsZones, dnsRecords, firewallRules };
}

// GET /reverse-proxy-hosts - All reverse-proxy hosts across devices (Reverse Proxy page).
// Query params: deviceId (exact), siteId (filter by device's site). One row per
// host per device — no cross-device merge; domain filtering is client-side
// (spec §3). Rows are telemetry-ingested (upsert-per-poll + delete-on-absent).
router.get('/reverse-proxy-hosts', requireAuth, requirePermission('reverseproxy:read'), async (req, res: Response) => {
  try {
    // Device-level access control — scoped callers only see rows of their devices.
    const scope = await buildDeviceScopeFilter(req, { deviceTable: schema.reverseProxyHosts });
    if (scope.empty) {
      res.status(200).json([]);
      return;
    }
    const where = scope.where;

    const rows = await db.query.reverseProxyHosts.findMany({
      ...(where ? { where } : {}),
      orderBy: [asc(schema.reverseProxyHosts.deviceId), asc(schema.reverseProxyHosts.vendorHostId)],
    });

    const decorated = await decorateRows(rows);
    const ctx = await loadEnrichCtx();
    res.status(200).json(
      decorated.map((row) => ({
        ...row,
        resolvedUpstream: resolveUpstream(row, ctx),
        dnsCheck: dnsCheckFor(row, ctx),
      })),
    );
  } catch (err) {
    const e = err as { status?: number; message?: string };
    res.status(e.status ?? 500).json({ error: e.message ?? 'Internal server error' });
  }
});

export default router;
