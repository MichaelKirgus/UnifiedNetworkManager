import { Router, Response } from 'express';
import { asc } from 'drizzle-orm';
import { db } from '../db';
import * as schema from '../db/schema';
import { requireAuth, requirePermission } from '../auth/middleware';
import { buildDeviceScopeFilter } from '../utils/deviceScope';
import { decorateRows, type RowDecoration } from '../utils/deviceViews';

const router = Router();

/**
 * Row shape served by GET /reverse-proxy-hosts — the reverse_proxy_hosts table
 * columns (drizzle-inferred; `collectedAt` is a DB-side TIMESTAMPTZ → Date,
 * serialized to an ISO string on the wire) plus the four display fields
 * decorateRows stamps. Consumers (dnsCheck enrichment, the webapp mirror)
 * build on this base shape.
 */
export type ReverseProxyHostRow = typeof schema.reverseProxyHosts.$inferSelect & RowDecoration;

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

    res.status(200).json(await decorateRows(rows));
  } catch (err) {
    const e = err as { status?: number; message?: string };
    res.status(e.status ?? 500).json({ error: e.message ?? 'Internal server error' });
  }
});

export default router;
