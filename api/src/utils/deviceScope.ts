import type { Request } from 'express';
import { type Column, eq, inArray, type SQL } from 'drizzle-orm';
import { db } from '../db';
import * as schema from '../db/schema';
import { allowedDeviceIds } from '../deviceAccess';

/**
 * Device/site scope WHERE-clause builder.
 *
 * Extracts the four-branch scope block that was inlined verbatim across the
 * API routes (networks.ts plus mail/updates/securityChecks). Each route queried
 * a different inventory table and returned a different empty payload, so the
 * block could not be shared as-is. This helper owns the scoping logic and
 * returns the clause + a visibility flag; the CALL SITE keeps its own
 * `empty -> res.status(200).json(<its own payload>)` early return, so every
 * response stays byte-identical.
 *
 * Branches (mirrors the inlined block exactly):
 *   - deviceId + siteId : verify the device belongs to the site (devices.findFirst),
 *                         then eq(table.deviceId, deviceId);
 *   - deviceId          : eq(table.deviceId, deviceId);
 *   - siteId            : subquery the site's devices (filtered by the allowed
 *                         set), then inArray(table.deviceId, deviceIds);
 *   - allowed (scoped)  : inArray(table.deviceId, [...allowed]);
 *   - unrestricted, no filters : no clause (the caller sees every row).
 */

/** Options for {@link buildDeviceScopeFilter}. */
export interface DeviceScopeOptions {
  /** Inventory table to scope; its `deviceId` column is the filter target. */
  deviceTable: { deviceId: Column };
  /**
   * When true, an unrestricted caller (no deviceId/siteId filter) is treated as
   * seeing nothing (`empty: true`) instead of everything. Defaults to false —
   * the historic "no filter, no WHERE clause" behaviour. No migrated call site
   * sets this; it exists for routes that should default to an empty list.
   */
  defaultEmpty?: boolean;
}

/** Result of {@link buildDeviceScopeFilter}. */
export interface DeviceScopeFilter {
  /** Scope WHERE clause, or undefined when the caller is unscoped. */
  where?: SQL;
  /** True when the caller can see no rows — return the route's empty payload. */
  empty: boolean;
}

/**
 * Builds the device/site scope WHERE clause for `opts.deviceTable` from the
 * request's `deviceId`/`siteId` query params and the caller's allowed-device
 * set. Behavior-preserving extraction of the inlined scope block; the helper
 * never sends a response — see the type doc above.
 */
export async function buildDeviceScopeFilter(
  req: Request,
  opts: DeviceScopeOptions
): Promise<DeviceScopeFilter> {
  const { deviceId, siteId } = req.query as Record<string, string | undefined>;
  const { deviceTable, defaultEmpty = false } = opts;
  const col = deviceTable.deviceId;

  // Device-level access control — scoped callers only see rows of their devices.
  const allowed = await allowedDeviceIds(req);
  if (allowed !== null && allowed.size === 0) return { empty: true };
  if (deviceId && allowed !== null && !allowed.has(deviceId)) return { empty: true };

  if (deviceId && siteId) {
    // Both filters: verify the device belongs to the site first.
    const device = await db.query.devices.findFirst({ where: eq(schema.devices.id, deviceId) });
    if (!device || device.siteId !== siteId) return { empty: true };
    return { where: eq(col, deviceId), empty: false };
  } else if (deviceId) {
    return { where: eq(col, deviceId), empty: false };
  } else if (siteId) {
    // Subquery: devices belonging to the site.
    let deviceIds = (await db.query.devices.findMany({ where: eq(schema.devices.siteId, siteId) })).map((d) => d.id);
    if (allowed !== null) deviceIds = deviceIds.filter((id) => allowed.has(id));
    if (deviceIds.length === 0) return { empty: true };
    return { where: inArray(col, deviceIds), empty: false };
  } else if (allowed !== null) {
    return { where: inArray(col, [...allowed]), empty: false };
  }

  // No deviceId/siteId filter. An unrestricted caller sees everything (no
  // clause); defaultEmpty flips that to "sees nothing".
  if (defaultEmpty) return { empty: true };
  return { where: undefined, empty: false };
}
