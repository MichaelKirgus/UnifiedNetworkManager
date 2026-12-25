/**
 * Shared device/plugin display loaders for the cross-device inventory views
 * (mail, networks+hosts, security-checks, updates). Previously each of those
 * routes re-implemented this pair verbatim — one owner now. decorateRows
 * composes the pair with the row-decoration step the routes used to inline.
 */

import { inArray } from 'drizzle-orm';
import { db } from '../db';
import * as schema from '../db/schema';

/** One device + site display view. */
export interface DeviceView {
  id: string;
  name: string;
  managementAddress: string;
  siteName: string | null;
}

/**
 * Batch-loads device + site display data for the given ids. Returns a map of
 * deviceId -> view (missing devices are simply absent — stale rows are swept
 * by the worker, but a delete race must not break the response).
 */
export async function loadDeviceViews(deviceIds: string[]): Promise<Map<string, DeviceView>> {
  const map = new Map<string, DeviceView>();
  if (deviceIds.length === 0) return map;
  const devices = await db.query.devices.findMany({ where: inArray(schema.devices.id, deviceIds) });
  const siteIds = Array.from(new Set(devices.map((d) => d.siteId).filter((s): s is string => !!s)));
  const sites = siteIds.length > 0 ? await db.query.sites.findMany({ where: inArray(schema.sites.id, siteIds) }) : [];
  const siteNameById = new Map(sites.map((s) => [s.id, s.name] as const));
  for (const d of devices) {
    map.set(d.id, {
      id: d.id,
      name: d.name,
      managementAddress: d.managementAddress,
      siteName: d.siteId ? (siteNameById.get(d.siteId) ?? null) : null,
    });
  }
  return map;
}

/** Batch-loads plugin display names for the given ids. */
export async function loadPluginNames(pluginIds: string[]): Promise<Map<string, string>> {
  const map = new Map<string, string>();
  if (pluginIds.length === 0) return map;
  const plugins = await db.query.plugins.findMany({ where: inArray(schema.plugins.id, pluginIds) });
  for (const p of plugins) map.set(p.id, p.name);
  return map;
}

/** The four display fields decorateRows stamps onto every row. */
export interface RowDecoration {
  deviceName: string | null;
  managementAddress: string | null;
  siteName: string | null;
  pluginName: string | null;
}

/**
 * Extra device/plugin ids to fold into the display-map load — for callers
 * whose rows don't carry every id they need displayed.
 */
export interface DecorateRowsExtraIds {
  deviceIds?: string[];
  pluginIds?: string[];
}

/**
 * Loads the device + plugin display maps ONCE (one Promise.all; ids derived
 * from the rows plus any extraIds) and stamps the four display fields onto
 * every row. Replaces the per-route copy-paste of
 * Promise.all([loadDeviceViews, loadPluginNames]) + map bodies that had
 * drifted across the inventory endpoints.
 *
 * Null-handling is exact — a missing device/site row yields null display
 * fields, a missing plugin row yields pluginName null; rows are never
 * dropped. Field order per row: the row's own keys first (spread), then the
 * four display fields — matching the inline bodies this replaces, so
 * responses stay byte-identical.
 */
export async function decorateRows<
  T extends { deviceId: string; pluginId?: string }
>(
  rows: T[],
  extraIds?: DecorateRowsExtraIds
): Promise<Array<T & RowDecoration>> {
  const deviceIds = new Set<string>(rows.map((r) => r.deviceId));
  for (const id of extraIds?.deviceIds ?? []) deviceIds.add(id);
  const pluginIds = new Set<string>();
  for (const r of rows) {
    if (r.pluginId !== undefined) pluginIds.add(r.pluginId);
  }
  for (const id of extraIds?.pluginIds ?? []) pluginIds.add(id);

  const [deviceViews, pluginNames] = await Promise.all([
    loadDeviceViews(Array.from(deviceIds)),
    loadPluginNames(Array.from(pluginIds)),
  ]);

  return rows.map((row) => {
    const device = deviceViews.get(row.deviceId);
    return {
      ...row,
      deviceName: device?.name ?? null,
      managementAddress: device?.managementAddress ?? null,
      siteName: device?.siteName ?? null,
      pluginName: row.pluginId === undefined ? null : pluginNames.get(row.pluginId) ?? null,
    };
  });
}
