import { db, pool } from './db';
import * as schema from './db/schema';

/**
 * In-memory address/hostname → deviceId index for fast log attribution.
 *
 * WHY: the syslog security-events ingest (POST /plugin/security-events) must
 * attribute every row to a device WITHOUT touching the database per request —
 * on big networks the known-hosts table is huge and per-batch `IN (...)`
 * queries there would stall the API under load. Instead this module keeps two
 * in-memory maps, rebuilt OFF the request path:
 *
 *   - byAddress: registered device addresses (managementAddress primary +
 *     device_ips secondaries) take priority; discovered-host IPs (hosts table)
 *     fill in whatever is not already mapped.
 *   - byName:    device names first, then hostnames seen in the hosts table
 *     (newest lastSeenAt wins).
 *
 * Ingest does O(1) hash lookups only; the refresh queries run on a 60s timer
 * (plus an explicit invalidate after device-address changes), so a huge
 * inventory costs one small query per minute, never per message. A failed
 * rebuild keeps the previous snapshot — attribution degrades to "slightly
 * stale", ingest never breaks.
 */

const REFRESH_MS = 60_000;

let byAddress = new Map<string, string>(); // lowercased address → deviceId
let byName = new Map<string, string>(); // lowercased name/hostname → deviceId
let started = false;
let rebuilding = false;

/**
 * Rebuild both maps from the current inventory. Dedup for the (potentially
 * huge) hosts table happens in SQL via DISTINCT ON — only one row per
 * distinct IP / hostname crosses the wire, newest lastSeenAt wins.
 */
async function rebuild(): Promise<void> {
  if (rebuilding) return; // a refresh is already in flight — skip this beat
  rebuilding = true;
  try {
    const [devices, deviceIps, hostIps, hostNames] = await Promise.all([
      db.query.devices.findMany({ columns: { id: true, name: true, managementAddress: true } }),
      db.query.deviceIps.findMany({ columns: { deviceId: true, address: true } }),
      pool.query(
        `SELECT DISTINCT ON ("ip") "deviceId", "ip" FROM hosts
         WHERE "ip" IS NOT NULL AND "ip" <> ''
         ORDER BY "ip", "lastSeenAt" DESC`
      ),
      pool.query(
        `SELECT DISTINCT ON (lower("hostname")) lower("hostname") AS name, "deviceId" FROM hosts
         WHERE "hostname" IS NOT NULL AND trim("hostname") <> ''
         ORDER BY lower("hostname"), "lastSeenAt" DESC`
      ),
    ]);

    const addr = new Map<string, string>();
    const name = new Map<string, string>();

    // Tier 1 — registered devices: primary address + device name.
    for (const d of devices) {
      const a = d.managementAddress.trim().toLowerCase();
      if (a && !addr.has(a)) addr.set(a, d.id);
      const n = d.name.trim().toLowerCase();
      if (n && !name.has(n)) name.set(n, d.id);
    }
    // Tier 1 — secondary addresses (device_ips).
    for (const ip of deviceIps) {
      const a = ip.address.trim().toLowerCase();
      if (a && !addr.has(a)) addr.set(a, ip.deviceId);
    }
    // Tier 2 — discovered hosts: never shadow a registered-device mapping.
    for (const row of hostIps.rows as Array<{ deviceId: string; ip: string }>) {
      const a = String(row.ip).trim().toLowerCase();
      if (a && !addr.has(a)) addr.set(a, row.deviceId);
    }
    for (const row of hostNames.rows as Array<{ name: string | null; deviceId: string }>) {
      const n = row.name ?? '';
      if (n && !name.has(n)) name.set(n, row.deviceId);
    }

    // Atomic swap — readers see either the old or the new snapshot, never a
    // half-built map.
    byAddress = addr;
    byName = name;
  } catch (err) {
    // Keep the previous snapshot — ingest must never break on a rebuild error.
    // eslint-disable-next-line no-console
    console.error('[deviceIndex] rebuild failed:', err);
  } finally {
    rebuilding = false;
  }
}

/** Start the initial build + periodic refresh (call once at API boot, every replica). */
export function initDeviceIndex(): void {
  if (started) return;
  started = true;
  void rebuild();
  const timer = setInterval(() => void rebuild(), REFRESH_MS);
  // Don't hold the process open in tests / during shutdown.
  timer.unref?.();
}

/** Trigger an out-of-band refresh (e.g. after a device address changed). Awaits the rebuild so callers can depend on fresh data. */
export function invalidateDeviceIndex(): Promise<void> {
  return rebuild();
}

/** O(1) lookup: which device owns this network address (registered first, then discovered)? */
export function resolveDeviceByAddress(address: string | null | undefined): string | null {
  if (!address) return null;
  return byAddress.get(address.trim().toLowerCase()) ?? null;
}

/** O(1) lookup: which device matches this name/hostname? */
export function resolveDeviceByName(name: string | null | undefined): string | null {
  if (!name) return null;
  return byName.get(name.trim().toLowerCase()) ?? null;
}
