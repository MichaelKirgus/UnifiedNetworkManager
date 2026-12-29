import { asc, eq, inArray } from 'drizzle-orm';
import { v4 as uuidv4 } from 'uuid';
import { db } from './db';
import * as schema from './db/schema';
import { invalidateDeviceIndex } from './deviceIndex';
import { isValidAddress, addressError } from './utils/address';
import type { DeviceAddressView } from './types/deviceAddressView';

/**
 * Device IP-address broker.
 *
 * A device's PRIMARY address is `devices.managementAddress` (validated to an
 * IPv4 / IPv6 literal or DNS name). This module manages the SECONDARY
 * addresses in `device_ips` — additional targets plugins may reach (a public
 * interface, a second management VLAN, …). The primary is never stored here;
 * views always present it first with `isPrimary: true`.
 */

export interface DeviceIp {
  id: string;
  deviceId: string;
  address: string;
  createdAt: string;
}

// DeviceAddressView comes from types/deviceAddressView (shared).

/** Error carrying an HTTP status so routes can map it directly. */
export class IpError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

type DeviceRow = NonNullable<Awaited<ReturnType<typeof fetchDevice>>>;

async function assertDevice(deviceId: string): Promise<DeviceRow> {
  const device = await fetchDevice(deviceId);
  if (!device) throw new IpError(404, 'Device not found');
  return device;
}

async function fetchDevice(deviceId: string) {
  return db.query.devices.findFirst({
    where: (devices, { eq }) => eq(devices.id, deviceId),
  });
}

/** All secondary addresses for a device (oldest first). */
export async function listDeviceIps(deviceId: string): Promise<DeviceIp[]> {
  await assertDevice(deviceId);
  return db.query.deviceIps.findMany({
    where: (rows) => eq(rows.deviceId, deviceId),
    orderBy: [asc(schema.deviceIps.createdAt)],
  });
}

/**
 * Builds the device address view: the primary (`managementAddress`) first
 * with `isPrimary: true` and `id: null`, then the secondaries in the given
 * order, each carrying its `device_ips` row id.
 *
 * ONE owner for the shape shared by the detail endpoint and the batched
 * GET /devices enrichment. Both payloads MUST carry the secondary row ids:
 * the webapp edit form diffs secondary IPs against them (Devices.tsx
 * `originalSecondaryIps`) — a list payload without ids makes every existing
 * secondary look "new" on save, and the re-POST is rejected with 409
 * "This address is already registered for the device".
 */
export function buildDeviceAddressViews(
  managementAddress: string,
  secondaries: ReadonlyArray<{ id: string | null; address: string }>,
): DeviceAddressView[] {
  return [
    { address: managementAddress, isPrimary: true, id: null },
    ...secondaries.map((ip) => ({ address: ip.address, isPrimary: false, id: ip.id })),
  ];
}

/**
 * Case-insensitive clash search over secondary addresses: the first row
 * whose address equals `address` (trim + lowercase on both sides — hostnames
 * are case-insensitive and the DB unique index is not). ONE owner for the
 * comparison semantics used by addDeviceIp and the PATCH re-address guard.
 */
export function findAddressClash(
  secondaries: ReadonlyArray<{ address: string }>,
  address: string,
): { address: string } | null {
  const norm = address.trim().toLowerCase();
  return secondaries.find((row) => row.address.trim().toLowerCase() === norm) ?? null;
}

/**
 * Full address view for a device: the primary (managementAddress) first with
 * `isPrimary: true`, then all secondary addresses.
 */
export async function listDeviceAddresses(deviceId: string): Promise<DeviceAddressView[]> {
  const [device, ips] = await Promise.all([fetchDevice(deviceId), listDeviceIps(deviceId)]);
  if (!device) throw new IpError(404, 'Device not found');
  return buildDeviceAddressViews(device.managementAddress, ips);
}

/** Secondary addresses for many devices in ONE query (GET /devices). */
export async function listDeviceIpsForMany(deviceIds: string[]): Promise<Map<string, DeviceIp[]>> {
  const out = new Map<string, DeviceIp[]>();
  if (deviceIds.length === 0) return out;
  const rows = await db.query.deviceIps.findMany({
    where: inArray(schema.deviceIps.deviceId, deviceIds),
    orderBy: [asc(schema.deviceIps.createdAt)],
  });
  for (const row of rows) {
    const list = out.get(row.deviceId);
    if (list) list.push(row);
    else out.set(row.deviceId, [row]);
  }
  return out;
}

/**
 * Adds a secondary IP to a device.
 * - Invalid format → 400 (with the validator's message).
 * - Duplicate of an existing secondary OR of the primary → 409.
 */
export async function addDeviceIp(input: {
  deviceId: string;
  address: unknown;
}): Promise<DeviceIp> {
  const { deviceId } = input;
  const device = await assertDevice(deviceId);

  if (!isValidAddress(input.address)) {
    throw new IpError(400, addressError(input.address) ?? 'Invalid address');
  }
  const address = (input.address as string).trim();

  // Case-insensitive duplicate check: hostnames are case-insensitive and the
  // DB unique index is not. Compare against the primary too — a secondary may
  // never shadow managementAddress.
  const existing = await db.query.deviceIps.findMany({
    where: (rows) => eq(rows.deviceId, deviceId),
  });
  const clash =
    device.managementAddress.trim().toLowerCase() === address.toLowerCase() ||
    findAddressClash(existing, address) !== null;
  if (clash) {
    throw new IpError(409, 'This address is already registered for the device');
  }

  const now = new Date().toISOString();
  await db.insert(schema.deviceIps).values({
    id: uuidv4(),
    deviceId,
    address,
    createdAt: now,
  });

  // Refresh the in-memory syslog attribution index so the new address is
  // usable for sender-IP resolution immediately (not on the next 60s beat).
  invalidateDeviceIndex();

  return (await findDeviceIp(deviceId, address))!;
}

/** Removes a secondary IP from its device. */
export async function removeDeviceIp(deviceId: string, ipId: string): Promise<void> {
  await assertDevice(deviceId);
  const row = await db.query.deviceIps.findFirst({
    where: (rows) => eq(rows.id, ipId),
  });
  if (!row || row.deviceId !== deviceId) {
    throw new IpError(404, 'Address is not registered for this device');
  }
  await db.delete(schema.deviceIps).where(eq(schema.deviceIps.id, row.id));

  // Drop the address from the syslog attribution index immediately.
  invalidateDeviceIndex();
}

async function findDeviceIp(deviceId: string, address: string) {
  const rows = await db.query.deviceIps.findMany({
    where: (rows) => eq(rows.deviceId, deviceId),
  });
  return rows.find((row) => row.address === address);
}
