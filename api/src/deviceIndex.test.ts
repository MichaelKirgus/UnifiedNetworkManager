/**
 * Unit tests for deviceIndex.ts — the in-memory address/hostname → deviceId
 * index behind syslog sender-IP attribution (POST /plugin/security-events).
 * The db layer is mocked; these tests pin the RESOLUTION PRECEDENCE that
 * decides which device a security event is attributed to:
 *   registered devices (primary + secondary IPs) > discovered hosts,
 *   case/whitespace-insensitive lookups, and snapshot retention when a
 *   rebuild fails.
 */

jest.mock('./db', () => ({
  db: {
    query: {
      devices: { findMany: jest.fn() },
      deviceIps: { findMany: jest.fn() },
    },
  },
  pool: { query: jest.fn() },
}));

import { db, pool } from './db';
import { invalidateDeviceIndex, resolveDeviceByAddress, resolveDeviceByName } from './deviceIndex';

const devicesFindMany = (db.query.devices.findMany as unknown) as jest.Mock;
const deviceIpsFindMany = (db.query.deviceIps.findMany as unknown) as jest.Mock;
const poolQuery = (pool.query as unknown) as jest.Mock;

/** Wire the mocks to serve one inventory snapshot. */
function seedInventory(opts: {
  devices?: Array<{ id: string; name: string; managementAddress: string }>;
  deviceIps?: Array<{ deviceId: string; address: string }>;
  hostIps?: Array<{ deviceId: string; ip: string }>;
  hostNames?: Array<{ name: string | null; deviceId: string }>;
}): void {
  devicesFindMany.mockResolvedValue(opts.devices ?? []);
  deviceIpsFindMany.mockResolvedValue(opts.deviceIps ?? []);
  // pool.query is called twice per rebuild — hosts-by-IP first, then hostnames.
  poolQuery
    .mockReset()
    .mockResolvedValueOnce({ rows: opts.hostIps ?? [] })
    .mockResolvedValueOnce({ rows: opts.hostNames ?? [] });
}

describe('deviceIndex', () => {
  beforeEach(() => {
    jest.resetAllMocks();
  });

  it('resolves a registered device from its primary management address (case/whitespace-insensitive)', async () => {
    seedInventory({ devices: [{ id: 'dev-1', name: 'Edge Router', managementAddress: '10.37.1.33' }] });
    await invalidateDeviceIndex();

    expect(resolveDeviceByAddress('10.37.1.33')).toBe('dev-1');
    expect(resolveDeviceByAddress(' 10.37.1.33 ')).toBe('dev-1');
    // IPv4-mapped IPv6 as reported by dual-stack TCP sockets is normalized upstream;
    // the index itself must still be exact-match after that normalization.
    expect(resolveDeviceByAddress('10.37.1.33:514')).toBeNull(); // ports are never part of an address mapping
  });

  it('resolves secondary device_ips addresses', async () => {
    seedInventory({
      devices: [{ id: 'dev-2', name: 'Switch A', managementAddress: '10.0.0.1' }],
      deviceIps: [
        { deviceId: 'dev-2', address: '192.168.50.1' },
        { deviceId: 'dev-2', address: 'fd00::1' },
      ],
    });
    await invalidateDeviceIndex();

    expect(resolveDeviceByAddress('10.0.0.1')).toBe('dev-2');
    expect(resolveDeviceByAddress('192.168.50.1')).toBe('dev-2');
    expect(resolveDeviceByAddress('FD00::1')).toBe('dev-2'); // lowercased on both sides
  });

  it('lets registered devices win over discovered hosts for the SAME address', async () => {
    seedInventory({
      devices: [{ id: 'dev-reg', name: 'Registered', managementAddress: '10.1.1.5' }],
      hostIps: [{ deviceId: 'dev-discovered', ip: '10.1.1.5' }],
    });
    await invalidateDeviceIndex();

    expect(resolveDeviceByAddress('10.1.1.5')).toBe('dev-reg');
  });

  it('fills gaps with discovered hosts (hosts table) when no device owns the address', async () => {
    seedInventory({ hostIps: [{ deviceId: 'dev-host', ip: '172.16.9.42' }] });
    await invalidateDeviceIndex();

    expect(resolveDeviceByAddress('172.16.9.42')).toBe('dev-host');
  });

  it('resolves names with device names taking priority over hostnames', async () => {
    seedInventory({
      devices: [{ id: 'dev-named', name: 'Core Router', managementAddress: '' }],
      hostNames: [
        { name: 'core router', deviceId: 'dev-other' }, // same key as the device name (lowercased) — must lose
        { name: 'printer-3', deviceId: 'dev-printer' },
      ],
    });
    await invalidateDeviceIndex();

    expect(resolveDeviceByName('Core Router')).toBe('dev-named'); // device name (case-insensitive)
    expect(resolveDeviceByName('CORE ROUTER')).toBe('dev-named');
    expect(resolveDeviceByName('core-router')).toBeNull(); // different key — no fuzzy matching
    expect(resolveDeviceByName('printer-3')).toBe('dev-printer'); // discovered hostname fallback
  });

  it('returns null for unknown addresses/hostnames and empty input', async () => {
    seedInventory({ devices: [{ id: 'dev-x', name: 'X', managementAddress: '10.9.9.9' }] });
    await invalidateDeviceIndex();

    expect(resolveDeviceByAddress('8.8.8.8')).toBeNull();
    expect(resolveDeviceByAddress(null)).toBeNull();
    expect(resolveDeviceByAddress(undefined)).toBeNull();
    expect(resolveDeviceByAddress('   ')).toBeNull();
    expect(resolveDeviceByName('no-such-host')).toBeNull();
    expect(resolveDeviceByName('')).toBeNull();
  });

  it('keeps the previous snapshot when a rebuild fails (ingest must never break)', async () => {
    seedInventory({ devices: [{ id: 'dev-good', name: 'Good', managementAddress: '10.2.2.2' }] });
    await invalidateDeviceIndex();
    expect(resolveDeviceByAddress('10.2.2.2')).toBe('dev-good');

    // Next rebuild blows up — e.g. hosts table locked mid-migration.
    devicesFindMany.mockRejectedValueOnce(new Error('boom'));
    await invalidateDeviceIndex();

    expect(resolveDeviceByAddress('10.2.2.2')).toBe('dev-good'); // old snapshot still served
  });

  it('rebuilds from scratch when the inventory changes (invalidation after address edits)', async () => {
    seedInventory({ devices: [{ id: 'dev-a', name: 'A', managementAddress: '10.3.3.3' }] });
    await invalidateDeviceIndex();
    expect(resolveDeviceByAddress('10.3.3.3')).toBe('dev-a');

    // Admin re-addressed the device — new snapshot must reflect it and drop the old mapping.
    seedInventory({ devices: [{ id: 'dev-a', name: 'A', managementAddress: '10.4.4.4' }] });
    await invalidateDeviceIndex();

    expect(resolveDeviceByAddress('10.4.4.4')).toBe('dev-a');
    expect(resolveDeviceByAddress('10.3.3.3')).toBeNull();
  });
});
