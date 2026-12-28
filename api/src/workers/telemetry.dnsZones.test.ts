/**
 * DNS zones/records inventory ingest (DNS page Zones tab, P1 read surface).
 *
 * Canonical metric keys `dnsZones` / `dnsRecords` (any DNS-provider plugin may
 * emit them; netcup-dns is the first producer). Contract mirrors dnsEntries:
 * present-but-empty = authoritative wipe, absent key = no-op, 24h stale sweep
 * covers both tables. Zone ingest additionally diffs the SOA serial against
 * the previous row set and appends `deviceDnsZoneEvents` rows
 * (appeared / serial-changed / disappeared) — the change history the Zones tab
 * renders and dnsZoneRetention sweeps.
 *
 * Harness: `pollAssignment` drives `ingestInventory` (fire-and-forget) on an
 * inventory-due poll; DB/plugin-HTTP/notifications mocked per the house
 * pattern from telemetry.certificates.test.ts. Deterministic drain via
 * setImmediate rounds — no timers, no sleeps.
 */

// uuid v14 ships an ESM node entry jest cannot require (house pattern).
jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));

jest.mock('../db', () => {
  const db = {
    query: {
      devices: { findFirst: jest.fn(), findMany: jest.fn() },
      devicePlugins: { findMany: jest.fn() },
      plugins: { findMany: jest.fn() },
      deviceIps: { findMany: jest.fn() },
      certificates: { findMany: jest.fn() },
      deviceDnsZones: { findMany: jest.fn() },
    },
    insert: jest.fn(),
    update: jest.fn(),
    delete: jest.fn(),
    select: jest.fn(),
    transaction: jest.fn(),
  };
  return { pool: { query: jest.fn() }, db, dbTelemetry: db };
});
jest.mock('../utils/pluginHttp', () => ({ pluginAxios: jest.fn() }));
jest.mock('../secretsProvider', () => ({
  getSecret: jest.fn(),
  getSecretFresh: jest.fn(),
}));
jest.mock('../pluginSettings', () => ({
  getEffectiveSettings: jest.fn(),
  settingsHeaders: jest.fn(),
}));
jest.mock('../systemSettings', () => ({
  getEffectiveSettingValue: jest.fn(async () => undefined),
  getSystemSettings: jest.fn(),
}));
jest.mock('../notifications', () => ({
  deviceStatusDedupeKey: jest.fn((id: string, s: string) => `${id}:${s}`),
  emitNotification: jest.fn(),
  resolveNotificationsByDedupeKeys: jest.fn(),
  statusToSeverity: jest.fn((s: string) =>
    s === 'offline' ? 'critical' : s === 'online' || s === 'unknown' ? null : 'warning'
  ),
}));
jest.mock('./automations', () => ({
  onDeviceStatusTransition: jest.fn(),
  onUpdateTransitions: jest.fn(),
}));
jest.mock('../automations/engine', () => ({ diffUpdateTransitions: jest.fn() }));
jest.mock('./trigger', () => ({
  registerWorkerTrigger: jest.fn(),
  unregisterWorkerTrigger: jest.fn(),
}));
jest.mock('./stats', () => ({
  initWorker: jest.fn(),
  recordSkippedTelemetryBeat: jest.fn(),
  recordTelemetryCycle: jest.fn(),
  recordTelemetryPoll: jest.fn(),
  trackBeat: jest.fn(),
  telemetryStats: {
    cyclesCompleted: 0,
    cyclesSkippedOverlap: 0,
    devicesPolledLastCycle: 0,
    assignmentsPolledLastCycle: 0,
    lastCycleDurationMs: null,
    pollsInFlight: 0,
    pollsPerMinute: 0,
    overdueWaiting: 0,
    lastPollDurationMs: null,
    pollsSkippedInfra: 0,
    persistFailures: 0,
  },
}));

import { db } from '../db';
import * as schema from '../db/schema';
import { pluginAxios } from '../utils/pluginHttp';
import { getSecret } from '../secretsProvider';
import { settingsHeaders } from '../pluginSettings';
import { pollAssignment } from './telemetry';
import type { AssignmentTarget } from './telemetry';

const mockDb = db as unknown as {
  query: {
    devices: { findFirst: jest.Mock };
    deviceDnsZones: { findMany: jest.Mock };
  };
  insert: jest.Mock;
  select: jest.Mock;
  delete: jest.Mock;
};
const mockPluginAxios = pluginAxios as jest.Mock;
const mockGetSecret = getSecret as jest.Mock;
const mockSettingsHeaders = settingsHeaders as jest.Mock;

type Row = Record<string, unknown>;

/** Every db.insert(...).values(rows) captured, tagged with the table object. */
let insertRecords: { table: unknown; rows: unknown }[] = [];

function capturedRows(table: unknown): Row[] {
  const out: Row[] = [];
  for (const rec of insertRecords) {
    if (rec.table !== table) continue;
    if (Array.isArray(rec.rows)) out.push(...(rec.rows as Row[]));
    else out.push(rec.rows as Row);
  }
  return out;
}
const zoneRows = (): Row[] => capturedRows(schema.deviceDnsZones);
const recordRows = (): Row[] => capturedRows(schema.deviceDnsRecords);
const eventRows = (): Row[] => capturedRows(schema.deviceDnsZoneEvents);

function makeTarget(overrides: Partial<AssignmentTarget> = {}): AssignmentTarget {
  return {
    deviceId: 'dev-dns',
    managementAddress: 'https://10.0.0.9',
    ipAddresses: [],
    pluginId: 'plug-dnsprovider',
    secretId: null,
    extraCredentials: {},
    endpoint: 'http://plug-dnsprovider:8080',
    model: null,
    firmwareVersion: null,
    pollIntervalMs: null,
    ...overrides,
  };
}

/**
 * ingestInventory is fire-and-forget inside pollAssignment and every mock
 * resolves immediately — yield to macrotasks until captured writes (inserts +
 * deletes) have been stable for a few rounds. Deterministic flush, no timers.
 */
async function drainIngest(stableRounds = 3): Promise<void> {
  let last = -1;
  let stable = 0;
  for (let i = 0; i < 500 && stable < stableRounds; i += 1) {
    await new Promise((r) => setImmediate(r));
    const now = insertRecords.length + mockDb.delete.mock.calls.length;
    if (now === last) stable += 1;
    else {
      last = now;
      stable = 0;
    }
  }
}

/**
 * Drive ONE inventory-due poll with a metrics payload. `prevZones` seeds what
 * the PREVIOUS poll left in the zone table (db.query.deviceDnsZones.findMany —
 * the serial-diff input); `existingZoneKeys`/`existingRecordKeys` seed the
 * stale-wipe probes (db.select chains).
 */
async function pollWith(
  metrics: Record<string, unknown>,
  opts: { prevZones?: Row[]; existingZoneKeys?: Row[]; existingRecordKeys?: Row[] } = {}
) {
  mockDb.query.deviceDnsZones.findMany.mockResolvedValue(opts.prevZones ?? []);
  // The stale-wipe probes select specific columns then .where(...) — every
  // probe in this payload resolves to the seeded keys (default: none).
  mockDb.select.mockReturnValue({
    from: jest.fn().mockReturnValue({
      where: jest.fn().mockResolvedValue([
        ...(opts.existingZoneKeys ?? []),
        ...(opts.existingRecordKeys ?? []),
      ]),
    }),
  });
  const post = jest.fn().mockResolvedValue({ data: { health: 'ok', metrics } });
  mockPluginAxios.mockReturnValue({ post });
  const outcome = await pollAssignment(makeTarget(), { collectInventory: true });
  await drainIngest();
  return { outcome, post };
}

beforeEach(() => {
  jest.resetAllMocks();
  insertRecords = [];
  mockDb.insert.mockImplementation((table: unknown) => ({
    values: jest.fn((rows: unknown) => {
      insertRecords.push({ table, rows });
      return { onConflictDoUpdate: jest.fn().mockResolvedValue(undefined) };
    }),
  }));
  mockDb.query.devices.findFirst.mockResolvedValue({ name: 'Test Device' });
  mockDb.query.deviceDnsZones.findMany.mockResolvedValue([]);
  mockDb.select.mockReturnValue({
    from: jest.fn().mockReturnValue({
      where: jest.fn().mockResolvedValue([] as Row[]),
    }),
  });
  mockDb.delete.mockReturnValue({ where: jest.fn().mockResolvedValue(undefined) });
  mockSettingsHeaders.mockResolvedValue({});
  mockGetSecret.mockResolvedValue({ type: 'password', fields: {} });
});

describe('dnsZones inventory ingest', () => {
  it('upserts normalized zone rows (domain lowercased + trailing dot stripped, serial as text)', async () => {
    await pollWith({
      dnsZones: [
        { domain: 'Kirgus-IT.DE.', serial: 2026122801, ttl: 3600, refresh: 10800, retry: 3600, expire: 604800, dnssec: 'unsigned' },
        { domain: 'example.org', serial: '2026120100', ttl: null },
      ],
    });

    const zones = zoneRows();
    expect(zones).toHaveLength(2);
    expect(zones[0]).toMatchObject({
      deviceId: 'dev-dns',
      pluginId: 'plug-dnsprovider',
      domain: 'kirgus-it.de',
      serial: '2026122801',
      ttl: 3600,
      refresh: 10800,
      retry: 3600,
      expire: 604800,
      dnssec: 'unsigned',
    });
    expect(typeof zones[0].collectedAt).toBe('string');
    expect(zones[1]).toMatchObject({ domain: 'example.org', serial: '2026120100', ttl: null, dnssec: null });
  });

  it('ABSENT key = no-op (table untouched)', async () => {
    await pollWith({ hosts: [] });
    expect(zoneRows()).toHaveLength(0);
    expect(mockDb.delete).not.toHaveBeenCalled();
  });

  it('PRESENT-but-empty = authoritative wipe (delete for device+plugin, no insert)', async () => {
    // The wipe deletes rows the probe finds but the (empty) payload no longer
    // reports — seed the probe with an existing zone.
    await pollWith({ dnsZones: [] }, { existingZoneKeys: [{ domain: 'old.de' }] });
    expect(zoneRows()).toHaveLength(0);
    expect(mockDb.delete).toHaveBeenCalled();
  });

  it('skips invalid rows and dedupes by domain (last wins)', async () => {
    await pollWith({
      dnsZones: [
        null,
        'nope',
        { serial: 1 }, // no domain
        { domain: '  ' }, // empty domain
        { domain: 'dup.de', serial: 'A' },
        { domain: 'dup.de', serial: 'B' },
      ],
    });
    const zones = zoneRows();
    expect(zones).toHaveLength(1);
    expect(zones[0].serial).toBe('B');
  });

  it('stale zones absent from the payload are deleted (delete-on-absent)', async () => {
    await pollWith(
      { dnsZones: [{ domain: 'keep.de', serial: '1' }] },
      { existingZoneKeys: [{ domain: 'keep.de' }, { domain: 'gone.de' }] }
    );
    expect(zoneRows()).toHaveLength(1);
    expect(mockDb.delete).toHaveBeenCalled();
  });
});

describe('dnsZones serial-diff events', () => {
  it('UNCHANGED serial against the previous row set emits no event', async () => {
    await pollWith(
      { dnsZones: [{ domain: 'kirgus-it.de', serial: '2026122801' }] },
      { prevZones: [{ domain: 'kirgus-it.de', serial: '2026122801' }] }
    );
    expect(eventRows()).toHaveLength(0);
  });

  it('MOVED serial emits serial-changed with both serials', async () => {
    await pollWith(
      { dnsZones: [{ domain: 'kirgus-it.de', serial: '2026122901' }] },
      { prevZones: [{ domain: 'kirgus-it.de', serial: '2026122801' }] }
    );
    const events = eventRows();
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({
      deviceId: 'dev-dns',
      pluginId: 'plug-dnsprovider',
      domain: 'kirgus-it.de',
      kind: 'serial-changed',
      serial: '2026122901',
      previousSerial: '2026122801',
    });
    expect(typeof events[0].detectedAt).toBe('string');
  });

  it('NEW zone emits appeared (no previousSerial)', async () => {
    await pollWith({ dnsZones: [{ domain: 'brand-new.de', serial: '1' }] });
    const events = eventRows();
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ domain: 'brand-new.de', kind: 'appeared', serial: '1', previousSerial: null });
  });

  it('zone GONE from the payload emits disappeared (and the row is deleted)', async () => {
    await pollWith(
      { dnsZones: [] },
      { prevZones: [{ domain: 'old.de', serial: '9' }], existingZoneKeys: [{ domain: 'old.de' }] }
    );
    const events = eventRows();
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ domain: 'old.de', kind: 'disappeared' });
    expect(mockDb.delete).toHaveBeenCalled();
  });

  it('null serial on both sides is NOT a change (no event)', async () => {
    await pollWith(
      { dnsZones: [{ domain: 'noserial.de' }] },
      { prevZones: [{ domain: 'noserial.de', serial: null }] }
    );
    expect(eventRows()).toHaveLength(0);
  });
});

describe('dnsRecords inventory ingest', () => {
  it('upserts normalized record rows (hostname lowercased, type uppercased, priority/ttl numeric or null)', async () => {
    await pollWith({
      dnsRecords: [
        { domain: 'Kirgus-IT.DE', hostname: 'WWW', type: 'a', destination: '203.0.113.10', priority: null, ttl: 300, state: 'active', vendorRecordId: '12345' },
        { domain: 'kirgus-it.de', hostname: '@', type: 'MX', destination: 'mail.kirgus-it.de', priority: 10 },
        { domain: 'kirgus-it.de', hostname: 'sub', type: 'TXT', destination: 'v=spf1 -all', state: '', vendorRecordId: '' },
      ],
    });

    const records = recordRows();
    expect(records).toHaveLength(3);
    expect(records[0]).toMatchObject({
      deviceId: 'dev-dns',
      pluginId: 'plug-dnsprovider',
      domain: 'kirgus-it.de',
      hostname: 'www',
      type: 'A',
      destination: '203.0.113.10',
      priority: null,
      ttl: 300,
      state: 'active',
      vendorRecordId: '12345',
    });
    expect(records[1]).toMatchObject({ hostname: '@', type: 'MX', priority: 10, ttl: null, vendorRecordId: null }); // absent → null
    expect(records[2]).toMatchObject({ state: null, vendorRecordId: null }); // '' → null
  });

  it('skips rows missing identity fields (domain/hostname/type/destination)', async () => {
    await pollWith({
      dnsRecords: [
        null,
        { hostname: 'a', type: 'A', destination: '1.2.3.4' }, // no domain
        { domain: 'x.de', type: 'A', destination: '1.2.3.4' }, // no hostname
        { domain: 'x.de', hostname: 'a', destination: '1.2.3.4' }, // no type
        { domain: 'x.de', hostname: 'a', type: 'A' }, // no destination
        { domain: 'x.de', hostname: 'a', type: 'A', destination: '' }, // empty destination
      ],
    });
    expect(recordRows()).toHaveLength(0);
  });

  it('dedupes by identity (domain|hostname|type|destination), last wins', async () => {
    await pollWith({
      dnsRecords: [
        { domain: 'x.de', hostname: 'a', type: 'A', destination: '1.1.1.1', ttl: 100 },
        { domain: 'x.de', hostname: 'a', type: 'A', destination: '1.1.1.1', ttl: 200 },
      ],
    });
    const records = recordRows();
    expect(records).toHaveLength(1);
    expect(records[0].ttl).toBe(200);
  });

  it('stale records absent from the payload are deleted', async () => {
    await pollWith(
      { dnsRecords: [{ domain: 'x.de', hostname: 'keep', type: 'A', destination: '1.1.1.1' }] },
      {
        existingRecordKeys: [
          { domain: 'x.de', hostname: 'keep', type: 'A', destination: '1.1.1.1' },
          { domain: 'x.de', hostname: 'gone', type: 'A', destination: '2.2.2.2' },
        ],
      }
    );
    expect(recordRows()).toHaveLength(1);
    expect(mockDb.delete).toHaveBeenCalled();
  });

  it('dnsRecords emits no events of its own (only the zone appeared event)', async () => {
    await pollWith({ dnsZones: [{ domain: 'a.de', serial: '1' }] });
    expect(recordRows()).toHaveLength(0);
    // Exactly one event — the zones block's appeared for a.de. The records key
    // is absent here, and records never emit events.
    const events = eventRows();
    expect(events).toHaveLength(1);
    expect(events[0]).toMatchObject({ domain: 'a.de', kind: 'appeared' });
  });
});
