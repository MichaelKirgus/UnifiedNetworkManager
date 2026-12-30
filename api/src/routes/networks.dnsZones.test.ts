// Handler-seam tests for the DNS zones read surface (GET /dns/zones +
// GET /dns/zones/:domain/records + the buildDnsZoneRows pure assembly).
// Same pattern as applications.test.ts: mock the DB module (so the ESM uuid
// package inside db.ts is never required under Jest's CJS runtime) and drive
// the exported handler seams directly with a fake req/res — no supertest.
jest.mock('uuid', () => ({ v4: () => '22222222-2222-4222-8222-222222222222' }));

const mockZoneQuery = { findMany: jest.fn() };
const mockRecordQuery = { findMany: jest.fn() };
const mockEventQuery = { findMany: jest.fn() };

jest.mock('../db', () => ({
  db: {
    query: {
      deviceDnsZones: mockZoneQuery,
      deviceDnsRecords: mockRecordQuery,
      deviceDnsZoneEvents: mockEventQuery,
    },
  },
  pool: { query: jest.fn() },
  poolTelemetry: { query: jest.fn() },
  isTelemetrySplit: false,
}));
jest.mock('../utils/deviceViews', () => ({
  loadDeviceViews: jest.fn(),
  loadPluginNames: jest.fn(),
}));
jest.mock('../utils/deviceScope', () => ({
  buildDeviceScopeFilter: jest.fn(),
}));
jest.mock('../auth/middleware', () => ({
  requireAuth: (_req: unknown, _res: unknown, next: () => void) => next(),
  requirePermission: () => (_req: unknown, _res: unknown, next: () => void) => next(),
}));

import { PgDialect } from 'drizzle-orm/pg-core';
import { loadDeviceViews, loadPluginNames } from '../utils/deviceViews';
import { buildDeviceScopeFilter } from '../utils/deviceScope';
import { buildDnsZoneRows, listDnsZones, listDnsZoneRecords } from './networks';

const mockLoadDeviceViews = loadDeviceViews as jest.Mock;
const mockLoadPluginNames = loadPluginNames as jest.Mock;
const mockScope = buildDeviceScopeFilter as jest.Mock;

const dialect = new PgDialect();
const DAY_MS = 24 * 60 * 60 * 1000;
// Relative on purpose: a fixed date rots past the 24h staleness threshold, because
// the route-level stale computation uses the real Date.now() (only the pure-function
// tests inject `now`). One hour back keeps every fixture fresh at any run time.
const NOW = new Date(Date.now() - 60 * 60 * 1000).toISOString();

function fakeRes() {
  const res = {
    statusCode: undefined as number | undefined,
    payload: undefined as unknown,
    status(code: number) {
      this.statusCode = code;
      return this;
    },
    json(body: unknown) {
      this.payload = body;
      return this;
    },
  };
  return res;
}

function zoneRow(overrides: Record<string, unknown> = {}) {
  return {
    deviceId: 'd1',
    pluginId: 'p1',
    domain: 'kirgus-it.de',
    serial: '2026122801',
    ttl: 3600,
    refresh: 10800,
    retry: 3600,
    expire: 604800,
    dnssec: 'unsigned',
    collectedAt: NOW,
    ...overrides,
  };
}
function recordRow(overrides: Record<string, unknown> = {}) {
  return {
    deviceId: 'd1',
    pluginId: 'p1',
    domain: 'kirgus-it.de',
    hostname: 'www',
    type: 'A',
    priority: null,
    destination: '203.0.113.10',
    ttl: 300,
    state: 'active',
    vendorRecordId: '98765',
    collectedAt: NOW,
    ...overrides,
  };
}
function eventRow(overrides: Record<string, unknown> = {}) {
  return {
    id: 1,
    deviceId: 'd1',
    pluginId: 'p1',
    domain: 'kirgus-it.de',
    detectedAt: NOW,
    kind: 'serial-changed',
    serial: '2026122801',
    previousSerial: '2026122701',
    ...overrides,
  };
}

beforeEach(() => {
  jest.resetAllMocks();
  mockLoadDeviceViews.mockResolvedValue(new Map([['d1', { name: 'Edge GW', managementAddress: 'https://10.0.0.1', siteName: 'HQ' }]]));
  mockLoadPluginNames.mockResolvedValue(new Map([['p1', 'netcup-dns']]));
  mockScope.mockResolvedValue({ where: undefined, empty: false });
});

describe('buildDnsZoneRows (pure assembly)', () => {
  it('counts records per type and groups events per zone (newest-first, cap 10)', () => {
    const zones = [zoneRow({ domain: 'kirgus-it.de' }), zoneRow({ domain: 'example.org', serial: null })];
    const records = [
      recordRow({ domain: 'kirgus-it.de', hostname: 'www', type: 'A' }),
      recordRow({ domain: 'kirgus-it.de', hostname: 'ns1', type: 'A' }),
      recordRow({ domain: 'kirgus-it.de', hostname: '@', type: 'MX', priority: 10 }),
      recordRow({ domain: 'kirgus-it.de', hostname: '@', type: 'TXT' }),
      recordRow({ domain: 'example.org', hostname: 'www', type: 'A' }),
    ];
    const events = Array.from({ length: 12 }, (_, i) =>
      eventRow({ detectedAt: `2026-12-2${8 - Math.floor(i / 10)}T00:00:0${(i % 10)}.000Z`, id: i })
    );

    const rows = buildDnsZoneRows(zones as never, records as never, events as never, Date.parse(NOW));
    expect(rows).toHaveLength(2);
    // Sorted by domain.
    expect(rows.map((r) => r.domain)).toEqual(['example.org', 'kirgus-it.de']);
    const main = rows[1];
    expect(main.recordCounts).toEqual({ A: 2, MX: 1, TXT: 1 });
    expect(main.recentEvents).toHaveLength(10); // capped
    // example.org: no events, no records of its own beyond its one A record.
    expect(rows[0].recordCounts).toEqual({ A: 1 });
    expect(rows[0].recentEvents).toHaveLength(0);
  });

  it('marks zones stale when the last ingest is older than 24h', () => {
    const now = Date.parse(NOW);
    const fresh = zoneRow({ domain: 'fresh.de', collectedAt: new Date(now - 60 * 60 * 1000).toISOString() });
    const stale = zoneRow({ domain: 'stale.de', collectedAt: new Date(now - 25 * 60 * 60 * 1000).toISOString() });
    const rows = buildDnsZoneRows([stale, fresh] as never, [], [], now);
    expect(rows.find((r) => r.domain === 'fresh.de')!.stale).toBe(false);
    expect(rows.find((r) => r.domain === 'stale.de')!.stale).toBe(true);
  });

  it('does not leak records/events across device+plugin boundaries', () => {
    const rows = buildDnsZoneRows(
      [zoneRow()] as never,
      [recordRow({ deviceId: 'd2' }), recordRow({ pluginId: 'p2' })] as never,
      [eventRow({ deviceId: 'd2' })] as never,
      Date.parse(NOW)
    );
    expect(rows[0].recordCounts).toEqual({});
    expect(rows[0].recentEvents).toHaveLength(0);
  });
});

describe('GET /dns/zones (listDnsZones)', () => {
  it('empty scope → 200 []', async () => {
    mockScope.mockResolvedValue({ where: undefined, empty: true });
    const res = fakeRes();
    await listDnsZones({ query: {} } as never, res as never);
    expect(res.statusCode).toBe(200);
    expect(res.payload).toEqual([]);
    expect(mockZoneQuery.findMany).not.toHaveBeenCalled();
  });

  it('returns enriched zone rows (device + plugin names)', async () => {
    // `stale` is computed against the route's real Date.now(), while the zoneRow()
    // fixture default is the FIXED instant NOW — seed a collectedAt relative to
    // wall-clock so this test cannot time-bomb once real time passes the 24h
    // staleness threshold measured from NOW.
    mockZoneQuery.findMany.mockResolvedValue([
      zoneRow({ collectedAt: new Date(Date.now() - 60_000).toISOString() }),
    ]);
    mockRecordQuery.findMany.mockResolvedValue([recordRow(), recordRow({ hostname: 'mail', type: 'MX', priority: 10 })]);
    mockEventQuery.findMany.mockResolvedValue([eventRow()]);

    const res = fakeRes();
    await listDnsZones({ query: {} } as never, res as never);

    expect(res.statusCode).toBe(200);
    const rows = res.payload as Record<string, unknown>[];
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({
      domain: 'kirgus-it.de',
      serial: '2026122801',
      dnssec: 'unsigned',
      stale: false,
      recordCounts: { A: 1, MX: 1 },
      deviceName: 'Edge GW',
      siteName: 'HQ',
      pluginName: 'netcup-dns',
    });
    expect((rows[0].recentEvents as unknown[])).toHaveLength(1);
  });

  it('db failure → 500', async () => {
    mockZoneQuery.findMany.mockRejectedValue(new Error('db down'));
    const res = fakeRes();
    await listDnsZones({ query: {} } as never, res as never);
    expect(res.statusCode).toBe(500);
  });
});

describe('GET /dns/zones/:domain/records (listDnsZoneRecords)', () => {
  it('normalizes the domain (lowercase, trailing dot stripped) into the WHERE', async () => {
    mockRecordQuery.findMany.mockResolvedValue([recordRow()]);
    const res = fakeRes();
    await listDnsZoneRecords({ params: { domain: 'Kirgus-IT.DE.' }, query: {} } as never, res as never);

    expect(res.statusCode).toBe(200);
    expect(mockRecordQuery.findMany).toHaveBeenCalledTimes(1);
    const arg = mockRecordQuery.findMany.mock.calls[0][0];
    const rendered = dialect.sqlToQuery(arg.where);
    expect(rendered.sql).toContain('"domain" =');
    expect(rendered.params).toContain('kirgus-it.de');
    expect((res.payload as Record<string, unknown>[])[0]).toMatchObject({ deviceName: 'Edge GW', pluginName: 'netcup-dns', vendorRecordId: '98765' });
  });

  it('empty domain → 400', async () => {
    const res = fakeRes();
    await listDnsZoneRecords({ params: { domain: '  ' }, query: {} } as never, res as never);
    expect(res.statusCode).toBe(400);
    expect(mockRecordQuery.findMany).not.toHaveBeenCalled();
  });

  it('empty scope → 200 []', async () => {
    mockScope.mockResolvedValue({ where: undefined, empty: true });
    const res = fakeRes();
    await listDnsZoneRecords({ params: { domain: 'x.de' }, query: {} } as never, res as never);
    expect(res.statusCode).toBe(200);
    expect(res.payload).toEqual([]);
  });
});
