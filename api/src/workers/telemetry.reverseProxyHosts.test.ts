/**
 * Reverse-proxy hosts inventory ingest (Reverse Proxy page read model).
 *
 * Canonical metric key `reverseProxyHosts` (any reverse-proxy vendor plugin may
 * emit it; nginxproxymanager is the first producer). Contract mirrors
 * firewallRules: present-but-empty = authoritative wipe, absent key = no-op.
 * Identity is `vendorHostId` — TEXT end-to-end (the vendor's numeric host id
 * stringified at collection; never coerced to a number, spec §1).
 * `certificateName` '' is normal (certs are inventory-gated upstream), never a
 * malformed-row signal. `collectedAt` is DB-side: the column defaults to now()
 * and the upsert refreshes it with now() — the worker clock never lands in
 * this table.
 *
 * Harness: `pollAssignment` drives `ingestInventory` (fire-and-forget) on an
 * inventory-due poll; DB/plugin-HTTP/notifications mocked per the house
 * pattern from telemetry.dnsZones.test.ts. Deterministic drain via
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
import { pollAssignment, sweepStaleInventory } from './telemetry';
import type { AssignmentTarget } from './telemetry';
import { PgDialect } from 'drizzle-orm/pg-core';
import type { SQL } from 'drizzle-orm';

const mockDb = db as unknown as {
  query: {
    devices: { findFirst: jest.Mock; findMany: jest.Mock };
  };
  insert: jest.Mock;
  select: jest.Mock;
  delete: jest.Mock;
};
const mockPluginAxios = pluginAxios as jest.Mock;
const mockGetSecret = getSecret as jest.Mock;
const mockSettingsHeaders = settingsHeaders as jest.Mock;

type Row = Record<string, unknown>;

interface CapturedInsert {
  table: unknown;
  rows: unknown;
  conflict?: { target?: unknown[]; set?: Record<string, unknown> };
}

/** Every db.insert(...).values(rows) captured, tagged with the table object. */
let insertRecords: CapturedInsert[] = [];
/** Every db.delete(...).where(...) captured, tagged with the table object. */
let deleteRecords: { table: unknown; where: unknown }[] = [];

function capturedRows(table: unknown): Row[] {
  const out: Row[] = [];
  for (const rec of insertRecords) {
    if (rec.table !== table) continue;
    if (Array.isArray(rec.rows)) out.push(...(rec.rows as Row[]));
    else out.push(rec.rows as Row);
  }
  return out;
}
const hostRows = (): Row[] => capturedRows(schema.reverseProxyHosts);

/** The onConflictDoUpdate specs captured for one table (pins b/e inspect them). */
function conflictSpecsFor(table: unknown): { target?: unknown[]; set?: Record<string, unknown> }[] {
  return insertRecords
    .filter((r) => r.table === table && r.conflict !== undefined)
    .map((r) => r.conflict as { target?: unknown[]; set?: Record<string, unknown> });
}

function makeTarget(overrides: Partial<AssignmentTarget> = {}): AssignmentTarget {
  return {
    deviceId: 'dev-npm',
    managementAddress: 'https://10.0.0.5',
    ipAddresses: [],
    pluginId: 'plug-npm',
    secretId: null,
    extraCredentials: {},
    endpoint: 'http://plug-npm:8080',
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
 * Drive ONE inventory-due poll with a metrics payload. `existingHostIds` seeds
 * the stale-wipe probe (db.select chain — the vendorHostIds the PREVIOUS poll
 * left in the table).
 */
async function pollWith(
  metrics: Record<string, unknown>,
  opts: { existingHostIds?: Row[] } = {}
) {
  mockDb.select.mockReturnValue({
    from: jest.fn().mockReturnValue({
      where: jest.fn().mockResolvedValue(opts.existingHostIds ?? []),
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
  deleteRecords = [];
  mockDb.insert.mockImplementation((table: unknown) => ({
    values: jest.fn((rows: unknown) => {
      const rec: CapturedInsert = { table, rows };
      insertRecords.push(rec);
      return {
        onConflictDoUpdate: jest.fn((spec: { target?: unknown[]; set?: Record<string, unknown> }) => {
          rec.conflict = spec;
          return Promise.resolve(undefined);
        }),
      };
    }),
  }));
  mockDb.delete.mockImplementation((table: unknown) => ({
    where: jest.fn((w: unknown) => {
      deleteRecords.push({ table, where: w });
      return Promise.resolve(undefined);
    }),
  }));
  mockDb.query.devices.findFirst.mockResolvedValue({ name: 'Test Device' });
  mockDb.select.mockReturnValue({
    from: jest.fn().mockReturnValue({
      where: jest.fn().mockResolvedValue([] as Row[]),
    }),
  });
  mockSettingsHeaders.mockResolvedValue({});
  mockGetSecret.mockResolvedValue({ type: 'password', fields: {} });
});

describe('reverseProxyHosts inventory ingest', () => {
  it('(a) upserts rows with all columns (domains as string[]; absent fields → column defaults)', async () => {
    await pollWith({
      reverseProxyHosts: [
        {
          vendorHostId: '42',
          domains: ['app.example.com', 'www.example.com'],
          forwardScheme: 'https',
          forwardHost: '10.0.0.50',
          forwardPort: 8443,
          enabled: true,
          certificateName: 'app-cert',
          meta: { nginx_online: true },
        },
        { vendorHostId: '43' }, // bare row → every field falls back to its default
      ],
    });

    const hosts = hostRows();
    expect(hosts).toHaveLength(2);
    expect(hosts[0]).toMatchObject({
      deviceId: 'dev-npm',
      pluginId: 'plug-npm',
      vendorHostId: '42',
      domains: ['app.example.com', 'www.example.com'],
      forwardScheme: 'https',
      forwardHost: '10.0.0.50',
      forwardPort: 8443,
      enabled: true,
      certificateName: 'app-cert',
      meta: { nginx_online: true },
    });
    expect(Array.isArray(hosts[0].domains)).toBe(true);
    expect(hosts[1]).toMatchObject({
      vendorHostId: '43',
      domains: [],
      forwardScheme: 'http',
      forwardHost: '',
      forwardPort: 0,
      enabled: true,
      certificateName: '',
      meta: null,
    });
  });

  it('(b) re-poll upserts the same PK in place (updated domains/enabled, no duplicate rows)', async () => {
    await pollWith({
      reverseProxyHosts: [{ vendorHostId: '42', domains: ['old.example.com'], enabled: true }],
    });
    await pollWith({
      reverseProxyHosts: [{ vendorHostId: '42', domains: ['new.example.com'], enabled: false }],
    });

    const hosts = hostRows();
    // One upsert attempt per poll — the second carries the new state through
    // the SAME conflict target, so the DB updates the existing row in place.
    expect(hosts).toHaveLength(2);
    expect(hosts[1]).toMatchObject({
      deviceId: 'dev-npm',
      pluginId: 'plug-npm',
      vendorHostId: '42',
      domains: ['new.example.com'],
      enabled: false,
    });
    const specs = conflictSpecsFor(schema.reverseProxyHosts);
    expect(specs).toHaveLength(2);
    for (const spec of specs) {
      // The conflict target IS the PK — that is what prevents duplicate rows.
      expect((spec.target as { name: string }[]).map((c) => c.name)).toEqual([
        'deviceId',
        'pluginId',
        'vendorHostId',
      ]);
    }
  });

  it('(c) delete-on-absent removes hosts that vanished from the poll', async () => {
    await pollWith(
      { reverseProxyHosts: [{ vendorHostId: '1', domains: ['keep.example.com'] }] },
      { existingHostIds: [{ vendorHostId: '1' }, { vendorHostId: '9' }] }
    );

    expect(hostRows()).toHaveLength(1);
    const del = deleteRecords.find((d) => d.table === schema.reverseProxyHosts);
    expect(del).toBeDefined();
    // The stale-wipe delete is scoped to device+plugin and targets ONLY the
    // vanished vendorHostId(s) — the retained host must not be in the IN list.
    const rendered = new PgDialect().sqlToQuery(del!.where as SQL);
    expect(rendered.params).toContain('dev-npm');
    expect(rendered.params).toContain('plug-npm');
    expect(rendered.params).toContain('9');
    expect(rendered.params).not.toContain('1');
  });

  it('(d) skips malformed rows (missing/blank/non-string vendorHostId)', async () => {
    await pollWith({
      reverseProxyHosts: [
        null,
        'nope',
        { domains: ['a.example.com'] }, // no vendorHostId
        { vendorHostId: '   ', domains: ['b.example.com'] }, // blank → skipped
        { vendorHostId: 42, domains: ['c.example.com'] }, // numeric → TEXT identity: never coerced
        { vendorHostId: '7', domains: ['ok.example.com'] }, // the only valid row
      ],
    });

    const hosts = hostRows();
    expect(hosts).toHaveLength(1);
    expect(hosts[0]).toMatchObject({ vendorHostId: '7' });
  });

  it('(e) collectedAt is DB-side: absent from insert values, refreshed with now() on every upsert', async () => {
    await pollWith({
      reverseProxyHosts: [{ vendorHostId: '42', domains: ['a.example.com'] }],
    });

    const hosts = hostRows();
    expect(hosts).toHaveLength(1);
    // The worker clock never lands in the table — the column DEFAULT now()
    // stamps the insert.
    expect(hosts[0]).not.toHaveProperty('collectedAt');
    const specs = conflictSpecsFor(schema.reverseProxyHosts);
    expect(specs).toHaveLength(1);
    const rendered = new PgDialect().sqlToQuery(specs[0].set!.collectedAt as SQL);
    expect(rendered.sql).toMatch(/now\(\)/);
  });
});

describe('reverseProxyHosts stale-inventory sweep', () => {
  it('ages out rows of devices that stopped polling — collectedAt cutoff in the plain sweep', async () => {
    mockDb.query.devices.findMany.mockResolvedValue([]); // no disabled devices → plain-sweep branch
    await sweepStaleInventory(10 * 60 * 1000); // 10-min inventory window → the 24 h floor governs

    const del = deleteRecords.find((d) => d.table === schema.reverseProxyHosts);
    expect(del).toBeDefined();
    const rendered = new PgDialect().sqlToQuery(del!.where as SQL);
    expect(rendered.sql).toContain('"collectedAt"');
    const cutoff = rendered.params.find(
      (p) => p instanceof Date || (typeof p === 'string' && /^\d{4}-\d{2}-\d{2}T/.test(p as string)),
    );
    expect(cutoff).toBeDefined();
  });
});