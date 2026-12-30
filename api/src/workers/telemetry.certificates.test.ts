/**
 * Task 2 — certificates OBSERVE-MODE ingest + vendor `meta` column.
 *
 * NPM (and any app-managed cert) reports `pinning: false`: the fingerprint is
 * still stored for display + history, but UNM must NEVER seed/hold trust on
 * such rows — a Let's Encrypt renewal re-keys routinely and UNM never connects
 * to these certs, so "Certificate changed" alerts would be pure noise.
 * Expiry + change-detection notifications stay exactly as they are (they key
 * on daysToExpiry / trustedFingerprint, not on trust seeding).
 *
 * Vendor metadata (`meta`) rides along on each certificate row: a plain object
 * serialized to JSON (≤ 8192 chars) or stored NULL. Arrays, strings, null and
 * oversized blobs must never throw and never land in the row.
 *
 * Harness: `pollAssignment` is the exported entry that drives `ingestInventory`
 * (fire-and-forget) on an inventory-due poll; the plugin HTTP call, DB and
 * notifications are mocked (house pattern from telemetry.statusHardening.test).
 * Every mock resolves immediately, so draining macrotask rounds until the
 * captured-write count is stable deterministically flushes the ingest chain —
 * no timers, no sleeps.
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
    },
    insert: jest.fn(),
    update: jest.fn(),
    delete: jest.fn(),
    select: jest.fn(),
    transaction: jest.fn(),
  };
  // Split-DB alias: telemetry snapshots write via dbTelemetry; tests key
  // assertions on the same stub object (single-instance behaviour).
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
// The certificates expiry loop reads `certExpiryWarnDays` through this; the
// default (undefined) falls back to 30 days inside the worker.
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
import { emitNotification } from '../notifications';
import { pollAssignment } from './telemetry';
import type { AssignmentTarget } from './telemetry';

const mockDb = db as unknown as {
  query: {
    devices: { findFirst: jest.Mock };
    certificates: { findMany: jest.Mock };
  };
  insert: jest.Mock;
  select: jest.Mock;
  delete: jest.Mock;
};
const mockPluginAxios = pluginAxios as jest.Mock;
const mockGetSecret = getSecret as jest.Mock;
const mockSettingsHeaders = settingsHeaders as jest.Mock;
const mockEmitNotification = emitNotification as jest.Mock;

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
const certRows = (): Row[] => capturedRows(schema.certificates);
const historyRows = (): Row[] => capturedRows(schema.certificateHistory);

function notificationTitles(): string[] {
  return mockEmitNotification.mock.calls.map((c) => String(c[0]?.title ?? ''));
}

function makeTarget(overrides: Partial<AssignmentTarget> = {}): AssignmentTarget {
  return {
    deviceId: 'dev-cert',
    managementAddress: 'https://10.0.0.9',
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
 * resolves immediately, so the whole chain runs on microtasks; yielding to
 * macrotasks until the number of captured writes (inserts + notifications)
 * has been stable for a few rounds is a deterministic flush — no timers,
 * no sleeps, no polling of real time.
 */
async function drainIngest(stableRounds = 3): Promise<void> {
  let last = -1;
  let stable = 0;
  for (let i = 0; i < 500 && stable < stableRounds; i += 1) {
    await new Promise((r) => setImmediate(r));
    const now = insertRecords.length + mockEmitNotification.mock.calls.length;
    if (now === last) stable += 1;
    else {
      last = now;
      stable = 0;
    }
  }
}

/**
 * Drive ONE inventory-due poll: the plugin answers with a certificates-only
 * metrics payload; `prevCerts` seeds what the PREVIOUS poll left in the DB
 * (db.query.certificates.findMany). All other inventory blocks are key-gated
 * and stay untouched by this payload.
 */
async function pollWithCertificates(certs: unknown[], prevCerts: Row[] = []) {
  mockDb.query.certificates.findMany.mockResolvedValue(prevCerts);
  const post = jest
    .fn()
    .mockResolvedValue({ data: { health: 'ok', metrics: { certificates: certs } } });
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
  mockDb.query.certificates.findMany.mockResolvedValue([]);
  // Stale-wipe probe: no pre-existing rows → nothing to delete.
  mockDb.select.mockReturnValue({
    from: jest.fn().mockReturnValue({
      where: jest.fn().mockResolvedValue([] as { name: string }[]),
    }),
  });
  mockDb.delete.mockReturnValue({ where: jest.fn().mockResolvedValue(undefined) });
  mockSettingsHeaders.mockResolvedValue({});
  mockGetSecret.mockResolvedValue({ type: 'password', fields: {} });
});

describe('certificates observe-mode ingest (pinning:false) + vendor meta', () => {
  it('observe rows NEVER seed or hold trust — across first poll AND a renewal re-poll', async () => {
    const row = {
      name: 'cert:7',
      type: 'https',
      host: 'npm.example.com',
      port: 443,
      fingerprint: 'SHA256:aaa',
      pinning: false,
      daysToExpiry: 60,
    };
    const { outcome, post } = await pollWithCertificates([row]);

    // The inventory-due poll asked the plugin for a full collection.
    expect(post).toHaveBeenCalledWith(
      '/monitoring',
      expect.objectContaining({ collectInventory: true }),
      expect.anything()
    );
    expect(outcome.reachable).toBe(true);

    const first = certRows();
    expect(first).toHaveLength(1);
    expect(first[0].fingerprint).toBe('SHA256:aaa');
    expect(first[0].trustedFingerprint).toBeNull(); // observe rows never hold trust

    // Renewal re-poll: a NEW fingerprint (Let's Encrypt re-key). The prior DB
    // row is whatever the first poll persisted — trust must STAY null and no
    // "Certificate changed" alert may fire (nothing was ever trusted).
    const prev = certRows().map((r) => ({
      name: r.name,
      trustedFingerprint: r.trustedFingerprint,
    }));
    mockEmitNotification.mockClear();
    await pollWithCertificates([{ ...row, fingerprint: 'SHA256:bbb' }], prev);

    const second = certRows();
    expect(second).toHaveLength(2);
    expect(second[1].fingerprint).toBe('SHA256:bbb');
    expect(second[1].trustedFingerprint).toBeNull();
    expect(notificationTitles().filter((t) => /Certificate changed/.test(t))).toHaveLength(0);
  });

  it('observe rows still append certificate history (renewal audit survives observe mode)', async () => {
    const base = {
      name: 'cert:7',
      type: 'https',
      host: 'npm.example.com',
      port: 443,
      pinning: false,
      daysToExpiry: 60,
    };
    await pollWithCertificates([{ ...base, fingerprint: 'SHA256:aaa' }]);
    await pollWithCertificates(
      [{ ...base, fingerprint: 'SHA256:bbb' }],
      [{ name: 'cert:7', trustedFingerprint: null }]
    );
    const fps = historyRows().map((r) => r.fingerprint);
    expect(fps).toContain('SHA256:aaa');
    expect(fps).toContain('SHA256:bbb');
  });

  it('pin rows keep TOFU semantics: seed on first poll, KEEP old trust + alert on re-key', async () => {
    const row = {
      name: 'https:443',
      type: 'https',
      host: 'mgmt.example.com',
      port: 443,
      fingerprint: 'SHA256:ccc',
    };
    await pollWithCertificates([row]);
    expect(certRows()[0].trustedFingerprint).toBe('SHA256:ccc'); // TOFU seed

    // Re-poll with a CHANGED key: ingestion never touches existing trust.
    await pollWithCertificates(
      [{ ...row, fingerprint: 'SHA256:ddd' }],
      [{ name: 'https:443', trustedFingerprint: 'SHA256:ccc' }]
    );
    const second = certRows()[certRows().length - 1];
    expect(second.fingerprint).toBe('SHA256:ddd');
    expect(second.trustedFingerprint).toBe('SHA256:ccc'); // OLD trust kept
    expect(notificationTitles().some((t) => /Certificate changed/.test(t))).toBe(true);
  });

  it('expiry notifications fire for observe rows (trust-independent path)', async () => {
    await pollWithCertificates([
      {
        name: 'cert:7',
        type: 'https',
        host: 'npm.example.com',
        port: 443,
        fingerprint: 'SHA256:eee',
        pinning: false,
        daysToExpiry: -1,
      },
    ]);
    expect(notificationTitles().some((t) => /Certificate expired/.test(t))).toBe(true);
  });

  it('meta round-trip: plain object stored verbatim as a JSON string', async () => {
    await pollWithCertificates([
      {
        name: 'cert:7',
        type: 'https',
        host: 'npm.example.com',
        port: 443,
        fingerprint: 'SHA256:fff',
        pinning: false,
        daysToExpiry: 60,
        meta: { provider: 'letsencrypt', nice_name: 'app' },
      },
    ]);
    expect(certRows()[0].meta).toBe('{"provider":"letsencrypt","nice_name":"app"}');
  });

  it('meta hardening: arrays / strings / null / oversized blobs store NULL, never throw', async () => {
    const base = {
      type: 'https',
      host: 'npm.example.com',
      port: 443,
      pinning: false,
      daysToExpiry: 60,
    };
    const oversized = { blob: 'x'.repeat(9000) }; // JSON.stringify ≈ 9013 chars > 8192
    const { outcome } = await pollWithCertificates([
      { ...base, name: 'cert:array', fingerprint: 'SHA256:1', meta: ['a'] },
      { ...base, name: 'cert:string', fingerprint: 'SHA256:2', meta: 'str' },
      { ...base, name: 'cert:null', fingerprint: 'SHA256:3', meta: null },
      { ...base, name: 'cert:big', fingerprint: 'SHA256:4', meta: oversized },
    ]);
    expect(outcome.reachable).toBe(true); // ingest never threw
    const rows = certRows();
    expect(rows).toHaveLength(4);
    for (const r of rows) expect(r.meta).toBeNull();
  });
});