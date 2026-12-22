/**
 * Point-6 hardening — "a DB failure must never fabricate a device verdict."
 *
 * Regression guard for the false-offline bug seen under heavy NetFlow/syslog
 * ingress on UNM-SRV01: the shared Postgres saturates, so the telemetry worker's
 * OWN writes time out, and that used to masquerade as device state. Two
 * defects are pinned here:
 *
 *  1. pollAssignment ran the telemetry-snapshot INSERT inside the SAME try as
 *     the plugin HTTP call, so a write failure (pool exhausted / statement
 *     timeout) hit the transport catch and was reported as reachable:false →
 *     deriveDeviceStatus → 'offline' for a perfectly healthy device.
 *  2. updateDeviceStatus mutated the in-memory status mirror and fired the
 *     notification + deviceStatus automation BEFORE the devices.status UPDATE,
 *     whose rejection the dispatcher swallowed — so a transition the database
 *     never saw still announced itself (and re-fired every grace window after
 *     the roster re-seed = flapping).
 *
 * Contract under test: an infra/persistence failure means "no change" — never
 * a device-state flip, never a side effect for a non-durable write, and always
 * surfaced as an observable counter rather than as device health.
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
    },
    insert: jest.fn(),
    update: jest.fn(),
    delete: jest.fn(),
  };
  // Split-DB alias: telemetry snapshots + device_times write via dbTelemetry;
  // tests key assertions on the same stub object (single-instance behaviour).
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
// './stats' is mocked (house pattern) — the inline telemetryStats object is the
// SAME instance the worker increments, so the counters below are observable.
jest.mock('./stats', () => ({
  initWorker: jest.fn(),
  recordSkippedTelemetryBeat: jest.fn(),
  recordTelemetryCycle: jest.fn(),
  recordTelemetryPoll: jest.fn(),
  trackBeat: jest.fn(),
  setLeaderState: jest.fn(),
  getWorkerRuntimes: jest.fn(),
  getEvents: jest.fn(),
  getPostgresStats: jest.fn(),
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
import { pluginAxios } from '../utils/pluginHttp';
import { getSecret } from '../secretsProvider';
import { settingsHeaders } from '../pluginSettings';
import { emitNotification } from '../notifications';
import { onDeviceStatusTransition } from './automations';
import { telemetryStats } from './stats';
import { pollAssignment, updateDeviceStatus } from './telemetry';
import type { AssignmentTarget } from './telemetry';

const mockDb = db as unknown as {
  query: { devices: { findFirst: jest.Mock } };
  insert: jest.Mock;
  update: jest.Mock;
};
const mockPluginAxios = pluginAxios as jest.Mock;
const mockGetSecret = getSecret as jest.Mock;
const mockSettingsHeaders = settingsHeaders as jest.Mock;
const mockEmitNotification = emitNotification as jest.Mock;
const mockOnTransition = onDeviceStatusTransition as jest.Mock;

function makeTarget(overrides: Partial<AssignmentTarget> = {}): AssignmentTarget {
  return {
    deviceId: 'dev-1',
    managementAddress: 'https://10.0.0.1',
    ipAddresses: [],
    pluginId: 'plug-1',
    secretId: null,
    extraCredentials: {},
    endpoint: 'http://plug-1:8080',
    model: null,
    firmwareVersion: null,
    pollIntervalMs: null,
    ...overrides,
  };
}

/** db.insert(...).values(...) → resolves/rejects per the test. */
function stubInsert(behavior: 'resolve' | 'reject') {
  const values = jest.fn(
    behavior === 'reject'
      ? () => Promise.reject(new Error('canceling statement due to statement timeout'))
      : () => Promise.resolve(undefined)
  );
  mockDb.insert.mockReturnValue({ values });
  return values;
}

/** db.update(...).set(...).where(...) → resolves/rejects per the test. */
function stubUpdate(behavior: 'resolve' | 'reject') {
  const where = jest.fn(
    behavior === 'reject'
      ? () => Promise.reject(new Error('pool exhausted: connection timeout'))
      : () => Promise.resolve(undefined)
  );
  const set = jest.fn().mockReturnValue({ where });
  mockDb.update.mockReturnValue({ set });
  return where;
}

const offlineOutcome = {
  health: 'unknown' as const,
  reachable: false,
  inventoryEmitted: false,
  error: 'connect ETIMEDOUT',
  healthReasons: [],
};

beforeEach(() => {
  jest.resetAllMocks();
  telemetryStats.pollsSkippedInfra = 0;
  telemetryStats.persistFailures = 0;
  mockDb.query.devices.findFirst.mockResolvedValue({ name: 'Test Device' });
  mockSettingsHeaders.mockResolvedValue({});
  mockGetSecret.mockResolvedValue({ type: 'password', fields: {} });
  mockOnTransition.mockResolvedValue(undefined); // void …​.catch(...) needs a promise
});

describe('pollAssignment — a DB/persistence failure is not a device verdict', () => {
  it('keeps a device REACHABLE when only the telemetry snapshot INSERT fails', async () => {
    const post = jest.fn().mockResolvedValue({ data: { health: 'ok', metrics: {} } });
    mockPluginAxios.mockReturnValue({ post });
    stubInsert('reject'); // plugin answered, but the snapshot write dies under DB pressure

    const outcome = await pollAssignment(makeTarget({ deviceId: 'dev-insert' }), {
      collectInventory: false,
    });

    expect(outcome.reachable).toBe(true); // the plugin DID answer
    expect(outcome.health).toBe('ok');
    expect(outcome.skipped).toBeUndefined(); // not an infra skip either
    expect(telemetryStats.persistFailures).toBe(1); // surfaced as data loss, not 'offline'
  });

  it('reports a SKIPPED poll (no device signal) when credential resolution fails', async () => {
    mockGetSecret.mockRejectedValue(new Error('secrets broker unreachable'));
    const post = jest.fn().mockResolvedValue({ data: { health: 'ok', metrics: {} } });
    mockPluginAxios.mockReturnValue({ post });
    stubInsert('resolve');

    const outcome = await pollAssignment(makeTarget({ secretId: '***', deviceId: 'dev-skip' }), {
      collectInventory: false,
    });

    expect(outcome.skipped).toBe(true);
    expect(outcome.reachable).toBe(false);
    expect(telemetryStats.pollsSkippedInfra).toBe(1);
    expect(post).not.toHaveBeenCalled(); // the poll never ran
  });

  it('happy path: snapshot persisted → reachable, no failure counter', async () => {
    const post = jest.fn().mockResolvedValue({ data: { health: 'ok', metrics: {} } });
    mockPluginAxios.mockReturnValue({ post });
    stubInsert('resolve');

    const outcome = await pollAssignment(makeTarget({ deviceId: 'dev-ok' }), {
      collectInventory: false,
    });

    expect(outcome.reachable).toBe(true);
    expect(outcome.health).toBe('ok');
    expect(telemetryStats.persistFailures).toBe(0);
  });
});

describe('updateDeviceStatus — a non-durable write never announces a transition', () => {
  it('does NOT fire notification/automation or propagate when the status UPDATE fails', async () => {
    const where = stubUpdate('reject');
    // committed defaults to 'unknown'; an offline observation must clear the 60 s
    // hysteresis window before a write is attempted.
    const t0 = Date.parse('2026-12-15T12:00:00Z');
    let now = t0;
    const nowSpy = jest.spyOn(Date, 'now').mockImplementation(() => now);

    // 1st observation: starts hysteresis (no write yet).
    await updateDeviceStatus('dev-h1', 'dev-h1|plug-1', offlineOutcome);
    // Past the transition grace window.
    now = t0 + 61_000;

    // 2nd observation: derived 'offline' is now settled → attempts the write.
    let threw = false;
    try {
      await updateDeviceStatus('dev-h1', 'dev-h1|plug-1', offlineOutcome);
    } catch {
      threw = true;
    }
    nowSpy.mockRestore();

    expect(threw).toBe(false); // failure is handled, not propagated to the dispatcher
    expect(where).toHaveBeenCalled(); // the write WAS attempted
    expect(mockOnTransition).not.toHaveBeenCalled(); // …and announced to nobody
    expect(mockEmitNotification).not.toHaveBeenCalled();
    expect(telemetryStats.persistFailures).toBe(1); // observable counter, not device state
  });

  it('ignores a SKIPPED outcome entirely — no derivation, no write, no side effect', async () => {
    const where = stubUpdate('resolve');
    const t0 = Date.parse('2026-12-15T12:00:00Z');
    let now = t0;
    const nowSpy = jest.spyOn(Date, 'now').mockImplementation(() => now);

    await updateDeviceStatus('dev-skip2', 'dev-skip2|plug-1', { ...offlineOutcome, skipped: true });
    now = t0 + 61_000;
    await updateDeviceStatus('dev-skip2', 'dev-skip2|plug-1', { ...offlineOutcome, skipped: true });
    nowSpy.mockRestore();

    expect(where).not.toHaveBeenCalled(); // skipped carries no signal → never derived/written
    expect(mockOnTransition).not.toHaveBeenCalled();
  });

  it('control: a durable write commits the transition and fires the automation hook', async () => {
    stubUpdate('resolve');
    const t0 = Date.parse('2026-12-15T12:00:00Z');
    let now = t0;
    const nowSpy = jest.spyOn(Date, 'now').mockImplementation(() => now);

    await updateDeviceStatus('dev-ok2', 'dev-ok2|plug-1', offlineOutcome);
    now = t0 + 61_000;
    await updateDeviceStatus('dev-ok2', 'dev-ok2|plug-1', offlineOutcome);
    nowSpy.mockRestore();

    expect(mockOnTransition).toHaveBeenCalledWith('dev-ok2', 'unknown', 'offline');
    expect(telemetryStats.persistFailures).toBe(0);
  });
});