/**
 * Regression guard: a REMOVED plugin assignment must never pin a device to its
 * last verdict.
 *
 * Prod incident (2026-12-30): the virtual device "netcup DNS management
 * endpoint" (managementAddress ccp.netcup.net) was created with the netcup-dns
 * plugin PLUS an ICMP reachability assignment. netcup's endpoint does not
 * answer ICMP → the ICMP plugin reported critical → the device went critical
 * (correct while assigned — worst-wins). The user then removed the ICMP
 * assignment; the netcup-dns plugin kept reporting ok with zones flowing — yet
 * the device stayed pinned to 'critical' forever, healthReasons still blaming
 * the unassigned ICMP plugin. Only an API restart cleared it.
 *
 * Root cause: refreshRoster pruned `targetStates` per assignment, but pruned
 * the `lastOutcomesByDevice` outcome cache per DEVICE only — the removed
 * assignment's last PollOutcome stayed in the map and kept contributing to
 * deriveDeviceStatus / deriveDeviceHealthReasons on every subsequent poll.
 *
 * Contract under test: the device status derivation always reflects the CURRENT
 * assignment set — removing the only failing assignment lets the device
 * recover through the normal hysteresis path.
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
// SAME instance the worker increments, so counters stay observable.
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
import { getEffectiveSettings } from '../pluginSettings';
import { onDeviceStatusTransition } from './automations';
import { refreshRoster, updateDeviceStatus, type PollOutcome } from './telemetry';

const mockDb = db as unknown as {
  query: {
    devices: { findFirst: jest.Mock; findMany: jest.Mock };
    devicePlugins: { findMany: jest.Mock };
    plugins: { findMany: jest.Mock };
    deviceIps: { findMany: jest.Mock };
  };
  update: jest.Mock;
};
const mockGetEffectiveSettings = getEffectiveSettings as jest.Mock;
const mockOnTransition = onDeviceStatusTransition as jest.Mock;

const DEV = 'dev-1';
const DNS_PLUGIN = 'plug-dns';
const ICMP_PLUGIN = 'plug-icmp';

/** Minimal SystemSettings stub — resolveWindows reads exactly these two. */
const settingsStub = {
  telemetryPollIntervalMs: 30_000,
  telemetryInventoryWindowMs: 900_000,
} as never;

function deviceRow(id: string, overrides: Record<string, unknown> = {}) {
  return {
    id,
    name: 'Test Device',
    enabled: true,
    managementAddress: '10.0.0.1',
    model: null,
    firmwareVersion: null,
    pollIntervalMs: null,
    status: 'unknown',
    healthReasons: null,
    ...overrides,
  };
}

function assignment(deviceId: string, pluginId: string) {
  return { deviceId, pluginId, secretId: null, extraCredentials: null };
}

const okOutcome: PollOutcome = {
  health: 'ok',
  reachable: true,
  inventoryEmitted: false,
  healthReasons: [],
};

/** The ICMP plugin's real critical shape for a host that drops ICMP. */
const icmpCriticalOutcome: PollOutcome = {
  health: 'critical',
  reachable: true,
  inventoryEmitted: false,
  healthReasons: [{ severity: 'critical', message: 'No ICMP replies (100% packet loss)' }],
};

/** Transport-level failure shape (plugin unreachable). */
const unreachableOutcome: PollOutcome = {
  health: 'unknown',
  reachable: false,
  inventoryEmitted: false,
  error: 'connect ETIMEDOUT',
  healthReasons: [],
};

let dbDevices: ReturnType<typeof deviceRow>[] = [];
let dbAssignments: ReturnType<typeof assignment>[] = [];
const setPayloads: Record<string, unknown>[] = [];

beforeEach(() => {
  jest.resetAllMocks();
  dbDevices = [];
  dbAssignments = [];
  setPayloads.length = 0;

  mockDb.query.devices.findMany.mockImplementation(() => Promise.resolve(dbDevices));
  mockDb.query.devicePlugins.findMany.mockImplementation(() => Promise.resolve(dbAssignments));
  mockDb.query.plugins.findMany.mockResolvedValue([
    { id: DNS_PLUGIN, name: 'DNS Plugin', endpoint: 'http://plug-dns:8080' },
    { id: ICMP_PLUGIN, name: 'ICMP Plugin', endpoint: 'http://plug-icmp:8080' },
  ]);
  mockDb.query.deviceIps.findMany.mockResolvedValue([]);
  mockDb.query.devices.findFirst.mockResolvedValue({ name: 'Test Device' });
  mockGetEffectiveSettings.mockResolvedValue({});
  mockOnTransition.mockResolvedValue(undefined);
  // Capture every devices.status write payload.
  mockDb.update.mockImplementation(() => ({
    set: (payload: Record<string, unknown>) => {
      setPayloads.push(payload);
      return { where: jest.fn().mockResolvedValue(undefined) };
    },
  }));
});

afterEach(() => {
  jest.restoreAllMocks();
});

describe('refreshRoster — removed assignments must not pin the device verdict', () => {
  it('recovers the device when the only CRITICAL assignment is removed', async () => {
    const DEV = 'dev-crit'; // per-test id — module state persists across tests in a file
    const t0 = Date.parse('2026-12-30T12:00:00Z');
    let now = t0;
    const nowSpy = jest.spyOn(Date, 'now').mockImplementation(() => now);

    // --- Phase 1: dns (ok) + icmp (critical) assigned; device commits critical.
    dbDevices = [deviceRow(DEV, { status: 'unknown' })];
    dbAssignments = [assignment(DEV, DNS_PLUGIN), assignment(DEV, ICMP_PLUGIN)];
    await refreshRoster(settingsStub);

    // icmp reports critical; dns reports ok → full picture → derivation starts.
    await updateDeviceStatus(DEV, `${DEV}|${ICMP_PLUGIN}`, icmpCriticalOutcome);
    await updateDeviceStatus(DEV, `${DEV}|${DNS_PLUGIN}`, okOutcome); // starts grace window
    now = t0 + 61_000;
    await updateDeviceStatus(DEV, `${DEV}|${ICMP_PLUGIN}`, icmpCriticalOutcome); // settles → commits
    expect(setPayloads.at(-1)).toMatchObject({ status: 'critical' });

    // Another dns-ok poll — verdict stays critical (icmp still assigned, worst-wins).
    await updateDeviceStatus(DEV, `${DEV}|${DNS_PLUGIN}`, okOutcome);
    expect(setPayloads.at(-1)).toMatchObject({ status: 'critical' });

    // --- Phase 2: the user REMOVES the icmp assignment. The DB row reflects
    // the committed critical state (status + persisted reasons).
    dbDevices = [
      deviceRow(DEV, {
        status: 'critical',
        healthReasons: JSON.stringify([
          {
            pluginId: ICMP_PLUGIN,
            pluginName: 'ICMP Plugin',
            severity: 'critical',
            message: 'No ICMP replies (100% packet loss)',
          },
        ]),
      }),
    ];
    dbAssignments = [assignment(DEV, DNS_PLUGIN)]; // icmp removed
    await refreshRoster(settingsStub); // roster re-seed must prune the stale icmp outcome

    // dns keeps reporting ok — the device must recover through hysteresis.
    now = t0 + 62_000;
    await updateDeviceStatus(DEV, `${DEV}|${DNS_PLUGIN}`, okOutcome); // derived online ≠ critical → grace
    now = t0 + 123_000; // past the 60 s window
    await updateDeviceStatus(DEV, `${DEV}|${DNS_PLUGIN}`, okOutcome); // settles → commits

    nowSpy.mockRestore();

    const last = setPayloads.at(-1);
    // status online + healthReasons null == the stale ICMP reason is gone.
    expect(last).toMatchObject({ status: 'online', healthReasons: null });
  });

  it('recovers the device when the only UNREACHABLE assignment is removed', async () => {
    const DEV = 'dev-offl';
    const t0 = Date.parse('2026-12-30T12:00:00Z');
    let now = t0;
    const nowSpy = jest.spyOn(Date, 'now').mockImplementation(() => now);

    // --- Phase 1: single unreachable assignment → device offline.
    dbDevices = [deviceRow(DEV, { status: 'unknown' })];
    dbAssignments = [assignment(DEV, ICMP_PLUGIN)];
    await refreshRoster(settingsStub);

    await updateDeviceStatus(DEV, `${DEV}|${ICMP_PLUGIN}`, unreachableOutcome);
    now = t0 + 61_000;
    await updateDeviceStatus(DEV, `${DEV}|${ICMP_PLUGIN}`, unreachableOutcome);
    expect(setPayloads.at(-1)).toMatchObject({ status: 'offline' });

    // --- Phase 2: assignment removed; the dns plugin (ok) is all that remains.
    dbDevices = [deviceRow(DEV, { status: 'offline' })];
    dbAssignments = [assignment(DEV, DNS_PLUGIN)];
    await refreshRoster(settingsStub);

    now = t0 + 62_000;
    await updateDeviceStatus(DEV, `${DEV}|${DNS_PLUGIN}`, okOutcome);
    now = t0 + 123_000;
    await updateDeviceStatus(DEV, `${DEV}|${DNS_PLUGIN}`, okOutcome);

    nowSpy.mockRestore();

    expect(setPayloads.at(-1)).toMatchObject({ status: 'online', healthReasons: null });
  });

  it('control: a single healthy assignment commits online (no stale state to prune)', async () => {
    const DEV = 'dev-ctrl';
    const t0 = Date.parse('2026-12-30T12:00:00Z');
    let now = t0;
    const nowSpy = jest.spyOn(Date, 'now').mockImplementation(() => now);

    dbDevices = [deviceRow(DEV, { status: 'unknown' })];
    dbAssignments = [assignment(DEV, DNS_PLUGIN)];
    await refreshRoster(settingsStub);

    await updateDeviceStatus(DEV, `${DEV}|${DNS_PLUGIN}`, okOutcome);
    now = t0 + 61_000;
    await updateDeviceStatus(DEV, `${DEV}|${DNS_PLUGIN}`, okOutcome);

    nowSpy.mockRestore();

    expect(setPayloads.at(-1)).toMatchObject({ status: 'online', healthReasons: null });
  });
});