/**
 * Health-check overrides — telemetry derivation chokepoint (task 6).
 *
 * Pins the two builder-check resolutions:
 *  1. Muted-but-visible: a device that derives online ONLY because every
 *     condition was muted still persists its muted entries on
 *     devices.healthReasons (stamped muted:true + overrideId + checkId).
 *  2. Silent override-induced transitions: when the committed status change
 *     comes from an override (derived !== rawDerived), the status + reasons
 *     still persist, but the notification and the deviceStatus automation
 *     hook stay silent. Unmuting a still-bad condition (derived === rawDerived)
 *     fires both through the existing paths.
 *
 * House mock pattern (statusHardening / staleAssignment), followed EXACTLY:
 * jest.mock('uuid'), jest.mock('../db') as { pool: { query }, db, dbTelemetry: db },
 * plus pluginHttp / secretsProvider / pluginSettings / ../notifications /
 * ./automations / ./stats; makeTarget helper; the exported updateDeviceStatus
 * driven directly. Module-private helpers (deriveDeviceStatus,
 * deriveDeviceHealthReasons, parseHealthReasons, loadEnabledOverrides) are
 * exercised through those exported entry points. Hysteresis is driven with a
 * Date.now spy advanced past STATUS_TRANSITION_GRACE_MS (the existing suites'
 * pattern — not jest.useFakeTimers).
 */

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
  return { pool: { query: jest.fn() }, db, dbTelemetry: db };
});
jest.mock('../utils/pluginHttp', () => ({ pluginAxios: jest.fn() }));
jest.mock('../secretsProvider', () => ({ getSecret: jest.fn(), getSecretFresh: jest.fn() }));
jest.mock('../pluginSettings', () => ({ getEffectiveSettings: jest.fn(), settingsHeaders: jest.fn() }));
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
jest.mock('./stats', () => {
  const stats = {
    cycles: 0,
    lastCycleAt: null as string | null,
    pollsAttempted: 0,
    pollsOk: 0,
    pollsFailed: 0,
    pollsSkippedInfra: 0,
    persistFailures: 0,
    devicesPolled: 0,
    consecutiveFailures: 0,
    failuresByPlugin: {} as Record<string, number>,
  };
  return {
    telemetryStats: stats,
    initWorker: jest.fn(),
    recordSkippedTelemetryBeat: jest.fn(),
    recordTelemetryCycle: jest.fn(),
    recordTelemetryPoll: jest.fn(),
    trackBeat: jest.fn(),
  };
});

import { db, pool } from '../db';
import { pluginAxios } from '../utils/pluginHttp';
import { getSecret } from '../secretsProvider';
import { settingsHeaders } from '../pluginSettings';
import { deviceStatusDedupeKey, emitNotification, statusToSeverity } from '../notifications';
import { onDeviceStatusTransition } from './automations';
import { telemetryStats } from './stats';
import { pollAssignment, updateDeviceStatus } from './telemetry';
import type { AssignmentTarget, PollOutcome } from './telemetry';

const mockDb = db as unknown as {
  query: { devices: { findFirst: jest.Mock } };
  insert: jest.Mock;
  update: jest.Mock;
};
const mockPoolQuery = (pool as unknown as { query: jest.Mock }).query;
const mockPluginAxios = pluginAxios as jest.Mock;
const mockGetSecret = getSecret as jest.Mock;
const mockSettingsHeaders = settingsHeaders as jest.Mock;
const mockEmitNotification = emitNotification as jest.Mock;
const mockOnTransition = onDeviceStatusTransition as jest.Mock;

const PLUGIN = 'plug-oh';
const key = (device: string) => `${device}|${PLUGIN}`;

function makeTarget(overrides: Partial<AssignmentTarget> = {}): AssignmentTarget {
  return {
    deviceId: 'dev-1',
    managementAddress: 'https://10.0.0.1',
    ipAddresses: [],
    pluginId: PLUGIN,
    secretId: null,
    extraCredentials: {},
    endpoint: 'http://plug-oh:8080',
    model: null,
    firmwareVersion: null,
    pollIntervalMs: null,
    ...overrides,
  };
}

/** A raw device_health_overrides row (snake_case, exactly as the DDL stores it). */
function overrideRow(overrides: Partial<{
  id: string;
  pluginId: string;
  checkId: string | null;
  matchPattern: string | null;
  action: 'ignore' | 'severity';
  severityOverride: 'warning' | 'critical' | null;
}> = {}): Record<string, unknown> {
  const { severityOverride, ...rest } = overrides;
  return {
    id: 'ovr-1',
    device_id: 'dev-oh',
    plugin_id: PLUGIN,
    check_id: null,
    match_pattern: null,
    action: 'ignore',
    enabled: true,
    note: '',
    createdAt: '2026-12-30T00:00:00Z',
    updatedAt: '2026-12-30T00:00:00Z',
    ...rest,
    // the camelCase param maps to the snake_case column
    severity_override: severityOverride === undefined ? null : severityOverride,
  };
}

const criticalOutcome = (reasons: PollOutcome['healthReasons'] = [
  { severity: 'critical', message: 'Pool DATA01 degraded' },
]): PollOutcome => ({
  health: 'critical',
  reachable: true,
  inventoryEmitted: false,
  healthReasons: reasons,
});

const warningOutcome = (reasons: PollOutcome['healthReasons'] = [
  { severity: 'warning', message: 'Pool DATA01 degraded' },
]): PollOutcome => ({
  health: 'warning',
  reachable: true,
  inventoryEmitted: false,
  healthReasons: reasons,
});

const okOutcome: PollOutcome = {
  health: 'ok',
  reachable: true,
  inventoryEmitted: false,
  healthReasons: [],
};

const unreachableOutcome: PollOutcome = {
  health: 'unknown',
  reachable: false,
  inventoryEmitted: false,
  error: 'connect ETIMEDOUT',
  healthReasons: [],
};

/** Every devices.status write payload, in order. */
const setPayloads: Record<string, unknown>[] = [];

/** Let the void-ed async side effects (emitDeviceStatusNotification) settle. */
const flush = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 0));

/**
 * Drives the 60 s hysteresis window. The first observation of a new derived
 * status only ARMS the window; `commit()` advances the clock past
 * STATUS_TRANSITION_GRACE_MS so the next observation settles it (the
 * statusHardening / staleAssignment pattern — a Date.now spy, not fake timers).
 */
function hysteresisClock() {
  const t0 = Date.parse('2026-12-31T12:00:00Z');
  let now = t0;
  jest.spyOn(Date, 'now').mockImplementation(() => now);
  return { commit: () => { now += 61_000; } };
}

beforeEach(() => {
  jest.resetAllMocks();
  setPayloads.length = 0;
  telemetryStats.pollsSkippedInfra = 0;
  telemetryStats.persistFailures = 0;
  // jest.resetAllMocks() ALSO wipes inline jest.fn(impl) implementations from
  // the jest.mock factories (house pattern — the existing suites never assert
  // on the degrading-notification path, so they never noticed). Restore the
  // two notification helpers this suite's assertions depend on.
  (statusToSeverity as jest.Mock).mockImplementation((s: string) =>
    s === 'offline' ? 'critical' : s === 'online' || s === 'unknown' ? null : 'warning'
  );
  (deviceStatusDedupeKey as jest.Mock).mockImplementation((id: string, s: string) => `${id}:${s}`);
  // The override loader is the ONLY pool.query the worker issues inside
  // updateDeviceStatus — default to "no rules"; each test overrides per case.
  mockPoolQuery.mockResolvedValue({ rows: [] });
  mockDb.query.devices.findFirst.mockResolvedValue({ name: 'Test Device' });
  mockGetSecret.mockResolvedValue({ type: 'password', fields: {} });
  mockSettingsHeaders.mockResolvedValue({});
  mockOnTransition.mockResolvedValue(undefined); // void …​.catch(...) needs a promise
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

describe('updateDeviceStatus — override enforcement at the derivation chokepoint', () => {
  it('muted critical condition → device derives online (effective map, not raw)', async () => {
    mockPoolQuery.mockResolvedValue({ rows: [overrideRow()] }); // plugin-wide ignore
    const clock = hysteresisClock();

    await updateDeviceStatus('dev-oh-1', key('dev-oh-1'), criticalOutcome());
    clock.commit();
    await updateDeviceStatus('dev-oh-1', key('dev-oh-1'), criticalOutcome());

    // The RAW outcome is critical, but the EFFECTIVE one (condition muted) is
    // online — the committed status must come from the effective map.
    expect(setPayloads.at(-1)).toMatchObject({ status: 'online' });
  });

  it('fully muted (online) device persists its muted entries on devices.healthReasons — edit 1', async () => {
    mockPoolQuery.mockResolvedValue({ rows: [overrideRow()] });
    const clock = hysteresisClock();

    await updateDeviceStatus('dev-oh-2', key('dev-oh-2'), criticalOutcome());
    clock.commit();
    await updateDeviceStatus('dev-oh-2', key('dev-oh-2'), criticalOutcome());

    const payload = setPayloads.at(-1) as { status: string; healthReasons: string };
    expect(payload.status).toBe('online'); // fully muted → derives online
    const stored = JSON.parse(payload.healthReasons) as Record<string, unknown>[];
    expect(stored).toHaveLength(1);
    expect(stored[0]).toMatchObject({
      pluginId: PLUGIN,
      severity: 'critical',
      message: 'Pool DATA01 degraded',
      muted: true,
      overrideId: 'ovr-1',
    });
  });

  it('override-induced transition persists the new status but fires NEITHER notification NOR automation hook — edit 2', async () => {
    const dev = 'dev-oh-3';
    const clock = hysteresisClock();

    // Phase 1: commit critical naturally (no rules yet) so the override-induced
    // transition below starts from a real committed, non-unknown state — a
    // recovery notification WOULD fire for critical→online, which is exactly
    // what edit 2 must suppress.
    mockPoolQuery.mockResolvedValue({ rows: [] });
    await updateDeviceStatus(dev, key(dev), criticalOutcome());
    clock.commit();
    await updateDeviceStatus(dev, key(dev), criticalOutcome());
    await flush(); // let phase 1's natural-transition notification settle BEFORE clearing
    expect(setPayloads.at(-1)).toMatchObject({ status: 'critical' });

    mockEmitNotification.mockClear();
    mockOnTransition.mockClear();
    setPayloads.length = 0;

    // Phase 2: an operator mutes the condition. The device derives online
    // (effective) while raw is still critical → override-induced → silent.
    mockPoolQuery.mockResolvedValue({ rows: [overrideRow()] });
    await updateDeviceStatus(dev, key(dev), criticalOutcome());
    clock.commit();
    await updateDeviceStatus(dev, key(dev), criticalOutcome());
    await flush();

    expect(setPayloads.at(-1)).toMatchObject({ status: 'online' }); // status persisted
    expect(mockEmitNotification).not.toHaveBeenCalled(); // …but announced to nobody
    expect(mockOnTransition).not.toHaveBeenCalled();
  });

  it('natural recovery with no overrides still fires both', async () => {
    const dev = 'dev-oh-4';
    const clock = hysteresisClock();

    mockPoolQuery.mockResolvedValue({ rows: [] });
    await updateDeviceStatus(dev, key(dev), criticalOutcome());
    clock.commit();
    await updateDeviceStatus(dev, key(dev), criticalOutcome());
    await flush(); // let phase 1's natural-transition notification settle BEFORE clearing
    expect(setPayloads.at(-1)).toMatchObject({ status: 'critical' });

    mockEmitNotification.mockClear();
    mockOnTransition.mockClear();
    setPayloads.length = 0;

    // Natural recovery to ok — no rules, so derived === rawDerived → both fire.
    await updateDeviceStatus(dev, key(dev), okOutcome);
    clock.commit();
    await updateDeviceStatus(dev, key(dev), okOutcome);
    await flush();

    expect(setPayloads.at(-1)).toMatchObject({ status: 'online' });
    expect(mockEmitNotification).toHaveBeenCalled();
    expect(mockOnTransition).toHaveBeenCalledWith(dev, 'critical', 'online');
  });

  it('unmute-while-still-bad fires both through hysteresis', async () => {
    const dev = 'dev-oh-5';
    const clock = hysteresisClock();

    // Phase 1: the condition is muted → device commits online (override-induced).
    mockPoolQuery.mockResolvedValue({ rows: [overrideRow()] });
    await updateDeviceStatus(dev, key(dev), criticalOutcome());
    clock.commit();
    await updateDeviceStatus(dev, key(dev), criticalOutcome());
    await flush(); // determinism: nothing may be in flight when we clear
    expect(setPayloads.at(-1)).toMatchObject({ status: 'online' });

    mockEmitNotification.mockClear();
    mockOnTransition.mockClear();
    setPayloads.length = 0;

    // Phase 2: the rule is REMOVED while the outcome is still critical →
    // derived === rawDerived ('critical') → the re-escalation is NOT
    // override-induced and must fire both side effects.
    mockPoolQuery.mockResolvedValue({ rows: [] });
    await updateDeviceStatus(dev, key(dev), criticalOutcome());
    clock.commit();
    await updateDeviceStatus(dev, key(dev), criticalOutcome());
    await flush();

    expect(setPayloads.at(-1)).toMatchObject({ status: 'critical' });
    expect(mockEmitNotification).toHaveBeenCalled();
    expect(mockOnTransition).toHaveBeenCalledWith(dev, 'online', 'critical');
  });

  it('plugin-wide mute does NOT mute an unreachable outcome', async () => {
    const dev = 'dev-oh-6';
    const clock = hysteresisClock();

    mockPoolQuery.mockResolvedValue({ rows: [overrideRow()] }); // plugin-wide ignore
    // Reachability is a transport fact, not a health condition (flagged
    // decision 3): the device stays offline even though a plugin-wide mute
    // exists, and the offline announcement still fires (behavior unchanged).
    await updateDeviceStatus(dev, key(dev), unreachableOutcome);
    clock.commit();
    await updateDeviceStatus(dev, key(dev), unreachableOutcome);
    await flush();

    expect(setPayloads.at(-1)).toMatchObject({ status: 'offline' });
    expect(mockEmitNotification).toHaveBeenCalled();
    expect(mockOnTransition).toHaveBeenCalledWith(dev, 'unknown', 'offline');
  });

  it('severity override re-grades: warning reason + override critical → device derives critical', async () => {
    const dev = 'dev-oh-7';
    const clock = hysteresisClock();

    mockPoolQuery.mockResolvedValue({
      rows: [overrideRow({ action: 'severity', severityOverride: 'critical' })],
    });
    await updateDeviceStatus(dev, key(dev), warningOutcome());
    clock.commit();
    await updateDeviceStatus(dev, key(dev), warningOutcome());

    expect(setPayloads.at(-1)).toMatchObject({ status: 'critical' });
    const stored = JSON.parse((setPayloads.at(-1) as { healthReasons: string }).healthReasons) as
      Record<string, unknown>[];
    expect(stored[0]).toMatchObject({ severity: 'critical', message: 'Pool DATA01 degraded' });
    expect(stored[0].muted).toBeUndefined(); // re-graded, not muted
  });

  it('loads enabled overrides for the device with the pinned query shape (fail-open on error)', async () => {
    const dev = 'dev-oh-8';
    const errSpy = jest.spyOn(console, 'error').mockImplementation(() => {});

    // A failing override query must never flip the verdict: the loader logs and
    // returns [] (fail-open), so the device still derives critical from raw.
    mockPoolQuery.mockRejectedValue(new Error('override query exploded'));
    const clock = hysteresisClock();
    await updateDeviceStatus(dev, key(dev), criticalOutcome());
    clock.commit();
    await updateDeviceStatus(dev, key(dev), criticalOutcome());

    expect(mockPoolQuery).toHaveBeenCalled();
    const [sql, params] = mockPoolQuery.mock.calls[0] as [string, unknown[]];
    expect(sql).toContain('device_health_overrides');
    expect(sql).toContain('enabled = TRUE');
    expect(sql).toContain('"createdAt" ASC');
    expect(params).toEqual([dev]);
    expect(errSpy).toHaveBeenCalled(); // logged, not swallowed
    expect(setPayloads.at(-1)).toMatchObject({ status: 'critical' }); // verdict unchanged
  });
});

describe('parseHealthReasons — checkId passthrough (via pollAssignment)', () => {
  it('passes checkId through (and drops non-string)', async () => {
    const post = jest.fn().mockResolvedValue({
      data: {
        health: 'warning',
        metrics: {},
        healthReasons: [
          { severity: 'warning', message: 'disk nearly full', checkId: ' cpu-disk ' },
          { severity: 'critical', message: 'bad check id', checkId: 42 },
          { severity: 'warning', message: 'no check id here' },
        ],
      },
    });
    mockPluginAxios.mockReturnValue({ post });
    const values = jest.fn().mockResolvedValue(undefined);
    mockDb.insert.mockReturnValue({ values });

    const outcome = await pollAssignment(makeTarget({ deviceId: 'dev-parse-1' }), {
      collectInventory: false,
    });

    expect(outcome.healthReasons).toHaveLength(3);
    // toMatchObject / not.toHaveProperty keep this compiling against the
    // PRE-change PluginHealthReason (no checkId field yet) — clean RED.
    expect(outcome.healthReasons[0]).toMatchObject({ severity: 'warning', checkId: 'cpu-disk' });
    expect(outcome.healthReasons[1]).toMatchObject({ severity: 'critical' });
    expect(outcome.healthReasons[1]).not.toHaveProperty('checkId'); // non-string dropped
    expect(outcome.healthReasons[2]).not.toHaveProperty('checkId'); // absent stays absent
  });
});
