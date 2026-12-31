/**
 * Per-poll check-state ingestion (task 7, device-health-catalog §4/§5).
 *
 * Pins the snapshot-path contract for `device_health_check_state`:
 *  1. upsert-per-poll: every check an assignment reports is upserted (one
 *     INSERT … ON CONFLICT per check, observedAt = the snapshot's collectedAt);
 *  2. delete-on-absent: checks that stop appearing in an assignment's
 *     snapshot are DELETED, so stale checks don't linger;
 *  3. checks[] absent (or present-but-empty) → the table is left UNTOUCHED —
 *     a plugin that doesn't emit checks must not wipe anything;
 *  4. malformed entries are DROPPED by parseHealthCheckResults — the poll
 *     still succeeds and garbage never reaches the table;
 *  5. checks feed the OUTCOME (worst-status wins, one reason per
 *     warning/critical check carrying the checkId so check-bound override
 *     rules match in the worker) — while the persisted snapshot keeps the
 *     plugin's RAW health/healthReasons (raw stays raw);
 *  6. a check-state persist failure is counted + logged with the SAME
 *     best-effort contract as the snapshot insert — never a device signal.
 *
 * House mock pattern (statusHardening / healthOverrides), followed EXACTLY:
 * jest.mock('uuid'), jest.mock('../db') as { pool: { query }, db,
 * dbTelemetry: db }, plus pluginHttp / secretsProvider / pluginSettings /
 * ../notifications / ./automations / ./stats. The exported pollAssignment is
 * driven directly; pool.query defaults to { rows: [] } (new-suite default —
 * the ingestion must never create fail-open noise).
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
import { telemetryStats } from './stats';
import { pollAssignment } from './telemetry';
import type { AssignmentTarget } from './telemetry';

const mockDb = db as unknown as {
  query: { devices: { findFirst: jest.Mock } };
  insert: jest.Mock;
  update: jest.Mock;
};
const mockPoolQuery = (pool as unknown as { query: jest.Mock }).query;
const mockPluginAxios = pluginAxios as jest.Mock;
const mockGetSecret = getSecret as jest.Mock;
const mockSettingsHeaders = settingsHeaders as jest.Mock;

const PLUGIN = 'plug-cs';

function makeTarget(overrides: Partial<AssignmentTarget> = {}): AssignmentTarget {
  return {
    deviceId: 'dev-1',
    managementAddress: 'https://10.0.0.1',
    ipAddresses: [],
    pluginId: PLUGIN,
    secretId: null,
    extraCredentials: {},
    endpoint: 'http://plug-cs:8080',
    model: null,
    firmwareVersion: null,
    pollIntervalMs: null,
    ...overrides,
  };
}

/** The telemetry-snapshot INSERT's values() mock — lets tests read collectedAt. */
let insertValues: jest.Mock;

/** All pool.query calls whose SQL touches device_health_check_state for `op`. */
function checkStateCalls(op: 'INSERT' | 'DELETE'): [string, unknown[]][] {
  return mockPoolQuery.mock.calls.filter(([sql]) => {
    const s = String(sql);
    return s.includes('device_health_check_state') && s.includes(`${op} `);
  }) as [string, unknown[]][];
}

beforeEach(() => {
  jest.resetAllMocks();
  telemetryStats.persistFailures = 0;
  // New-suite default (pinned carry-forward from task 6): pool.query resolves
  // to an empty result set so the new ingestion never creates fail-open noise.
  mockPoolQuery.mockResolvedValue({ rows: [] });
  insertValues = jest.fn().mockResolvedValue(undefined);
  mockDb.insert.mockReturnValue({ values: insertValues });
  mockDb.query.devices.findFirst.mockResolvedValue({ name: 'Test Device' });
  mockGetSecret.mockResolvedValue({ type: 'password', fields: {} });
  mockSettingsHeaders.mockResolvedValue({});
});

afterEach(() => {
  jest.restoreAllMocks();
});

describe('pollAssignment — device_health_check_state ingestion', () => {
  it('upserts check-state rows from /monitoring checks[]', async () => {
    const post = jest.fn().mockResolvedValue({
      data: {
        health: 'ok',
        metrics: {},
        checks: [
          { id: 'cpu-temp', status: 'warning', message: 'CPU 78°C' },
          { id: 'fan', status: 'ok' },
        ],
      },
    });
    mockPluginAxios.mockReturnValue({ post });

    const outcome = await pollAssignment(makeTarget({ deviceId: 'dev-cs-1' }), {
      collectInventory: false,
    });

    const inserts = checkStateCalls('INSERT');
    expect(inserts).toHaveLength(2); // one upsert per check
    for (const [sql] of inserts) {
      expect(sql).toContain('INSERT INTO device_health_check_state');
      expect(sql).toContain('ON CONFLICT (device_id, plugin_id, check_id) DO UPDATE');
    }
    // Bind contract: (device, plugin, check, status, message|null, observedAt).
    // observedAt is the SAME instant as the snapshot's collectedAt.
    const collectedAt = insertValues.mock.calls[0][0].collectedAt as string;
    expect(inserts[0][1]).toEqual(['dev-cs-1', PLUGIN, 'cpu-temp', 'warning', 'CPU 78°C', collectedAt]);
    // Absent message → NULL, never ''.
    expect(inserts[1][1]).toEqual(['dev-cs-1', PLUGIN, 'fan', 'ok', null, collectedAt]);
    // A successful ingestion never disturbs the poll outcome.
    expect(outcome.reachable).toBe(true);
  });

  it('delete-on-absent removes stale check rows when checks[] present', async () => {
    const post = jest.fn().mockResolvedValue({
      data: { health: 'ok', metrics: {}, checks: [{ id: 'cpu-temp', status: 'ok' }] },
    });
    mockPluginAxios.mockReturnValue({ post });

    await pollAssignment(makeTarget({ deviceId: 'dev-cs-2' }), { collectInventory: false });

    const deletes = checkStateCalls('DELETE');
    expect(deletes).toHaveLength(1); // exactly one delete-on-absent per poll
    const [sql, params] = deletes[0];
    expect(sql).toContain('DELETE FROM device_health_check_state');
    expect(sql).toContain('check_id <> ALL($3::text[])');
    // Keyed (device, plugin) — other assignments' rows are untouched.
    expect(params).toEqual(['dev-cs-2', PLUGIN, ['cpu-temp']]);
  });

  it('checks[] absent leaves device_health_check_state untouched', async () => {
    // Absent key → nothing issued, plugin aggregate passes through.
    const postAbsent = jest.fn().mockResolvedValue({ data: { health: 'ok', metrics: {} } });
    mockPluginAxios.mockReturnValue({ post: postAbsent });
    const outcomeAbsent = await pollAssignment(makeTarget({ deviceId: 'dev-cs-3a' }), {
      collectInventory: false,
    });
    expect(checkStateCalls('INSERT')).toHaveLength(0);
    expect(checkStateCalls('DELETE')).toHaveLength(0);
    expect(outcomeAbsent.health).toBe('ok');

    // Present-but-empty → also untouched (pinned: only NON-EMPTY checks touch
    // the table — an empty array must not wipe what the plugin reported before).
    mockPoolQuery.mockClear();
    const postEmpty = jest.fn().mockResolvedValue({
      data: { health: 'warning', metrics: {}, checks: [] },
    });
    mockPluginAxios.mockReturnValue({ post: postEmpty });
    const outcomeEmpty = await pollAssignment(makeTarget({ deviceId: 'dev-cs-3b' }), {
      collectInventory: false,
    });
    expect(checkStateCalls('INSERT')).toHaveLength(0);
    expect(checkStateCalls('DELETE')).toHaveLength(0);
    expect(outcomeEmpty.health).toBe('warning'); // aggregate survives untouched
  });

  it('malformed checks are dropped and the poll still succeeds', async () => {
    const errSpy = jest.spyOn(console, 'error').mockImplementation(() => {});

    // ALL-garbage checks[] → nothing parses → table untouched, outcome = the
    // plugin aggregate, no throw.
    const postGarbage = jest.fn().mockResolvedValue({
      data: {
        health: 'ok',
        metrics: {},
        checks: ['nope', 42, null, { id: '' }, { id: 'x', status: 'banana' }, { status: 'ok' }],
      },
    });
    mockPluginAxios.mockReturnValue({ post: postGarbage });
    const outcome = await pollAssignment(makeTarget({ deviceId: 'dev-cs-4a' }), {
      collectInventory: false,
    });
    expect(outcome.reachable).toBe(true);
    expect(outcome.health).toBe('ok');
    expect(checkStateCalls('INSERT')).toHaveLength(0);
    expect(checkStateCalls('DELETE')).toHaveLength(0);

    // Mixed garbage + valid → ONLY the valid entry is ingested, and the
    // outcome derives from the valid checks (garbage never reaches the table).
    mockPoolQuery.mockClear();
    const postMixed = jest.fn().mockResolvedValue({
      data: {
        health: 'ok',
        metrics: {},
        checks: [
          'nope',
          { id: 'fan', status: 'critical', message: 'fan dead' },
          { id: 'x', status: 'nonsense' },
        ],
      },
    });
    mockPluginAxios.mockReturnValue({ post: postMixed });
    const outcome2 = await pollAssignment(makeTarget({ deviceId: 'dev-cs-4b' }), {
      collectInventory: false,
    });
    const inserts = checkStateCalls('INSERT');
    expect(inserts).toHaveLength(1);
    expect((inserts[0][1] as unknown[]).slice(0, 5)).toEqual([
      'dev-cs-4b', PLUGIN, 'fan', 'critical', 'fan dead',
    ]);
    expect(outcome2.health).toBe('critical');
    expect(errSpy).not.toHaveBeenCalled(); // dropped silently — no throw, no log storm
  });

  it('checks feed the outcome: critical check → outcome health critical; unknown-only → outcome health unknown', async () => {
    // A: critical + warning checks → outcome critical; one reason per
    //    warning/critical check (checkId bound so check-bound override rules
    //    match in the worker; absent message → ''), while the SNAPSHOT keeps
    //    the plugin's raw aggregate — raw stays raw.
    const postA = jest.fn().mockResolvedValue({
      data: {
        health: 'warning', // the plugin's raw aggregate — deliberately NOT critical
        metrics: {},
        healthReasons: [{ severity: 'critical', message: 'raw aggregate reason' }],
        checks: [
          { id: 'pool-data01', status: 'critical', message: 'Pool DATA01 degraded' },
          { id: 'fan', status: 'warning' },
          { id: 'cpu-temp', status: 'ok' },
        ],
      },
    });
    mockPluginAxios.mockReturnValue({ post: postA });
    const outcome = await pollAssignment(makeTarget({ deviceId: 'dev-cs-5a' }), {
      collectInventory: false,
    });
    expect(outcome.health).toBe('critical'); // checks REPLACE the aggregate for the outcome
    expect(outcome.healthReasons).toEqual([
      { severity: 'critical', message: 'Pool DATA01 degraded', checkId: 'pool-data01' },
      { severity: 'warning', message: '', checkId: 'fan' },
    ]);
    // Raw stays raw: the persisted snapshot carries the plugin's own verdict.
    expect(insertValues.mock.calls[0][0]).toMatchObject({ health: 'warning' });
    expect(JSON.parse(insertValues.mock.calls[0][0].healthReasons as string)).toEqual([
      { severity: 'critical', message: 'raw aggregate reason' },
    ]);

    // B: unknown-only → outcome unknown, no reasons (unknown checks produce
    //    no reason entries).
    mockPoolQuery.mockClear();
    const postB = jest.fn().mockResolvedValue({
      data: { health: 'ok', metrics: {}, checks: [{ id: 'sensor', status: 'unknown' }] },
    });
    mockPluginAxios.mockReturnValue({ post: postB });
    const outcomeB = await pollAssignment(makeTarget({ deviceId: 'dev-cs-5b' }), {
      collectInventory: false,
    });
    expect(outcomeB.health).toBe('unknown');
    expect(outcomeB.healthReasons).toEqual([]);
  });

  it('check-state persist failure is counted + logged, never a device signal', async () => {
    const errSpy = jest.spyOn(console, 'error').mockImplementation(() => {});
    const post = jest.fn().mockResolvedValue({
      data: { health: 'ok', metrics: {}, checks: [{ id: 'fan', status: 'critical', message: 'fan dead' }] },
    });
    mockPluginAxios.mockReturnValue({ post });
    mockPoolQuery.mockRejectedValue(new Error('check-state write exploded'));

    const outcome = await pollAssignment(makeTarget({ deviceId: 'dev-cs-6' }), {
      collectInventory: false,
    });

    expect(outcome.reachable).toBe(true); // the device answered — not a verdict
    expect(outcome.health).toBe('critical'); // the mapping still applies
    expect(telemetryStats.persistFailures).toBe(1); // same contract as the snapshot insert
    expect(errSpy).toHaveBeenCalled(); // …and logged, never swallowed
  });
});