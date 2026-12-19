/**
 * Unit tests for the WLAN import service + drift engine (Task 5 — plan
 * 2026-12-18 wlan-ssid-surface-phase0).
 *
 * House style: jest.mock the db (query + transaction) and the plugin
 * transport; fixtures mirror the sanitized LANCOM read vocabulary from
 * lancomMapper.test.ts. No real DB, no real plugin, no network.
 *
 * Canary policy: failure-path assertions use BENIGN markers
 * (DO-NOT-LEAK…) — never realistic secret-shaped values. The stored error
 * text must never carry payload material (class/ids only).
 */

// uuid v14 ships an ESM node entry that jest cannot require — the service
// only needs it for row ids, which these tests assert on loosely.
jest.mock('uuid', () => ({ v4: () => '55555555-5555-4555-8555-555555555555' }));

jest.mock('../db', () => {
  const mockTx = {
    insert: jest.fn(),
    delete: jest.fn(),
  };
  return {
    db: {
      query: {
        devicePlugins: { findMany: jest.fn() },
        plugins: { findMany: jest.fn() },
        wlanImports: { findMany: jest.fn() },
      },
      insert: jest.fn(),
      transaction: jest.fn(async (cb: (tx: unknown) => Promise<unknown>) => cb(mockTx)),
    },
    __mockTx: mockTx,
  };
});

jest.mock('../utils/pluginDispatch', () => ({
  dispatchPluginAction: jest.fn(),
}));

import { PgDialect } from 'drizzle-orm/pg-core';
import type { SQL } from 'drizzle-orm';
import * as schema from '../db/schema';
import { dispatchPluginAction } from '../utils/pluginDispatch';
import {
  mapWlcReadDetails,
  type WlcAssignment,
  type WlcLogicalNetwork,
  type WlcRadioProfile,
  type WlcWlanReadDetails,
} from './lancomMapper';
import { runWlanImport } from './import';
import { wlanVendorSsidId, type WlanConfigSnapshot } from './types';

// --- Mock handles ------------------------------------------------------------

interface ConflictSpec {
  target: unknown[];
  set: Record<string, unknown>;
}

interface CapturedInsert {
  table: unknown;
  values: unknown;
  conflict?: ConflictSpec;
}

interface CapturedDelete {
  table: unknown;
  where: unknown;
}

interface TxChain {
  onConflictDoUpdate: (spec: ConflictSpec) => TxChain;
  then: (resolve: (value?: unknown) => void) => void;
}

const mockModule = jest.requireMock('../db') as {
  db: {
    query: {
      devicePlugins: { findMany: jest.Mock };
      plugins: { findMany: jest.Mock };
      wlanImports: { findMany: jest.Mock };
    };
    insert: jest.Mock;
    transaction: jest.Mock;
  };
  __mockTx: { insert: jest.Mock; delete: jest.Mock };
};

const mockDispatch = dispatchPluginAction as jest.MockedFunction<typeof dispatchPluginAction>;

// --- Fixtures (sanitized LANCOM read vocabulary, per lancomMapper.test.ts) ---

const DEVICE_ID = 'dev-wlc-demo';
const PLUGIN_ID = '00000000-0000-4000-8000-000000000006';
const PLUGIN_NAME = 'LANCOM LCOS Plugin';
const CAPTURED_AT = '2026-12-18T13:42:00.000Z';
const ACTOR = 'admin@unm';
const PLUGIN_SLUG = 'lancom-lcos';

function logicalNetwork(over: Partial<WlcLogicalNetwork> = {}): WlcLogicalNetwork {
  return {
    name: 'CORPNETS_24GHZ',
    enabled: true,
    hidden: 'no',
    bands: ['2.4'],
    vlanMode: 'tagged',
    vlanId: 20,
    tunnelMode: 'local',
    security: 'enterprise',
    wpaVersions: ['wpa3'],
    radiusProfile: 'RADIUS_CAMPUS',
    clientIsolation: false,
    maxClients: 0,
    minRssi: 0,
    disassocRssi: 0,
    timeframe: null,
    rawName: 'SampleNET',
    vendorExt: { 'Continuation-Time': '9999' },
    ...over,
  };
}

function radioProfile(over: Partial<WlcRadioProfile> = {}): WlcRadioProfile {
  return {
    name: 'PHY_WIFI6',
    country: 'Germany',
    channelProfile: 'WIFI_OPTIMAL_CH',
    mgmtVlanId: 2,
    clientSteering: 'Client-Management',
    txPower: 'auto',
    bandsEnabled: ['2.4', '5', '6'],
    rawName: 'PHY_WIFI6',
    vendorExt: { Subbands: 'Band-1+2' },
    ...over,
  };
}

function assignment(over: Partial<WlcAssignment> = {}): WlcAssignment {
  return {
    targetType: 'ap',
    targetRef: '001122334455',
    targetLabel: 'AP_Wohnzimmer',
    profileName: 'SAMPLE_WLAN_24_5_6GHZ',
    ssidRefs: ['CORPNETS_24GHZ', 'CORPNETS_5GHZ_WPA2', 'CORPNETS_5GHZ_WPA3'],
    radioProfileName: 'PHY_WIFI6',
    apActive: true,
    ...over,
  };
}

function details(over: Partial<WlcWlanReadDetails> = {}): WlcWlanReadDetails {
  return {
    capturedAt: CAPTURED_AT,
    logicalNetworks: [
      logicalNetwork(),
      logicalNetwork({ name: 'CORPNETS_5GHZ_WPA2', bands: ['5'], wpaVersions: ['wpa2', 'wpa3'] }),
      logicalNetwork({
        name: 'CORPNETS_5GHZ_WPA3',
        bands: ['5'],
        radiusProfile: 'RADIUS_DC',
        rawName: 'SAMPLENET',
      }),
    ],
    radioProfiles: [radioProfile()],
    assignments: [
      assignment(),
      assignment({ targetType: 'default', targetRef: 'DEFAULT', targetLabel: null }),
    ],
    channelProfiles: [],
    wlanProfiles: [],
    radiusProfiles: [],
    warnings: [],
    ...over,
  };
}

const EXPECTED_SSID_IDS = [
  wlanVendorSsidId(PLUGIN_SLUG, 'logical-network', 'CORPNETS_24GHZ'),
  wlanVendorSsidId(PLUGIN_SLUG, 'logical-network', 'CORPNETS_5GHZ_WPA2'),
  wlanVendorSsidId(PLUGIN_SLUG, 'logical-network', 'CORPNETS_5GHZ_WPA3'),
];

// --- Seed helpers -------------------------------------------------------------

function seedAssignment(): void {
  mockModule.db.query.devicePlugins.findMany.mockResolvedValue([
    {
      id: 'asg-1',
      deviceId: DEVICE_ID,
      pluginId: PLUGIN_ID,
      order: 0,
      createdAt: '2026-01-01T00:00:00.000Z',
    },
  ]);
  mockModule.db.query.plugins.findMany.mockResolvedValue([{ id: PLUGIN_ID, name: PLUGIN_NAME }]);
}

function seedNoPriorImports(): void {
  mockModule.db.query.wlanImports.findMany.mockResolvedValue([]);
}

function seedDispatchOk(nextDetails: WlcWlanReadDetails): void {
  // The dispatch result carries the plugin's ActionResult; wlan.wlc.read
  // nests the payload under `details` (same convention as the automations
  // container-log reads).
  mockDispatch.mockResolvedValue({ ok: true, result: { success: true, details: nextDetails } });
}

function insertFor(table: unknown): CapturedInsert | undefined {
  return capturedInserts.find((entry) => entry.table === table);
}

function deleteFor(table: unknown): CapturedDelete | undefined {
  return capturedDeletes.find((entry) => entry.table === table);
}

// --- Capture state --------------------------------------------------------------

let capturedInserts: CapturedInsert[] = [];
let capturedDeletes: CapturedDelete[] = [];
let failedRowValues: Array<{ table: unknown; values: Record<string, unknown> }> = [];

beforeEach(() => {
  jest.clearAllMocks();
  capturedInserts = [];
  capturedDeletes = [];
  failedRowValues = [];

  mockModule.__mockTx.insert.mockImplementation((table: unknown) => {
    const entry: CapturedInsert = { table, values: undefined };
    capturedInserts.push(entry);
    const chain: TxChain = {
      onConflictDoUpdate: (spec: ConflictSpec) => {
        entry.conflict = spec;
        return chain;
      },
      then: (resolve: (value?: unknown) => void) => {
        resolve(undefined);
      },
    };
    return {
      values: (vals: unknown) => {
        entry.values = vals;
        return chain;
      },
    };
  });
  mockModule.__mockTx.delete.mockImplementation((table: unknown) => ({
    where: (where: unknown) => {
      capturedDeletes.push({ table, where });
      return Promise.resolve();
    },
  }));
  mockModule.db.insert.mockImplementation((table: unknown) => ({
    values: (vals: Record<string, unknown>) => {
      failedRowValues.push({ table, values: vals });
      return Promise.resolve();
    },
  }));
});

// --- Scenario 1: first import (success) -----------------------------------------

describe('runWlanImport — first import (success)', () => {
  it('stores the snapshot, upserts canonical rows, deletes absent rows, records ok with counts + drift', async () => {
    seedAssignment();
    seedNoPriorImports();
    seedDispatchOk(details());

    const summary = await runWlanImport({ deviceId: DEVICE_ID, actor: ACTOR });

    // Dispatch contract: read-only action, generous timeout, empty input.
    expect(mockDispatch).toHaveBeenCalledTimes(1);
    expect(mockDispatch).toHaveBeenCalledWith(DEVICE_ID, PLUGIN_ID, 'wlan.wlc.read', {}, 120_000);

    expect(summary.status).toBe('ok');
    expect(summary.error).toBeNull();
    expect(summary.capturedAt).toBe(CAPTURED_AT);
    expect(summary.counts).toEqual({ ssids: 3, radioProfiles: 1, assignments: 2 });

    // First import: no baseline → everything added.
    expect(summary.drift?.added).toHaveLength(6);
    expect(summary.drift?.removed).toHaveLength(0);
    expect(summary.drift?.changed).toHaveLength(0);
    expect(summary.drift?.total).toBe(6);
    expect(new Set(summary.drift?.added.map((item) => item.id))).toEqual(
      new Set([...EXPECTED_SSID_IDS, 'PHY_WIFI6', 'ap|001122334455', 'default|DEFAULT']),
    );

    // --- canonical upserts ---
    const ssidInsert = insertFor(schema.wlanSsids);
    expect(ssidInsert).toBeDefined();
    const ssidRows = ssidInsert?.values as Array<Record<string, unknown>>;
    expect(ssidRows).toHaveLength(3);
    expect(ssidRows.map((row) => row.vendorSsidId).sort()).toEqual([...EXPECTED_SSID_IDS].sort());
    // Mapper contract visible through the import (enabled defaults fail-closed).
    expect(ssidRows.every((row) => row.enabled === true)).toBe(true);
    // Upsert conflict target = the device-scoped unique key.
    expect(ssidInsert?.conflict?.target).toHaveLength(2);
    expect(ssidInsert?.conflict?.set.updatedAt).toBeDefined();

    const radioInsert = insertFor(schema.wlanRadioProfiles);
    expect(radioInsert).toBeDefined();
    expect(radioInsert?.values as unknown[]).toHaveLength(1);
    expect(radioInsert?.conflict?.target).toHaveLength(2);

    const assignmentInsert = insertFor(schema.wlanAssignments);
    expect(assignmentInsert).toBeDefined();
    expect(assignmentInsert?.values as unknown[]).toHaveLength(2);
    expect(assignmentInsert?.conflict?.target).toHaveLength(3);

    // --- stale deletes scoped to this device + kept identity keys ---
    const dialect = new PgDialect();
    const ssidDelete = deleteFor(schema.wlanSsids);
    expect(ssidDelete).toBeDefined();
    const ssidRendered = dialect.sqlToQuery(ssidDelete?.where as SQL);
    expect(ssidRendered.params).toContain(DEVICE_ID);
    for (const kept of EXPECTED_SSID_IDS) {
      expect(ssidRendered.params).toContain(kept);
    }

    const radioDelete = deleteFor(schema.wlanRadioProfiles);
    expect(radioDelete).toBeDefined();
    const radioRendered = dialect.sqlToQuery(radioDelete?.where as SQL);
    expect(radioRendered.params).toContain(DEVICE_ID);
    expect(radioRendered.params).toContain('PHY_WIFI6');

    const assignmentDelete = deleteFor(schema.wlanAssignments);
    expect(assignmentDelete).toBeDefined();
    const assignmentRendered = dialect.sqlToQuery(assignmentDelete?.where as SQL);
    expect(assignmentRendered.params).toContain(DEVICE_ID);
    expect(assignmentRendered.params).toContain('ap|001122334455');
    expect(assignmentRendered.params).toContain('default|DEFAULT');

    // --- wlanImports row (the drift baseline) ---
    const importsInsert = insertFor(schema.wlanImports);
    expect(importsInsert).toBeDefined();
    const importsRow = importsInsert?.values as Record<string, unknown>;
    expect(importsRow.status).toBe('ok');
    expect(importsRow.deviceId).toBe(DEVICE_ID);
    expect(importsRow.importedBy).toBe(ACTOR);
    expect(importsRow.counts).toEqual({ ssids: 3, radioProfiles: 1, assignments: 2 });
    expect(importsRow.error).toBeNull();
    const storedSnapshot = importsRow.snapshot as WlanConfigSnapshot;
    expect(storedSnapshot.deviceId).toBe(DEVICE_ID);
    expect(storedSnapshot.source).toBe('wlan.wlc.read');
    expect(storedSnapshot.capturedAt).toBe(CAPTURED_AT);
    expect(storedSnapshot.ssids).toHaveLength(3);
    // Drift summary stored per the Task 5 brief ruling: the WlanDriftDiff shape.
    expect(importsRow.drift).toMatchObject({ total: 6 });
    expect((importsRow.drift as { added: unknown[] }).added).toHaveLength(6);

    // --- drift events: one row per added object, family-resolved ---
    const eventsInsert = insertFor(schema.wlanDriftEvents);
    expect(eventsInsert).toBeDefined();
    const eventRows = eventsInsert?.values as Array<Record<string, unknown>>;
    expect(eventRows).toHaveLength(6);
    expect(eventRows.every((row) => row.kind === 'added')).toBe(true);
    expect(eventRows.every((row) => row.deviceId === DEVICE_ID)).toBe(true);
    expect(new Set(eventRows.map((row) => row.objectType))).toEqual(
      new Set(['ssid', 'radioProfile', 'assignment']),
    );
  });
});

// --- Scenario 2: second import with a changed SSID -------------------------------

describe('runWlanImport — second import (drift)', () => {
  it('records kind/field/before/after drift events when the second read changes an SSID', async () => {
    seedAssignment();
    const prevSnapshot = mapWlcReadDetails(DEVICE_ID, details());
    mockModule.db.query.wlanImports.findMany.mockResolvedValue([
      {
        id: 'prev-import',
        deviceId: DEVICE_ID,
        importedAt: Date.now() - 60_000,
        status: 'ok',
        snapshot: prevSnapshot as unknown as Record<string, unknown>,
      },
    ]);
    const nextDetails = details();
    nextDetails.logicalNetworks[0].vlanId = 30; // changed field on one SSID
    nextDetails.logicalNetworks = nextDetails.logicalNetworks.slice(0, 2); // one SSID removed
    seedDispatchOk(nextDetails);

    const summary = await runWlanImport({ deviceId: DEVICE_ID, actor: ACTOR });

    expect(summary.status).toBe('ok');
    expect(summary.drift?.added).toHaveLength(0);
    expect(summary.drift?.removed).toHaveLength(1);
    expect(summary.drift?.removed[0]).toMatchObject({
      id: wlanVendorSsidId(PLUGIN_SLUG, 'logical-network', 'CORPNETS_5GHZ_WPA3'),
      name: 'CORPNETS_5GHZ_WPA3',
    });
    expect(summary.drift?.changed).toHaveLength(1);
    expect(summary.drift?.changed[0]).toMatchObject({
      objectType: 'ssid',
      objectName: 'CORPNETS_24GHZ',
      field: 'vlanId',
      before: '20',
      after: '30',
    });
    expect(summary.drift?.total).toBe(2);

    const eventsInsert = insertFor(schema.wlanDriftEvents);
    const eventRows = (eventsInsert?.values ?? []) as Array<Record<string, unknown>>;
    const changedEvent = eventRows.find((row) => row.kind === 'changed');
    expect(changedEvent).toMatchObject({
      objectType: 'ssid',
      objectName: 'CORPNETS_24GHZ',
      field: 'vlanId',
      before: '20',
      after: '30',
    });
    const removedEvent = eventRows.find((row) => row.kind === 'removed');
    expect(removedEvent).toMatchObject({
      objectType: 'ssid',
      objectName: 'CORPNETS_5GHZ_WPA3',
      field: null,
    });
    // Drift events reference the new import row.
    expect(eventRows.every((row) => row.importId === summary.importId)).toBe(true);
  });
});

// --- Scenario 3: dispatch failure (all-or-nothing) --------------------------------

describe('runWlanImport — dispatch failure', () => {
  it('marks the import failed, persists the failed row, and leaves canonical tables untouched', async () => {
    seedAssignment();
    seedNoPriorImports();
    mockDispatch.mockResolvedValue({ ok: false, error: 'DO-NOT-LEAK dispatch transport detail' });

    const summary = await runWlanImport({ deviceId: DEVICE_ID, actor: ACTOR });

    expect(summary.status).toBe('failed');
    expect(summary.counts).toBeNull();
    expect(summary.drift).toBeNull();
    expect(summary.capturedAt).toBeNull();
    expect(summary.error).toContain('dispatch failed');
    expect(summary.error).toContain(DEVICE_ID);
    // The raw dispatch error string is never propagated into stored text.
    expect(summary.error).not.toContain('DO-NOT-LEAK');

    // All-or-nothing: no transaction, no canonical writes.
    expect(mockModule.db.transaction).not.toHaveBeenCalled();
    expect(capturedInserts).toHaveLength(0);
    expect(capturedDeletes).toHaveLength(0);

    // The failed import row is persisted outside the transaction path.
    expect(failedRowValues).toHaveLength(1);
    const row = failedRowValues[0]?.values;
    expect(row?.status).toBe('failed');
    expect(row?.deviceId).toBe(DEVICE_ID);
    expect(row?.snapshot).toBeNull();
    expect(row?.counts).toBeNull();
    expect(typeof row?.error).toBe('string');
  });
});

// --- Scenario 4: empty payload guard ----------------------------------------------

describe('runWlanImport — empty payload guard', () => {
  it('fails when the read returns empty families so a broken read cannot wipe the mirror', async () => {
    seedAssignment();
    seedNoPriorImports();
    seedDispatchOk(details({ logicalNetworks: [], radioProfiles: [], assignments: [] }));

    const summary = await runWlanImport({ deviceId: DEVICE_ID, actor: ACTOR });

    expect(summary.status).toBe('failed');
    expect(summary.error).toContain('empty');
    expect(mockModule.db.transaction).not.toHaveBeenCalled();
    expect(capturedInserts).toHaveLength(0);
    expect(capturedDeletes).toHaveLength(0);
    expect(failedRowValues).toHaveLength(1);
    expect(failedRowValues[0]?.values.status).toBe('failed');
  });
});

// --- Scenario 5: in-flight concurrency guard ---------------------------------------

describe('runWlanImport — in-flight guard', () => {
  it('rejects a concurrent import for the same device while the first is in flight', async () => {
    seedAssignment();
    seedNoPriorImports();
    let releaseDispatch: () => void = () => undefined;
    const gate = new Promise<void>((resolve) => {
      releaseDispatch = resolve;
    });
    mockDispatch.mockImplementation(async () => {
      await gate;
      return { ok: true, result: { success: true, details: details() } };
    });

    const first = runWlanImport({ deviceId: DEVICE_ID, actor: ACTOR });
    await expect(runWlanImport({ deviceId: DEVICE_ID, actor: ACTOR })).rejects.toThrow(
      /in flight/i,
    );

    releaseDispatch();
    const summary = await first;
    expect(summary.status).toBe('ok');

    // After settling, a new import for the same device is allowed again.
    const second = await runWlanImport({ deviceId: DEVICE_ID, actor: ACTOR });
    expect(second.status).toBe('ok');
  });
});

// --- Scenario 6: error text carries no payload -------------------------------------

describe('runWlanImport — error sanitization', () => {
  it('never writes payload material into the stored error text', async () => {
    seedAssignment();
    seedNoPriorImports();
    const payload = details();
    // BENIGN canary markers spread across the payload (never realistic
    // secret-shaped values).
    payload.logicalNetworks[0].vendorExt = { 'Continuation-Time': 'DO-NOT-LEAK-9f2' };
    payload.logicalNetworks[0].rawName = 'DO-NOT-LEAK-raw';
    payload.logicalNetworks[1].name = 'DO-NOT-LEAK-ssid';
    payload.radioProfiles[0].vendorExt = { Subbands: 'DO-NOT-LEAK-radio' };
    seedDispatchOk(payload);

    // Fail after mapping: the transaction throws with a canary in its message.
    mockModule.db.transaction.mockImplementationOnce(async () => {
      throw new Error('DO-NOT-LEAK-tx boom');
    });

    const summary = await runWlanImport({ deviceId: DEVICE_ID, actor: ACTOR });

    expect(summary.status).toBe('failed');
    expect(failedRowValues).toHaveLength(1);
    const stored = String(failedRowValues[0]?.values.error ?? '');
    expect(stored.length).toBeGreaterThan(0);
    expect(stored).toContain(DEVICE_ID);
    for (const canary of [
      'DO-NOT-LEAK-9f2',
      'DO-NOT-LEAK-raw',
      'DO-NOT-LEAK-ssid',
      'DO-NOT-LEAK-radio',
      'DO-NOT-LEAK-tx',
    ]) {
      expect(stored).not.toContain(canary);
    }
    expect(summary.error).not.toContain('DO-NOT-LEAK');
    // No partial canonical writes escaped the failed transaction.
    expect(capturedInserts).toHaveLength(0);
  });
});

// --- Missing plugin assignment -------------------------------------------------------

describe('runWlanImport — missing plugin assignment', () => {
  it('fails with a clear error when the device has no lancom-lcos assignment', async () => {
    mockModule.db.query.devicePlugins.findMany.mockResolvedValue([]);
    seedNoPriorImports();

    const summary = await runWlanImport({ deviceId: DEVICE_ID, actor: ACTOR });

    expect(summary.status).toBe('failed');
    expect(summary.error).toContain('assignment');
    expect(summary.error).toContain(DEVICE_ID);
    expect(mockDispatch).not.toHaveBeenCalled();
    expect(mockModule.db.transaction).not.toHaveBeenCalled();
    expect(failedRowValues).toHaveLength(1);
  });
});