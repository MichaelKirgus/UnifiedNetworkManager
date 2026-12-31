/**
 * Normalization pin for the workload-access descriptor (App Observability
 * Plan 2, Task 1): the /discover `workloadAccess` advertisement must be
 * well-formed before discovery caches it in plugins.workloadAccessDescriptor
 * — a malformed descriptor (non-boolean primitive) is rejected (normalized to
 * absent), so garbage never enters the cache and never wipes a previously
 * valid one (the caller's only-overwrite-when-valid guard). Mirrors the
 * normalizeCredentialSlots house pattern; pure function test — no DB, no HTTP.
 *
 * The second describe block pins the discovery persistence guard for the
 * plugin-declared healthChecks catalog (device-health-catalog plan, Task 4):
 * the catalog rides the /discover payload through normalizeDiscoverPayload
 * into upsertPlugin and is persisted under the SAME descriptor-guard the
 * metrics/actions catalogs use — only when this discovery source actually
 * carries a non-empty, well-formed array. A descriptor-less upsert (the mDNS
 * TXT path) must NEVER wipe a catalog set by the HTTP polling path, and an
 * all-malformed array must persist NULL — never store '[]'. DB-mocking
 * conventions follow applicationPlugins.test.ts (handler seams, no supertest).
 */
import { normalizeWorkloadAccessDescriptor } from '../types/workloadAccess';

jest.mock('bonjour-service', () => ({ Bonjour: jest.fn() }));
jest.mock('../db', () => ({
  db: {
    query: { plugins: { findFirst: jest.fn() } },
    insert: jest.fn(),
    update: jest.fn(),
  },
  backfillAdminRole: jest.fn(),
  backfillAdminPermissions: jest.fn(),
  recordPermissionSources: jest.fn(),
}));
jest.mock('../utils/pluginHttp', () => ({
  probePluginEndpoint: jest.fn(),
  removePluginTransport: jest.fn(),
  setPluginTransport: jest.fn(),
}));
jest.mock('../systemSettings', () => ({ getEffectiveSettingValue: jest.fn() }));
jest.mock('../workers/trigger', () => ({
  registerWorkerTrigger: jest.fn(),
  unregisterWorkerTrigger: jest.fn(),
}));
jest.mock('../workers/stats', () => ({
  setWorkerSchedule: jest.fn(),
  trackBeat: jest.fn(),
}));

import { db } from '../db';
import { normalizeDiscoverPayload, upsertPluginIdentity } from './discovery';

describe('normalizeWorkloadAccessDescriptor', () => {
  it('normalizes a well-formed descriptor (the docker/ix-truenas/generic-ssh advertisement)', () => {
    expect(normalizeWorkloadAccessDescriptor({ resolve: true, logs: false, files: false, exec: true }))
      .toEqual({ resolve: true, logs: false, files: false, exec: true });
  });

  it('defaults missing flags to false (a resolve-only plugin is valid)', () => {
    expect(normalizeWorkloadAccessDescriptor({ resolve: true }))
      .toEqual({ resolve: true, logs: false, files: false, exec: false });
  });

  it('rejects a non-boolean primitive (the whole descriptor → absent)', () => {
    expect(normalizeWorkloadAccessDescriptor({ resolve: 'yes', logs: false, files: false, exec: true })).toBeNull();
    expect(normalizeWorkloadAccessDescriptor({ resolve: true, logs: 0, files: false, exec: true })).toBeNull();
  });

  it('rejects non-object advertisements (array/string/null/number → absent)', () => {
    expect(normalizeWorkloadAccessDescriptor([{ resolve: true }])).toBeNull();
    expect(normalizeWorkloadAccessDescriptor('workloadAccess')).toBeNull();
    expect(normalizeWorkloadAccessDescriptor(null)).toBeNull();
    expect(normalizeWorkloadAccessDescriptor(undefined)).toBeNull();
    expect(normalizeWorkloadAccessDescriptor(42)).toBeNull();
  });
});

/**
 * Discovery persistence guard for the plugin-declared healthChecks catalog
 * (device-health-catalog plan, Task 4). Same-guard idiom as metrics/actions:
 * persist only when the discovery source carries a non-empty descriptor
 * array; sanitize via parseHealthCheckDescriptors first; an all-malformed
 * array persists NULL (never '[]'); a descriptor-less upsert (mDNS TXT path)
 * leaves the column untouched.
 */
describe('upsertPlugin healthChecks descriptor-guard', () => {
  const mockDb = db as unknown as {
    query: { plugins: { findFirst: jest.Mock } };
    insert: jest.Mock;
    update: jest.Mock;
  };
  const updateSet = jest.fn();
  const updateWhere = jest.fn();
  const insertValues = jest.fn();

  const HEALTH_CHECKS = [
    { id: 'cpu_temp', label: 'CPU temperature', defaultSeverity: 'critical' },
    { id: 'fan_speed', label: 'Fan speed', defaultSeverity: 'warning' },
  ];

  const identity = (overrides: Record<string, unknown> = {}) => ({
    uuid: 'plug-1',
    name: 'lx-firmware',
    version: '1.0.0',
    vendors: ['TrueNAS'],
    capabilities: [],
    endpoint: 'http://plugin-host:9100',
    authType: 'none',
    ...overrides,
  });

  beforeEach(() => {
    jest.clearAllMocks();
    mockDb.query.plugins.findFirst.mockResolvedValue(null);
    mockDb.update.mockReturnValue({ set: updateSet.mockReturnValue({ where: updateWhere }) });
    mockDb.insert.mockReturnValue({ values: insertValues });
  });

  it('persists the healthChecks catalog from the discovery identity', async () => {
    // The catalog rides the raw /discover payload through normalizeDiscoverPayload.
    const normalized = normalizeDiscoverPayload({ uuid: 'plug-1', healthChecks: HEALTH_CHECKS }, 'http://plugin-host:9100');
    await upsertPluginIdentity(normalized!);
    expect(insertValues).toHaveBeenCalledWith(
      expect.objectContaining({ healthChecks: JSON.stringify(HEALTH_CHECKS) }),
    );
  });

  it('descriptor-less upsert never wipes an existing healthChecks catalog', async () => {
    // Review Focus 5: a second upsert with healthChecks undefined (the mDNS TXT
    // path carries no catalog) must leave the stored column unchanged — the
    // update payload must not mention healthChecks at all.
    mockDb.query.plugins.findFirst.mockResolvedValue({
      id: 'plug-1',
      endpoint: 'http://plugin-host:9100',
      healthChecks: JSON.stringify(HEALTH_CHECKS),
      actionDescriptors: null,
    });
    await upsertPluginIdentity(identity());
    expect(updateSet).toHaveBeenCalledTimes(1);
    const payload = updateSet.mock.calls[0][0] as Record<string, unknown>;
    expect(payload).not.toHaveProperty('healthChecks');
  });

  it('malformed descriptor entries are dropped at persistence time', async () => {
    // One valid + one all-malformed entry (bad severity, missing label): only
    // the valid one is stored, sanitized by parseHealthCheckDescriptors.
    const raw = [
      { id: 'a', label: 'A', defaultSeverity: 'fatal' }, // invalid severity → dropped
      { id: 'b', defaultSeverity: 'warning' }, // missing label → dropped
      { id: 'ok', label: 'OK', defaultSeverity: 'warning', group: 'hardware' },
    ];
    const normalized = normalizeDiscoverPayload({ uuid: 'plug-1', healthChecks: raw }, 'http://plugin-host:9100');
    await upsertPluginIdentity(normalized!);
    expect(insertValues).toHaveBeenCalledWith(
      expect.objectContaining({ healthChecks: JSON.stringify([{ id: 'ok', label: 'OK', defaultSeverity: 'warning', group: 'hardware' }]) }),
    );
    // An all-malformed array parses to [] → treated as "no catalog": NULL, never '[]'.
    insertValues.mockClear();
    mockDb.query.plugins.findFirst.mockResolvedValue(null);
    const allMalformed = normalizeDiscoverPayload(
      { uuid: 'plug-1', healthChecks: [{ id: 'x', label: 'X', defaultSeverity: 'nope' }] },
      'http://plugin-host:9100',
    );
    await upsertPluginIdentity(allMalformed!);
    expect(insertValues).toHaveBeenCalledWith(expect.objectContaining({ healthChecks: null }));
  });
});