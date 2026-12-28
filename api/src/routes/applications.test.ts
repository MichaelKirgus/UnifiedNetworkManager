// Handler-seam tests for the Applications read API (Plan 1 Task 4). Same pattern
// as flows.ipHistory.test.ts: mock the DB module (so the ESM `uuid` package inside
// db.ts is never required under Jest's CJS runtime) and drive the exported handler
// seams directly with a fake req/res — no supertest, no live server.
jest.mock('uuid', () => ({ v4: () => '11111111-1111-4111-8111-111111111111' }));

const mockAppQuery = { findMany: jest.fn(), findFirst: jest.fn() };
const mockDeviceQuery = { findMany: jest.fn() };
const mockProfileQuery = { findMany: jest.fn() };
const mockContainerQuery = { findMany: jest.fn() };
const mockPool = { query: jest.fn() };
const mockPoolTelemetry = { query: jest.fn() };
// Binding-route surfaces (per-app-bindings Task 2): the broker in
// ../applicationPlugins runs for real against these mocks.
const mockPluginQuery = { findFirst: jest.fn(), findMany: jest.fn() };
const mockSecretQuery = { findFirst: jest.fn(), findMany: jest.fn() };
const mockAppPluginQuery = { findFirst: jest.fn(), findMany: jest.fn() };
const mockInsert = jest.fn();
const mockUpdate = jest.fn();
const mockDelete = jest.fn();

jest.mock('../db', () => ({
  db: {
    query: {
      applications: mockAppQuery,
      devices: mockDeviceQuery,
      appProfiles: mockProfileQuery,
      containers: mockContainerQuery,
      plugins: mockPluginQuery,
      secrets: mockSecretQuery,
      applicationPlugins: mockAppPluginQuery,
    },
    insert: mockInsert,
    update: mockUpdate,
    delete: mockDelete,
  },
  pool: mockPool,
  poolTelemetry: mockPoolTelemetry,
  // db.ts exports isTelemetrySplit as a module-level BOOLEAN constant — the
  // mock must match (a function would always be truthy).
  isTelemetrySplit: false,
}));

import { readFileSync } from 'fs';
import { join } from 'path';
import {
  listApplications,
  getApplication,
  listAppProfiles,
  getApplicationLogs,
  getApplicationMetrics,
  listApplicationBindings,
  addApplicationBinding,
  updateApplicationBinding,
  removeApplicationBinding,
} from './applications';
import { requirePermission } from '../auth/middleware';

const NOW = '2026-12-21T00:00:00.000Z';

// A full applications row (matches the applications table columns).
const appRow = {
  id: 'a1',
  name: 'nextcloud',
  profileId: 'nextcloud',
  sourceKind: 'container',
  sourceDeviceId: 'd1',
  sourcePluginId: 'ix-truenas',
  sourceLocator: 'nextcloud',
  image: 'nextcloud:28',
  status: 'UNKNOWN',
  healthReasons: '[]',
  lastSeenAt: NOW,
  staleSince: null,
  extra: '{}',
  createdAt: NOW,
  updatedAt: NOW,
};

function fakeRes() {
  const res: any = {
    statusCode: 200,
    body: undefined as unknown,
    status(code: number) {
      res.statusCode = code;
      return res;
    },
    json(payload: unknown) {
      res.body = payload;
      return res;
    },
    // DELETE routes answer 204 with no body (res.status(204).send()).
    send(payload?: unknown) {
      if (payload !== undefined) res.body = payload;
      return res;
    },
  };
  return res;
}

function fakeReq(overrides: Record<string, unknown> = {}): any {
  return { params: {}, ...overrides };
}

describe('applications read routes', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    // Default: no live inventory rows (target fields degrade to empty/null).
    mockContainerQuery.findMany.mockResolvedValue([]);
  });

  it('listApplications serializes rows with resolved device/profile names', async () => {
    mockAppQuery.findMany.mockResolvedValue([appRow]);
    mockDeviceQuery.findMany.mockResolvedValue([{ id: 'd1', name: 'KIRGUSBANDE' }]);
    mockProfileQuery.findMany.mockResolvedValue([{ id: 'nextcloud', name: 'Nextcloud' }]);

    const res = fakeRes();
    await listApplications(fakeReq(), res);

    expect(res.statusCode).toBe(200);
    expect(res.body).toHaveLength(1);
    expect(res.body[0]).toMatchObject({
      id: 'a1',
      name: 'nextcloud',
      profileName: 'Nextcloud',
      deviceName: 'KIRGUSBANDE',
      status: 'UNKNOWN',
      healthReasons: [],
    });
  });

  // Plan 2 Task 8: healthReasons is emitted as a PARSED array (defensive —
  // malformed JSON or non-array payloads degrade to []), never raw text.
  it('listApplications emits parsed healthReasons; malformed JSON degrades to []', async () => {
    mockAppQuery.findMany.mockResolvedValue([
      appRow,
      {
        ...appRow,
        id: 'a2',
        status: 'UNHEALTHY',
        healthReasons:
          '[{"severity":"critical","message":"tcp check failed: 10.0.0.5:8081 — refused"}]',
      },
      { ...appRow, id: 'a3', status: 'UNHEALTHY', healthReasons: 'not json' },
      { ...appRow, id: 'a4', status: 'UNHEALTHY', healthReasons: '{"severity":"critical"}' },
      // Invalid entries (bad severity / missing severity / null) are dropped.
      {
        ...appRow,
        id: 'a5',
        status: 'UNHEALTHY',
        healthReasons: '[{"severity":"bogus","message":"x"},{"message":"no severity"},null]',
      },
    ]);
    mockDeviceQuery.findMany.mockResolvedValue([]);
    mockProfileQuery.findMany.mockResolvedValue([]);

    const res = fakeRes();
    await listApplications(fakeReq(), res);

    expect(res.statusCode).toBe(200);
    expect(res.body[0].healthReasons).toEqual([]);
    expect(res.body[1].healthReasons).toEqual([
      { severity: 'critical', message: 'tcp check failed: 10.0.0.5:8081 — refused' },
    ]);
    expect(res.body[2].healthReasons).toEqual([]); // malformed JSON
    expect(res.body[3].healthReasons).toEqual([]); // non-array payload
    expect(res.body[4].healthReasons).toEqual([]); // only invalid entries
  });

  it('getApplication 404s when the id is unknown', async () => {
    mockAppQuery.findFirst.mockResolvedValue(undefined);

    const res = fakeRes();
    await getApplication(fakeReq({ params: { id: 'nope' } }), res);

    expect(res.statusCode).toBe(404);
  });

  it('getApplication returns the serialized row when found', async () => {
    mockAppQuery.findFirst.mockResolvedValue(appRow);
    mockDeviceQuery.findMany.mockResolvedValue([{ id: 'd1', name: 'KIRGUSBANDE' }]);
    mockProfileQuery.findMany.mockResolvedValue([{ id: 'nextcloud', name: 'Nextcloud' }]);

    const res = fakeRes();
    await getApplication(fakeReq({ params: { id: 'a1' } }), res);

    expect(res.statusCode).toBe(200);
    expect(res.body).toMatchObject({ id: 'a1', deviceName: 'KIRGUSBANDE', profileName: 'Nextcloud', healthReasons: [] });
  });

  // Plan 2 Task 8: the detail seam carries healthReasons too (same parse).
  it('getApplication returns healthReasons', async () => {
    mockAppQuery.findFirst.mockResolvedValue({
      ...appRow,
      status: 'UNHEALTHY',
      healthReasons: '[{"severity":"warning","message":"exec check skipped: exec health disabled"}]',
    });
    mockDeviceQuery.findMany.mockResolvedValue([{ id: 'd1', name: 'KIRGUSBANDE' }]);
    mockProfileQuery.findMany.mockResolvedValue([{ id: 'nextcloud', name: 'Nextcloud' }]);

    const res = fakeRes();
    await getApplication(fakeReq({ params: { id: 'a1' } }), res);

    expect(res.statusCode).toBe(200);
    expect(res.body.healthReasons).toEqual([
      { severity: 'warning', message: 'exec check skipped: exec health disabled' },
    ]);
  });

  it('listAppProfiles returns builtin presets and merges DB rows', async () => {
    // DB has one user-created profile; builtins must still be present.
    mockProfileQuery.findMany.mockResolvedValue([
      {
        id: 'custom-app',
        name: 'Custom',
        kind: 'container',
        imageMatchers: '["^custom$"]',
        healthChecks: '[]',
        logSources: '[]',
        metrics: '[]',
        credentialSchema: '[]',
        builtin: false,
        extra: '{}',
        createdAt: NOW,
        updatedAt: NOW,
      },
    ]);

    const res = fakeRes();
    await listAppProfiles(fakeReq(), res);

    expect(res.statusCode).toBe(200);
    expect(Array.isArray(res.body)).toBe(true);
    expect(res.body.some((p: any) => p.id === 'nextcloud')).toBe(true); // builtin present
    const custom = res.body.find((p: any) => p.id === 'custom-app');
    expect(custom).toBeDefined();
    expect(custom.imageMatchers).toEqual(['^custom$']); // JSON text parsed to array
  });
});

// --- Plan 3 Task 10: GET /applications/:id/logs ---------------------------------
// Raw-SQL read over app_log_micro (raw DDL, not Drizzle) against the active
// pool; keyset cursor on tsMs DESC; limit+1 fetch to determine hasMore.

const logRow = {
  id: 'row1',
  tsMs: '1797880899000', // pg returns BIGINT as string — handler must coerce
  applicationId: 'a1',
  deviceId: null,
  pluginId: null,
  level: 'info',
  srcIp: '10.0.0.1',
  user: null,
  method: 'GET',
  path: '/index.html',
  status: 200, // pg INT4 → number
  bytes: '612', // BIGINT → string
  message: '10.0.0.1 jsmith GET 200',
  extra: '{}',
};

describe('getApplicationLogs (Plan 3 Task 10)', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    mockAppQuery.findFirst.mockResolvedValue({ id: 'a1' });
  });

  it('404s for an unknown application and never queries the log table', async () => {
    mockAppQuery.findFirst.mockResolvedValue(undefined);
    const res = fakeRes();
    await getApplicationLogs(fakeReq({ params: { id: 'nope' }, query: {} }), res);
    expect(res.statusCode).toBe(404);
    expect(mockPool.query).not.toHaveBeenCalled();
  });

  it('queries app_log_micro tsMs DESC, fetches limit+1, trims and reports hasMore', async () => {
    mockPool.query.mockResolvedValue({ rows: [logRow, logRow, logRow] });
    const res = fakeRes();
    await getApplicationLogs(fakeReq({ params: { id: 'a1' }, query: { limit: '2' } }), res);

    expect(res.statusCode).toBe(200);
    const call = mockPool.query.mock.calls[0]!;
    const sql = call[0] as string;
    expect(sql).toContain('FROM app_log_micro');
    expect(sql).toContain('"applicationId" = $1');
    expect(sql).toContain('ORDER BY "tsMs" DESC');
    const params = call[1] as unknown[];
    expect(params[0]).toBe('a1');
    expect(params[params.length - 1]).toBe(3); // limit 2 + 1 probe row
    expect(res.body.rows).toHaveLength(2);
    expect(res.body.hasMore).toBe(true);
    // BIGINT strings coerced to numbers in the emitted rows
    expect(res.body.rows[0].tsMs).toBe(1797880899000);
    expect(res.body.rows[0].bytes).toBe(612);
    expect(res.body.nextBefore).toBe(1797880899000);
  });

  it('defaults limit to 100 and caps at 1000', async () => {
    mockPool.query.mockResolvedValue({ rows: [] });
    await getApplicationLogs(fakeReq({ params: { id: 'a1' }, query: {} }), fakeRes());
    let params = mockPool.query.mock.calls[0]![1] as unknown[];
    expect(params[params.length - 1]).toBe(101); // 100 + 1

    mockPool.query.mockClear();
    await getApplicationLogs(fakeReq({ params: { id: 'a1' }, query: { limit: '5000' } }), fakeRes());
    params = mockPool.query.mock.calls[0]![1] as unknown[];
    expect(params[params.length - 1]).toBe(1001); // capped at 1000 + 1
  });

  it('passes from/to/level/before filters through as bound params', async () => {
    mockPool.query.mockResolvedValue({ rows: [] });
    await getApplicationLogs(
      fakeReq({
        params: { id: 'a1' },
        query: { from: '1797800000000', to: '1797900000000', level: 'error', before: '1797880899000' },
      }),
      fakeRes(),
    );
    const call = mockPool.query.mock.calls[0]!;
    const sql = call[0] as string;
    expect(sql).toContain('"tsMs" >= $2');
    expect(sql).toContain('"tsMs" <= $3');
    expect(sql).toContain('level = $4');
    expect(sql).toContain('"tsMs" < $5');
    const params = call[1] as unknown[];
    expect(params).toEqual([
      'a1',
      1797800000000,
      1797900000000,
      'error',
      1797880899000,
      101, // default limit + 1
    ]);
  });

  it('accepts ISO timestamps for from/to and ignores invalid levels', async () => {
    mockPool.query.mockResolvedValue({ rows: [] });
    await getApplicationLogs(
      fakeReq({
        params: { id: 'a1' },
        query: { from: '2026-12-20T00:00:00.000Z', level: 'bogus-level' },
      }),
      fakeRes(),
    );
    const call = mockPool.query.mock.calls[0]!;
    const sql = call[0] as string;
    const params = call[1] as unknown[];
    expect(sql).toContain('"tsMs" >= $2');
    expect(sql).not.toContain('level = $'); // invalid level → ignored
    expect(params[1]).toBe(Date.parse('2026-12-20T00:00:00.000Z'));
  });

  it('q becomes a parameterized, LIKE-escaped ILIKE pattern', async () => {
    mockPool.query.mockResolvedValue({ rows: [] });
    await getApplicationLogs(fakeReq({ params: { id: 'a1' }, query: { q: '100%_done' } }), fakeRes());
    const call = mockPool.query.mock.calls[0]!;
    expect(call[0] as string).toContain('message ILIKE $2');
    const params = call[1] as unknown[];
    expect(params[1]).toBe('%100\\%\\_done%');
  });

  it('empty result → rows [], nextBefore null, hasMore false', async () => {
    mockPool.query.mockResolvedValue({ rows: [] });
    const res = fakeRes();
    await getApplicationLogs(fakeReq({ params: { id: 'a1' }, query: {} }), res);
    expect(res.statusCode).toBe(200);
    expect(res.body).toEqual({ rows: [], nextBefore: null, hasMore: false });
  });

  it('single page (no trim) reports hasMore false and nextBefore from the last row', async () => {
    mockPool.query.mockResolvedValue({ rows: [logRow] });
    const res = fakeRes();
    await getApplicationLogs(fakeReq({ params: { id: 'a1' }, query: { limit: '1' } }), res);
    expect(res.body.rows).toHaveLength(1);
    expect(res.body.hasMore).toBe(false);
    expect(res.body.nextBefore).toBe(1797880899000);
  });
});

describe('getApplicationMetrics (Plan 3b Task 5)', () => {
  beforeEach(() => {
    jest.clearAllMocks();
  });

  const metricRow = (over: Record<string, unknown> = {}) => ({
    collectedAt: '2026-12-21T12:00:00.000Z',
    metrics: '{"up":1,"load":0.52}',
    ...over,
  });

  it('404s for an unknown application and never queries the metrics table', async () => {
    mockAppQuery.findFirst.mockResolvedValue(undefined);
    const res = fakeRes();
    await getApplicationMetrics(fakeReq({ params: { id: 'nope' }, query: {} }), res);
    expect(res.statusCode).toBe(404);
    expect(mockPool.query).not.toHaveBeenCalled();
  });

  it('queries app_metric_samples collectedAt DESC on the core pool with bound params', async () => {
    mockAppQuery.findFirst.mockResolvedValue(appRow);
    mockPool.query.mockResolvedValue({ rows: [metricRow()] });
    const res = fakeRes();
    await getApplicationMetrics(fakeReq({ params: { id: 'a1' }, query: {} }), res);
    expect(res.statusCode).toBe(200);
    const [sql, params] = mockPool.query.mock.calls[0]!;
    expect(sql).toContain('FROM app_metric_samples');
    expect(sql).toContain('ORDER BY "collectedAt" DESC');
    expect(params[0]).toBe('a1');
    // Default limit 120 → probe row limit+1 = 121 as the final param.
    expect(params[params.length - 1]).toBe(121);
    expect(res.body.rows).toEqual([{ collectedAt: '2026-12-21T12:00:00.000Z', metrics: { up: 1, load: 0.52 } }]);
    expect(res.body.hasMore).toBe(false);
  });

  it('caps limit at 1000 and honors explicit limits', async () => {
    mockAppQuery.findFirst.mockResolvedValue(appRow);
    mockPool.query.mockResolvedValue({ rows: [] });
    await getApplicationMetrics(fakeReq({ params: { id: 'a1' }, query: { limit: '5000' } }), fakeRes());
    expect(mockPool.query.mock.calls[0]![1].slice(-1)[0]).toBe(1001);
    await getApplicationMetrics(fakeReq({ params: { id: 'a1' }, query: { limit: '50' } }), fakeRes());
    expect(mockPool.query.mock.calls[1]![1].slice(-1)[0]).toBe(51);
  });

  it('normalizes from/to into ISO strings and ignores invalid ones', async () => {
    mockAppQuery.findFirst.mockResolvedValue(appRow);
    mockPool.query.mockResolvedValue({ rows: [] });
    await getApplicationMetrics(
      fakeReq({ params: { id: 'a1' }, query: { from: '2026-12-21T00:00:00Z', to: 'garbage' } }),
      fakeRes(),
    );
    const [sql, params] = mockPool.query.mock.calls[0]!;
    expect(sql).toContain('"collectedAt" >= $2');
    expect(sql).not.toContain('"collectedAt" <=');
    expect(params).toContain('2026-12-21T00:00:00.000Z');
    expect(params).not.toContain('garbage');
  });

  it('skips rows with malformed metrics JSON instead of failing the page', async () => {
    mockAppQuery.findFirst.mockResolvedValue(appRow);
    mockPool.query.mockResolvedValue({
      rows: [metricRow(), metricRow({ metrics: 'not json' }), metricRow({ metrics: '[1,2]' })],
    });
    const res = fakeRes();
    await getApplicationMetrics(fakeReq({ params: { id: 'a1' }, query: {} }), res);
    expect(res.body.rows).toHaveLength(1);
    expect(res.body.rows[0].metrics).toEqual({ up: 1, load: 0.52 });
  });

  it('empty result → rows [], hasMore false', async () => {
    mockAppQuery.findFirst.mockResolvedValue(appRow);
    mockPool.query.mockResolvedValue({ rows: [] });
    const res = fakeRes();
    await getApplicationMetrics(fakeReq({ params: { id: 'a1' }, query: {} }), res);
    expect(res.body).toEqual({ rows: [], hasMore: false });
  });

  it('probe row beyond the limit reports hasMore true and trims the page', async () => {
    mockAppQuery.findFirst.mockResolvedValue(appRow);
    mockPool.query.mockResolvedValue({
      rows: [metricRow({ collectedAt: '2026-12-21T12:02:00.000Z' }), metricRow({ collectedAt: '2026-12-21T12:01:00.000Z' })],
    });
    const res = fakeRes();
    await getApplicationMetrics(fakeReq({ params: { id: 'a1' }, query: { limit: '1' } }), res);
    expect(res.body.rows).toHaveLength(1);
    expect(res.body.hasMore).toBe(true);
  });
});

// --- per-app-bindings Task 2: binding-route fixtures -------------------------

const pluginRow = {
  id: 'p1',
  name: 'nginxproxymanager',
  credentialSlots: JSON.stringify([{ name: 'token', secretTypes: ['apiKey'] }]),
};
const secretRow = { id: 's1', label: 'Primary API credential', type: 'apiKey' };
const otherSecretRow = { id: 's2', label: 'Secondary credential', type: 'usernamePassword' };

// One application_plugins row: primary secret s1, extra slot 'token' → s1.
const bindingRow = {
  id: 'b1',
  applicationId: 'a1',
  pluginId: 'p1',
  secretId: 's1',
  extraCredentials: JSON.stringify({ token: 's1' }),
  isPrimary: false,
  order: 0,
  createdAt: NOW,
};

describe('application plugin binding routes', () => {
  beforeEach(() => {
    jest.clearAllMocks();
  });

  it('GET 200 lists bindings enriched with plugin name, secret label and slot chips', async () => {
    mockAppQuery.findFirst.mockResolvedValue(appRow);
    mockAppPluginQuery.findMany.mockResolvedValue([bindingRow]);
    mockPluginQuery.findMany.mockResolvedValue([pluginRow]);
    mockSecretQuery.findMany.mockResolvedValue([secretRow]);
    const res = fakeRes();
    await listApplicationBindings(fakeReq({ params: { id: 'a1' } }), res);
    expect(res.statusCode).toBe(200);
    expect(res.body).toEqual([
      {
        id: 'b1',
        applicationId: 'a1',
        pluginId: 'p1',
        secretId: 's1',
        extraCredentials: { token: 's1' },
        createdAt: NOW,
        pluginName: 'nginxproxymanager',
        secretLabel: 'Primary API credential',
        slots: [{ name: 'token', secretLabel: 'Primary API credential', bound: true }],
      },
    ]);
  });

  it('GET with no bindings → 200 []', async () => {
    mockAppQuery.findFirst.mockResolvedValue(appRow);
    mockAppPluginQuery.findMany.mockResolvedValue([]);
    const res = fakeRes();
    await listApplicationBindings(fakeReq({ params: { id: 'a1' } }), res);
    expect(res.statusCode).toBe(200);
    expect(res.body).toEqual([]);
  });

  it('GET unknown application → 404', async () => {
    mockAppQuery.findFirst.mockResolvedValue(undefined);
    const res = fakeRes();
    await listApplicationBindings(fakeReq({ params: { id: 'nope' } }), res);
    expect(res.statusCode).toBe(404);
    expect(res.body).toEqual({ error: 'Application not found' });
  });

  it('POST 201 creates the binding and returns the plain row', async () => {
    mockAppQuery.findFirst.mockResolvedValue(appRow);
    mockPluginQuery.findFirst.mockResolvedValue(pluginRow);
    mockSecretQuery.findFirst.mockResolvedValue(secretRow);
    // First findFirst = duplicate check (miss); second = re-fetch after insert.
    mockAppPluginQuery.findFirst
      .mockResolvedValueOnce(undefined)
      .mockResolvedValueOnce(bindingRow);
    const values = jest.fn().mockResolvedValue(undefined);
    mockInsert.mockReturnValue({ values });
    const res = fakeRes();
    await addApplicationBinding(
      fakeReq({ params: { id: 'a1' }, body: { pluginId: 'p1', secretId: 's1' } }),
      res,
    );
    expect(res.statusCode).toBe(201);
    expect(res.body).toEqual({
      id: 'b1',
      applicationId: 'a1',
      pluginId: 'p1',
      secretId: 's1',
      extraCredentials: { token: 's1' },
      createdAt: NOW,
    });
    expect(values).toHaveBeenCalledWith(
      expect.objectContaining({ applicationId: 'a1', pluginId: 'p1', secretId: 's1' }),
    );
  });

  it('POST with empty-string secretId → 201, NULL credentials, no secret lookup', async () => {
    mockAppQuery.findFirst.mockResolvedValue(appRow);
    mockPluginQuery.findFirst.mockResolvedValue(pluginRow);
    mockAppPluginQuery.findFirst
      .mockResolvedValueOnce(undefined)
      .mockResolvedValueOnce({ ...bindingRow, secretId: null });
    const values = jest.fn().mockResolvedValue(undefined);
    mockInsert.mockReturnValue({ values });
    const res = fakeRes();
    await addApplicationBinding(
      fakeReq({ params: { id: 'a1' }, body: { pluginId: 'p1', secretId: '' } }),
      res,
    );
    expect(res.statusCode).toBe(201);
    expect(mockSecretQuery.findFirst).not.toHaveBeenCalled();
    expect(values).toHaveBeenCalledWith(expect.objectContaining({ secretId: null }));
    expect(res.body.secretId).toBeNull();
  });

  it('POST without pluginId → 400', async () => {
    const res = fakeRes();
    await addApplicationBinding(fakeReq({ params: { id: 'a1' }, body: {} }), res);
    expect(res.statusCode).toBe(400);
    expect(res.body).toEqual({ error: '"pluginId" is required' });
    expect(mockInsert).not.toHaveBeenCalled();
  });

  it('POST duplicate (application, plugin) → 409', async () => {
    mockAppQuery.findFirst.mockResolvedValue(appRow);
    mockPluginQuery.findFirst.mockResolvedValue(pluginRow);
    mockAppPluginQuery.findFirst.mockResolvedValue(bindingRow);
    const res = fakeRes();
    await addApplicationBinding(fakeReq({ params: { id: 'a1' }, body: { pluginId: 'p1' } }), res);
    expect(res.statusCode).toBe(409);
    expect(res.body).toEqual({ error: 'Plugin is already bound to this application' });
    expect(mockInsert).not.toHaveBeenCalled();
  });

  it('POST extraCredentials with a mismatched secret type → 400 naming the allowed types', async () => {
    mockAppQuery.findFirst.mockResolvedValue(appRow);
    mockPluginQuery.findFirst.mockResolvedValue(pluginRow); // slot 'token' allows apiKey
    mockSecretQuery.findFirst.mockResolvedValue(otherSecretRow); // s2 is usernamePassword
    const res = fakeRes();
    await addApplicationBinding(
      fakeReq({
        params: { id: 'a1' },
        body: { pluginId: 'p1', extraCredentials: { token: 's2' } },
      }),
      res,
    );
    expect(res.statusCode).toBe(400);
    expect(res.body.error).toContain('requires a secret of type apiKey');
    expect(mockInsert).not.toHaveBeenCalled();
  });

  it('POST unknown plugin → 404', async () => {
    mockAppQuery.findFirst.mockResolvedValue(appRow);
    mockPluginQuery.findFirst.mockResolvedValue(undefined);
    const res = fakeRes();
    await addApplicationBinding(fakeReq({ params: { id: 'a1' }, body: { pluginId: 'nope' } }), res);
    expect(res.statusCode).toBe(404);
    expect(res.body).toEqual({ error: 'Referenced plugin not found' });
  });

  it('PATCH 200 swaps the credential source', async () => {
    mockAppQuery.findFirst.mockResolvedValue(appRow);
    // First findFirst = existence check; second = re-fetch after update.
    mockAppPluginQuery.findFirst
      .mockResolvedValueOnce(bindingRow)
      .mockResolvedValueOnce({ ...bindingRow, secretId: 's2' });
    mockSecretQuery.findFirst.mockResolvedValue(otherSecretRow);
    const set = jest.fn().mockReturnValue({ where: jest.fn().mockResolvedValue(undefined) });
    mockUpdate.mockReturnValue({ set });
    const res = fakeRes();
    await updateApplicationBinding(
      fakeReq({ params: { id: 'a1', pluginId: 'p1' }, body: { secretId: 's2' } }),
      res,
    );
    expect(res.statusCode).toBe(200);
    expect(res.body.secretId).toBe('s2');
    expect(set).toHaveBeenCalledWith({ secretId: 's2' });
  });

  it('PATCH with empty-string secretId → 200 clears credentials, no secret lookup', async () => {
    mockAppQuery.findFirst.mockResolvedValue(appRow);
    mockAppPluginQuery.findFirst
      .mockResolvedValueOnce(bindingRow)
      .mockResolvedValueOnce({ ...bindingRow, secretId: null });
    const set = jest.fn().mockReturnValue({ where: jest.fn().mockResolvedValue(undefined) });
    mockUpdate.mockReturnValue({ set });
    const res = fakeRes();
    await updateApplicationBinding(
      fakeReq({ params: { id: 'a1', pluginId: 'p1' }, body: { secretId: '' } }),
      res,
    );
    expect(res.statusCode).toBe(200);
    expect(mockSecretQuery.findFirst).not.toHaveBeenCalled();
    expect(set).toHaveBeenCalledWith({ secretId: null });
    expect(res.body.secretId).toBeNull();
  });

  it('PATCH unbound plugin → 404', async () => {
    mockAppQuery.findFirst.mockResolvedValue(appRow);
    mockAppPluginQuery.findFirst.mockResolvedValue(undefined);
    const res = fakeRes();
    await updateApplicationBinding(
      fakeReq({ params: { id: 'a1', pluginId: 'p1' }, body: { secretId: 's2' } }),
      res,
    );
    expect(res.statusCode).toBe(404);
    expect(res.body).toEqual({ error: 'Plugin is not bound to this application' });
  });

  it('DELETE 204 removes the binding', async () => {
    mockAppQuery.findFirst.mockResolvedValue(appRow);
    mockAppPluginQuery.findFirst.mockResolvedValue(bindingRow);
    const where = jest.fn().mockResolvedValue(undefined);
    mockDelete.mockReturnValue({ where });
    const res = fakeRes();
    await removeApplicationBinding(fakeReq({ params: { id: 'a1', pluginId: 'p1' } }), res);
    expect(res.statusCode).toBe(204);
    expect(where).toHaveBeenCalled();
  });

  it('DELETE unbound plugin → 404', async () => {
    mockAppQuery.findFirst.mockResolvedValue(appRow);
    mockAppPluginQuery.findFirst.mockResolvedValue(undefined);
    const res = fakeRes();
    await removeApplicationBinding(fakeReq({ params: { id: 'a1', pluginId: 'p1' } }), res);
    expect(res.statusCode).toBe(404);
    expect(res.body).toEqual({ error: 'Plugin is not bound to this application' });
  });
});

describe('application binding route permissions', () => {
  it('pins the read route to apps:read behind requireAuth', () => {
    const src = readFileSync(join(__dirname, 'applications.ts'), 'utf8');
    expect(src).toMatch(
      /router\.get\(\s*'\/applications\/:id\/plugins',\s*requireAuth,\s*requirePermission\('apps:read'\),\s*listApplicationBindings,?\s*\)/,
    );
  });

  it('pins every binding mutation to apps:write behind requireAuth', () => {
    const src = readFileSync(join(__dirname, 'applications.ts'), 'utf8');
    expect(src).toMatch(
      /router\.post\(\s*'\/applications\/:id\/plugins',\s*requireAuth,\s*requirePermission\('apps:write'\),\s*addApplicationBinding,?\s*\)/,
    );
    expect(src).toMatch(
      /router\.patch\(\s*'\/applications\/:id\/plugins\/:pluginId',\s*requireAuth,\s*requirePermission\('apps:write'\),\s*updateApplicationBinding,?\s*\)/,
    );
    expect(src).toMatch(
      /router\.delete\(\s*'\/applications\/:id\/plugins\/:pluginId',\s*requireAuth,\s*requirePermission\('apps:write'\),\s*removeApplicationBinding,?\s*\)/,
    );
  });

  it('an apps:read-only role passes the read gate and is rejected on mutations', () => {
    const readOnly = fakeReq({ user: { permissions: ['apps:read'] } });
    const resRead = fakeRes();
    const nextRead = jest.fn();
    requirePermission('apps:read')(readOnly, resRead, nextRead);
    expect(nextRead).toHaveBeenCalled();

    const resWrite = fakeRes();
    const nextWrite = jest.fn();
    requirePermission('apps:write')(readOnly, resWrite, nextWrite);
    expect(resWrite.statusCode).toBe(403);
    expect(resWrite.body).toEqual({ error: 'Missing required permission: apps:write' });
    expect(nextWrite).not.toHaveBeenCalled();
  });
});

// --- Task 4 (app-health-usability): live-inventory target fields on the
// serialized application (containers join keyed deviceId/pluginId/name). ---
describe('application target fields (inventory join)', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    mockContainerQuery.findMany.mockResolvedValue([]);
  });

  const containerRow = {
    deviceId: 'd1',
    pluginId: 'ix-truenas',
    name: 'nextcloud',
    state: 'RUNNING',
    extra: JSON.stringify({ ips: ['10.0.0.5'], ports: [], exposedPorts: [8080] }),
  };

  it('listApplications includes live inventory target fields', async () => {
    mockAppQuery.findMany.mockResolvedValue([appRow]);
    mockDeviceQuery.findMany.mockResolvedValue([{ id: 'd1', name: 'KIRGUSBANDE' }]);
    mockProfileQuery.findMany.mockResolvedValue([]);
    mockContainerQuery.findMany.mockResolvedValue([containerRow]);

    const res = fakeRes();
    await listApplications(fakeReq(), res);

    expect(res.body[0]).toMatchObject({
      ips: ['10.0.0.5'],
      ports: [],
      exposedPorts: ['8080'],
      containerState: 'RUNNING',
    });
  });

  it('apps without a matching container row degrade to empty arrays and null state', async () => {
    mockAppQuery.findMany.mockResolvedValue([appRow]);
    mockDeviceQuery.findMany.mockResolvedValue([]);
    mockProfileQuery.findMany.mockResolvedValue([]);
    // No containers row for (d1, ix-truenas, nextcloud) — default [].

    const res = fakeRes();
    await listApplications(fakeReq(), res);

    expect(res.body[0]).toMatchObject({ ips: [], ports: [], exposedPorts: [], containerState: null });
  });

  it('getApplication carries the same target fields', async () => {
    mockAppQuery.findFirst.mockResolvedValue(appRow);
    mockDeviceQuery.findMany.mockResolvedValue([{ id: 'd1', name: 'KIRGUSBANDE' }]);
    mockProfileQuery.findMany.mockResolvedValue([]);
    mockContainerQuery.findMany.mockResolvedValue([containerRow]);

    const res = fakeRes();
    await getApplication(fakeReq({ id: 'a1' }), res);

    expect(res.body).toMatchObject({
      ips: ['10.0.0.5'],
      ports: [],
      exposedPorts: ['8080'],
      containerState: 'RUNNING',
    });
  });
});