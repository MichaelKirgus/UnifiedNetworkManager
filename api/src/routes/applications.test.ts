// Handler-seam tests for the Applications read API (Plan 1 Task 4). Same pattern
// as flows.ipHistory.test.ts: mock the DB module (so the ESM `uuid` package inside
// db.ts is never required under Jest's CJS runtime) and drive the exported handler
// seams directly with a fake req/res — no supertest, no live server.
jest.mock('uuid', () => ({ v4: () => '11111111-1111-4111-8111-111111111111' }));

const mockAppQuery = { findMany: jest.fn(), findFirst: jest.fn() };
const mockDeviceQuery = { findMany: jest.fn() };
const mockProfileQuery = { findMany: jest.fn() };
const mockPool = { query: jest.fn() };
const mockPoolTelemetry = { query: jest.fn() };

jest.mock('../db', () => ({
  db: {
    query: {
      applications: mockAppQuery,
      devices: mockDeviceQuery,
      appProfiles: mockProfileQuery,
    },
  },
  pool: mockPool,
  poolTelemetry: mockPoolTelemetry,
  // db.ts exports isTelemetrySplit as a module-level BOOLEAN constant — the
  // mock must match (a function would always be truthy).
  isTelemetrySplit: false,
}));

import { listApplications, getApplication, listAppProfiles, getApplicationLogs } from './applications';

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
  };
  return res;
}

function fakeReq(overrides: Record<string, unknown> = {}): any {
  return { params: {}, ...overrides };
}

describe('applications read routes', () => {
  beforeEach(() => {
    jest.clearAllMocks();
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