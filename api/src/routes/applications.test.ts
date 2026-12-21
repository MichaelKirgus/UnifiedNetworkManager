// Handler-seam tests for the Applications read API (Plan 1 Task 4). Same pattern
// as flows.ipHistory.test.ts: mock the DB module (so the ESM `uuid` package inside
// db.ts is never required under Jest's CJS runtime) and drive the exported handler
// seams directly with a fake req/res — no supertest, no live server.
jest.mock('uuid', () => ({ v4: () => '11111111-1111-4111-8111-111111111111' }));

const mockAppQuery = { findMany: jest.fn(), findFirst: jest.fn() };
const mockDeviceQuery = { findMany: jest.fn() };
const mockProfileQuery = { findMany: jest.fn() };

jest.mock('../db', () => ({
  db: {
    query: {
      applications: mockAppQuery,
      devices: mockDeviceQuery,
      appProfiles: mockProfileQuery,
    },
  },
  pool: {},
  poolTelemetry: {},
  isTelemetrySplit: () => false,
}));

import { listApplications, getApplication, listAppProfiles } from './applications';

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