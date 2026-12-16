/**
 * Regression pin for the v0.29.0 devices-page outage:
 *   "Failed to load devices: bind message supplies 58 parameters, but
 *    prepared statement \"\" requires 1"
 *
 * latestTelemetryForPairs (devicePlugins.ts) queries the telemetry instance
 * with a SINGLE $1::text[] placeholder. node-postgres binds a `values` array
 * POSITIONALLY — passing the device-id array unwrapped expands it into N bind
 * parameters against a 1-parameter statement, which Postgres rejects as soon
 * as a device has ≥2 plugin assignments. The values argument MUST wrap the
 * array as one parameter: [deviceIds] (the pattern every other ANY($1) call
 * site in the repo uses).
 */
jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));

jest.mock('./db', () => {
  const telemetryQuery = jest.fn(async () => ({ rows: [] }));
  const devicePluginsFindMany = jest.fn(async (_opts?: unknown) => []);
  const pluginsFindMany = jest.fn(async () => []);
  return {
    __mock: { telemetryQuery, devicePluginsFindMany, pluginsFindMany },
    pool: { query: telemetryQuery, connect: jest.fn() },
    poolTelemetry: { query: telemetryQuery },
    dbTelemetry: {},
    db: {
      query: {
        devicePlugins: { findMany: devicePluginsFindMany },
        plugins: { findMany: pluginsFindMany },
      },
    },
  };
});

import { listAssignmentViewsForDevices } from './devicePlugins';

interface DbMocks {
  telemetryQuery: jest.Mock;
  devicePluginsFindMany: jest.Mock;
}
const mocks = (jest.requireMock('./db') as { __mock: DbMocks }).__mock;

describe('latestTelemetryForPairs bind-parameter contract', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    mocks.telemetryQuery.mockImplementation(async () => ({ rows: [] }));
    // db.query.devicePlugins.findMany serves two call sites inside
    // listAssignmentViewsForDevices: the assignment list (no `columns`
    // option) and the pair lookup in latestTelemetryForPairs (projects
    // columns). Route on that difference.
    mocks.devicePluginsFindMany.mockImplementation(async (opts?: { columns?: unknown }) =>
      opts?.columns
        ? [
            { deviceId: 'dev-a', pluginId: 'plug-1' },
            { deviceId: 'dev-b', pluginId: 'plug-2' },
          ]
        : [],
    );
  });

  it('passes the device-id array as ONE bind parameter matching the single $1 placeholder', async () => {
    const devices = [
      { id: 'dev-a' },
      { id: 'dev-b' },
    ] as unknown as Parameters<typeof listAssignmentViewsForDevices>[0];

    await listAssignmentViewsForDevices(devices);

    expect(mocks.telemetryQuery).toHaveBeenCalledTimes(1);
    const [sql, values] = mocks.telemetryQuery.mock.calls[0] as [string, unknown[]];

    // node-postgres binds `values` positionally: the array length MUST equal
    // the statement's highest $N, or Postgres rejects the Bind message with
    // "bind message supplies N parameters, but prepared statement requires M".
    const placeholders = Array.from(String(sql).matchAll(/\$(\d+)/g), (m) => Number(m[1]));
    const maxParam = Math.max(...placeholders);
    expect(values.length).toBe(maxParam);

    // The single parameter is the text[] for ANY($1::text[]): the array itself.
    expect(values[0]).toEqual(['dev-a', 'dev-b']);
  });
});