/**
 * Regression pins for `latestTelemetryForPairs` (devicePlugins.ts) — the
 * latest-telemetry enrichment behind GET /devices.
 *
 * 1. Bind-parameter contract (v0.29.0 devices-page outage):
 *      "Failed to load devices: bind message supplies 58 parameters, but
 *       prepared statement \"\" requires 1"
 *    node-postgres binds a `values` array POSITIONALLY — every element is
 *    exactly one parameter. The query takes TWO text[] parameters consumed by
 *    unnest() ($1 = deviceIds, $2 = pluginIds, parallel arrays), so values
 *    MUST be exactly [deviceIds, pluginIds] — never the arrays' contents.
 *
 * 2. Query shape (2026-12-19 perf regression): the tier-2 split rewrote this
 *    query into one `DISTINCT ON ... ORDER BY "deviceId", "pluginId",
 *    "collectedAt" DESC` statement. A mixed-direction ORDER BY cannot be
 *    served by the (deviceId, pluginId, collectedAt) btree index, so PG
 *    index-scans EVERY telemetry row of the in-scope devices and sorts it:
 *    measured 1.9 s on 300k rows; prod holds 3.77M rows / 8.8 GB → the
 *    Devices page stalled for minutes whenever the cache was cold or the DB
 *    was I/O-contended. The restored shape is ONE LATERAL index seek per
 *    (device, plugin) pair (measured 4.4 ms; cost flat in table size).
 *    Do not reintroduce DISTINCT ON / whole-table ORDER BY here.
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

const devices = [
  { id: 'dev-a' },
  { id: 'dev-b' },
] as unknown as Parameters<typeof listAssignmentViewsForDevices>[0];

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

  it('binds the parallel pair arrays as TWO wrapped parameters matching $1/$2', async () => {
    await listAssignmentViewsForDevices(devices);

    expect(mocks.telemetryQuery).toHaveBeenCalledTimes(1);
    const [sql, values] = mocks.telemetryQuery.mock.calls[0] as [string, unknown[]];

    // node-postgres binds `values` positionally: the array length MUST equal
    // the statement's highest $N, or Postgres rejects the Bind message with
    // "bind message supplies N parameters, but prepared statement requires M".
    const placeholders = Array.from(String(sql).matchAll(/\$(\d+)/g), (m) => Number(m[1]));
    const maxParam = Math.max(...placeholders);
    expect(values.length).toBe(maxParam);

    // $1 = unnest() device-id array, $2 = the PARALLEL plugin-id array —
    // each wrapped as one text[] parameter, in pair order.
    expect(values[0]).toEqual(['dev-a', 'dev-b']);
    expect(values[1]).toEqual(['plug-1', 'plug-2']);
  });

  it('uses per-pair LATERAL index seeks, not the whole-table DISTINCT ON scan', async () => {
    await listAssignmentViewsForDevices(devices);

    const [sql] = mocks.telemetryQuery.mock.calls[0] as [string, unknown[]];
    // Pair arrays enter via unnest($1, $2) — cross-instance safe (the pairs
    // live in the core instance, the snapshots in the tier-2 telemetry one).
    expect(sql).toMatch(/unnest\(\$1::text\[\],\s*\$2::text\[\]\)/);
    // One backward index seek per pair: ORDER BY collectedAt DESC LIMIT 1.
    expect(sql).toMatch(/LEFT JOIN LATERAL/);
    expect(sql).toMatch(/ORDER BY "collectedAt" DESC\s+LIMIT 1/);
    // The regression shape — full-table read + mixed-direction sort — must
    // never come back.
    expect(sql).not.toMatch(/DISTINCT ON/i);
  });

  it('skips pairs without a snapshot (all-NULL LATERAL rows) and keys by deviceId|pluginId', async () => {
    mocks.telemetryQuery.mockImplementation(async () => ({
      rows: [
        {
          deviceId: 'dev-a',
          pluginId: 'plug-1',
          metrics: '{"cpu":1}',
          metricDescriptors: null,
          collectedAt: '2026-12-19T00:00:00.000Z',
        },
        // dev-b|plug-2 has no telemetry yet → LEFT JOIN LATERAL yields NULLs.
        {
          deviceId: 'dev-b',
          pluginId: 'plug-2',
          metrics: null,
          metricDescriptors: null,
          collectedAt: null,
        },
      ],
    }));

    const { latestTelemetry } = await listAssignmentViewsForDevices(devices);

    expect(latestTelemetry.get('dev-a|plug-1')?.metrics).toBe('{"cpu":1}');
    expect(latestTelemetry.has('dev-b|plug-2')).toBe(false);
    expect(latestTelemetry.size).toBe(1);
  });
});