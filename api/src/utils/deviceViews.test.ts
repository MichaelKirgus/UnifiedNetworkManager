/**
 * Unit tests for utils/deviceViews.ts — decorateRows.
 *
 * decorateRows replaced the per-route "Promise.all(loadDeviceViews,
 * loadPluginNames) + map the four display fields" bodies (Task 11 migrated
 * mail.ts ×3 and cve.ts /cve/packages). These tests pin the exact
 * null-handling (missing device/plugin rows → nulls), the once-only map
 * load, the extraIds widening, the id derivation, and the response field
 * order (the row's own keys first, then the four display fields) — the DB
 * is mocked per the house jest.mock('../db', …) pattern.
 */
jest.mock('../db', () => {
  const devicesFindMany = jest.fn(async (_opts?: unknown) => [] as unknown[]);
  const sitesFindMany = jest.fn(async (_opts?: unknown) => [] as unknown[]);
  const pluginsFindMany = jest.fn(async (_opts?: unknown) => [] as unknown[]);
  return {
    __mock: { devicesFindMany, sitesFindMany, pluginsFindMany },
    db: {
      query: {
        devices: { findMany: devicesFindMany },
        sites: { findMany: sitesFindMany },
        plugins: { findMany: pluginsFindMany },
      },
    },
  };
});

import { decorateRows } from './deviceViews';

interface DbMocks {
  devicesFindMany: jest.Mock;
  sitesFindMany: jest.Mock;
  pluginsFindMany: jest.Mock;
}
const mocks = (jest.requireMock('../db') as { __mock: DbMocks }).__mock;

interface Row {
  deviceId: string;
  pluginId: string;
  label: string;
}

/**
 * Extracts the bound parameter values (the ids an inArray(…) was built
 * with) from a drizzle WHERE clause, so tests can assert exactly which ids
 * the loaders queried for. Depends on drizzle's SQL shape (queryChunks
 * holding Param nodes with .value) — pinned to the drizzle version in
 * package.json.
 */
function whereParams(where: unknown): string[] {
  const out: string[] = [];
  const walk = (node: unknown): void => {
    if (node === null || node === undefined) return;
    if (Array.isArray(node)) {
      for (const item of node) walk(item);
      return;
    }
    if (typeof node === 'object') {
      const rec = node as { constructor?: { name?: string }; value?: unknown; queryChunks?: unknown };
      if (rec.constructor?.name === 'Param' && typeof rec.value === 'string') out.push(rec.value);
      if (Array.isArray(rec.queryChunks)) walk(rec.queryChunks);
    }
  };
  walk(where);
  return out;
}

const deviceRow = (id: string, name: string, managementAddress: string, siteId: string | null) => ({
  id,
  name,
  managementAddress,
  siteId,
});

describe('decorateRows', () => {
  beforeEach(() => {
    jest.clearAllMocks();
  });

  it('stamps the four display fields after the original row keys', async () => {
    mocks.devicesFindMany.mockResolvedValueOnce([deviceRow('d1', 'router', '10.0.0.1', 's1')]);
    mocks.sitesFindMany.mockResolvedValueOnce([{ id: 's1', name: 'HQ' }]);
    mocks.pluginsFindMany.mockResolvedValueOnce([{ id: 'p1', name: 'OPNsense Plugin (hq)' }]);

    const out = await decorateRows<Row>([{ deviceId: 'd1', pluginId: 'p1', label: 'first' }]);

    expect(out).toEqual([
      {
        deviceId: 'd1',
        pluginId: 'p1',
        label: 'first',
        deviceName: 'router',
        managementAddress: '10.0.0.1',
        siteName: 'HQ',
        pluginName: 'OPNsense Plugin (hq)',
      },
    ]);
    // Field order matters for byte-identical responses: the row's own keys
    // first, then the four display fields in contract order.
    expect(Object.keys(out[0])).toEqual([
      'deviceId',
      'pluginId',
      'label',
      'deviceName',
      'managementAddress',
      'siteName',
      'pluginName',
    ]);
  });

  it('loads the device and plugin maps exactly once per call', async () => {
    await decorateRows<Row>([
      { deviceId: 'd1', pluginId: 'p1', label: 'a' },
      { deviceId: 'd1', pluginId: 'p1', label: 'b' },
    ]);
    expect(mocks.devicesFindMany).toHaveBeenCalledTimes(1);
    expect(mocks.pluginsFindMany).toHaveBeenCalledTimes(1);
  });

  it('derives the load ids as the deduplicated row ids, in row order', async () => {
    await decorateRows<Row>([
      { deviceId: 'd1', pluginId: 'p1', label: 'a' },
      { deviceId: 'd2', pluginId: 'p1', label: 'b' },
      { deviceId: 'd1', pluginId: 'p2', label: 'c' },
    ]);
    expect(whereParams(mocks.devicesFindMany.mock.calls[0][0].where)).toEqual(['d1', 'd2']);
    expect(whereParams(mocks.pluginsFindMany.mock.calls[0][0].where)).toEqual(['p1', 'p2']);
  });

  it('yields null display fields when the device row is missing', async () => {
    mocks.devicesFindMany.mockResolvedValue([]);
    mocks.pluginsFindMany.mockResolvedValue([{ id: 'p1', name: 'P1' }]);

    const out = await decorateRows<Row>([{ deviceId: 'gone', pluginId: 'p1', label: 'a' }]);

    expect(out[0]).toMatchObject({
      deviceName: null,
      managementAddress: null,
      siteName: null,
      pluginName: 'P1',
    });
  });

  it('yields null pluginName when the plugin row is missing', async () => {
    mocks.devicesFindMany.mockResolvedValue([deviceRow('d1', 'router', '10.0.0.1', null)]);
    mocks.pluginsFindMany.mockResolvedValue([]);

    const out = await decorateRows<Row>([{ deviceId: 'd1', pluginId: 'p-gone', label: 'a' }]);

    expect(out[0]).toMatchObject({ deviceName: 'router', pluginName: null });
  });

  it('yields null siteName when the device has no site or the site row is gone', async () => {
    mocks.devicesFindMany.mockResolvedValue([
      deviceRow('d1', 'router', '10.0.0.1', null),
      deviceRow('d2', 'switch', '10.0.0.2', 'sX'),
    ]);
    mocks.pluginsFindMany.mockResolvedValue([]);

    const out = await decorateRows<Row>([
      { deviceId: 'd1', pluginId: 'p1', label: 'a' },
      { deviceId: 'd2', pluginId: 'p1', label: 'b' },
    ]);

    expect(out[0].siteName).toBeNull();
    // Site row 'sX' is not returned by the mock → treated as gone → null.
    expect(out[1].siteName).toBeNull();
  });

  it('folds extraIds into the device/plugin load', async () => {
    mocks.devicesFindMany.mockResolvedValue([
      deviceRow('d1', 'router', '10.0.0.1', null),
      deviceRow('d2', 'other', '10.0.0.2', null),
    ]);
    mocks.pluginsFindMany.mockResolvedValue([
      { id: 'p1', name: 'P1' },
      { id: 'p2', name: 'P2' },
    ]);

    const out = await decorateRows<Row>([{ deviceId: 'd1', pluginId: 'p1', label: 'a' }], {
      deviceIds: ['d2'],
      pluginIds: ['p2'],
    });

    expect(whereParams(mocks.devicesFindMany.mock.calls[0][0].where)).toEqual(['d1', 'd2']);
    expect(whereParams(mocks.pluginsFindMany.mock.calls[0][0].where)).toEqual(['p1', 'p2']);
    // extraIds widen the load; they never fabricate fields for rows.
    expect(out[0]).toMatchObject({ deviceName: 'router', pluginName: 'P1' });
  });

  it('queries nothing for an empty row list', async () => {
    const out = await decorateRows<Row>([]);
    expect(out).toEqual([]);
    expect(mocks.devicesFindMany).not.toHaveBeenCalled();
    expect(mocks.sitesFindMany).not.toHaveBeenCalled();
    expect(mocks.pluginsFindMany).not.toHaveBeenCalled();
  });
});
