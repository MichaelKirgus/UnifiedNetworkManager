/**
 * Unit tests for utils/placement.ts — resolveSiteAndLayer.
 *
 * The site/layer reference block was duplicated verbatim in the
 * documentedHosts/documentedNetworks write validators; these tests pin the
 * exact messages and lookup semantics of the shared copy (DB mocked per the
 * house jest.mock('../db', …) pattern).
 */
jest.mock('../db', () => {
  const sitesFindFirst = jest.fn(async (_opts?: unknown) => undefined);
  const networkLayersFindFirst = jest.fn(async (_opts?: unknown) => undefined);
  return {
    __mock: { sitesFindFirst, networkLayersFindFirst },
    db: {
      query: {
        sites: { findFirst: sitesFindFirst },
        networkLayers: { findFirst: networkLayersFindFirst },
      },
    },
  };
});

import { resolveSiteAndLayer } from './placement';

interface DbMocks {
  sitesFindFirst: jest.Mock;
  networkLayersFindFirst: jest.Mock;
}
const mocks = (jest.requireMock('../db') as { __mock: DbMocks }).__mock;

describe('resolveSiteAndLayer', () => {
  beforeEach(() => {
    jest.clearAllMocks();
  });

  it('treats undefined as absent — null id, no DB query', async () => {
    const res = await resolveSiteAndLayer({}, 'siteId');
    expect(res).toEqual({ id: null });
    expect(mocks.sitesFindFirst).not.toHaveBeenCalled();
  });

  it('treats explicit null as absent — null id, no DB query', async () => {
    const res = await resolveSiteAndLayer({ siteId: null, layerId: null }, 'layerId');
    expect(res).toEqual({ id: null });
    expect(mocks.networkLayersFindFirst).not.toHaveBeenCalled();
  });

  it('rejects non-string siteId with the exact message', async () => {
    expect((await resolveSiteAndLayer({ siteId: 42 }, 'siteId')).error).toBe('"siteId" must be a non-empty string or null');
    expect((await resolveSiteAndLayer({ siteId: '' }, 'siteId')).error).toBe('"siteId" must be a non-empty string or null');
    expect((await resolveSiteAndLayer({ siteId: {} }, 'siteId')).error).toBe('"siteId" must be a non-empty string or null');
    expect(mocks.sitesFindFirst).not.toHaveBeenCalled();
  });

  it('rejects non-string layerId with the exact message', async () => {
    expect((await resolveSiteAndLayer({ layerId: true }, 'layerId')).error).toBe('"layerId" must be a non-empty string or null');
    expect(mocks.networkLayersFindFirst).not.toHaveBeenCalled();
  });

  it('resolves an existing site to its row id', async () => {
    mocks.sitesFindFirst.mockResolvedValueOnce({ id: 'site-1' });
    const res = await resolveSiteAndLayer({ siteId: 'site-1' }, 'siteId');
    expect(res).toEqual({ id: 'site-1' });
    expect(mocks.sitesFindFirst).toHaveBeenCalledTimes(1);
  });

  it('errors on an unknown siteId with the exact message', async () => {
    mocks.sitesFindFirst.mockResolvedValueOnce(undefined);
    const res = await resolveSiteAndLayer({ siteId: 'nope' }, 'siteId');
    expect(res).toEqual({ error: 'Unknown siteId "nope"' });
  });

  it('resolves an existing layer to its row id', async () => {
    mocks.networkLayersFindFirst.mockResolvedValueOnce({ id: 'layer-9' });
    const res = await resolveSiteAndLayer({ layerId: 'layer-9' }, 'layerId');
    expect(res).toEqual({ id: 'layer-9' });
    expect(mocks.networkLayersFindFirst).toHaveBeenCalledTimes(1);
  });

  it('errors on an unknown layerId with the exact message', async () => {
    mocks.networkLayersFindFirst.mockResolvedValueOnce(undefined);
    const res = await resolveSiteAndLayer({ layerId: 'ghost' }, 'layerId');
    expect(res).toEqual({ error: 'Unknown layerId "ghost"' });
  });

  it('routes siteId lookups to the sites table only', async () => {
    mocks.sitesFindFirst.mockResolvedValueOnce({ id: 'site-2' });
    await resolveSiteAndLayer({ siteId: 'site-2', layerId: 'layer-2' }, 'siteId');
    expect(mocks.networkLayersFindFirst).not.toHaveBeenCalled();
  });
});
