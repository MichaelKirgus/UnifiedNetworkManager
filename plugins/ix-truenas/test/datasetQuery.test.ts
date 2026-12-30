/**
 * Unit tests for datasetQuery.ts — the /monitoring dataset-inventory
 * collector (pool.dataset.query). Pure logic + a stub client; no appliance,
 * no server. The contract under test:
 *
 *  - the query asks for the explicit property subset (and nothing else) so
 *    26.2+/27.x don't fetch the ~25-property default set per dataset;
 *  - retrieve_children is NOT set (the middleware default is what recurses
 *    into child datasets on unfiltered queries — setting it false would drop
 *    every non-root dataset, the exact bug these tests guard);
 *  - timeouts surface WITHOUT an in-poll retry (the API's 30 s /monitoring
 *    ceiling), fast failures retry once with a reduced budget;
 *  - the call never rejects — failures come back as { rows: [], error }.
 */
import { collectDatasetInventory, buildDatasetQueryParams, DATASET_QUERY_PROPS } from '../src/datasetQuery';
import { TruenasRpcError } from '../src/client/truenasClient';
import type { TruenasClient } from '../src/client/truenasClient';

const ROWS = [
  { id: 'DATA01', type: 'FILESYSTEM', name: 'DATA01', pool: 'DATA01' },
  { id: 'DATA01/BACKUP', type: 'FILESYSTEM', name: 'DATA01/BACKUP', pool: 'DATA01' },
];

function stubClient(impl: (...args: any[]) => Promise<unknown>): TruenasClient {
  return { call: jest.fn(impl) } as unknown as TruenasClient;
}

describe('buildDatasetQueryParams', () => {
  it('sends no server-side filters (filter formats are version-sensitive)', () => {
    const [filters] = buildDatasetQueryParams();
    expect(filters).toEqual([]);
  });

  it('requests the explicit property subset and opts out of user props', () => {
    const [, options] = buildDatasetQueryParams() as [unknown[], { extra: Record<string, unknown> }];
    expect(options.extra.properties).toEqual([...DATASET_QUERY_PROPS]);
    expect(options.extra.retrieve_user_props).toBe(false);
    // retrieve_children must stay at the middleware default (true) — see module doc.
    expect(options.extra.retrieve_children).toBeUndefined();
  });

  it('covers every property parseDataset + the mountpoint resolver consume', () => {
    const consumed = [
      'mountpoint', 'referenced', 'used', 'volsize', 'quota', 'reservation',
      'usedbydataset', 'usedbychildren', 'usedbysnapshots', 'compression',
      'compressratio', 'mounted', 'readonly', 'atime', 'sync', 'xattr',
      'creation', 'origin',
    ];
    for (const p of consumed) {
      expect(DATASET_QUERY_PROPS).toContain(p);
    }
  });
});

describe('collectDatasetInventory', () => {
  it('returns rows on success with no error, using the 20 s first budget', async () => {
    const client = stubClient(async () => ROWS);
    const res = await collectDatasetInventory(client, undefined);
    expect(res.error).toBeNull();
    expect(res.rows).toEqual(ROWS);
    expect(client.call).toHaveBeenCalledTimes(1);
    expect(client.call).toHaveBeenCalledWith('pool.dataset.query', buildDatasetQueryParams(), undefined, 20_000);
  });

  it('surfaces a timeout WITHOUT retrying (the 30 s poll ceiling)', async () => {
    const client = stubClient(async () => {
      throw new TruenasRpcError('Request timed out after 20000ms');
    });
    const res = await collectDatasetInventory(client, undefined);
    expect(res.error).toMatch(/timed out/i);
    expect(res.rows).toEqual([]);
    expect(client.call).toHaveBeenCalledTimes(1); // no in-poll retry
  });

  it('retries once with a reduced budget after a fast failure, then succeeds', async () => {
    let calls = 0;
    const client = stubClient(async (_m: unknown, _p: unknown, _c: unknown, timeoutMs: unknown) => {
      calls += 1;
      if (calls === 1) throw new Error('socket hang up');
      expect(timeoutMs).toBe(10_000);
      return ROWS;
    });
    const res = await collectDatasetInventory(client, undefined);
    expect(res.error).toBeNull();
    expect(res.rows).toEqual(ROWS);
    expect(client.call).toHaveBeenCalledTimes(2);
  });

  it('reports the second failure when the retry also fails fast', async () => {
    const client = stubClient(async () => {
      throw new Error('connect ECONNREFUSED');
    });
    const res = await collectDatasetInventory(client, undefined);
    expect(res.error).toMatch(/ECONNREFUSED/);
    expect(res.rows).toEqual([]);
    expect(client.call).toHaveBeenCalledTimes(2);
  });

  it('treats a non-array response as a fast failure (retried once)', async () => {
    const client = stubClient(async () => ({ unexpected: 'object' }));
    const res = await collectDatasetInventory(client, undefined);
    expect(res.error).toMatch(/non-array/);
    expect(client.call).toHaveBeenCalledTimes(2);
  });

  it('retries once after a non-timeout RPC error (fast failure)', async () => {
    const client = stubClient(async () => {
      throw new TruenasRpcError('Method not found', -32601);
    });
    const res = await collectDatasetInventory(client, undefined);
    expect(res.error).toMatch(/Method not found/);
    expect(res.rows).toEqual([]);
    expect(client.call).toHaveBeenCalledTimes(2);
  });

  it('never rejects — even when every attempt throws a non-Error', async () => {
    const client = stubClient(async () => {
      throw 'plain string failure';
    });
    const res = await collectDatasetInventory(client, undefined);
    expect(res.error).toMatch(/plain string failure/);
    expect(res.rows).toEqual([]);
  });
});