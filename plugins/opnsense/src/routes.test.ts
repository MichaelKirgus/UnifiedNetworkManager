/**
 * Unit tests for the gateways collector (config rows + live status join).
 *
 * Pure logic — no appliance, no network. Fake axios client keyed by path, the
 * same convention firewall.test.ts uses. The status join must degrade to
 * config-only rows on a status-endpoint failure (never sink the metric), while
 * a search_gateway failure propagates so the caller omits the metric key
 * instead of wiping stored rows.
 */
import type { AxiosInstance } from 'axios';
import { collectGateways } from './routes';

type FakeRoute = { status?: number; data: unknown } | Error;

function fakeClient(routes: Record<string, FakeRoute>): AxiosInstance {
  return {
    get: async (path: string): Promise<{ status: number; data: unknown }> => {
      const hit: FakeRoute | undefined = routes[path];
      if (!hit) return { status: 404, data: { error: 'not found' } };
      if (hit instanceof Error) throw hit;
      return { status: hit.status ?? 200, data: hit.data };
    },
  } as unknown as AxiosInstance;
}

const SEARCH_PATH = '/api/routing/settings/search_gateway';
const STATUS_PATH = '/api/routes/gateway/status';

const CONFIG_ROWS = {
  rows: [
    { name: 'GW_A', interface: 'wan', gateway: '2001:db8::1', ipprotocol: 'inet6', disabled: '0' },
    { name: 'GW_B', interface: 'lan', gateway: '10.0.0.1', disabled: '1' },
  ],
};

const STATUS_ITEMS = {
  items: [
    { name: 'GW_A', status: 'online', loss: '0.0', delay: '9.2 ms', status_translated: 'Online' },
  ],
};

describe('collectGateways', () => {
  it('reuses pre-fetched search data without a second search_gateway call', async () => {
    // Optimization: the inventory collector already fetched this cycle's
    // search_gateway response (for default-route derivation) — passing it in
    // must skip the duplicate search; the live-status call still happens and
    // the join output must be identical to the self-fetch path.
    const routes: Record<string, FakeRoute> = {
      [SEARCH_PATH]: { data: CONFIG_ROWS },
      [STATUS_PATH]: { data: STATUS_ITEMS },
    };
    let searchCalls = 0;
    const countingClient = {
      get: async (path: string): Promise<{ status: number; data: unknown }> => {
        if (path === SEARCH_PATH) searchCalls += 1;
        const hit: FakeRoute | undefined = routes[path];
        if (!hit) return { status: 404, data: { error: 'not found' } };
        if (hit instanceof Error) throw hit;
        return { status: hit.status ?? 200, data: hit.data };
      },
    } as unknown as AxiosInstance;

    const rows = await collectGateways(countingClient, CONFIG_ROWS);
    expect(searchCalls).toBe(0);
    expect(rows).toHaveLength(2);
    expect(rows[0]).toMatchObject({
      name: 'GW_A', iface: 'wan', gateway: '2001:db8::1', ipProtocol: 'v6', disabled: false,
      extra: { status: 'online', loss: 0, delay: 9.2, statusTranslated: 'Online' },
    });
    expect(rows[1]).toMatchObject({ name: 'GW_B', iface: 'lan', disabled: true });
  });

  it('joins config rows with live status', async () => {
    const rows = await collectGateways(fakeClient({ [SEARCH_PATH]: { data: CONFIG_ROWS }, [STATUS_PATH]: { data: STATUS_ITEMS } }));
    expect(rows).toHaveLength(2);
    expect(rows[0]).toMatchObject({
      name: 'GW_A', iface: 'wan', gateway: '2001:db8::1', ipProtocol: 'v6', disabled: false,
      extra: { status: 'online', loss: 0, delay: 9.2, statusTranslated: 'Online' },
    });
    expect(rows[1]).toMatchObject({
      name: 'GW_B', iface: 'lan', gateway: '10.0.0.1', ipProtocol: 'v4', disabled: true,
      extra: { status: '', loss: null, delay: null, statusTranslated: '' },
    });
  });

  it('infers ipProtocol from the address when the field is absent', async () => {
    const rows = await collectGateways(fakeClient({
      [SEARCH_PATH]: { data: { rows: [
        { name: 'V6', gateway: '2001:db8::1' },
        { name: 'V4', gateway: '10.0.0.1' },
        { name: 'GARBAGE', gateway: 'not-an-ip' },
      ] } },
      [STATUS_PATH]: { data: { items: [] } },
    }));
    expect(rows.map((r) => r.ipProtocol)).toEqual(['v6', 'v4', '']);
  });

  it('normalizes ipprotocol field values, falling back to address inference', async () => {
    const rows = await collectGateways(fakeClient({
      [SEARCH_PATH]: { data: { rows: [
        { name: 'A', gateway: '10.0.0.1', ipprotocol: 'inet' },
        { name: 'B', gateway: '2001:db8::1', ipprotocol: 'inet6' },
        { name: 'C', gateway: '10.0.0.2', ipprotocol: 'v4' },
        { name: 'D', gateway: '2001:db8::2', ipprotocol: 'v6' },
        { name: 'E', gateway: '10.0.0.3', ipprotocol: 'bogus' },
      ] } },
      [STATUS_PATH]: { data: { items: [] } },
    }));
    expect(rows.map((r) => r.ipProtocol)).toEqual(['v4', 'v6', 'v4', 'v6', 'v4']);
  });

  it('degrades to config-only rows when the status call fails', async () => {
    const rows = await collectGateways(fakeClient({
      [SEARCH_PATH]: { data: CONFIG_ROWS },
      [STATUS_PATH]: new Error('status endpoint down'),
    }));
    expect(rows).toHaveLength(2);
    expect(rows[0].extra.status).toBe('');
    expect(rows[0].extra.statusTranslated).toBe('');
    expect(rows[0].name).toBe('GW_A');
  });
});