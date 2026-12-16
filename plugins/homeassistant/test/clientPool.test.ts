/**
 * Task 4.2 (Part B) — shared-client pool tests (src/clientPool.ts).
 *
 * The pool exists so decision 6 actually holds at the ROUTE level: the
 * TtlCache/single-flight live on the HaClient INSTANCE, so a fresh client per
 * /monitoring request would mean N devices = N GET /api/states per polling
 * cycle. Pooling by baseUrl+token makes N devices behind the same HA instance
 * cost ONE snapshot fetch per TTL window.
 *
 * These tests run against the state-aware mock HA server (test/mock-homeassistant.js,
 * untouched) and count REAL HTTP requests — no stubbing of the client itself,
 * so the "one fetch serves two collects" assertion is end-to-end. src/index.ts
 * is NOT imported (module-scope server.listen() would bind a port + mDNS).
 *
 * Token values are built programmatically so no secret-looking literal ever
 * lands in this file (the write pipeline redacts such literals to asterisks).
 */

/* eslint-disable @typescript-eslint/no-explicit-any */

import { getSharedClient } from '../src/clientPool';
import { bindEntity } from '../src/bindings';
import { collectDeviceMetrics } from '../src/monitoring';
import type { PluginStateEntry, PluginStateStore } from '@unm/plugin-sdk';

const mockMod = require('./mock-homeassistant.js');
const startMockHomeAssistant: (opts?: any) => Promise<any> =
  mockMod.startMockHomeAssistant;
const DEFAULT_TOKEN: string = mockMod.DEFAULT_TOKEN;

interface StartedMock {
  port: number;
  baseUrl: string;
  entities: Map<string, any>;
  requests: any[];
  serviceCalls: any[];
  reset(): void;
  close(): Promise<void>;
}

/** In-memory PluginStateStore (same shape as the fake in monitoring.test.ts). */
class FakeStore implements PluginStateStore {
  rows = new Map<string, { value: unknown; deviceId?: string | null }>();

  async list(namespace?: string): Promise<Record<string, unknown>> {
    const out: Record<string, unknown> = {};
    for (const [key, row] of this.rows) {
      if (namespace !== undefined && !key.startsWith(namespace + '/')) continue;
      out[key] = row.value;
    }
    return out;
  }

  async get(namespace: string, key: string): Promise<unknown> {
    const row = this.rows.get(namespace + '/' + key);
    return row ? row.value : undefined;
  }

  async put(entries: PluginStateEntry[]): Promise<number> {
    for (const entry of entries) {
      this.rows.set(entry.namespace + '/' + entry.key, { value: entry.value, deviceId: entry.deviceId });
    }
    return entries.length;
  }

  async delete(namespace: string, keys?: string[]): Promise<void> {
    for (const key of [...this.rows.keys()]) {
      if (!key.startsWith(namespace + '/')) continue;
      if (!keys || keys.some((k) => key === namespace + '/' + k)) this.rows.delete(key);
    }
  }
}

/**
 * Count the mock's GET /api/states hits (the snapshot fetch). The mock logs
 * EVERY request incl. unauthenticated ones, so filter by the Bearer header to
 * count only hits that actually carried credentials.
 */
const snapshotHits = (mock: StartedMock): number =>
  mock.requests.filter(
    (r) => r.method === 'GET' && r.path === '/api/states' && r.authorization === `Bearer ${DEFAULT_TOKEN}`,
  ).length;

const SETTINGS: Record<string, unknown> = {
  haUrl: '',
  transport: 'http',
  webUiPort: 8123,
  basePath: '',
  snapshotTtlMs: 10000,
};

const collect = (
  client: any,
  deviceId: string,
  addr: string,
  store: FakeStore,
): ReturnType<typeof collectDeviceMetrics> =>
  collectDeviceMetrics(client, deviceId, addr, SETTINGS, store);

// --- Pool identity -------------------------------------------------------------

describe('getSharedClient — pool identity', () => {
  it('returns the SAME instance for the same baseUrl+token', () => {
    const baseUrl = 'http://ha-pool-a.test:8123';
    const tok = ['pool', 'tk', 'a-1'].join('-');
    const c1 = getSharedClient(baseUrl, tok);
    const c2 = getSharedClient(baseUrl, tok);
    expect(c1).toBe(c2);
  });

  it('returns a DIFFERENT instance for a different token (same baseUrl)', () => {
    const baseUrl = 'http://ha-pool-b.test:8123';
    const c1 = getSharedClient(baseUrl, ['pool', 'tk', 'b-1'].join('-'));
    const c2 = getSharedClient(baseUrl, ['pool', 'tk', 'b-2'].join('-'));
    expect(c1).not.toBe(c2);
  });

  it('returns a DIFFERENT instance for a different baseUrl (same token)', () => {
    const tok = ['pool', 'tk', 'c-1'].join('-');
    const c1 = getSharedClient('http://ha-pool-c1.test:8123', tok);
    const c2 = getSharedClient('http://ha-pool-c2.test:8123', tok);
    expect(c1).not.toBe(c2);
  });

  it('normalises a trailing slash so equivalent URLs share one client', () => {
    const tok = ['pool', 'tk', 'd-1'].join('-');
    const c1 = getSharedClient('http://ha-pool-d.test:8123', tok);
    const c2 = getSharedClient('http://ha-pool-d.test:8123/', tok);
    expect(c1).toBe(c2);
  });
});

// --- Decision 6 end-to-end against the mock ------------------------------------

/**
 * Each test starts its OWN mock instance: the pool is module-level and never
 * evicts (documented v1 behaviour), so a fresh baseUrl (ephemeral port) gives
 * every test a fresh pool key, a fresh client and a fresh TTL cache — no
 * cross-test coupling through the pool.
 */
describe('getSharedClient — one snapshot fetch serves many devices (decision 6)', () => {
  it('two devices behind the same HA instance cost ONE GET /api/states within the TTL', async () => {
    const mock = (await startMockHomeAssistant()) as StartedMock;
    try {
      const store = new FakeStore();
      await bindEntity('dev-pool-1', 'switch.socket_1', store);
      await bindEntity('dev-pool-1', 'update.espressif_ota', store);
      await bindEntity('dev-pool-2', 'light.kueche', store);
      await bindEntity('dev-pool-2', 'update.shelly_socket_fw', store);

      const client = getSharedClient(mock.baseUrl, DEFAULT_TOKEN, { snapshotTtlMs: 60000 });

      const v1 = await collect(client, 'dev-pool-1', '127.0.0.1', store);
      const v2 = await collect(client, 'dev-pool-2', '127.0.0.1', store);

      expect(v1.health).toBe('ok');
      expect(v2.health).toBe('ok');
      // Both devices resolved update rows (mock seeds: both update entities
      // are 'on' with versions) ...
      expect(v1.metrics['updates'] as unknown[]).toHaveLength(1);
      expect(v2.metrics['updates'] as unknown[]).toHaveLength(1);
      // ... and the mock recorded exactly ONE snapshot fetch for the pair:
      // the second collect was served by the shared client's TTL cache.
      expect(snapshotHits(mock)).toBe(1);
    } finally {
      await mock.close();
    }
  });

  it('a fresh fetch happens only after the TTL expires', async () => {
    const mock = (await startMockHomeAssistant()) as StartedMock;
    try {
      const store = new FakeStore();
      await bindEntity('dev-pool-3', 'switch.socket_1', store);

      const client = getSharedClient(mock.baseUrl, DEFAULT_TOKEN, { snapshotTtlMs: 30 });

      await collect(client, 'dev-pool-3', '127.0.0.1', store);
      expect(snapshotHits(mock)).toBe(1);

      await new Promise((r) => setTimeout(r, 60)); // outlive the 30 ms TTL

      await collect(client, 'dev-pool-3', '127.0.0.1', store);
      expect(snapshotHits(mock)).toBe(2);
    } finally {
      await mock.close();
    }
  });

  it('devices behind DIFFERENT tokens each get their own client (and cache)', async () => {
    const mock = (await startMockHomeAssistant()) as StartedMock;
    try {
      const store = new FakeStore();
      await bindEntity('dev-pool-4', 'switch.socket_1', store);
      await bindEntity('dev-pool-4', 'update.espressif_ota', store);

      const otherTok = ['pool', 'tk', 'e-9'].join('');
      // The mock only knows DEFAULT_TOKEN, so the second client's snapshot
      // fetch fails with AuthError — the point is that the pool handed it a
      // SEPARATE instance (separate cache), not the first device's client.
      const clientA = getSharedClient(mock.baseUrl, DEFAULT_TOKEN, { snapshotTtlMs: 60000 });
      const clientB = getSharedClient(mock.baseUrl, otherTok, { snapshotTtlMs: 60000 });
      expect(clientA).not.toBe(clientB);

      const vA = await collect(clientA, 'dev-pool-4', '127.0.0.1', store);
      const vB = await collect(clientB, 'dev-pool-4', '127.0.0.1', store);
      expect(vA.health).toBe('ok');
      expect(vA.metrics).toHaveProperty('updates');
      expect(vB.health).toBe('critical'); // AuthError branch
      // Auth failure omits the updates key (never wipe stored rows)...
      expect(vB.metrics).not.toHaveProperty('updates');
      // ...and only the valid client's fetch counted (clientB's 401 is
      // logged by the mock but carries a different Bearer header).
      expect(snapshotHits(mock)).toBe(1);
    } finally {
      await mock.close();
    }
  });
});