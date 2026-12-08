/**
 * Task 3.1 — unit tests for the /monitoring collector (src/monitoring.ts).
 *
 * The HA client is injected as a stub (edge states like 'unavailable' entities
 * do not exist in the state-aware mock, and test/mock-homeassistant.js must
 * stay untouched) and the binding store is an in-memory fake — no HTTP, no
 * UNM API. Same approach as test/bindings.test.ts.
 *
 * Route-level tests are intentionally absent: the repo precedent (shelly)
 * unit-tests collectors, and src/index.ts calls server.listen() at module
 * scope, so importing it in jest would bind a port and start mDNS.
 */

import { PluginStateEntry, PluginStateStore, UpdateRow } from '@unm/plugin-sdk';
import { AuthError, HaStateObject, HaTransportError } from '../src/client';
import { bindEntity } from '../src/bindings';
import { HA_METRIC_DESCRIPTORS, collectDeviceMetrics } from '../src/monitoring';

// --- Fakes -------------------------------------------------------------------

/** In-memory PluginStateStore (same shape as the fake in bindings.test.ts). */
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

/** Client stub: only getSnapshot() matters to the collector. */
function stubClient(behavior: { snapshot?: HaStateObject[]; error?: Error }): {
  calls: number;
  getSnapshot(): Promise<HaStateObject[]>;
} {
  const client = {
    calls: 0,
    async getSnapshot(): Promise<HaStateObject[]> {
      client.calls += 1;
      if (behavior.error) throw behavior.error;
      return behavior.snapshot ?? [];
    },
  };
  return client;
}

/** One HA state object (mirrors the mock's shape; timestamps are fixed ISO). */
function haState(entityId: string, state: string, attributes: Record<string, unknown> = {}): HaStateObject {
  return {
    entity_id: entityId,
    state,
    attributes,
    last_changed: '2026-12-05T10:00:00.000Z',
    last_updated: '2026-12-05T10:00:00.000Z',
  };
}

/** readSettings()-shaped settings (the collector itself only relies on the shape). */
const SETTINGS: Record<string, unknown> = {
  haUrl: 'http://ha.test:8123',
  transport: 'http',
  webUiPort: 8123,
  basePath: '',
  snapshotTtlMs: 10000,
};

const ADDR = 'ha.test';

/** Collect with the given snapshot/binding setup; the store is always the fake. */
async function collect(
  client: ReturnType<typeof stubClient>,
  deviceId: string,
  store: FakeStore,
): Promise<Awaited<ReturnType<typeof collectDeviceMetrics>>> {
  return collectDeviceMetrics(client, deviceId, ADDR, SETTINGS, store);
}

const haKeys = (metrics: Record<string, unknown>): string[] =>
  Object.keys(metrics).filter((k) => k.startsWith('ha.'));

// --- Tests -------------------------------------------------------------------

describe('snapshot fetch is unconditional (instance health gates every verdict)', () => {
  it('fetches the snapshot exactly once even when the device has no binding', async () => {
    const store = new FakeStore();
    const client = stubClient({ snapshot: [haState('light.kueche', 'on', { brightness: 204 })] });
    const verdict = await collect(client, 'dev-unbound', store);
    expect(client.calls).toBe(1);
    expect(verdict.health).toBe('unknown');
  });

  it('reports critical for an unreachable HA even with no binding', async () => {
    const store = new FakeStore();
    const client = stubClient({ error: new HaTransportError('connect ECONNREFUSED 10.0.0.5:8123') });
    const verdict = await collect(client, 'dev-unbound', store);
    expect(verdict.health).toBe('critical');
    expect(haKeys(verdict.metrics)).toEqual([]);
    expect(verdict.metrics).not.toHaveProperty('updates');
  });
});

describe('bound control entity — ok verdicts and state formatting', () => {
  it('formats a light ON with brightness 204 as "on · 80%"', async () => {
    const store = new FakeStore();
    await bindEntity('dev-1', 'light.kueche', store);
    const client = stubClient({
      snapshot: [haState('light.kueche', 'on', { brightness: 204, friendly_name: 'Kueche' })],
    });
    const verdict = await collect(client, 'dev-1', store);
    expect(verdict.health).toBe('ok');
    expect(verdict.metrics['ha.state']).toBe('on · 80%');
    expect(verdict.metrics['ha.friendlyName']).toBe('Kueche');
    expect(verdict.metrics['ha.lastChanged']).toBe('2026-12-05T10:00:00.000Z');
    expect(verdict.metrics).not.toHaveProperty('updates');
  });

  it('reports a switched-off entity as "off"', async () => {
    const store = new FakeStore();
    await bindEntity('dev-2', 'switch.socket_1', store);
    const client = stubClient({ snapshot: [haState('switch.socket_1', 'off', { friendly_name: 'Socket 1' })] });
    const verdict = await collect(client, 'dev-2', store);
    expect(verdict.health).toBe('ok');
    expect(verdict.metrics['ha.state']).toBe('off');
  });

  it('omits the percentage when "on" carries no brightness attribute', async () => {
    const store = new FakeStore();
    await bindEntity('dev-3', 'switch.fan', store);
    const client = stubClient({ snapshot: [haState('switch.fan', 'on', {})] });
    const verdict = await collect(client, 'dev-3', store);
    expect(verdict.health).toBe('ok');
    expect(verdict.metrics['ha.state']).toBe('on');
  });

  it('passes non-on/off states through as-is', async () => {
    const store = new FakeStore();
    await bindEntity('dev-4', 'media_player.living_room', store);
    const client = stubClient({ snapshot: [haState('media_player.living_room', 'playing', {})] });
    const verdict = await collect(client, 'dev-4', store);
    expect(verdict.health).toBe('ok');
    expect(verdict.metrics['ha.state']).toBe('playing');
  });

  it('scales brightness across the whole 0-255 range', async () => {
    const store = new FakeStore();
    const cases: Array<[string, number, string]> = [
      ['dev-5a', 0, 'on · 0%'],
      ['dev-5b', 128, 'on · 50%'],
      ['dev-5c', 255, 'on · 100%'],
    ];
    for (const [deviceId, brightness, expected] of cases) {
      await bindEntity(deviceId, 'light.dim', store);
      const client = stubClient({ snapshot: [haState('light.dim', 'on', { brightness })] });
      const verdict = await collect(client, deviceId, store);
      expect(verdict.metrics['ha.state']).toBe(expected);
    }
  });
});

describe('warning verdicts', () => {
  it('warns when the bound control entity is missing from the snapshot', async () => {
    const store = new FakeStore();
    await bindEntity('dev-w1', 'light.kueche', store);
    const client = stubClient({ snapshot: [haState('switch.socket_1', 'off', {})] });
    const verdict = await collect(client, 'dev-w1', store);
    expect(verdict.health).toBe('warning');
    expect(verdict.message).toMatch(/not registered in HA/);
    expect(haKeys(verdict.metrics)).toEqual([]);
    expect(verdict.metrics).not.toHaveProperty('updates');
  });

  it('warns when the bound entity state is "unavailable"', async () => {
    const store = new FakeStore();
    await bindEntity('dev-w2', 'light.kueche', store);
    const client = stubClient({ snapshot: [haState('light.kueche', 'unavailable', { friendly_name: 'Kueche' })] });
    const verdict = await collect(client, 'dev-w2', store);
    expect(verdict.health).toBe('warning');
    expect(verdict.message).toMatch(/unavailable/);
    expect(verdict.metrics['ha.state']).toBe('unavailable');
    expect(verdict.metrics).not.toHaveProperty('updates');
  });

  it('warns when the bound entity state is "unknown"', async () => {
    const store = new FakeStore();
    await bindEntity('dev-w3', 'light.kueche', store);
    const client = stubClient({ snapshot: [haState('light.kueche', 'unknown', {})] });
    const verdict = await collect(client, 'dev-w3', store);
    expect(verdict.health).toBe('warning');
    expect(verdict.message).toMatch(/unknown/);
  });
});

describe('unbound device', () => {
  it('reports unknown with placeholder ha.* metrics (plan L98) and no updates key', async () => {
    const store = new FakeStore();
    const client = stubClient({ snapshot: [haState('light.kueche', 'on', { brightness: 204 })] });
    const verdict = await collect(client, 'dev-u1', store);
    expect(verdict.health).toBe('unknown');
    expect(verdict.message).toMatch(/no entity bound/i);
    // Plan L98: the three ha.* metrics ARE emitted, with '—' placeholders.
    expect(haKeys(verdict.metrics).sort()).toEqual(['ha.friendlyName', 'ha.lastChanged', 'ha.state']);
    expect(verdict.metrics['ha.state']).toBe('—');
    expect(verdict.metrics['ha.friendlyName']).toBe('—');
    expect(verdict.metrics['ha.lastChanged']).toBe('—');
    expect(verdict.metrics).not.toHaveProperty('updates');
  });
});

describe('HA instance failures — critical', () => {
  it('is critical when HA is unreachable (HaTransportError)', async () => {
    const store = new FakeStore();
    await bindEntity('dev-c1', 'switch.socket_1', store);
    const client = stubClient({ error: new HaTransportError('connect ECONNREFUSED 10.0.0.5:8123') });
    const verdict = await collect(client, 'dev-c1', store);
    expect(verdict.health).toBe('critical');
    expect(verdict.message).toMatch(/Home Assistant/);
    expect(haKeys(verdict.metrics)).toEqual([]);
    // The updates key must stay ABSENT — never wipe stored rows on transport failure.
    expect(verdict.metrics).not.toHaveProperty('updates');
  });

  it('is critical on AuthError 401 with a token-specific message', async () => {
    const store = new FakeStore();
    await bindEntity('dev-c2', 'switch.socket_1', store);
    const client = stubClient({ error: new AuthError(401) });
    const verdict = await collect(client, 'dev-c2', store);
    expect(verdict.health).toBe('critical');
    expect(verdict.message).toMatch(/401/);
    expect(haKeys(verdict.metrics)).toEqual([]);
    expect(verdict.metrics).not.toHaveProperty('updates');
  });

  it('is critical on AuthError 403 too', async () => {
    const store = new FakeStore();
    await bindEntity('dev-c3', 'switch.socket_1', store);
    const client = stubClient({ error: new AuthError(403) });
    const verdict = await collect(client, 'dev-c3', store);
    expect(verdict.health).toBe('critical');
    expect(verdict.metrics).not.toHaveProperty('updates');
  });
});

describe('system.swVersion — plan decision 8 (emitted only from a bound update entity)', () => {
  it('is emitted when the bound update entity carries installed_version', async () => {
    const store = new FakeStore();
    await bindEntity('dev-s1', 'switch.socket_1', store);
    await bindEntity('dev-s1', 'update.espressif_ota', store);
    const client = stubClient({
      snapshot: [
        haState('switch.socket_1', 'off', { friendly_name: 'Socket 1' }),
        haState('update.espressif_ota', 'off', { installed_version: '1.4.0', latest_version: '1.5.0' }),
      ],
    });
    const verdict = await collect(client, 'dev-s1', store);
    expect(verdict.health).toBe('ok');
    expect(verdict.metrics['system.swVersion']).toBe('1.4.0');
  });

  it('is omitted when no update entity is bound', async () => {
    const store = new FakeStore();
    await bindEntity('dev-s2', 'switch.socket_1', store);
    const client = stubClient({
      snapshot: [
        haState('switch.socket_1', 'off', {}),
        haState('update.espressif_ota', 'off', { installed_version: '1.4.0' }),
      ],
    });
    const verdict = await collect(client, 'dev-s2', store);
    expect(verdict.metrics).not.toHaveProperty('system.swVersion');
  });

  it('is omitted when the bound update entity is missing from the snapshot', async () => {
    const store = new FakeStore();
    await bindEntity('dev-s3', 'switch.socket_1', store);
    await bindEntity('dev-s3', 'update.espressif_ota', store);
    const client = stubClient({ snapshot: [haState('switch.socket_1', 'off', {})] });
    const verdict = await collect(client, 'dev-s3', store);
    expect(verdict.metrics).not.toHaveProperty('system.swVersion');
  });

  it('is omitted when the update entity carries no installed_version', async () => {
    const store = new FakeStore();
    await bindEntity('dev-s4', 'switch.socket_1', store);
    await bindEntity('dev-s4', 'update.espressif_ota', store);
    const client = stubClient({
      snapshot: [
        haState('switch.socket_1', 'off', {}),
        haState('update.espressif_ota', 'off', { latest_version: '1.5.0' }),
      ],
    });
    const verdict = await collect(client, 'dev-s4', store);
    expect(verdict.metrics).not.toHaveProperty('system.swVersion');
  });

  it('is emitted even when the control-entity verdict is a warning', async () => {
    const store = new FakeStore();
    await bindEntity('dev-s5', 'light.kueche', store);
    await bindEntity('dev-s5', 'update.espressif_ota', store);
    const client = stubClient({
      snapshot: [
        haState('light.kueche', 'unavailable', {}),
        haState('update.espressif_ota', 'off', { installed_version: '1.4.0' }),
      ],
    });
    const verdict = await collect(client, 'dev-s5', store);
    expect(verdict.health).toBe('warning');
    expect(verdict.metrics['system.swVersion']).toBe('1.4.0');
  });
});

describe("metrics['updates'] — emission semantics (task 4.2, plan L115)", () => {
  /** The mock's seed update entity in its 'on' (update available) shape. */
  const updateOn = (): HaStateObject =>
    haState('update.espressif_ota', 'on', {
      installed_version: '1.4.0',
      latest_version: '1.5.0',
      device_class: 'firmware',
      title: 'ESP32 OTA 1.5.0',
    });

  it('includes rows when the update entity is bound and reports state on', async () => {
    const store = new FakeStore();
    await bindEntity('dev-x1', 'switch.socket_1', store);
    await bindEntity('dev-x1', 'update.espressif_ota', store);
    const client = stubClient({ snapshot: [haState('switch.socket_1', 'on', {}), updateOn()] });
    const verdict = await collect(client, 'dev-x1', store);
    expect(verdict.health).toBe('ok');
    expect(verdict.metrics).toHaveProperty('updates');
    const rows = verdict.metrics['updates'] as UpdateRow[];
    expect(Array.isArray(rows)).toBe(true);
    expect(rows).toHaveLength(1);
    expect(rows[0].name).toBe('update.espressif_ota');
    expect(rows[0].available).toBe(true);
    expect(rows[0].applyActionId).toBe('ha.update.install');
    // The rows were resolved from the SAME snapshot the collector already
    // fetched — the update lookup must not trigger a second getSnapshot().
    expect(client.calls).toBe(1);
  });

  it('includes an authoritative EMPTY array when the bound update entity is off', async () => {
    const store = new FakeStore();
    await bindEntity('dev-x2', 'switch.socket_1', store);
    await bindEntity('dev-x2', 'update.espressif_ota', store);
    const client = stubClient({
      snapshot: [haState('switch.socket_1', 'on', {}), haState('update.espressif_ota', 'off', { installed_version: '1.4.0' })],
    });
    const verdict = await collect(client, 'dev-x2', store);
    // [] present = "checked, nothing to report" (authoritative wipe upstream).
    expect(verdict.metrics).toHaveProperty('updates');
    expect(verdict.metrics['updates']).toEqual([]);
  });

  it('includes an empty array when the bound update entity is missing from the snapshot', async () => {
    const store = new FakeStore();
    await bindEntity('dev-x3', 'switch.socket_1', store);
    await bindEntity('dev-x3', 'update.espressif_ota', store);
    const client = stubClient({ snapshot: [haState('switch.socket_1', 'on', {})] });
    const verdict = await collect(client, 'dev-x3', store);
    expect(verdict.metrics).toHaveProperty('updates');
    expect(verdict.metrics['updates']).toEqual([]);
  });

  it('includes rows even when the control-entity verdict is a warning', async () => {
    const store = new FakeStore();
    await bindEntity('dev-x4', 'light.kueche', store);
    await bindEntity('dev-x4', 'update.espressif_ota', store);
    const client = stubClient({
      snapshot: [haState('light.kueche', 'unavailable', {}), updateOn()],
    });
    const verdict = await collect(client, 'dev-x4', store);
    expect(verdict.health).toBe('warning');
    expect(verdict.metrics).toHaveProperty('updates');
    expect(verdict.metrics['updates'] as UpdateRow[]).toHaveLength(1);
  });

  it('omits the key when only a control entity is bound', async () => {
    const store = new FakeStore();
    await bindEntity('dev-x5', 'switch.socket_1', store);
    const client = stubClient({ snapshot: [haState('switch.socket_1', 'on', {})] });
    const verdict = await collect(client, 'dev-x5', store);
    expect(verdict.metrics).not.toHaveProperty('updates');
  });

  it('omits the key for an unbound device', async () => {
    const store = new FakeStore();
    const client = stubClient({ snapshot: [haState('light.kueche', 'on', {})] });
    const verdict = await collect(client, 'dev-x6', store);
    expect(verdict.metrics).not.toHaveProperty('updates');
  });

  it('emits rows for an update-only binding (no control entity) under unknown health', async () => {
    const store = new FakeStore();
    await bindEntity('dev-x8', 'update.espressif_ota', store);
    const client = stubClient({ snapshot: [updateOn()] });
    const verdict = await collect(client, 'dev-x8', store);
    // No control entity -> 'unknown' + '—' placeholders (plan L98)...
    expect(verdict.health).toBe('unknown');
    expect(verdict.metrics['ha.state']).toBe('—');
    // ...but the update entity IS bound, so its rows ride along (plan L115).
    expect(verdict.metrics).toHaveProperty('updates');
    expect(verdict.metrics['updates'] as UpdateRow[]).toHaveLength(1);
  });

  it('omits the key when the snapshot fetch threw, even with an update entity bound', async () => {
    const store = new FakeStore();
    await bindEntity('dev-x7', 'switch.socket_1', store);
    await bindEntity('dev-x7', 'update.espressif_ota', store);
    // Transport failure: critical + NO updates key (never wipe stored rows).
    const transport = stubClient({ error: new HaTransportError('connect ECONNREFUSED 10.0.0.5:8123') });
    const v1 = await collect(transport, 'dev-x7', store);
    expect(v1.health).toBe('critical');
    expect(v1.metrics).not.toHaveProperty('updates');
    // Auth failure takes the same branch.
    const auth = stubClient({ error: new AuthError(401) });
    const v2 = await collect(auth, 'dev-x7', store);
    expect(v2.health).toBe('critical');
    expect(v2.metrics).not.toHaveProperty('updates');
  });
});

describe('metric descriptors', () => {
  it('describes every metric the collector can emit', () => {
    const keys = HA_METRIC_DESCRIPTORS.map((d) => d.key);
    for (const expected of ['system.swVersion', 'ha.state', 'ha.friendlyName', 'ha.lastChanged']) {
      expect(keys).toContain(expected);
    }
    for (const d of HA_METRIC_DESCRIPTORS) {
      expect(d.label).toBeTruthy();
      expect(d.type).toBeTruthy();
      expect(d.visualization).toBeTruthy();
    }
  });

  it('covers every key present in an ok verdict', async () => {
    const store = new FakeStore();
    await bindEntity('dev-d1', 'switch.socket_1', store);
    await bindEntity('dev-d1', 'update.espressif_ota', store);
    const client = stubClient({
      snapshot: [
        haState('switch.socket_1', 'off', { friendly_name: 'Socket 1' }),
        haState('update.espressif_ota', 'off', { installed_version: '1.4.0' }),
      ],
    });
    const verdict = await collect(client, 'dev-d1', store);
    const described = new Set(verdict.metricDescriptors.map((d) => d.key));
    for (const key of Object.keys(verdict.metrics)) {
      // Documented exemption (task 4.2): 'updates' intentionally has NO
      // metric descriptor. It is an UpdateRow[] ingested by the API into
      // device_updates (api/src/workers/telemetry.ts ingestUpdates) and
      // rendered by the dedicated Updates page — not a per-device metric
      // cell. Shelly and WLED emit metrics['updates'] the same way without
      // descriptors; a descriptor here would make the webapp try to render
      // the array as a metric value.
      if (key === 'updates') continue;
      expect(described.has(key)).toBe(true);
    }
  });
});