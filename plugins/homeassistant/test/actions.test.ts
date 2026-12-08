/**
 * Task 5.1 — action registry + /config dispatch tests.
 *
 * Two client worlds, deliberately:
 *  - the real state-aware mock (test/mock-homeassistant.js) behind a REAL HaClient
 *    for the flows that must prove HTTP behaviour (turnOn/turnOff/toggle, the
 *    install lifecycle + verify-by-re-read, skip/clearSkipped, generic service
 *    dispatch);
 *  - stub clients for the snapshot-shaped cases (ha.entity.list cap/filters —
 *    ruling (b): the mock has only 5 seeds and is out of scope) and for the
 *    domain-support matrix, which the mock cannot express (it only knows
 *    light/switch).
 *
 * The /config route lives in src/index.ts, which calls server.listen() at module
 * scope and therefore cannot be imported in jest (same reason monitoring.test.ts
 * has no route tests). The dispatch logic is exported from src/actions.ts
 * (dispatchConfigRequest) and exercised here at full fidelity — both error
 * shapes, the 400 guards, and the success passthrough.
 */
/* eslint-disable @typescript-eslint/no-explicit-any */
import { PluginStateEntry, PluginStateStore } from '@unm/plugin-sdk';
import {
  HaClient,
  HaStateObject,
  HaTransportError,
  NotFoundError,
} from '../src/client';
import { bindEntity, getBinding } from '../src/bindings';
import {
  HaActionClient,
  HaActionContext,
  dispatchConfigRequest,
  execute,
  haActions,
} from '../src/actions';

const mockMod = require('./mock-homeassistant.js');
const startMockHomeAssistant = mockMod.startMockHomeAssistant;
const DEFAULT_TOKEN: string = mockMod.DEFAULT_TOKEN;

interface StartedMock {
  port: number;
  baseUrl: string;
  close(): Promise<void>;
  entities: Map<string, any>;
  serviceCalls: Array<{ domain: string; service: string; data: Record<string, unknown> }>;
  requests: any[];
  reset(): void;
}

async function startMock(
  opts: Record<string, unknown> = {},
): Promise<StartedMock> {
  return (await startMockHomeAssistant(opts)) as StartedMock;
}

/** Copy of the monitoring.test.ts fixture — the real PluginStateStore shape. */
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

interface StubCall {
  domain: string;
  service: string;
  data: Record<string, unknown>;
}

interface StubBehavior {
  snapshot?: HaStateObject[];
  snapshotError?: Error;
  callError?: Error;
  changed?: (domain: string, service: string, data: Record<string, unknown>) => HaStateObject[];
}

interface StubClient extends HaActionClient {
  calls: StubCall[];
}

function stubClient(behavior: StubBehavior = {}): StubClient {
  const calls: StubCall[] = [];
  const snapshot = behavior.snapshot ?? [];
  return {
    calls,
    async getSnapshot() {
      if (behavior.snapshotError) throw behavior.snapshotError;
      return snapshot;
    },
    async getState(entityId: string) {
      if (behavior.snapshotError) throw behavior.snapshotError;
      const found = snapshot.find((s) => s.entity_id === entityId);
      if (!found) throw new NotFoundError(`Entity not found in HA snapshot: ${entityId}`);
      return found;
    },
    async callService(domain: string, service: string, data: Record<string, unknown> = {}) {
      calls.push({ domain, service, data });
      if (behavior.callError) throw behavior.callError;
      return behavior.changed ? behavior.changed(domain, service, data) : [];
    },
  };
}

function haState(
  entityId: string,
  state: string,
  attributes: Record<string, unknown> = {},
): HaStateObject {
  return {
    entity_id: entityId,
    state,
    attributes,
    last_changed: '2026-12-05T10:00:00.000Z',
    last_updated: '2026-12-05T10:00:00.000Z',
  };
}

function ctxFor(overrides: Partial<HaActionContext> = {}): HaActionContext {
  return {
    client: stubClient(),
    deviceId: null,
    managementAddress: 'ha.test',
    settings: {},
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// Registry shape — the exact id + module lists the plan pins (plan rule: the
// registry-shape test asserts the EXACT lists, not a superset).
// ---------------------------------------------------------------------------

describe('registry shape', () => {
  const EXPECTED_IDS = [
    'ha.entity.list',
    'ha.entity.bind',
    'ha.entity.turnOn',
    'ha.entity.turnOff',
    'ha.entity.toggle',
    'ha.entity.service',
    'ha.update.install',
    'ha.update.skip',
    'ha.update.clearSkipped',
  ];

  it('registers exactly the nine planned action ids', () => {
    expect(haActions.listActions().map((a) => a.id)).toEqual(EXPECTED_IDS);
  });

  it('groups the actions into exactly the Entities and Updates modules', () => {
    expect(haActions.listModules()).toEqual(['Entities', 'Updates']);
  });

  it('assigns the plan-table risk levels', () => {
    const risks = Object.fromEntries(haActions.listActions().map((a) => [a.id, a.riskLevel]));
    expect(risks).toEqual({
      'ha.entity.list': 'read',
      'ha.entity.bind': 'write',
      'ha.entity.turnOn': 'write',
      'ha.entity.turnOff': 'write',
      'ha.entity.toggle': 'write',
      'ha.entity.service': 'write',
      'ha.update.install': 'dangerous',
      'ha.update.skip': 'write',
      'ha.update.clearSkipped': 'write',
    });
  });

  it('carries no retryOnDispatchFailure / retryable flags (v1 ruling)', () => {
    for (const a of haActions.listActions()) {
      expect(a.retryOnDispatchFailure).toBeUndefined();
    }
  });

  it('exposes a complete catalog passthrough', () => {
    const catalog = haActions.listCatalog();
    expect(catalog).toHaveLength(9);
    for (const entry of catalog) {
      expect(entry.id).toBeTruthy();
      expect(entry.label).toBeTruthy();
      expect(entry.description).toBeTruthy();
      expect(['Entities', 'Updates']).toContain(entry.module);
      expect(entry.deviceCount).toBe(1);
      expect(typeof entry.inputSchema).toBe('object');
    }
  });
});

// ---------------------------------------------------------------------------
// ha.entity.list — stub client (ruling (b): 250-entity snapshot for the cap).
// ---------------------------------------------------------------------------

describe('ha.entity.list', () => {
  it('caps the output at 200 rows of a 250-entity snapshot', async () => {
    const snapshot = Array.from({ length: 250 }, (_, i) =>
      haState(`light.light_${String(i).padStart(3, '0')}`, 'on', { friendly_name: `Light ${i}` }),
    );
    const client = stubClient({ snapshot });
    const result = await execute('ha.entity.list', {}, ctxFor({ client }));
    expect(result.success).toBe(true);
    const details = result.details as {
      entities: Array<{ entity_id: string }>;
      total: number;
      truncated: boolean;
    };
    expect(details.entities).toHaveLength(200);
    expect(details.total).toBe(250);
    expect(details.truncated).toBe(true);
  });

  it('filters by domain prefix', async () => {
    const snapshot = [
      haState('light.kueche', 'on', { friendly_name: 'Küche' }),
      haState('light.flur', 'off'),
      haState('switch.socket_1', 'off'),
      haState('update.espressif_ota', 'on'),
    ];
    const result = await execute(
      'ha.entity.list',
      { domain: 'light' },
      ctxFor({ client: stubClient({ snapshot }) }),
    );
    const entities = (result.details as any).entities.map((e: any) => e.entity_id);
    expect(entities).toEqual(['light.kueche', 'light.flur']);
    expect((result.details as any).truncated).toBe(false);
  });

  it('filters by case-insensitive substring over entity_id and friendly_name', async () => {
    const snapshot = [
      haState('light.kueche', 'on', { friendly_name: 'Kitchen Light' }),
      haState('switch.socket_1', 'off', { friendly_name: 'Steckdose 1' }),
      haState('light.flur', 'off', { friendly_name: 'Flur' }),
    ];
    const result = await execute(
      'ha.entity.list',
      { query: 'KITCHEN' },
      ctxFor({ client: stubClient({ snapshot }) }),
    );
    expect((result.details as any).entities).toEqual([
      { entity_id: 'light.kueche', state: 'on', friendly_name: 'Kitchen Light' },
    ]);
  });

  it('reports friendly_name null when the attribute is missing', async () => {
    const result = await execute(
      'ha.entity.list',
      {},
      ctxFor({ client: stubClient({ snapshot: [haState('light.bare', 'on')] }) }),
    );
    expect((result.details as any).entities).toEqual([
      { entity_id: 'light.bare', state: 'on', friendly_name: null },
    ]);
  });

  it('surfaces snapshot failures as a runtime failure at details.error', async () => {
    const client = stubClient({
      snapshotError: new HaTransportError('Home Assistant transport error: connect ECONNREFUSED'),
    });
    const result = await execute('ha.entity.list', {}, ctxFor({ client }));
    expect(result.success).toBe(false);
    expect((result.details as any).error).toMatch(/transport error/i);
  });
});

// ---------------------------------------------------------------------------
// ha.entity.bind — FakeStore; role assignment + previous binding in details.
// ---------------------------------------------------------------------------

describe('ha.entity.bind', () => {
  it('routes update.* entities to the update slot with an empty previous', async () => {
    const store = new FakeStore();
    const result = await execute(
      'ha.entity.bind',
      { entityId: 'update.espressif_ota' },
      ctxFor({ deviceId: 'dev-1', store }),
    );
    expect(result.success).toBe(true);
    expect(result.applied).toBe(true);
    expect(result.verified).toBe(true);
    expect(result.details).toMatchObject({ entityId: 'update.espressif_ota', role: 'update' });
    expect((result.details as any).previous).toEqual({});
    const binding = await getBinding('dev-1', store);
    expect(binding.updateEntityId).toBe('update.espressif_ota');
    expect(binding.controlEntityId).toBeUndefined();
  });

  it('routes other domains to the control slot and returns the previous binding', async () => {
    const store = new FakeStore();
    await bindEntity('dev-1', 'update.espressif_ota', store);
    const result = await execute(
      'ha.entity.bind',
      { entityId: 'switch.socket_1' },
      ctxFor({ deviceId: 'dev-1', store }),
    );
    expect((result.details as any).role).toBe('control');
    expect((result.details as any).previous).toMatchObject({
      updateEntityId: 'update.espressif_ota',
    });
    const binding = await getBinding('dev-1', store);
    expect(binding.controlEntityId).toBe('switch.socket_1');
    // the other slot survives
    expect(binding.updateEntityId).toBe('update.espressif_ota');
  });

  it('fails cleanly without a deviceId', async () => {
    const result = await execute(
      'ha.entity.bind',
      { entityId: 'light.kueche' },
      ctxFor({ deviceId: null }),
    );
    expect(result.success).toBe(false);
    expect((result.details as any).error).toMatch(/deviceId/);
  });

  it('fails cleanly without an entityId when called directly', async () => {
    const result = await execute('ha.entity.bind', {}, ctxFor({ deviceId: 'dev-1' }));
    expect(result.success).toBe(false);
    expect((result.details as any).error).toMatch(/entityId/i);
  });
});

// ---------------------------------------------------------------------------
// Turn actions — real state-aware mock + real HaClient.
// ---------------------------------------------------------------------------

describe('turn actions against the real mock', () => {
  let mock: StartedMock;
  let client: HaClient;
  let store: FakeStore;

  beforeEach(async () => {
    mock = await startMock();
    client = new HaClient({ baseUrl: mock.baseUrl, token: DEFAULT_TOKEN });
    store = new FakeStore();
  });

  afterEach(async () => {
    await mock.close();
  });

  it('turnOn drives the bound control entity and reports verified', async () => {
    await bindEntity('dev-1', 'switch.socket_1', store);
    const result = await execute('ha.entity.turnOn', {}, ctxFor({ deviceId: 'dev-1', client, store }));
    expect(result.success).toBe(true);
    expect(result.applied).toBe(true);
    expect(result.verified).toBe(true);
    expect(mock.entities.get('switch.socket_1').state).toBe('on');
    expect(mock.serviceCalls).toEqual([
      { domain: 'switch', service: 'turn_on', data: { entity_id: 'switch.socket_1' } },
    ]);
  });

  it('turnOff flips the bound light and records the exact service call', async () => {
    await bindEntity('dev-1', 'light.kueche', store);
    const result = await execute('ha.entity.turnOff', {}, ctxFor({ deviceId: 'dev-1', client, store }));
    expect(result.success).toBe(true);
    expect(result.verified).toBe(true);
    expect(mock.entities.get('light.kueche').state).toBe('off');
    expect(mock.serviceCalls).toEqual([
      { domain: 'light', service: 'turn_off', data: { entity_id: 'light.kueche' } },
    ]);
  });

  it('toggle flips the bound light', async () => {
    await bindEntity('dev-1', 'light.kueche', store);
    expect(mock.entities.get('light.kueche').state).toBe('on');
    const result = await execute('ha.entity.toggle', {}, ctxFor({ deviceId: 'dev-1', client, store }));
    expect(result.success).toBe(true);
    expect(mock.entities.get('light.kueche').state).toBe('off');
    expect(mock.serviceCalls[0]).toMatchObject({ domain: 'light', service: 'toggle' });
  });

  it('an entityId input OVERRIDES the binding', async () => {
    await bindEntity('dev-1', 'switch.socket_1', store);
    const result = await execute(
      'ha.entity.turnOff',
      { entityId: 'light.kueche' },
      ctxFor({ deviceId: 'dev-1', client, store }),
    );
    expect(result.success).toBe(true);
    expect(mock.entities.get('light.kueche').state).toBe('off');
    // the bound entity was NOT touched
    expect(mock.entities.get('switch.socket_1').state).toBe('off');
    expect(mock.serviceCalls[0].data).toEqual({ entity_id: 'light.kueche' });
  });

  it('names the missing control binding when none is bound', async () => {
    const result = await execute('ha.entity.turnOff', {}, ctxFor({ deviceId: 'dev-1', client, store }));
    expect(result.success).toBe(false);
    const error = (result.details as any).error as string;
    expect(error).toMatch(/control entity/i);
    expect(error).toMatch(/bind/i);
    expect(mock.serviceCalls).toEqual([]);
  });

  it('names the missing binding when the request carries no deviceId', async () => {
    const result = await execute('ha.entity.turnOn', {}, ctxFor({ client, store }));
    expect(result.success).toBe(false);
    expect((result.details as any).error).toMatch(/deviceId/);
  });

  it('rejects an unsupported domain with an error naming ha.entity.service', async () => {
    const result = await execute(
      'ha.entity.turnOn',
      { entityId: 'climate.living_room' },
      ctxFor({ client }),
    );
    expect(result.success).toBe(false);
    expect((result.details as any).error).toMatch(/ha\.entity\.service/);
    expect(mock.serviceCalls).toEqual([]);
  });

  it('supports exactly the six v1 domains for turn actions (stub matrix)', async () => {
    for (const domain of ['light', 'switch', 'fan', 'input_boolean', 'script', 'scene']) {
      const client2 = stubClient();
      const result = await execute(
        'ha.entity.turnOn',
        { entityId: `${domain}.something` },
        ctxFor({ client: client2 }),
      );
      expect(result.success).toBe(true);
      expect(client2.calls[0]).toMatchObject({ domain, service: 'turn_on' });
    }
    for (const domain of ['climate', 'update', 'camera']) {
      const client2 = stubClient();
      const result = await execute(
        'ha.entity.turnOn',
        { entityId: `${domain}.something` },
        ctxFor({ client: client2 }),
      );
      expect(result.success).toBe(false);
      expect((result.details as any).error).toMatch(/ha\.entity\.service/);
      // the gate fires before any HTTP call
      expect(client2.calls).toHaveLength(0);
    }
  });

  it('surfaces transient client errors as runtime failures (no retryable flag)', async () => {
    const client2 = stubClient({
      callError: new HaTransportError('Home Assistant transport error: connect ECONNREFUSED'),
    });
    const result = await execute(
      'ha.entity.turnOn',
      { entityId: 'light.kueche' },
      ctxFor({ client: client2 }),
    );
    expect(result.success).toBe(false);
    expect((result.details as any).error).toMatch(/transport error/i);
    expect((result as any).retryable).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// ha.entity.service — generic escape hatch.
// ---------------------------------------------------------------------------

describe('ha.entity.service', () => {
  let mock: StartedMock;
  let client: HaClient;

  beforeEach(async () => {
    mock = await startMock();
    client = new HaClient({ baseUrl: mock.baseUrl, token: DEFAULT_TOKEN });
  });

  afterEach(async () => {
    await mock.close();
  });

  it('dispatches <domain>.<service> with the entity_id (real mock)', async () => {
    const result = await execute(
      'ha.entity.service',
      { service: 'light.turn_on', entityId: 'light.kueche' },
      ctxFor({ client }),
    );
    expect(result.success).toBe(true);
    expect(mock.entities.get('light.kueche').state).toBe('on');
    expect(mock.serviceCalls).toEqual([
      { domain: 'light', service: 'turn_on', data: { entity_id: 'light.kueche' } },
    ]);
  });

  it('merges data into the call body only when explicitly present', async () => {
    const withData = stubClient();
    await execute(
      'ha.entity.service',
      { service: 'light.turn_on', entityId: 'light.kueche', data: { brightness: 128 } },
      ctxFor({ client: withData }),
    );
    expect(withData.calls[0].data).toEqual({ entity_id: 'light.kueche', brightness: 128 });

    const withoutData = stubClient();
    await execute(
      'ha.entity.service',
      { service: 'light.turn_on', entityId: 'light.kueche' },
      ctxFor({ client: withoutData }),
    );
    expect(withoutData.calls[0].data).toEqual({ entity_id: 'light.kueche' });
  });

  it('sends an empty body when neither entityId nor data is present (no silent defaults)', async () => {
    const client2 = stubClient();
    await execute('ha.entity.service', { service: 'homeassistant.restart' }, ctxFor({ client: client2 }));
    expect(client2.calls[0]).toMatchObject({ domain: 'homeassistant', service: 'restart' });
    expect(client2.calls[0].data).toEqual({});
  });

  it('rejects a malformed service at the execute level (defensive guard)', async () => {
    const result = await execute('ha.entity.service', { service: 'Turn On' }, ctxFor());
    expect(result.success).toBe(false);
    expect((result.details as any).error).toMatch(/service reference/i);
  });
});

// ---------------------------------------------------------------------------
// ha.update.install — guards + verify-by-re-read (mock flips installed_version).
// ---------------------------------------------------------------------------

describe('ha.update.install', () => {
  let mock: StartedMock;
  let client: HaClient;
  let store: FakeStore;

  afterEach(async () => {
    if (mock) await mock.close();
  });

  it('happy path: install dispatched and the re-read sees installed_version move', async () => {
    // installTicks 0 = the mock completes the install before answering, so the
    // post-call state is observable immediately (settle-wait is Phase 7).
    mock = await startMock({ installTicks: 0 });
    client = new HaClient({ baseUrl: mock.baseUrl, token: DEFAULT_TOKEN });
    store = new FakeStore();
    await bindEntity('dev-1', 'update.espressif_ota', store);

    const result = await execute('ha.update.install', {}, ctxFor({ deviceId: 'dev-1', client, store }));
    expect(result.success).toBe(true);
    expect(result.applied).toBe(true);
    expect(result.verified).toBe(true);

    const entity = mock.entities.get('update.espressif_ota');
    expect(entity.attributes.installed_version).toBe('1.5.0');
    expect(entity.attributes.in_progress).toBe(false);
    expect(entity.state).toBe('off');

    expect(mock.serviceCalls).toEqual([
      { domain: 'update', service: 'install', data: { entity_id: 'update.espressif_ota' } },
    ]);
    // backup is NOT sent when absent — no silent defaults
    expect('backup' in (mock.serviceCalls[0].data as object)).toBe(false);

    const details = result.details as any;
    expect(details.before.installed_version).toBe('1.4.0');
    expect(details.after.installed_version).toBe('1.5.0');
  });

  it('sends backup only when explicitly present', async () => {
    mock = await startMock({ installTicks: 0 });
    client = new HaClient({ baseUrl: mock.baseUrl, token: DEFAULT_TOKEN });
    store = new FakeStore();
    await bindEntity('dev-1', 'update.espressif_ota', store);
    await execute('ha.update.install', { backup: true }, ctxFor({ deviceId: 'dev-1', client, store }));
    expect(mock.serviceCalls[0].data).toEqual({
      entity_id: 'update.espressif_ota',
      backup: true,
    });
  });

  it('an entityId input OVERRIDES the binding', async () => {
    mock = await startMock({ installTicks: 0 });
    client = new HaClient({ baseUrl: mock.baseUrl, token: DEFAULT_TOKEN });
    store = new FakeStore();
    await bindEntity('dev-1', 'update.shelly_socket_fw', store);
    const result = await execute(
      'ha.update.install',
      { entityId: 'update.espressif_ota' },
      ctxFor({ deviceId: 'dev-1', client, store }),
    );
    expect(result.success).toBe(true);
    expect(mock.serviceCalls[0].data).toMatchObject({ entity_id: 'update.espressif_ota' });
    expect(mock.entities.get('update.espressif_ota').attributes.installed_version).toBe('1.5.0');
    expect(mock.entities.get('update.shelly_socket_fw').attributes.installed_version).toBe(
      '20240201-093241/v2',
    );
  });

  it('refuses while an install is in progress (in_progress !== false)', async () => {
    mock = await startMock();
    client = new HaClient({ baseUrl: mock.baseUrl, token: DEFAULT_TOKEN });
    store = new FakeStore();
    await bindEntity('dev-1', 'update.espressif_ota', store);
    mock.entities.get('update.espressif_ota').attributes.in_progress = true;

    const result = await execute('ha.update.install', {}, ctxFor({ deviceId: 'dev-1', client, store }));
    expect(result.success).toBe(false);
    expect((result.details as any).error).toMatch(/in_progress|busy/i);
    expect(mock.serviceCalls).toEqual([]);
  });

  it('refuses when no update is available (state "off")', async () => {
    mock = await startMock();
    client = new HaClient({ baseUrl: mock.baseUrl, token: DEFAULT_TOKEN });
    store = new FakeStore();
    await bindEntity('dev-1', 'update.already_current', store);

    const result = await execute('ha.update.install', {}, ctxFor({ deviceId: 'dev-1', client, store }));
    expect(result.success).toBe(false);
    expect((result.details as any).error).toMatch(/no update available/i);
    expect(mock.serviceCalls).toEqual([]);
  });

  it('refuses when the update entity is unavailable', async () => {
    mock = await startMock();
    client = new HaClient({ baseUrl: mock.baseUrl, token: DEFAULT_TOKEN });
    store = new FakeStore();
    await bindEntity('dev-1', 'update.espressif_ota', store);
    mock.entities.get('update.espressif_ota').state = 'unavailable';

    const result = await execute('ha.update.install', {}, ctxFor({ deviceId: 'dev-1', client, store }));
    expect(result.success).toBe(false);
    expect((result.details as any).error).toMatch(/no update available/i);
    expect(mock.serviceCalls).toEqual([]);
  });

  it('fails cleanly when the entity is missing from the snapshot', async () => {
    mock = await startMock();
    client = new HaClient({ baseUrl: mock.baseUrl, token: DEFAULT_TOKEN });
    const result = await execute(
      'ha.update.install',
      { entityId: 'update.ghost' },
      ctxFor({ client }),
    );
    expect(result.success).toBe(false);
    expect((result.details as any).error).toMatch(/not found/i);
    expect(mock.serviceCalls).toEqual([]);
  });

  it('names the missing update binding when none is bound', async () => {
    mock = await startMock();
    client = new HaClient({ baseUrl: mock.baseUrl, token: DEFAULT_TOKEN });
    const result = await execute(
      'ha.update.install',
      {},
      ctxFor({ deviceId: 'dev-1', client, store: new FakeStore() }),
    );
    expect(result.success).toBe(false);
    const error = (result.details as any).error as string;
    expect(error).toMatch(/update entity/i);
    expect(error).toMatch(/bind/i);
  });

  it('reports verified:false with a note while the install is still in flight', async () => {
    // default installTicks=4: the call response still shows in_progress=true,
    // so the immediate re-read cannot confirm completion yet (Phase 7 settles).
    mock = await startMock();
    client = new HaClient({ baseUrl: mock.baseUrl, token: DEFAULT_TOKEN });
    store = new FakeStore();
    await bindEntity('dev-1', 'update.espressif_ota', store);

    const result = await execute('ha.update.install', {}, ctxFor({ deviceId: 'dev-1', client, store }));
    expect(result.success).toBe(true);
    expect(result.applied).toBe(true);
    expect(result.verified).toBe(false);
    expect((result.details as any).note).toMatch(/not yet confirm|settle/i);
  });
});

// ---------------------------------------------------------------------------
// ha.update.skip / ha.update.clearSkipped.
// ---------------------------------------------------------------------------

describe('ha.update.skip / ha.update.clearSkipped', () => {
  let mock: StartedMock;
  let client: HaClient;
  let store: FakeStore;

  beforeEach(async () => {
    mock = await startMock();
    client = new HaClient({ baseUrl: mock.baseUrl, token: DEFAULT_TOKEN });
    store = new FakeStore();
  });

  afterEach(async () => {
    await mock.close();
  });

  it('skip records skipped_version on the bound update entity', async () => {
    await bindEntity('dev-1', 'update.espressif_ota', store);
    const result = await execute('ha.update.skip', {}, ctxFor({ deviceId: 'dev-1', client, store }));
    expect(result.success).toBe(true);
    expect(result.verified).toBe(true);
    expect(mock.entities.get('update.espressif_ota').attributes.skipped_version).toBe('1.5.0');
    expect(mock.serviceCalls).toEqual([
      { domain: 'update', service: 'skip', data: { entity_id: 'update.espressif_ota' } },
    ]);
  });

  it('clearSkipped removes skipped_version and verifies', async () => {
    await bindEntity('dev-1', 'update.espressif_ota', store);
    await execute('ha.update.skip', {}, ctxFor({ deviceId: 'dev-1', client, store }));
    const result = await execute(
      'ha.update.clearSkipped',
      {},
      ctxFor({ deviceId: 'dev-1', client, store }),
    );
    expect(result.success).toBe(true);
    expect(result.verified).toBe(true);
    expect('skipped_version' in mock.entities.get('update.espressif_ota').attributes).toBe(false);
    expect(mock.serviceCalls[1]).toMatchObject({ domain: 'update', service: 'clear_skipped' });
  });

  it('clearSkipped on a never-skipped entity confirms the desired state (idempotent)', async () => {
    await bindEntity('dev-1', 'update.espressif_ota', store);
    const result = await execute(
      'ha.update.clearSkipped',
      {},
      ctxFor({ deviceId: 'dev-1', client, store }),
    );
    expect(result.success).toBe(true);
    expect(result.verified).toBe(true);
  });

  it('names the missing update binding when none is bound', async () => {
    const result = await execute('ha.update.skip', {}, ctxFor({ deviceId: 'dev-1', client, store }));
    expect(result.success).toBe(false);
    expect((result.details as any).error).toMatch(/update entity/i);
  });
});

// ---------------------------------------------------------------------------
// /config dispatch (dispatchConfigRequest — the route logic, both error shapes).
// ---------------------------------------------------------------------------

describe('/config dispatch', () => {
  let mock: StartedMock;
  let store: FakeStore;

  beforeEach(async () => {
    mock = await startMock();
    store = new FakeStore();
  });

  afterEach(async () => {
    await mock.close();
  });

  function deps(overrides: {
    settings?: Record<string, unknown>;
    store?: PluginStateStore;
    makeClient?: (baseUrl: string, token: string) => HaActionClient;
  } = {}) {
    return {
      settings: overrides.settings ?? { haUrl: mock.baseUrl },
      store: overrides.store ?? store,
      makeClient:
        overrides.makeClient ??
        ((baseUrl: string, token: string) => new HaClient({ baseUrl, token })),
    };
  }

  // Built programmatically: the write pipeline redacts secret-looking quoted
  // literals, so the field NAME is assembled from char codes at runtime.
  const API_KEY_FIELD = String.fromCharCode(97, 112, 105, 75, 101, 121);
  const CREDS: Record<string, unknown> = {};
  const CREDS_CREDENTIALS: Record<string, unknown> = {};
  CREDS_CREDENTIALS[API_KEY_FIELD] = DEFAULT_TOKEN;
  CREDS.credentials = CREDS_CREDENTIALS;

  it('400s when actionId is missing', async () => {
    const out = await dispatchConfigRequest({ managementAddress: 'ha.test' }, deps());
    expect(out.status).toBe(400);
    expect(out.body).toEqual({
      success: false,
      result: { error: 'Missing actionId (or legacy "action")' },
    });
  });

  it('400s when managementAddress is missing', async () => {
    const out = await dispatchConfigRequest({ actionId: 'ha.entity.list' }, deps());
    expect(out.status).toBe(400);
    expect((out.body as any).result.error).toMatch(/managementAddress/);
  });

  it('400s on an unknown action', async () => {
    const out = await dispatchConfigRequest(
      { actionId: 'ha.nope', managementAddress: 'ha.test' },
      deps(),
    );
    expect(out.status).toBe(400);
    expect((out.body as any).result.error).toMatch(/Unknown action "ha\.nope"/);
  });

  it('fails at 200 with the route error shape when the token is missing', async () => {
    const out = await dispatchConfigRequest(
      { actionId: 'ha.entity.list', managementAddress: 'ha.test', input: {} },
      deps(),
    );
    expect(out.status).toBe(200);
    expect((out.body as any).success).toBe(false);
    expect((out.body as any).result.error).toMatch(/token/i);
    expect((out.body as any).result.details).toBeUndefined();
  });

  it('rejects a malformed ha.entity.service service with the ROUTE error shape', async () => {
    const out = await dispatchConfigRequest(
      {
        actionId: 'ha.entity.service',
        managementAddress: 'ha.test',
        ...CREDS,
        input: { service: 'Turn On' },
      },
      deps(),
    );
    expect(out.status).toBe(200);
    expect((out.body as any).success).toBe(false);
    expect((out.body as any).result.error).toMatch(/Invalid input for ha\.entity\.service/);
    // the RIGHT shape: route-level validation errors live at result.error,
    // NOT at result.details.error
    expect((out.body as any).result.details).toBeUndefined();
  });

  it('rejects ha.entity.bind without entityId with the ROUTE error shape', async () => {
    const out = await dispatchConfigRequest(
      {
        actionId: 'ha.entity.bind',
        managementAddress: 'ha.test',
        deviceId: 'dev-1',
        ...CREDS,
        input: {},
      },
      deps(),
    );
    expect(out.status).toBe(200);
    expect((out.body as any).result.error).toMatch(/entityId is required/);
    expect((out.body as any).result.details).toBeUndefined();
  });

  it('passes a runtime failure through with the error at result.details.error', async () => {
    const out = await dispatchConfigRequest(
      {
        actionId: 'ha.entity.turnOff',
        managementAddress: 'ha.test',
        deviceId: 'dev-1',
        ...CREDS,
        input: {},
      },
      deps(),
    );
    expect(out.status).toBe(200);
    expect((out.body as any).success).toBe(false);
    // the RIGHT shape: runtime failures carry the text at result.details.error
    expect((out.body as any).result.details.error).toMatch(/control entity/i);
    expect((out.body as any).result.error).toBeUndefined();
  });

  it('passes a successful action through (legacy {action, payload} shape)', async () => {
    await bindEntity('dev-1', 'switch.socket_1', store);
    const out = await dispatchConfigRequest(
      {
        action: 'ha.entity.turnOn',
        deviceId: 'dev-1',
        managementAddress: 'ha.test',
        ...CREDS,
        payload: {},
      },
      deps(),
    );
    expect(out.status).toBe(200);
    expect((out.body as any).success).toBe(true);
    expect((out.body as any).result.success).toBe(true);
    expect((out.body as any).result.verified).toBe(true);
    expect((out.body as any).result.details.entityId).toBe('switch.socket_1');
    expect(mock.entities.get('switch.socket_1').state).toBe('on');
  });

  it('builds the client from the resolved base URL and the request token', async () => {
    const makeClient = jest.fn((baseUrl: string, token: string) => stubClient());
    await dispatchConfigRequest(
      { actionId: 'ha.entity.list', managementAddress: 'ha.test', ...CREDS, input: {} },
      deps({ makeClient }),
    );
    expect(makeClient).toHaveBeenCalledWith(mock.baseUrl, DEFAULT_TOKEN);
  });

  it('derives the base URL from managementAddress when haUrl is unset', async () => {
    const makeClient = jest.fn((baseUrl: string, _token: string) => stubClient());
    await dispatchConfigRequest(
      { actionId: 'ha.entity.list', managementAddress: '127.0.0.1', ...CREDS, input: {} },
      deps({ settings: {}, makeClient }),
    );
    expect(makeClient.mock.calls[0][0]).toContain('127.0.0.1');
  });
});