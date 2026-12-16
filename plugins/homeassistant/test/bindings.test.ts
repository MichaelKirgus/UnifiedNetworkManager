/**
 * Task 2.1 — state-store entity-binding helpers (src/bindings.ts).
 *
 * DI ruling: the helpers take an optional `store` parameter (default = the
 * plugin's shared SDK state store), matching the repo pattern (generic-ssh
 * security.ts takes `store: PluginStateStore`). Tests inject an in-memory fake
 * and a rejecting fake so the degrade path is exercised without the UNM API —
 * which is exactly how the contract suite runs (standalone kit runs have no
 * API, so degrading to "no binding" is the production path there).
 */

import { PluginStateStore, PluginStateEntry } from '@unm/plugin-sdk';
import { BINDINGS_NAMESPACE, getBinding, bindEntity } from '../src/bindings';

// --- Fakes -------------------------------------------------------------------

/** In-memory PluginStateStore: records every call so entry shapes can be asserted. */
class MemoryStore implements PluginStateStore {
  rows = new Map<string, { value: unknown; deviceId?: string | null }>();
  putCalls: PluginStateEntry[] = [];
  getCalls: Array<[string, string]> = [];

  private rowKey(namespace: string, key: string): string {
    return namespace + '/' + key;
  }

  async list(namespace?: string): Promise<Record<string, unknown>> {
    const out: Record<string, unknown> = {};
    for (const [rk, row] of this.rows) {
      const [ns, key] = [rk.slice(0, rk.indexOf('/')), rk.slice(rk.indexOf('/') + 1)];
      if (!namespace || ns === namespace) out[key] = row.value;
    }
    return out;
  }

  async get(namespace: string, key: string): Promise<unknown> {
    this.getCalls.push([namespace, key]);
    const row = this.rows.get(this.rowKey(namespace, key));
    return row ? row.value : undefined;
  }

  async put(entries: PluginStateEntry[]): Promise<number> {
    this.putCalls.push(...entries);
    for (const e of entries) {
      this.rows.set(this.rowKey(e.namespace, e.key), { value: e.value, deviceId: e.deviceId });
    }
    return entries.length;
  }

  async delete(namespace: string, keys?: string[]): Promise<void> {
    for (const rk of [...this.rows.keys()]) {
      if (!rk.startsWith(namespace + '/')) continue;
      const key = rk.slice(rk.indexOf('/') + 1);
      if (!keys || keys.includes(key)) this.rows.delete(rk);
    }
  }
}

/** Store that rejects every call — simulates unreachable API / timeout. */
class RejectingStore implements PluginStateStore {
  async list(): Promise<Record<string, unknown>> {
    throw new Error('state store unreachable');
  }
  async get(): Promise<unknown> {
    throw new Error('state store unreachable');
  }
  async put(): Promise<number> {
    throw new Error('state store unreachable');
  }
  async delete(): Promise<void> {
    throw new Error('state store unreachable');
  }
}

// --- Role detection -----------------------------------------------------------

describe('bindEntity role detection', () => {
  test("'update.x' maps to the update slot", async () => {
    const store = new MemoryStore();
    const result = await bindEntity('dev-1', 'update.espressif_ota', store);
    expect(result.role).toBe('update');
    expect(result.previous).toEqual({});
    const saved = (await store.get(BINDINGS_NAMESPACE, 'dev-1')) as Record<string, unknown>;
    expect(saved.updateEntityId).toBe('update.espressif_ota');
    expect(saved.controlEntityId).toBeUndefined();
  });

  test("'light.x' and 'switch.x' map to the control slot", async () => {
    for (const entityId of ['light.kueche', 'switch.socket_1']) {
      const store = new MemoryStore();
      const result = await bindEntity('dev-2', entityId, store);
      expect(result.role).toBe('control');
      const saved = (await store.get(BINDINGS_NAMESPACE, 'dev-2')) as Record<string, unknown>;
      expect(saved.controlEntityId).toBe(entityId);
      expect(saved.updateEntityId).toBeUndefined();
    }
  });
});

// --- Overwrite semantics -------------------------------------------------------

describe('bindEntity overwrite semantics', () => {
  test('bind control then update: both slots kept', async () => {
    const store = new MemoryStore();
    await bindEntity('dev-3', 'light.kueche', store);
    const second = await bindEntity('dev-3', 'update.espressif_ota', store);
    expect(second.role).toBe('update');
    // previous carries the earlier write incl. its boundAt timestamp
    expect(second.previous.controlEntityId).toBe('light.kueche');
    expect(second.previous.updateEntityId).toBeUndefined();
    expect(typeof second.previous.boundAt).toBe('string');
    const saved = (await store.get(BINDINGS_NAMESPACE, 'dev-3')) as Record<string, unknown>;
    expect(saved.controlEntityId).toBe('light.kueche');
    expect(saved.updateEntityId).toBe('update.espressif_ota');
  });

  test('re-bind same role: slot replaced, other kept, previous reported', async () => {
    const store = new MemoryStore();
    await bindEntity('dev-4', 'light.kueche', store);
    await bindEntity('dev-4', 'update.espressif_ota', store);
    const third = await bindEntity('dev-4', 'switch.socket_1', store);
    expect(third.role).toBe('control');
    expect(third.previous.controlEntityId).toBe('light.kueche');
    expect(third.previous.updateEntityId).toBe('update.espressif_ota');
    expect(typeof third.previous.boundAt).toBe('string');
    const saved = (await store.get(BINDINGS_NAMESPACE, 'dev-4')) as Record<string, unknown>;
    expect(saved.controlEntityId).toBe('switch.socket_1');
    expect(saved.updateEntityId).toBe('update.espressif_ota');
  });

  test('first bind on an unbound device returns previous = {}', async () => {
    const store = new MemoryStore();
    const result = await bindEntity('dev-5', 'light.kueche', store);
    expect(result.previous).toEqual({});
  });
});

// --- boundAt -------------------------------------------------------------------

describe('bindEntity boundAt', () => {
  test('set on write and ISO-parseable', async () => {
    const store = new MemoryStore();
    await bindEntity('dev-6', 'light.kueche', store);
    const saved = (await store.get(BINDINGS_NAMESPACE, 'dev-6')) as Record<string, unknown>;
    expect(typeof saved.boundAt).toBe('string');
    const parsed = Date.parse(saved.boundAt as string);
    expect(Number.isNaN(parsed)).toBe(false);
    // Must be a plausible ISO timestamp, not garbage
    expect(new Date(parsed).toISOString()).toBe(saved.boundAt);
  });
});

// --- Degrade path (SDK contract: best-effort, never throws) ---------------------

describe('store degradation', () => {
  test('getBinding degrades to {} when the store rejects', async () => {
    await expect(getBinding('dev-7', new RejectingStore())).resolves.toEqual({});
  });

  test('getBinding degrades to {} on malformed stored value', async () => {
    const store = new MemoryStore();
    store.rows.set(BINDINGS_NAMESPACE + '/dev-8', { value: 'not-an-object', deviceId: 'dev-8' });
    await expect(getBinding('dev-8', store)).resolves.toEqual({});
  });

  test('bindEntity never throws when the store rejects; returns a safe result', async () => {
    const result = await bindEntity('dev-9', 'update.espressif_ota', new RejectingStore());
    expect(result).toEqual({ role: 'update', previous: {} });
  });
});

// --- Entry shape (SDK expectations) ----------------------------------------------

describe('state-store entry shape', () => {
  test('writes namespace ha-entities, key deviceId, deviceId scope', async () => {
    const store = new MemoryStore();
    await bindEntity('dev-10', 'light.kueche', store);
    expect(store.putCalls).toHaveLength(1);
    const entry = store.putCalls[0];
    expect(entry.namespace).toBe(BINDINGS_NAMESPACE);
    expect(BINDINGS_NAMESPACE).toBe('ha-entities');
    expect(entry.key).toBe('dev-10');
    expect(entry.deviceId).toBe('dev-10');
    expect(typeof entry.value).toBe('object');
  });

  test('getBinding reads namespace ha-entities with key deviceId', async () => {
    const store = new MemoryStore();
    await getBinding('dev-11', store);
    expect(store.getCalls).toEqual([['ha-entities', 'dev-11']]);
  });

  test('getBinding returns the stored binding', async () => {
    const store = new MemoryStore();
    await bindEntity('dev-12', 'light.kueche', store);
    await bindEntity('dev-12', 'update.espressif_ota', store);
    const binding = await getBinding('dev-12', store);
    expect(binding.controlEntityId).toBe('light.kueche');
    expect(binding.updateEntityId).toBe('update.espressif_ota');
    expect(typeof binding.boundAt).toBe('string');
  });

  test('getBinding returns {} for an unbound device', async () => {
    const store = new MemoryStore();
    await expect(getBinding('dev-13', store)).resolves.toEqual({});
  });
});