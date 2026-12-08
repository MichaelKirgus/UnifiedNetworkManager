/**
 * Task 2.1 — Home Assistant entity bindings in the UNM state store.
 *
 * One UNM device = one HA entity (plan decision 1). The device<->entity
 * mapping cannot ride on `managementAddress` (validated IPv4/IPv6/DNS only —
 * no underscores), so it lives in the SDK state store:
 *   namespace 'ha-entities', key = deviceId,
 *   value = { controlEntityId?, updateEntityId?, boundAt }.
 * Rows carry `deviceId` scope so DELETE /devices cascades them away.
 *
 * DI ruling (testability): every helper takes the store as an optional
 * parameter — the repo's established pattern (generic-ssh security.ts and
 * friends receive `store: PluginStateStore`; the plugin's own shared store is
 * wired in index.ts at a later task). Tests inject an in-memory fake and a
 * rejecting fake; production callers pass the shared SDK store or omit the
 * parameter (default = the instance-scoped store bound to this plugin's
 * effective uuid, same construction as plugins/generic-ssh/src/stateStore.ts).
 *
 * Contract (SDK stateStore.ts + plan): BEST-EFFORT, NEVER THROWS. A missing
 * PLUGIN_API_KEY, an unreachable API or a malformed value degrades to "no
 * binding" — that is the production path in standalone plugin-test-kit runs
 * (no UNM API), so the degrade path is load-bearing, not an edge case.
 */

import { createPluginStateStore, PluginStateStore } from '@unm/plugin-sdk';
import { PLUGIN_UUID } from './constants';

/** State-store namespace for entity bindings (part of the natural key). */
export const BINDINGS_NAMESPACE = 'ha-entities';

/** The binding blob stored per device (opaque JSON to the API, typed here). */
export interface HaEntityBinding {
  /** Entity handling ON/OFF/toggle quick actions (e.g. 'light.kueche'). */
  controlEntityId?: string;
  /** Entity backing the Updates page row (e.g. 'update.espressif_ota'). */
  updateEntityId?: string;
  /** ISO timestamp of the last bindEntity() write. */
  boundAt?: string;
}

/** Result of a successful bindEntity() call. */
export interface BindEntityResult {
  /** Which slot the entity landed in, from the domain prefix. */
  role: 'control' | 'update';
  /** The binding BEFORE this write ({} when the device had none). */
  previous: HaEntityBinding;
}

// --- Default store (lazy singleton) -------------------------------------------

let defaultStore: PluginStateStore | undefined;

/**
 * The shared instance-scoped store, created on first use. Effective uuid
 * mirrors resolvePluginIdentity(): `<uuid>:<instanceId>` when PLUGIN_INSTANCE_ID
 * is set — so multi-instance plugins keep separate bindings (identical to
 * plugins/generic-ssh/src/stateStore.ts). Without PLUGIN_API_KEY the SDK store
 * is a silent no-op, which the degrade contract already covers.
 */
function getDefaultStore(): PluginStateStore {
  if (!defaultStore) {
    const instanceId = process.env.PLUGIN_INSTANCE_ID?.trim() ?? '';
    const effectiveUuid = instanceId ? `${PLUGIN_UUID}:${instanceId}` : PLUGIN_UUID;
    defaultStore = createPluginStateStore({ effectiveUuid });
  }
  return defaultStore;
}

// --- Helpers --------------------------------------------------------------------

/** Read the raw stored blob; anything that is not a usable object degrades to {}. */
async function readRawBinding(store: PluginStateStore, deviceId: string): Promise<HaEntityBinding> {
  try {
    const value = await store.get(BINDINGS_NAMESPACE, deviceId);
    if (!value || typeof value !== 'object' || Array.isArray(value)) return {};
    const raw = value as Record<string, unknown>;
    const binding: HaEntityBinding = {};
    if (typeof raw.controlEntityId === 'string') binding.controlEntityId = raw.controlEntityId;
    if (typeof raw.updateEntityId === 'string') binding.updateEntityId = raw.updateEntityId;
    if (typeof raw.boundAt === 'string') binding.boundAt = raw.boundAt;
    return binding;
  } catch {
    return {}; // unreachable / malformed — degrade to "no state" (SDK contract)
  }
}

// --- Public API ------------------------------------------------------------------

/**
 * The device's current binding, or {} when unbound / store unreachable.
 * Never throws.
 */
export async function getBinding(
  deviceId: string,
  store: PluginStateStore = getDefaultStore(),
): Promise<HaEntityBinding> {
  return readRawBinding(store, deviceId);
}

/**
 * Bind an HA entity to a device. Role comes from the domain prefix:
 * 'update.*' -> update slot, everything else -> control slot. The OTHER slot
 * is preserved; boundAt is refreshed to ISO-now. Never throws — when the
 * store rejects the write still reports { role, previous } (the previous
 * read degrades to {}), so callers get a safe result and the next poll
 * re-reads a consistent state.
 */
export async function bindEntity(
  deviceId: string,
  entityId: string,
  store: PluginStateStore = getDefaultStore(),
): Promise<BindEntityResult> {
  const role: 'control' | 'update' = entityId.startsWith('update.') ? 'update' : 'control';
  const previous = await readRawBinding(store, deviceId);

  const next: HaEntityBinding = { ...previous, boundAt: new Date().toISOString() };
  if (role === 'update') {
    next.updateEntityId = entityId;
  } else {
    next.controlEntityId = entityId;
  }

  try {
    await store.put([
      { namespace: BINDINGS_NAMESPACE, key: deviceId, value: next, deviceId },
    ]);
  } catch {
    // best-effort: SDK store never throws in practice; an injected/rejecting
    // store degrades here rather than surfacing an error to the caller.
  }
  return { role, previous };
}