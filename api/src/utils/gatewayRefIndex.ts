/**
 * Device-scoped gateway/group reference index for the firewall-rules verdict
 * join (buildGatewayVerdict in firewallEnrichment.ts). Reads the
 * gateway_groups + gateways inventory tables and caches the result briefly —
 * same TTL + in-flight-sharing pattern as the firewall inventory index
 * (getCachedFirewallIndex).
 *
 * Lives apart from firewallEnrichment.ts on purpose: the pure verdict logic
 * must stay importable in unit tests without pulling in the db module
 * (src/db.ts imports ESM-only uuid, which this jest config cannot load).
 */

import { inArray } from 'drizzle-orm';
import { db } from '../db';
import * as schema from '../db/schema';
import type { GatewayGroupRefRow, GatewayRefIndex, GatewayRefRow } from './firewallEnrichment';

/** How long a built reference index stays fresh for repeated requests (ms). */
const REF_INDEX_TTL_MS = 30_000;

/** Lenient JSON parse — malformed/absent storage falls back to `fallback`. */
function parseJsonLoose<T>(raw: unknown, fallback: T): T {
  if (typeof raw !== 'string' || raw === '') return fallback;
  try {
    const v = JSON.parse(raw);
    return (v === null || v === undefined ? fallback : v) as T;
  } catch {
    return fallback;
  }
}

interface RefCacheEntry {
  index: Map<string, GatewayRefIndex>;
  builtAt: number;
}
const refIndexCache = new Map<string, RefCacheEntry>();
/** In-flight builds — concurrent requests for the same device set share one build. */
const refInFlight = new Map<string, Promise<Map<string, GatewayRefIndex>>>();

/**
 * Device-scoped gateway/group lookup for the verdict join. Entries exist only
 * for devices that HAVE rows — a missing entry means "no gateway data reported
 * for this device", which the route treats as verdict null (never a ghost
 * 'unresolved'). The cache key is the sorted device set, so callers that pass
 * already-scoped ids never share entries across scopes.
 */
export async function loadGatewayRefIndex(deviceIds: string[]): Promise<Map<string, GatewayRefIndex>> {
  if (deviceIds.length === 0) return new Map();
  const key = `gwref:${[...deviceIds].sort().join('\u0000')}`;
  const now = Date.now();
  const hit = refIndexCache.get(key);
  if (hit && now - hit.builtAt < REF_INDEX_TTL_MS) return hit.index;

  const pending = refInFlight.get(key);
  if (pending) return pending;

  const p = (async () => {
    const [groupRows, gatewayRows] = await Promise.all([
      db.query.gatewayGroups.findMany({ where: inArray(schema.gatewayGroups.deviceId, deviceIds) }),
      db.query.gateways.findMany({ where: inArray(schema.gateways.deviceId, deviceIds) }),
    ]);
    const map = new Map<string, GatewayRefIndex>();
    const entryFor = (deviceId: string): GatewayRefIndex => {
      let e = map.get(deviceId);
      if (!e) {
        e = { groups: [], gateways: [] };
        map.set(deviceId, e);
      }
      return e;
    };
    for (const g of groupRows) {
      const tiers = parseJsonLoose<unknown[]>(g.tiers, []);
      entryFor(g.deviceId).groups.push({
        name: g.name,
        tiers: Array.isArray(tiers) ? (tiers.filter((t) => Array.isArray(t)) as unknown[][]) : [],
      });
    }
    for (const w of gatewayRows) {
      const extra = parseJsonLoose<Record<string, unknown>>(w.extra, {});
      const ref: GatewayRefRow = {
        name: w.name,
        disabled: Boolean(w.disabled),
        extra: {
          status: typeof extra['status'] === 'string' ? (extra['status'] as string) : '',
          loss: typeof extra['loss'] === 'number' && Number.isFinite(extra['loss']) ? (extra['loss'] as number) : null,
          delay: typeof extra['delay'] === 'number' && Number.isFinite(extra['delay']) ? (extra['delay'] as number) : null,
          statusTranslated: typeof extra['statusTranslated'] === 'string' ? (extra['statusTranslated'] as string) : '',
        },
      };
      entryFor(w.deviceId).gateways.push(ref);
    }
    refIndexCache.set(key, { index: map, builtAt: Date.now() });
    // Opportunistic eviction of other stale entries.
    for (const [k, e] of refIndexCache) {
      if (Date.now() - e.builtAt >= REF_INDEX_TTL_MS && k !== key) refIndexCache.delete(k);
    }
    return map;
  })().finally(() => refInFlight.delete(key));

  refInFlight.set(key, p);
  return p;
}