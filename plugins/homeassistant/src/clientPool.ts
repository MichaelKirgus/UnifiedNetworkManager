/**
 * Task 4.2 (Part B) — shared HaClient pool, keyed by baseUrl+token.
 *
 * WHY this exists (3.1 review SHOULD-FIX): HaClient's TtlCache and
 * single-flight gate live on the CLIENT INSTANCE (plan decision 6). The
 * /monitoring route used to construct a FRESH HaClient per request, so
 * "N devices cost ONE HA call per TTL window" never held — N devices meant
 * N × GET /api/states per polling cycle. Pooling by (baseUrl, token) makes
 * every device behind the same HA instance share ONE client, so the snapshot
 * cache actually deduplicates across devices.
 *
 * Design notes / v1 rulings:
 *  - NO eviction. A settings change (new haUrl / new token) leaves the old
 *    entry in the map until the plugin process restarts. Acceptable for v1:
 *    there is a single settings instance per plugin, so entries stay bounded
 *    by the number of distinct HA endpoints ever configured.
 *  - The pool key CONTAINS the token. Never log the key, the token, or any
 *    derivative of either (the token is a secret — see the redaction rules).
 *  - The pool is module-level state and is unit-tested WITHOUT importing
 *    src/index.ts (that would bind the plugin port + start mDNS in jest).
 */

import { HaClient } from './client';

/** baseUrl+token -> shared client. Key contains the token — never log it. */
const pool = new Map<string, HaClient>();

/**
 * Return the shared HaClient for this (baseUrl, token) pair, creating it on
 * first use. Callers with equivalent base URLs (trailing slash differences)
 * share one client — HaClient trims trailing slashes itself, so the pool key
 * must normalise the same way or the cache would silently split.
 *
 * @param baseUrl        resolved HA base URL (see resolveBaseUrl).
 * @param token          HA long-lived access token (Bearer).
 * @param snapshotTtlMs  snapshot cache TTL — applied when the client is
 *                       CREATED; later callers with a different TTL get the
 *                       existing client (no eviction, see header).
 */
export function getSharedClient(
  baseUrl: string,
  token: string,
  opts: { snapshotTtlMs?: number } = {},
): HaClient {
  // Same normalisation as the HaClient constructor (trim + strip trailing
  // slashes) so 'http://h:8123' and 'http://h:8123/' are one pool entry.
  const normalisedBase = baseUrl.trim().replace(/\/+$/, '');
  const key = `${normalisedBase}\u0000${token}`;

  let client = pool.get(key);
  if (!client) {
    client = new HaClient({
      baseUrl: normalisedBase,
      token,
      snapshotTtlMs: opts.snapshotTtlMs,
    });
    pool.set(key, client);
  }
  return client;
}