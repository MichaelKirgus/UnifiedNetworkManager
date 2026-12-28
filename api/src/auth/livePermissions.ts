/**
 * Live per-request permission resolution (fine-grained RBAC, Task 3).
 *
 * SCALABILITY CONTRACT:
 *   - Per-request cost on a cache hit: ONE Map lookup — no DB, no catalog.
 *   - Per user per 5 s window: exactly two indexed queries (the user row and
 *     the role rows behind expandRolePermissions).
 *   - The plugin permission catalog (`getEffectivePermissions`) must NEVER be
 *     pulled onto the request path — it stays on validation/picker/
 *     registration paths only. This module resolves from the users + roles
 *     tables exclusively.
 *
 * `cachedResolve` is a generic TTL wrapper exported so the cache contract is
 * unit-testable without a DB (see livePermissions.test.ts). It dedupes
 * concurrent misses for the same key (single-flight), propagates fetch
 * errors (never cached, never swallowed — fail-closed is the CALLER's job),
 * and guards unbounded growth (deviceAccess pattern: > 512 entries → clear).
 *
 * The db / roles imports inside `resolveUserEffectivePermissions` are lazy
 * (dynamic import) on purpose: they keep THIS module loadable without a
 * database — the cache-contract tests run under Jest, where db.ts's ESM
 * `uuid` dependency cannot load. At runtime the dynamic import resolves from
 * the require cache, costing one microtask on a cache MISS only.
 */

/** How long a user's resolved effective-permission set stays cached. */
export const LIVE_PERM_CACHE_TTL_MS = 5_000;

/** Per-cache in-flight promise dedupe (single-flight): concurrent misses share one fetch. */
const inFlightResolutions = new WeakMap<object, Map<string, Promise<unknown>>>();

/**
 * Generic TTL cache wrapper.
 *
 * - Cache hit within `ttlMs` returns WITHOUT calling `fetcher`.
 * - Concurrent misses for the same key share a single in-flight fetch.
 * - Fetch errors propagate to every waiter and are never cached.
 * - Growth guard: past 512 entries the cache is cleared (deviceAccess pattern).
 */
export function cachedResolve<T>(
  key: string,
  ttlMs: number,
  fetcher: () => Promise<T>,
  cache: Map<string, { value: T; cachedAt: number }>
): Promise<T> {
  const now = Date.now();
  const entry = cache.get(key);
  if (entry && now - entry.cachedAt < ttlMs) return Promise.resolve(entry.value);

  let pendingMap = inFlightResolutions.get(cache);
  if (!pendingMap) {
    pendingMap = new Map();
    inFlightResolutions.set(cache, pendingMap);
  }
  const existing = pendingMap.get(key) as Promise<T> | undefined;
  if (existing) return existing;

  const pm = pendingMap; // stable reference for the closure
  const promise = (async () => {
    try {
      const value = await fetcher();
      cache.set(key, { value, cachedAt: Date.now() });
      if (cache.size > 512) cache.clear(); // unbounded-growth guard
      return value;
    } finally {
      pm.delete(key);
    }
  })();
  pendingMap.set(key, promise);
  return promise;
}

/** The live effective-permission cache: userId → resolved permission ids. */
const userPermCache = new Map<string, { value: string[]; cachedAt: number }>();

/** Coerce a stored JSON string array into a clean string[] (defensive). */
function parseJsonArray(raw: string): string[] {
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed)
      ? (parsed as unknown[]).filter((p): p is string => typeof p === 'string')
      : [];
  } catch {
    return [];
  }
}

/**
 * Resolves a user's CURRENT effective permissions (explicit grants ∪ every
 * permission of their roles) through the 5 s cache. Two indexed queries per
 * user per TTL window: the user row, then the role rows (the latter skipped
 * entirely when the user carries no roles). A user that no longer exists
 * resolves to [] — fail-closed at the permission layer. DB errors THROW (the
 * cachedResolve wrapper never caches them); turning a throw into a 503 is
 * the caller's job (requireAuth does exactly that).
 */
export async function resolveUserEffectivePermissions(userId: string): Promise<string[]> {
  return cachedResolve(
    userId,
    LIVE_PERM_CACHE_TTL_MS,
    async () => {
      // Lazy imports: keep this module DB-free at load time (see header).
      const { db } = await import('../db');
      const { expandRolePermissions } = await import('../routes/roles');
      const user = await db.query.users.findFirst({
        where: (u, { eq }) => eq(u.id, userId),
      });
      if (!user) return [];
      return expandRolePermissions(parseJsonArray(user.roles), parseJsonArray(user.permissions));
    },
    userPermCache
  );
}

/**
 * Write-through invalidation (D9): drops the cached effective-permission set
 * for one user, or ALL of them when called without an id. Every mutation
 * route that can change a user's roles or permissions calls this alongside
 * `clearApiTokenResolutionCache()` so changes take effect without waiting
 * out the 5 s TTL.
 */
export function invalidateUserPermissions(userId?: string): void {
  if (userId) userPermCache.delete(userId);
  else userPermCache.clear();
}
