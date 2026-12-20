/**
 * Short-TTL in-process response caches for read endpoints (B1/B2/B3/B7).
 *
 * One TtlCache pattern, reused across GET /devices, GET /logs/unified and the
 * GET /flows/* routes. Goals:
 *   - concurrent viewers of the SAME query share one database round-trip;
 *   - polled pages (Devices 30 s, sidebar badge 30 s) stop re-running identical
 *     heavy queries on every beat while data stays fresh within a few seconds;
 *   - flows responses ride the 5-minute rollup granularity (default 300 s).
 *
 * Every TTL is a system setting in seconds (category "Caching"); 0 disables
 * the cache and restores the legacy per-request behavior. Cache keys always
 * include the caller's device scope, so scoped users never share an entry with
 * each other or with unrestricted callers. Only successful (200) responses are
 * ever stored — errors fall through to the client uncached.
 */
import type { NextFunction, Request, Response } from 'express';
import { TtlCache } from '@unm/plugin-sdk';
import { getEffectiveSettingValue } from './systemSettings';

/** FNV-1a 32-bit over a string, as lowercase hex — stable key fragments. */
export function fnv1a(s: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0).toString(16);
}

/**
 * Cache-key fragment for a device scope: 'all' for unrestricted callers,
 * otherwise a hash of the sorted allowed ids (order-insensitive).
 */
export function scopeKey(allowed: Set<string> | null): string {
  if (allowed === null) return 'all';
  return fnv1a([...allowed].sort().join('\u0001'));
}

/**
 * Cache-key fragment for a query-param object: canonical key order, empty and
 * undefined params dropped (absent = same as default).
 */
export function paramsKey(q: Record<string, unknown>): string {
  const parts = Object.keys(q)
    .filter((k) => q[k] !== undefined && q[k] !== '')
    .sort()
    .map((k) => `${k}=${String(q[k])}`);
  return fnv1a(parts.join('\u0002'));
}

/**
 * Read a *TtlSec system setting live and convert to milliseconds.
 * 0 / negative / non-numeric = cache disabled (returns 0). Clamped to 24 h.
 */
export async function settingTtlMs(settingKey: string): Promise<number> {
  const v = Number(await getEffectiveSettingValue(settingKey));
  if (!Number.isFinite(v) || v <= 0) return 0;
  return Math.min(Math.floor(v), 86_400) * 1000;
}

/** Shared caches (module singletons — one process, one cache each). */
export const devicesListCache = new TtlCache<unknown>({ maxSize: 256 });
export const logsQueryCache = new TtlCache<unknown>({ maxSize: 256 });
export const flowsResponseCache = new TtlCache<unknown>({ maxSize: 512 });

/**
 * Express middleware for the devices router: ANY non-GET/HEAD request busts
 * the devices-list response cache for ALL callers (keys are per-scope, so a
 * write by one user must invalidate every viewer's entry).
 *
 * Without it, the UI's invalidate-refetch after create/edit was served the
 * ≤TTL-old cached entry and the table only updated at the next 30 s poll
 * (2026-12-19 "edits don't show up until later" bug). Clearing is cheap and
 * the list query is ~ms (per-pair telemetry seeks), so busting on every
 * device write — including action-only routes — is the safe default and
 * covers future routes registered on the same router automatically.
 */
export function devicesListCacheBust(
  req: Pick<Request, 'method'>,
  _res: Response,
  next: NextFunction,
): void {
  if (req.method !== 'GET' && req.method !== 'HEAD') devicesListCache.clear();
  next();
}

/**
 * Generic cached read: return the fresh entry, else run compute() and store
 * its (successful) result. ttlMs <= 0 bypasses the cache entirely.
 */
export async function cachedResponse<T>(
  cache: TtlCache<unknown>,
  ttlMs: number,
  key: string,
  compute: () => Promise<T>,
): Promise<T> {
  if (ttlMs <= 0) return compute();
  const hit = cache.get(key, ttlMs);
  if (hit !== undefined) return hit as T;
  const value = await compute();
  cache.set(key, value);
  return value;
}

type RouteHandler = (req: Request, res: Response, next?: NextFunction) => Promise<unknown>;

/**
 * Wrap a GET route handler with the flows response cache. The key is the
 * route name plus a canonical hash of the query params — the /flows/* read
 * routes are permission-gated but NOT device-scoped, so no per-user fragment
 * is needed. On a hit the original handler (and therefore the database) is
 * never touched; on a miss the handler runs and its 200 body is stored.
 */
export function cachedFlowsRoute(name: string, handler: RouteHandler): RouteHandler {
  return async (req, res, next) => {
    try {
      const key = `${name}|${paramsKey(req.query as Record<string, unknown>)}`;
      const ttlMs = await settingTtlMs('flowsResponseCacheTtlSeconds');
      if (ttlMs > 0) {
        const hit = flowsResponseCache.get(key, ttlMs);
        if (hit !== undefined) {
          res.status(200).json(hit);
          return;
        }
        const originalJson = res.json.bind(res);
        let stored = false;
        res.json = ((body: unknown) => {
          if (!stored && res.statusCode === 200) {
            stored = true;
            flowsResponseCache.set(key, body);
          }
          return originalJson(body);
        }) as typeof res.json;
      }
      await handler(req, res, next);
    } catch (err) {
      next?.(err);
    }
  };
}
