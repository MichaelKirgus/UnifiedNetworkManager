/**
 * devices.cacheBust.test.ts — pin for GET /devices cache invalidation on
 * writes (2026-12-19 "edits/adds don't show up until later" bug).
 *
 * The Devices page invalidates its react-query entry on every mutation, but
 * the server-side `devicesListCache` was NEVER invalidated by any write
 * route: the refetch after create/edit was served the ≤TTL-old cached
 * entry, and the table only updated at the next 30 s poll. Fix: the devices
 * router mounts `devicesListCacheBust` (responseCache.ts) — any non-GET/HEAD
 * request clears the cache for ALL callers (keys are per-scope), so the
 * invalidate-refetch lands on fresh data.
 *
 * Two pins: the middleware BEHAVIOR (real TtlCache, no mocks) and the
 * WIRING in routes/devices.ts (source-level — there are no route-level HTTP
 * tests in this repo; see flowsSourcesSql.test.ts for the established
 * pattern).
 */
jest.mock('../db', () => ({
  db: {},
  pool: { query: jest.fn() },
  poolTelemetry: { query: jest.fn() },
  dbTelemetry: {},
  DEFAULT_CONNECTION_TIMEOUT_MS: 5000,
}));

import fs from 'node:fs';
import path from 'node:path';
import type { Request, Response } from 'express';
import { devicesListCache, devicesListCacheBust } from '../responseCache';

/** Run the middleware with the given method; returns cache size afterwards. */
function bust(method: string | undefined): number {
  const next = jest.fn();
  devicesListCacheBust({ method } as unknown as Request, {} as unknown as Response, next);
  expect(next).toHaveBeenCalledTimes(1);
  return devicesListCache.size;
}

describe('devicesListCacheBust middleware', () => {
  beforeEach(() => {
    devicesListCache.clear();
  });

  it('clears the devices-list cache on write methods', () => {
    devicesListCache.set('scope|params', { stale: true });
    expect(bust('POST')).toBe(0);
    devicesListCache.set('a', 1);
    expect(bust('PATCH')).toBe(0);
    devicesListCache.set('a', 1);
    expect(bust('PUT')).toBe(0);
    devicesListCache.set('a', 1);
    expect(bust('DELETE')).toBe(0);
  });

  it('leaves the cache untouched on GET/HEAD (reads must not evict)', () => {
    devicesListCache.set('a', 1);
    expect(bust('GET')).toBe(1);
    expect(bust('HEAD')).toBe(1);
  });
});

describe('devices router wiring', () => {
  const src = fs.readFileSync(path.join(__dirname, 'devices.ts'), 'utf8');

  it('imports the middleware from ../responseCache', () => {
    expect(src).toMatch(
      /import\s*\{[^}]*devicesListCacheBust[^}]*\}\s*from\s*'\.\.\/responseCache'/,
    );
  });

  it('mounts the bust middleware before any route handler', () => {
    const useIdx = src.search(/router\.use\(devicesListCacheBust\)/);
    expect(useIdx).toBeGreaterThan(-1);
    const firstRouteIdx = src.search(/router\.(get|post|put|patch|delete)\(/);
    expect(firstRouteIdx).toBeGreaterThan(-1);
    expect(useIdx).toBeLessThan(firstRouteIdx);
  });
});