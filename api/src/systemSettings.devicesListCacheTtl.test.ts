/**
 * systemSettings.devicesListCacheTtl.test.ts — descriptor pin for the
 * GET /devices response-cache TTL (2026-12-19 caching fix).
 *
 * The Devices page polls every 30 s; a TTL at or below the poll interval
 * makes every poll a cache miss, so the cache only ever helped concurrent
 * viewers. The default must EXCEED the poll interval (45 s) so repeated
 * polls hit the cache — safe because every device write busts the cache
 * (devicesListCacheBust in routes/devices.ts), so UI edits never wait out
 * the TTL. Same import pattern as systemSettings.rejectBurst.test.ts.
 */
jest.mock('./db', () => ({
  db: {},
  pool: { query: jest.fn() },
  DEFAULT_CONNECTION_TIMEOUT_MS: 5000,
}));

import { SETTING_DESCRIPTORS } from './systemSettings';

const d = SETTING_DESCRIPTORS.find((x) => x.key === 'devicesListCacheTtlSec');

describe('devicesListCacheTtlSec descriptor', () => {
  it('exists in the Caching category with bounds and env override', () => {
    expect(d).toBeDefined();
    expect(d!.category).toBe('Caching');
    expect(d!.min).toBe(0);
    expect(d!.max).toBe(3600);
    expect(d!.envVar).toBe('DEVICES_LIST_CACHE_TTL_SEC');
  });

  it('defaults ABOVE the 30 s Devices-page poll interval so polls hit the cache', () => {
    expect(d!.default).toBe(45);
    expect(d!.default as number).toBeGreaterThan(30);
  });

  it('documents write-invalidation so the TTL never makes edits stale', () => {
    expect(d!.help).toMatch(/invalidat/i);
    expect(d!.help).toMatch(/write|edit/i);
  });
});