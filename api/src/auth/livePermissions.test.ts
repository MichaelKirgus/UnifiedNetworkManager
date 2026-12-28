// api/src/auth/livePermissions.test.ts — pure cache wrapper, no DB
import { cachedResolve } from './livePermissions';

describe('cachedResolve (scalability bound)', () => {
  it('performs exactly one fetch for repeated resolutions within the TTL', async () => {
    const cache = new Map(); let fetches = 0;
    const fetcher = async () => { fetches++; return ['devices:read']; };
    await Promise.all([1,2,3,4,5].map(() => cachedResolve('u1', 5000, fetcher, cache)));
    expect(fetches).toBe(1);
  });
  it('re-fetches after the TTL expires', async () => {
    const cache = new Map(); let fetches = 0;
    const fetcher = async () => { fetches++; return ['x']; };
    await cachedResolve('u1', 0, fetcher, cache); // ttl 0 = always stale
    await cachedResolve('u1', 0, fetcher, cache);
    expect(fetches).toBe(2);
  });
  it('propagates fetch errors and caches nothing (fail-closed)', async () => {
    const cache = new Map();
    await expect(cachedResolve('u1', 5000, async () => { throw new Error('db down'); }, cache)).rejects.toThrow('db down');
    expect(cache.size).toBe(0);
  });
  it('clears the cache past the 512-entry growth guard', async () => {
    const cache = new Map();
    for (let i = 0; i < 513; i++) await cachedResolve(`u${i}`, 5000, async () => i, cache);
    expect(cache.size).toBeLessThanOrEqual(512);
  });
});
