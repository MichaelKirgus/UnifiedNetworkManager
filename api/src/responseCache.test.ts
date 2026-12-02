/**
 * Unit tests for the shared short-TTL response-cache helpers (B2/B3/B4/B7).
 * systemSettings is mocked so TTL reads are deterministic; TtlCache itself is
 * the real SDK implementation (pure in-memory).
 */
jest.mock('./systemSettings', () => ({ getEffectiveSettingValue: jest.fn() }));

import { getEffectiveSettingValue } from './systemSettings';
import { fnv1a, scopeKey, paramsKey, settingTtlMs, cachedResponse } from './responseCache';
import { TtlCache } from '@unm/plugin-sdk';

const mockGet = getEffectiveSettingValue as jest.Mock;

describe('fnv1a', () => {
  it('is deterministic and produces an 8-char lowercase hex digest', () => {
    expect(fnv1a('hello')).toBe(fnv1a('hello'));
    expect(fnv1a('hello')).toMatch(/^[0-9a-f]{8}$/);
  });

  it('distinguishes different inputs', () => {
    expect(fnv1a('a\u0001b')).not.toBe(fnv1a('ab'));
    expect(fnv1a('user:1|all')).not.toBe(fnv1a('user:2|all'));
  });
});

describe('scopeKey', () => {
  it('maps an unrestricted scope (null) to "all"', () => {
    expect(scopeKey(null)).toBe('all');
  });

  it('is order-insensitive over the allowed device ids', () => {
    const a = new Set(['dev-3', 'dev-1', 'dev-2']);
    const b = new Set(['dev-2', 'dev-3', 'dev-1']);
    expect(scopeKey(a)).toBe(scopeKey(b));
  });

  it('distinguishes different scopes and the unrestricted scope', () => {
    expect(scopeKey(new Set(['dev-1']))).not.toBe(scopeKey(new Set(['dev-2'])));
    expect(scopeKey(new Set(['dev-1']))).not.toBe(scopeKey(null));
  });
});

describe('paramsKey', () => {
  it('is independent of key order', () => {
    expect(paramsKey({ a: 1, b: 'x' })).toBe(paramsKey({ b: 'x', a: 1 }));
  });

  it('drops empty and undefined params (absent = default)', () => {
    expect(paramsKey({ from: '2026-01-01' })).toBe(paramsKey({ from: '2026-01-01', to: '', limit: undefined }));
  });

  it('distinguishes different param values', () => {
    expect(paramsKey({ page: 1 })).not.toBe(paramsKey({ page: 2 }));
  });
});

describe('settingTtlMs', () => {
  afterEach(() => { mockGet.mockReset(); });

  it('converts seconds to milliseconds', async () => {
    mockGet.mockResolvedValue(5);
    await expect(settingTtlMs('devicesListCacheTtlSec')).resolves.toBe(5000);
  });

  it('treats 0 / negative / non-numeric as disabled (0)', async () => {
    for (const v of [0, -3, 'not-a-number', null]) {
      mockGet.mockResolvedValue(v);
      await expect(settingTtlMs('anything')).resolves.toBe(0);
    }
  });

  it('clamps to 24 h', async () => {
    mockGet.mockResolvedValue(1_000_000);
    await expect(settingTtlMs('flowsResponseCacheTtlSeconds')).resolves.toBe(86_400_000);
  });
});

describe('cachedResponse', () => {
  it('bypasses the cache entirely when ttlMs <= 0', async () => {
    const cache = new TtlCache<unknown>({ maxSize: 4 });
    let calls = 0;
    const compute = async () => { calls++; return 'x'; };
    await cachedResponse(cache, 0, 'k', compute);
    await cachedResponse(cache, -1, 'k', compute);
    expect(calls).toBe(2);
    expect(cache.size).toBe(0);
  });

  it('computes once per key within the TTL and serves hits afterwards', async () => {
    const cache = new TtlCache<unknown>({ maxSize: 4 });
    let calls = 0;
    const compute = async () => { calls++; return { n: calls }; };
    const first = await cachedResponse(cache, 60_000, 'k', compute);
    const second = await cachedResponse(cache, 60_000, 'k', compute);
    expect(calls).toBe(1);
    expect(second).toEqual(first);
  });

  it('keeps distinct keys separate and never stores failures', async () => {
    const cache = new TtlCache<unknown>({ maxSize: 4 });
    let calls = 0;
    await cachedResponse(cache, 60_000, 'a', async () => { calls++; return 1; });
    await cachedResponse(cache, 60_000, 'b', async () => { calls++; return 2; });
    expect(calls).toBe(2);

    // A throwing compute must propagate and leave the key uncached.
    let threw = false;
    try {
      await cachedResponse(cache, 60_000, 'c', async () => { throw new Error('boom'); });
    } catch {
      threw = true;
    }
    expect(threw).toBe(true);
    expect(cache.get('c', 60_000)).toBeUndefined();
  });
});
