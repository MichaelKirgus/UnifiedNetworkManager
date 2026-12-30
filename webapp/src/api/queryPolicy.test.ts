/**
 * Unit tests for the shared query policy (see queryPolicy.ts): the
 * staleTime convention for the shared auth-shell queries (['me'],
 * ['navPrefs'], ['session']) and the "never retry a 429" retry predicate.
 */
import { describe, expect, it } from 'vitest';
import { ApiError } from './client';
import { AUTH_QUERY_STALETIME_MS, isRateLimitedError, shouldRetryQuery } from './queryPolicy';

describe('isRateLimitedError', () => {
  it('is true for a 429 ApiError', () => {
    expect(isRateLimitedError(new ApiError('Too many login attempts', 429))).toBe(true);
  });

  it('is false for other ApiError statuses', () => {
    expect(isRateLimitedError(new ApiError('Unauthorized', 401))).toBe(false);
    expect(isRateLimitedError(new ApiError('Boom', 500))).toBe(false);
  });

  it('is false for non-ApiError values', () => {
    expect(isRateLimitedError(new TypeError('fetch failed'))).toBe(false);
    expect(isRateLimitedError(null)).toBe(false);
    expect(isRateLimitedError(undefined)).toBe(false);
    expect(isRateLimitedError('Too many login attempts')).toBe(false);
  });
});

describe('shouldRetryQuery', () => {
  it('never retries a 429 — hammering a rate-limited endpoint keeps the per-IP bucket exhausted', () => {
    expect(shouldRetryQuery(0, new ApiError('Too many login attempts', 429))).toBe(false);
    expect(shouldRetryQuery(2, new ApiError('Slow down', 429))).toBe(false);
  });

  it('retries transient failures once, then gives up', () => {
    expect(shouldRetryQuery(0, new ApiError('Boom', 500))).toBe(true);
    expect(shouldRetryQuery(0, new TypeError('fetch failed'))).toBe(true);
    expect(shouldRetryQuery(1, new ApiError('Boom', 500))).toBe(false);
    expect(shouldRetryQuery(1, new TypeError('fetch failed'))).toBe(false);
  });
});

describe('AUTH_QUERY_STALETIME_MS', () => {
  it('sits in the 30-60s band the webapp conventions require for shared auth-shell queries', () => {
    expect(AUTH_QUERY_STALETIME_MS).toBeGreaterThanOrEqual(30_000);
    expect(AUTH_QUERY_STALETIME_MS).toBeLessThanOrEqual(60_000);
  });
});