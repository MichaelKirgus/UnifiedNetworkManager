import { ApiError } from './client';

/**
 * StaleTime for the shared auth-shell queries (['me'], ['navPrefs'], ['session']).
 *
 * The app shell remounts these on every navigation; with the default staleTime
 * (0) every remount refetches, burning API budget — and before the auth
 * limiter was scoped to credential-only endpoints (api/src/authRateLimit.ts),
 * ordinary browsing could exhaust the brute-force bucket and 429 the login
 * page itself. Mutations invalidate these keys, so user-visible changes
 * (username, page-size options, nav preferences) still apply immediately.
 */
export const AUTH_QUERY_STALETIME_MS: number = 60_000;

/** True when `error` is an HTTP 429 (rate-limited) API response. */
export function isRateLimitedError(error: unknown): boolean {
  return error instanceof ApiError && error.status === 429;
}

/**
 * react-query retry policy for queries: retry transient failures once (the
 * historical `retry: 1` default), but NEVER retry a 429 — hammering a
 * rate-limited endpoint keeps the per-IP bucket exhausted, which is exactly
 * how a single flaky response turned into a login-page 429 storm.
 */
export function shouldRetryQuery(failureCount: number, error: unknown): boolean {
  return failureCount < 1 && !isRateLimitedError(error);
}