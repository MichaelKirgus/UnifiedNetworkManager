/**
 * The tight brute-force limiter for authentication — scoped to
 * credential-verification endpoints ONLY.
 *
 * History: this limiter used to be mounted on the whole `/auth` prefix
 * (`api.use('/auth', authLimiter)`), so its fixed 10 req/min per-IP budget
 * was shared by ALL /auth endpoints. The webapp shell hits several of them
 * on EVERY navigation (GET /auth/session via the Layout session timer,
 * GET /auth/me for table page sizes, GET /auth/me/preferences for the
 * sidebar, GET /auth/flow on the login page) — three or four page
 * transitions per minute exhausted the bucket, and the login page's own
 * /auth/flow call came back 429 "Too many login attempts" before the user
 * had typed a single credential.
 *
 * The fix: keep the tight, fixed budget (brute-force protection is NOT
 * tunable from the UI) but mount it on the credential-verification
 * endpoints only. Everything else under /auth/* (session management and
 * app chrome) is covered by the general per-IP limiter in index.ts
 * (`apiRateLimitPerMinute`, admin-tunable) instead.
 *
 * Mount paths are matched by express as segment-boundary prefixes, so
 * '/auth/login' also covers '/auth/login/complete', '/auth/session/extend'
 * covers the four extend routes but NOT GET '/auth/session', and
 * '/auth/me/password' does NOT catch '/auth/me' or '/auth/me/preferences'.
 *
 * Drift guard: authRateLimit.test.ts scans the source tree for every /auth
 * route and fails if a route is neither covered by a prefix here nor
 * explicitly listed as general-limiter chrome — classification of a new
 * endpoint is always a deliberate decision.
 */
import type { Router } from 'express';
import rateLimit from 'express-rate-limit';
import { clientIpKeyGenerator } from './utils/clientIp';

/**
 * Mount paths for the tight brute-force limiter: every endpoint that
 * verifies a secret (password, TOTP, passkey assertion) or completes a
 * login. Each entry is a segment-boundary prefix (see module comment).
 */
export const AUTH_CREDENTIAL_PATHS: readonly string[] = [
  '/auth/login', // POST /auth/login + POST /auth/login/complete
  '/auth/2fa', // POST /auth/2fa/verify (TOTP)
  '/auth/webauthn', // GET assertion-options + POST verify (passkey step-2 login)
  '/auth/passkey/login', // POST options + verify (usernameless passkey primary login)
  '/auth/revalidate', // TOTP/passkey re-auth for sensitive operations
  '/auth/session/extend', // TOTP/passkey re-auth for session extension
  '/auth/me/password', // password change — verifies the current password
];

function createAuthLimiter() {
  return rateLimit({
    windowMs: 60_000,
    limit: 10,
    // Same client-IP resolution as the general limiter (index.ts).
    keyGenerator: clientIpKeyGenerator(),
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many login attempts' },
  });
}

/**
 * Mount the tight limiter on a router. index.ts calls this with the /v1
 * router (before the auth router); the behaviour tests wire the exact same
 * mounting, so the tests exercise the production path semantics for real.
 */
export function mountAuthLimiter(router: Router): void {
  router.use([...AUTH_CREDENTIAL_PATHS], createAuthLimiter());
}