/**
 * Behaviour tests for the auth brute-force limiter scoping (see authRateLimit.ts).
 *
 * The tight, fixed 10 req/min limiter must guard ONLY the credential-
 * verification endpoints. Session-management / app-chrome endpoints
 * (/auth/me, /auth/session, /auth/flow, /auth/me/preferences, ...) belong to
 * the general per-IP limiter in index.ts — sharing the brute-force bucket with
 * them is what made ordinary browsing exhaust the budget and 429 the login
 * page itself ("Too many login attempts" before any credential was typed).
 *
 * Each behavioural test builds a real express app wired through
 * mountAuthLimiter — the SAME function index.ts calls — with stub handlers on
 * a Router mounted at the root, so the mount semantics (path-prefix matching,
 * one shared per-IP bucket) are exercised for real rather than mocked.
 */
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import type { Server } from 'node:http';
import { AUTH_CREDENTIAL_PATHS, mountAuthLimiter } from './authRateLimit';

const OK = (_req: express.Request, res: express.Response) => res.status(200).json({ ok: true });

/** Every /auth endpoint the webapp can hit, as stub handlers (mirrors the
 *  inventory in routes/auth.ts + routes/credentialPolicies.ts). */
function stubAuthRoutes(router: express.Router): void {
  // credential-verification — expect: under the tight limiter
  router.post('/auth/login', OK);
  router.post('/auth/login/complete', OK);
  router.post('/auth/2fa/verify', OK);
  router.get('/auth/webauthn/assertion-options', OK);
  router.post('/auth/webauthn/verify', OK);
  router.post('/auth/passkey/login/options', OK);
  router.post('/auth/passkey/login/verify', OK);
  router.post('/auth/revalidate/challenge', OK);
  router.post('/auth/revalidate/totp', OK);
  router.get('/auth/revalidate/webauthn/options', OK);
  router.post('/auth/revalidate/webauthn/verify', OK);
  router.post('/auth/session/extend/challenge', OK);
  router.post('/auth/session/extend/totp', OK);
  router.get('/auth/session/extend/webauthn/options', OK);
  router.post('/auth/session/extend/webauthn/verify', OK);
  router.post('/auth/me/password', OK);
  // session-management / app chrome — expect: NOT under the tight limiter
  router.get('/auth/me', OK);
  router.get('/auth/session', OK);
  router.get('/auth/flow', OK);
  router.get('/auth/redirect', OK);
  router.get('/auth/me/preferences', OK);
  router.put('/auth/me/preferences', OK);
  router.post('/auth/onboarding/complete', OK);
  router.get('/auth/policies/global', OK);
  router.put('/auth/policies/global', OK);
}

let server: Server | null = null;

/** Fresh app + fresh limiter store per test (no cross-test bucket bleed). */
async function startTestApp(): Promise<string> {
  const app = express();
  const api = express.Router();
  mountAuthLimiter(api);
  stubAuthRoutes(api);
  app.use(api);
  const port = await new Promise<number>((resolve) => {
    server = app.listen(0, '127.0.0.1', () => {
      const addr = server?.address();
      if (addr && typeof addr === 'object') resolve(addr.port);
    });
  });
  return `http://127.0.0.1:${port}`;
}

afterEach(async () => {
  const s = server;
  server = null;
  if (s) await new Promise<void>((resolve) => s.close(() => resolve()));
});

describe('auth brute-force limiter scoping', () => {
  it('allows 10 credential attempts per minute per IP, then 429s with the documented message', async () => {
    const base = await startTestApp();
    for (let i = 0; i < 10; i++) {
      const res = await fetch(`${base}/auth/login`, { method: 'POST' });
      expect(res.status).toBe(200);
    }
    const blocked = await fetch(`${base}/auth/login`, { method: 'POST' });
    expect(blocked.status).toBe(429);
    expect(await blocked.json()).toEqual({ error: 'Too many login attempts' });
  });

  it('shares ONE bucket across all credential endpoints (prefix mounts)', async () => {
    const base = await startTestApp();
    // 6 password logins + 4 passkey logins = the whole 10/min budget.
    for (let i = 0; i < 6; i++) {
      expect((await fetch(`${base}/auth/login`, { method: 'POST' })).status).toBe(200);
    }
    for (let i = 0; i < 4; i++) {
      expect((await fetch(`${base}/auth/passkey/login/verify`, { method: 'POST' })).status).toBe(200);
    }
    // Budget exhausted — ANY credential endpoint now 429s for this IP.
    expect((await fetch(`${base}/auth/2fa/verify`, { method: 'POST' })).status).toBe(429);
    expect((await fetch(`${base}/auth/revalidate/totp`, { method: 'POST' })).status).toBe(429);
    expect((await fetch(`${base}/auth/session/extend/totp`, { method: 'POST' })).status).toBe(429);
    // ...while chrome endpoints stay unaffected even with the bucket full.
    expect((await fetch(`${base}/auth/me`)).status).toBe(200);
    expect((await fetch(`${base}/auth/flow`)).status).toBe(200);
  });

  it('covers /auth/login/complete via the /auth/login prefix mount', async () => {
    const base = await startTestApp();
    for (let i = 0; i < 5; i++) {
      expect((await fetch(`${base}/auth/login`, { method: 'POST' })).status).toBe(200);
    }
    for (let i = 0; i < 5; i++) {
      expect((await fetch(`${base}/auth/login/complete`, { method: 'POST' })).status).toBe(200);
    }
    // 10 counted across BOTH paths — the 11th (either one) is blocked.
    expect((await fetch(`${base}/auth/login/complete`, { method: 'POST' })).status).toBe(429);
    expect((await fetch(`${base}/auth/login`, { method: 'POST' })).status).toBe(429);
  });

  it('never limits session-management / chrome endpoints', async () => {
    const base = await startTestApp();
    const chrome: Array<[string, 'GET' | 'PUT' | 'POST']> = [
      ['/auth/me', 'GET'],
      ['/auth/session', 'GET'],
      ['/auth/flow', 'GET'],
      ['/auth/redirect', 'GET'],
      ['/auth/me/preferences', 'GET'],
      ['/auth/me/preferences', 'PUT'],
      ['/auth/policies/global', 'GET'],
      ['/auth/policies/global', 'PUT'],
      ['/auth/onboarding/complete', 'POST'],
    ];
    // 12 rounds each — well past the 10/min credential budget. Before the
    // scoping fix, ordinary browsing (Layout remounts re-fetching
    // /auth/session, /auth/me, /auth/me/preferences on every navigation)
    // exhausted this bucket and 429ed the login page's own /auth/flow call.
    const bad: string[] = [];
    for (let round = 0; round < 12; round++) {
      for (const [p, method] of chrome) {
        const res = await fetch(`${base}${p}`, { method });
        if (res.status !== 200) bad.push(`${method} ${p} (round ${round}) -> ${res.status}`);
      }
    }
    expect(bad).toEqual([]);
  });

  it('keeps /auth/me/password under the tight limiter without leaking onto /auth/me*', async () => {
    const base = await startTestApp();
    for (let i = 0; i < 10; i++) {
      expect((await fetch(`${base}/auth/me/password`, { method: 'POST' })).status).toBe(200);
    }
    expect((await fetch(`${base}/auth/me/password`, { method: 'POST' })).status).toBe(429);
    // The /auth/me/password mount must NOT catch the wider /auth/me prefix.
    expect((await fetch(`${base}/auth/me`)).status).toBe(200);
    expect((await fetch(`${base}/auth/me/preferences`)).status).toBe(200);
  });

  it('classifies every /auth route in the source tree (drift guard)', () => {
    // Scan api/src for route definitions under /auth and assert each one is
    // EXPLICITLY classified: either covered by an AUTH_CREDENTIAL_PATHS
    // prefix (tight limiter) or listed here as general-limiter chrome. A new
    // /auth endpoint that joins neither list fails this test — classification
    // is a deliberate decision, never an accident of a new route.
    const EXPECTED_GENERAL: string[] = [
      '/auth/me',
      '/auth/session',
      '/auth/me/preferences',
      '/auth/flow',
      '/auth/redirect',
      '/auth/onboarding/complete',
      '/auth/policies/global',
    ];
    const files: string[] = [];
    (function walk(dir: string): void {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (entry.name.endsWith('.ts') && !entry.name.endsWith('.test.ts')) files.push(full);
      }
    })(path.resolve(__dirname));
    const routeRe = /\b(?:router|app)\.(?:get|post|put|patch|delete)\(\s*'\/auth\/[^']*'/g;
    const discovered = new Set<string>();
    for (const file of files) {
      const text = fs.readFileSync(file, 'utf8');
      for (const m of text.matchAll(routeRe)) {
        const quote = m[0].indexOf("'");
        discovered.add(m[0].slice(quote + 1, m[0].lastIndexOf("'")));
      }
    }
    // Sanity: the scan must actually find the known inventory — a broken
    // regex would otherwise make this test vacuously pass. 23 = the current
    // unique /auth paths (25 route definitions; /auth/me/preferences and
    // /auth/policies/global each serve GET+PUT on one path).
    expect(discovered.size).toBeGreaterThanOrEqual(23);
    const isCredential = (p: string): boolean =>
      AUTH_CREDENTIAL_PATHS.some((prefix: string) => p === prefix || p.startsWith(`${prefix}/`));
    const unclassified = [...discovered].filter((p) => !isCredential(p) && !EXPECTED_GENERAL.includes(p));
    // Failure message: any entry here is a new /auth route that must be
    // classified (credential prefix in authRateLimit.ts, or EXPECTED_GENERAL).
    expect(unclassified).toEqual([]);
    const stale = EXPECTED_GENERAL.filter((p) => !discovered.has(p));
    expect(stale).toEqual([]);
  });
});