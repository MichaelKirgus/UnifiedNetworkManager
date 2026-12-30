# Passkey-Primary Login — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans (native session) or superpowers:subagent-driven-development (fresh subagent per task) to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let users sign in to UNM with a passkey as the PRIMARY factor (settings-gated, default off), with the second factor still decided by the existing credential policy — built on the `/auth/flow` provider abstraction so future OAuth2/OIDC plugins slot in without rework.

**Architecture:** The API owns RP identity + `webauthn_credentials` + option generation; the basic-auth plugin owns challenge/nonce state + assertion verification (existing split). New public endpoints `/auth/passkey/login/{options,verify}` sit behind `authLimiter`; the plugin gains a `pendingNonces` store (burn-on-attempt) and three internal endpoints. A shared setting `passkeyLoginEnabled` (Security category, default off) gates the feature server-side AND in the UI. Phase 0 first fixes the verified F1 serialization bug (webapp sends native `PublicKeyCredential` objects → all binary fields serialize as `{}` → every existing passkey path is dead on the wire).

**Tech Stack:** TypeScript (Node 26), Express + Drizzle (api), React 18 + TanStack Query + Vite (webapp), Express plugin on port 4080 (basic-auth), @simplewebauthn/server (api), jest (api, structural tests — the repo has NO HTTP-level test layer) + vitest/jsdom (webapp) + jest/ts-jest (plugins, pure-logic only).

**Spec:** `docs/superpowers/specs/2026-12-19-passkey-primary-login-design.md` (approved 2026-12-19).

---

## Global Constraints

- **Work ONLY in the worktree** `/opt/data/UnifiedNetworkManager/.worktrees/feat-passkey-primary-login` (branch `feat/passkey-primary-login`, base `origin/main` @ `0c01951`). NEVER touch, switch branches in, or commit to the main checkout `/opt/data/UnifiedNetworkManager` — it belongs to another session (branch `feat/gateway-groups-health`, dirty).
- **Git hygiene:** never `git add -A` — stage files explicitly by path. **Commits only on explicit user authorization** (user rule): before the first commit of a session, pause and ask; the user may batch-approve tasks by number. **Push is never authorized by this plan** — separate explicit instruction required.
- **Test layers (repo convention — do not invent others):**
  - api: jest, STRUCTURAL tests only (pure functions, exported maps/decision logic). The repo has no HTTP test layer (`api/src/routes/diagnostics.permissions.test.ts` header says so). Route wiring is pinned by structural tests of extracted pure logic + Task 13 E2E.
  - webapp: vitest (`npm run test` → `vitest run`); component tests use `// @vitest-environment jsdom` + `vi.mock('../api/client', ...)` (see `DeviceDiagnosticsSection.test.tsx` for the house pattern).
  - plugins: jest + ts-jest, pure-logic modules only (`plugins/mikrotik-routeros` is the precedent: `jest.config.js` with `preset: 'ts-jest'`, `roots: ['<rootDir>/src']`).
- **Security invariants (from the approved design — every one gets a pinned test or an explicit E2E scenario, see Review Focus):**
  1. Primary-assertion `userVerification: 'required'`.
  2. `options.challenge` MUST equal the bound nonce (divergence = silent total breakage).
  3. Nonce is **burned on attempt** — deleted BEFORE signature verification, so a captured assertion+nonce is usable at most once regardless of outcome.
  4. Generic errors on public endpoints — no user enumeration, no distinction between "no such credential" and "bad signature".
  5. Setting off → endpoints return 403 server-side (not merely hidden UI).
  6. Passkey-minted sessions never claim `amr: 'pwd'`; `gateAmrs`/policy semantics unchanged.
  7. Password remains the fallback (recovery, users without passkeys, onboarding, forced-change).
- **OpenAPI entries ship WITH the routes** in the same commit — the express-openapi-validator (`api/src/index.ts:299`, `validateRequests: true`) 404s undocumented paths. Internal `/plugin/*` routes are mounted BEFORE the validator (`internal.ts`) and need no spec entry.
- **No new credential-policy options** (verified against `api/src/auth/credentialPolicy.ts` + `PolicyEditor.tsx`; recorded in spec §8). Do not modify the policy engine.
- All new public endpoints live on the existing `/auth` router → inherit `authLimiter` (10/min/60s, `api/src/index.ts:178`). Verify the mount before relying on it (Task 9 step 1).

---

## Review Focus — the classes most likely to bite

Each item below MUST end with a pinned test (webapp vitest / api jest / plugin jest) or an explicit Task 13 E2E scenario. The reviewer gate checks these first.

1. **Stale/mangled browser payloads.** An old cached webapp bundle (or a broken client) sends unconverted `PublicKeyCredential` (binary fields → `{}`) or junk. The plugin verify route must reject cleanly with 401 — never 500/crash. → pinned: Task 7 step (non-string `response.id` → 401 guard) + Task 13 E2E-6.
2. **Nonce replay.** Same nonce presented twice → second attempt 401. Burn happens BEFORE signature verification. → pinned: `nonceStore.test.ts` (Task 6) + E2E-5.
3. **Policy bypass.** `requiredMethods: ['totp']` must never complete via webauthn — in the NEW flow (TOTP step forced) AND in the EXISTING login step-2 path (`/auth/webauthn/verify` currently has no policy check — pre-existing hole, fixed in Task 10). → pinned: `passkeyLoginPolicy.test.ts` matrix (Task 9) + E2E-3/4.
4. **Setting off.** `passkeyLoginEnabled=false` → `/auth/passkey/login/options|verify` return 403 even when called directly (curl), and `/auth/flow` reports `passkeyLogin: false`. → pinned: E2E-7 (no HTTP test layer for route guards; code-reviewed + E2E).
5. **Account state on the passkey path.** `user_disabled` / `no_interactive_login` must produce the SAME error codes as password login. → pinned: pure `checkInteractiveLoginState()` unit test (Task 8) + E2E-8.
6. **`passwordExpired` must not lock out passkey users** (design D7): the new verify route does NOT check password expiry; no forced-change step on the passkey path. → pinned: code review (absence of check) + E2E-9.
7. **amr honesty.** Direct passkey session → `amr: ['webauthn']`; passkey+TOTP → `['webauthn','totp']`; never `'pwd'`. The TOTP form reached via the passkey flow must NOT show the step-2 "Sign in with passkey" button (it would re-run primary verify and claim `pwd`). → pinned: E2E-10 (decode JWT amr) + Login.test.tsx (Task 11).

---

## File Structure

```
api/src/
  auth/webauthn.ts                    modify  +buildUsernamelessAuthenticationOptions(nonce)
  auth/webauthn.test.ts               create  builder invariants (challenge===nonce, UV required, no allowCredentials)
  auth/passkeyLoginPolicy.ts          create  PURE: decidePasskeyLoginOutcome() + webauthnSatisfiesPolicy()
  auth/passkeyLoginPolicy.test.ts     create  decision matrices (policy-bypass pins)
  auth/identityProvider.ts            modify  +passkeyLoginOptions/passkeyLoginVerify/completePasskeyLogin
                                              +checkInteractiveLoginState (pure) / assertCanInteractiveLogin (db wrapper)
  routes/auth.ts                      modify  +POST /auth/passkey/login/options, +/verify;
                                              /auth/flow += passkeyLogin; /auth/webauthn/verify policy check (Task 10)
  routes/internal.ts                  modify  +GET /plugin/webauthn/credential/:credentialId (pluginAuth)
  systemSettings.ts                   modify  +passkeyLoginEnabled descriptor (Security, boolean, default false)
  systemSettings.passkeyLogin.test.ts create  descriptor pin (follow nearest systemSettings.*.test.ts pattern)
plugins/basic-auth/
  src/nonceStore.ts                   create  bindNonce/consumeNonce/purgeExpiredNonces (burn-on-attempt)
  src/nonceStore.test.ts              create  replay/TTL pins
  src/webauthn.ts                     modify  verifyAssertion +requireUserVerification param (default false)
  src/apiClient.ts                    modify  +getWebauthnCredentialById(credentialId)
  src/index.ts                        modify  +3 routes; ChallengeEntry += webauthnProven?; 2fa amr merge
  jest.config.js                      create  copy of plugins/mikrotik-routeros/jest.config.js
  package.json                        modify  test script + jest/ts-jest/@types/jest devDeps (versions from mikrotik)
  docs/README.md                      modify  document the new endpoints + nonce semantics
webapp/src/
  utils/webauthn.ts                   modify  export bytesToB64u; +toAuthenticationResponseJSON/toRegistrationResponseJSON
  utils/webauthn.test.ts              create  conversion pins (F1 regression)
  components/PasskeyManager.tsx       modify  send converted registration response
  components/PasskeyManager.test.tsx  create  wire-shape pin (api receives base64url strings, never {})
  components/ReauthDialog.tsx         modify  send converted assertion response
  components/ExtendSessionDialog.tsx  modify  send converted assertion response
  pages/Login.tsx                     modify  passkey-first card + handler + TOTP-step integration
  pages/Login.test.tsx                create  flow-branch pins
  api/client.ts                       modify  AuthFlow += passkeyLogin?; +passkeyLoginOptions/passkeyLoginVerify + types
openapi/unified-network-manager.openapi.yaml  modify  +2 paths, /auth/flow field, new error code (Task 9/10)
docs/superpowers/plans/2026-12-19-passkey-primary-login.md   this file
```

**Dependency order:** Task 0 (deps) → Phase 0 (T1→T2) → Phase 1 (T3, T4, T5, T6 → T7 → T8 → T9 → T10) → Phase 2 (T11) → Phase 3 (T12, T13). T3/T4/T5/T6 are independent of each other; T7 needs T5+T6; T8 needs T4; T9 needs T3+T7+T8; T10 needs T9's module; T11 needs T9 (API contract) + T1/T2 (helpers).

---

## Task 0: Worktree dependency setup

**Files:** none (infrastructure)

The worktree is a fresh checkout — no `node_modules` anywhere. Tests cannot run until dependencies are installed.

- [ ] **Step 1: Install api deps**

Run: `cd /opt/data/UnifiedNetworkManager/.worktrees/feat-passkey-primary-login/api && npm ci` (fall back to `npm install` if no lockfile-sync mismatch; the repo lockfile is `package-lock.json`).

- [ ] **Step 2: Install webapp deps**

Run: `cd ../webapp && npm ci`

- [ ] **Step 3: Install basic-auth plugin deps**

Run: `cd ../plugins/basic-auth && npm ci` (if the plugin has no lockfile, `npm install`).

- [ ] **Step 4: Smoke-test the test runners**

Run: `cd ../../api && npx jest --passWithNoTests` (expect: exit 0) and `cd ../webapp && npx vitest run src/utils` (expect: runs, 0 tests found is OK at this stage — just proving the runner works). If either fails, stop and report — do not proceed on a broken runner.

- [ ] **Step 5: No commit** (infrastructure only; nothing tracked changes).

---

## Phase 0 — F1 serialization fix (independently valuable)

**Context (verified finding F1):** webapp call sites pass the native `PublicKeyCredential` straight into `JSON.stringify` (via `apiFetch` body). Every binary field (`rawId`, `authenticatorData`, `signature`, `clientDataJSON`, `attestationObject`) serializes as `{}`. `@simplewebauthn/server` in the api throws on that shape (probe-confirmed: `Credential ID was not base64url-encoded`). Consequence: existing passkey enrollment + step-2/revalidate/extend verification can never succeed on the wire; `webauthn_credentials` is empty everywhere. The fix is a shared conversion helper producing the spec `*ResponseJSON` shape (base64url STRINGS), applied at every call site.

### Task 1: Conversion helpers in `webapp/src/utils/webauthn.ts`

**Files:**
- Modify: `webapp/src/utils/webauthn.ts` (existing private `bytesToB64u` at top; `toCreationOptions`/`toRequestOptions` already there)
- Test: `webapp/src/utils/webauthn.test.ts` (create)

**Interfaces — PRODUCED (consumed by Tasks 2, 11):**
```ts
export function bytesToB64u(bytes: ArrayBuffer | null | undefined): string;
// '' for null/empty; base64url (no padding) otherwise.

export function toAuthenticationResponseJSON(credential: PublicKeyCredential): Record<string, unknown>;
// → { id: credential.id, rawId: b64u, type: credential.type,
//     clientExtensionResults: credential.getClientExtensionResults(),
//     response: { clientDataJSON: b64u, authenticatorData: b64u, signature: b64u,
//                 ...(userHandle ? { userHandle: b64u } : {}) } }

export function toRegistrationResponseJSON(credential: PublicKeyCredential): Record<string, unknown>;
// → { id, rawId, type, clientExtensionResults,
//     response: { attestationObject: b64u, clientDataJSON: b64u,
//                 ...(typeof resp.getTransports === 'function' ? { transports: resp.getTransports() } : {}) } }
```
Cast `credential.response` to `AuthenticatorAssertionResponse` / `AuthenticatorAttestationResponse` respectively. `userHandle` omitted when null/undefined (spec allows absence).

- [ ] **Step 1: Write the failing test** — `webapp/src/utils/webauthn.test.ts` (plain vitest, NO jsdom needed — but `btoa` exists in Node 26 globals; if absent, add `// @vitest-environment jsdom`):

```ts
import { describe, it, expect } from 'vitest';
import { bytesToB64u, toAuthenticationResponseJSON, toRegistrationResponseJSON } from './webauthn';

const ab = (...bytes: number[]) => new Uint8Array(bytes).buffer;

describe('bytesToB64u', () => {
  it('encodes base64url without padding', () => {
    expect(bytesToB64u(ab(1, 2, 3))).toBe('AQID');
  });
  it('maps + to - and strips padding', () => {
    // 0xFB → standard "+w==" → base64url "-w"
    expect(bytesToB64u(ab(251))).toBe('-w');
    // 0x00 0xFF 0x8A → standard "AP+K" → base64url "AP-K"
    expect(bytesToB64u(ab(0, 255, 138))).toBe('AP-K');
  });
  it('maps / to _', () => {
    // 0x00 0xFF 0xC0 → standard "AP/A" → base64url "AP_A"
    expect(bytesToB64u(ab(0, 255, 192))).toBe('AP_A');
  });
  it('empty/null → empty string', () => {
    expect(bytesToB64u(ab())).toBe('');
    expect(bytesToB64u(null)).toBe('');
  });
});

// Fake native credential whose binary fields are REAL ArrayBuffers —
// this is exactly what JSON.stringify mangles to {} today (F1).
function fakeAssertionCredential(userHandle: ArrayBuffer | null = null) {
  return {
    id: 'cred-1',
    rawId: ab(1, 2, 3),
    type: 'public-key',
    getClientExtensionResults: () => ({}),
    response: {
      clientDataJSON: ab(4, 5),
      authenticatorData: ab(6, 7),
      signature: ab(8, 9),
      userHandle,
    },
  } as unknown as PublicKeyCredential;
}

describe('toAuthenticationResponseJSON', () => {
  it('converts every binary field to a base64url STRING (F1 regression pin)', () => {
    const json = toAuthenticationResponseJSON(fakeAssertionCredential()) as any;
    expect(typeof json.rawId).toBe('string');
    expect(typeof json.response.clientDataJSON).toBe('string');
    expect(typeof json.response.authenticatorData).toBe('string');
    expect(typeof json.response.signature).toBe('string');
    expect(json.id).toBe('cred-1');
    expect(json.response.userHandle).toBeUndefined(); // omitted when null
  });
  it('keeps a present userHandle as base64url string', () => {
    const json = toAuthenticationResponseJSON(fakeAssertionCredential(ab(9))) as any;
    expect(typeof json.response.userHandle).toBe('string');
  });
  it('survives JSON round-trip as strings, never {}', () => {
    const json = toAuthenticationResponseJSON(fakeAssertionCredential());
    const round = JSON.parse(JSON.stringify(json));
    expect(round.rawId).toBe(bytesToB64u(ab(1, 2, 3)));
    expect(round.response.authenticatorData).toBe(bytesToB64u(ab(6, 7)));
  });
});

describe('toRegistrationResponseJSON', () => {
  it('converts attestation fields + transports', () => {
    const cred = {
      id: 'cred-2', rawId: ab(1), type: 'public-key',
      getClientExtensionResults: () => ({}),
      response: {
        attestationObject: ab(2), clientDataJSON: ab(3),
        getTransports: () => ['internal'],
      },
    } as unknown as PublicKeyCredential;
    const json = toRegistrationResponseJSON(cred) as any;
    expect(typeof json.response.attestationObject).toBe('string');
    expect(typeof json.response.clientDataJSON).toBe('string');
    expect(json.response.transports).toEqual(['internal']);
  });
});
```

- [ ] **Step 2: Run test to verify it fails**

Run: `cd webapp && npx vitest run src/utils/webauthn.test.ts`
Expected: FAIL — `bytesToB64u`/`toAuthenticationResponseJSON`/`toRegistrationResponseJSON` not exported (or `btoa` reference error inside the private helper).

- [ ] **Step 3: Implement the helpers**

In `webapp/src/utils/webauthn.ts`: change the existing private `function bytesToB64u` to `export function bytesToB64u` (keep its body if correct; required semantics: `ArrayBuffer|null|undefined` in → base64url-no-padding string out, `''` for empty/null). Add `toAuthenticationResponseJSON` and `toRegistrationResponseJSON` exactly per the Interfaces block. Chunk the binary→latin1 conversion (`String.fromCharCode(...u8.subarray(i, i + 0x8000))`) so large credentials don't blow the argument limit.

- [ ] **Step 4: Run test to verify it passes**

Run: `cd webapp && npx vitest run src/utils/webauthn.test.ts`
Expected: PASS (all cases).

- [ ] **Step 5: Typecheck**

Run: `cd webapp && npx tsc --noEmit` — Expected: clean.

- [ ] **Step 6: Commit** — `git add webapp/src/utils/webauthn.ts webapp/src/utils/webauthn.test.ts && git commit -m "fix(webapp): base64url-convert WebAuthn credential payloads (F1 serialization bug)"` — **requires explicit user authorization (Global Constraints).**

### Task 2: Apply conversions at the four existing call sites

**Files:**
- Modify: `webapp/src/components/PasskeyManager.tsx:43` (enrollment — REGISTRATION response)
- Modify: `webapp/src/pages/Login.tsx` `handlePasskeySignin` (~line 205 — step-2 assertion)
- Modify: `webapp/src/components/ReauthDialog.tsx:102` (revalidate assertion)
- Modify: `webapp/src/components/ExtendSessionDialog.tsx:109` (extend assertion)
- Test: `webapp/src/components/PasskeyManager.test.tsx` (create)

**Interfaces:** consumes Task 1 helpers. Each call site changes `response: <credential>` → `response: to{Registration|Authentication}ResponseJSON(<credential>)` and adds the import from `../utils/webauthn` (PasskeyManager already imports `toCreationOptions` from there — extend that import).

- [ ] **Step 1: Write the failing wire-shape test** — `webapp/src/components/PasskeyManager.test.tsx`. House pattern: `// @vitest-environment jsdom` + `vi.mock('../api/client', ...)` returning `api` as `vi.fn()` mocks (see `DeviceDiagnosticsSection.test.tsx`). The component uses `useTimeFormat` and TanStack Query — wrap render in `QueryClientProvider`; if `useTimeFormat` needs a provider/context, inspect `webapp/src/utils/time.ts` and satisfy it the same way `MyAccount`/`Users` pages do.

Test skeleton:
```tsx
// @vitest-environment jsdom
vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  const apiMock = {
    passkeys: vi.fn().mockResolvedValue([]),
    startPasskeyEnrollment: vi.fn(),
    completePasskeyEnrollment: vi.fn().mockResolvedValue({ id: 'pk1', credentialId: 'c1', label: null, transports: [], createdAt: '2026-12-19T00:00:00Z' }),
    deletePasskey: vi.fn(),
  };
  return { ...actual, api: apiMock, ApiError: actual.ApiError };
});
import { api } from '../api/client';
import { PasskeyManager } from './PasskeyManager';

// Stub navigator.credentials (jsdom has none):
const fakeCredential = {
  id: 'cred-1',
  rawId: new Uint8Array([1, 2, 3]).buffer,
  type: 'public-key',
  getClientExtensionResults: () => ({}),
  response: {
    attestationObject: new Uint8Array([4, 5]).buffer,
    clientDataJSON: new Uint8Array([6, 7]).buffer,
    getTransports: () => ['internal'],
  },
} as unknown as PublicKeyCredential;
// Object.defineProperty(navigator, 'credentials', { value: { create: vi.fn().mockResolvedValue(fakeCredential) }, configurable: true });

it('sends a converted registration response — base64url strings, never {}', async () => {
  // render → click "Add passkey" → click "Continue enrollment" → waitFor completePasskeyEnrollment call
  // assert: mock.mock.calls[0][1].response.rawId is a non-empty string
  //         mock.mock.calls[0][1].response.response.attestationObject / clientDataJSON are non-empty strings
  //         JSON.stringify(response) contains no '"{}"' / no '[object'
});
```
Also assert `startPasskeyEnrollment` is mocked to resolve `{ options: {...minimal creation options...}, nonce: 'n1' }` — the component calls `toCreationOptions(options)` before `create()`, so the stubbed options must satisfy `toCreationOptions` (challenge/user.id base64url strings; copy the shape the real API returns from `POST /users/:id/passkeys`).

- [ ] **Step 2: Run test to verify it fails**

Run: `cd webapp && npx vitest run src/components/PasskeyManager.test.tsx`
Expected: FAIL — the assertion on string-typed `rawId`/`response.*` fails because the component currently forwards the raw credential (fields stay ArrayBuffer → after `JSON.stringify` they'd be `{}`; in-test the mock receives the object, so assert `typeof === 'string'` → fails today).

- [ ] **Step 3: Apply the four call-site conversions**

- `PasskeyManager.tsx:43`: `response: toRegistrationResponseJSON(credential)` (+ import).
- `Login.tsx` `handlePasskeySignin`: `response: toAuthenticationResponseJSON(assertion)` (+ import).
- `ReauthDialog.tsx:102`: `response: toAuthenticationResponseJSON(assertion)` (+ import).
- `ExtendSessionDialog.tsx:109`: `response: toAuthenticationResponseJSON(assertion)` (+ import).

Grep for any remaining call sites you may have missed: `grep -rn "response: credential\|response: assertion\|response: cred" webapp/src` — expected zero hits after the change. (Design doc counted five call sites; the fifth is the NEW primary-login handler added in Task 11, which uses the helper from the start.)

- [ ] **Step 4: Run test to verify it passes**

Run: `cd webapp && npx vitest run src/components/PasskeyManager.test.tsx`
Expected: PASS.

- [ ] **Step 5: Full webapp suite + typecheck**

Run: `cd webapp && npx vitest run && npx tsc --noEmit`
Expected: all green, no regressions.

- [ ] **Step 6: Commit** — `git add webapp/src/components/PasskeyManager.tsx webapp/src/components/PasskeyManager.test.tsx webapp/src/pages/Login.tsx webapp/src/components/ReauthDialog.tsx webapp/src/components/ExtendSessionDialog.tsx && git commit -m "fix(webapp): send converted WebAuthn responses at all credential call sites (F1)"` — **requires explicit user authorization.**

---

## Phase 1 — Backend

### Task 3: `passkeyLoginEnabled` setting descriptor

**Files:**
- Modify: `api/src/systemSettings.ts` (descriptor registry — add near the other Security booleans, e.g. after `allowSessionExtension` ~line 514)
- Test: `api/src/systemSettings.passkeyLogin.test.ts` (create)

**Interfaces — PRODUCED:** setting key `passkeyLoginEnabled` (boolean, category `Security`, default `false`), readable via `getEffectiveSettingValue('passkeyLoginEnabled')` (already imported in `routes/auth.ts`). No env var. No frontend work (descriptor-driven Settings page).

- [ ] **Step 1: Write the failing pin test** — find the nearest existing descriptor-pin test (`ls api/src/systemSettings.*.test.ts`; e.g. `systemSettings.diagnostics.test.ts`) and copy its import/registry-access pattern exactly. The test pins:
  - a descriptor with `key: 'passkeyLoginEnabled'` exists in the registry,
  - `type === 'boolean'`, `category === 'Security'`, `defaultValue === false`,
  - it has a non-empty `help` string (mention "login page" + "credential policy" in the help text).

- [ ] **Step 2: Run test to verify it fails**

Run: `cd api && npx jest src/systemSettings.passkeyLogin.test.ts`
Expected: FAIL — descriptor not found.

- [ ] **Step 3: Add the descriptor** — copy the exact field shape of the neighbouring Security boolean descriptor (key/label/type/category/defaultValue/help — match whatever optional fields siblings use, e.g. `envDefault` only if siblings do). Suggested content: label "Passkey login", help: "When enabled, the login page offers 'Sign in with passkey' as the primary sign-in method. The second factor is still decided by each user's credential policy. Password login remains available as a fallback."

- [ ] **Step 4: Run test to verify it passes**

Run: `cd api && npx jest src/systemSettings.passkeyLogin.test.ts && npx jest --passWithNoTests`
Expected: PASS, full suite green.

- [ ] **Step 5: Commit** — `git add api/src/systemSettings.ts api/src/systemSettings.passkeyLogin.test.ts && git commit -m "feat(api): passkeyLoginEnabled setting descriptor (Security, default off)"` — **requires explicit user authorization.**

### Task 4: `buildUsernamelessAuthenticationOptions`

**Files:**
- Modify: `api/src/auth/webauthn.ts` (after `buildAuthenticationOptions`, ~line 90)
- Test: `api/src/auth/webauthn.test.ts` (create)

**Interfaces — PRODUCED (consumed by Task 8):**
```ts
export async function buildUsernamelessAuthenticationOptions(nonce: string):
  Promise<Awaited<ReturnType<typeof generateAuthenticationOptions>>>;
// generateAuthenticationOptions({ rpID, allowCredentials: [], userVerification: 'required', challenge: nonce, timeout: 60_000 })
```
Do NOT reuse `buildAuthenticationOptions` — it hardcodes `userVerification: 'discouraged'` (line 71) and needs user parameters that don't exist at options time (spec §4). The challenge MUST be the exact nonce string passed in.

- [ ] **Step 1: Write the failing test** — `api/src/auth/webauthn.test.ts`:
```ts
import { buildUsernamelessAuthenticationOptions, generateWebauthnNonce } from './webauthn';

it('pins challenge === nonce (divergence = silent breakage)', async () => {
  const opts = await buildUsernamelessAuthenticationOptions('NONCE-123');
  expect(opts.challenge).toBe('NONCE-123');
});
it('requires user verification', async () => {
  const opts = await buildUsernamelessAuthenticationOptions('n');
  expect(opts.userVerification).toBe('required');
});
it('sends no allowCredentials (usernameless discovery)', async () => {
  const opts = await buildUsernamelessAuthenticationOptions('n');
  expect(opts.allowCredentials ?? []).toHaveLength(0);
});
it('nonce generator produces base64url', () => {
  expect(generateWebauthnNonce()).toMatch(/^[A-Za-z0-9_-]+$/);
});
```
(If `generateAuthenticationOptions` rejects an empty `allowCredentials` array, pass it as-is anyway — verify at Step 4; the library's default discovery mode expects omission/empty.)

- [ ] **Step 2: Run test to verify it fails** — Run: `cd api && npx jest src/auth/webauthn.test.ts` — Expected: FAIL (`buildUsernamelessAuthenticationOptions` is not exported).

- [ ] **Step 3: Implement** per the Interfaces block, reusing `getWebauthnConfig()` for `rpID` exactly like `buildAuthenticationOptions` does.

- [ ] **Step 4: Run test to verify it passes** — Run: `cd api && npx jest src/auth/webauthn.test.ts` — Expected: PASS.

- [ ] **Step 5: Typecheck** — `cd api && npx tsc --noEmit` — clean.

- [ ] **Step 6: Commit** — `git add api/src/auth/webauthn.ts api/src/auth/webauthn.test.ts && git commit -m "feat(api): usernameless WebAuthn authentication options (UV required, challenge=nonce)"` — **requires explicit user authorization.**

### Task 5: Internal credential-lookup route + plugin apiClient method

**Files:**
- Modify: `api/src/routes/internal.ts` (next to `GET /plugin/webauthn/user/:userId` ~line 459)
- Modify: `plugins/basic-auth/src/apiClient.ts` (next to `getWebauthnCredentials` ~line 112)

**Interfaces — PRODUCED (consumed by Task 7):**
```
GET /plugin/webauthn/credential/:credentialId   (requirePluginKey, mirrors user/:userId route)
  → 200 { id, userId, credentialId, publicKey, counter, transports }   (transports: string[])
  → 404 { error: 'Credential not found' }

apiClient.getWebauthnCredentialById(credentialId: string): Promise<WebauthnCredentialRecord | null>
  → GET `${pluginApiUrl()}/plugin/webauthn/credential/${encodeURIComponent(credentialId)}`; 404 → null
```
`webauthn_credentials.credentialId` is UNIQUE (`api/src/db/schema.ts:2829-2850`), so the lookup is a single-row `eq(schema.webauthnCredentials.credentialId, credentialId)` findFirst. Include `userId` in the response — the plugin needs it for the user fetch.

- [ ] **Step 1: Implement the route** — copy the `user/:userId` route's structure verbatim (requirePluginKey, try/catch, 502 on lookup failure). No unit test: the repo has no HTTP test layer; this is a unique-key single-row lookup mirroring an existing route. Verification = Task 13 E2E-1 (enrollment→lookup chain) + review.

- [ ] **Step 2: Implement the apiClient method** — mirror `getWebauthnCredentials` exactly (same error handling, same `WebauthnCredentialRecord` return type).

- [ ] **Step 3: Typecheck both** — `cd api && npx tsc --noEmit`; `cd plugins/basic-auth && npx tsc --noEmit` — clean.

- [ ] **Step 4: Commit** — `git add api/src/routes/internal.ts plugins/basic-auth/src/apiClient.ts && git commit -m "feat(api,plugin): internal credential lookup by credentialId"` — **requires explicit user authorization.**

### Task 6: Plugin `nonceStore` (burn-on-attempt)

**Files:**
- Create: `plugins/basic-auth/src/nonceStore.ts`
- Test: `plugins/basic-auth/src/nonceStore.test.ts`
- Create: `plugins/basic-auth/jest.config.js` — exact copy of `plugins/mikrotik-routeros/jest.config.js` (`preset: 'ts-jest'`, `testEnvironment: 'node'`, `roots: ['<rootDir>/src']`, `testMatch: ['**/*.test.ts']`)
- Modify: `plugins/basic-auth/package.json` — add `"test": "jest"` script + devDependencies `jest`, `ts-jest`, `@types/jest` using the EXACT versions from `plugins/mikrotik-routeros/package.json`.

**Interfaces — PRODUCED (consumed by Task 7):**
```ts
export function bindNonce(nonce: string): void;      // store nonce, TTL 5 min; lazy-purges expired
export function consumeNonce(nonce: string): boolean; // BURN ON ATTEMPT: delete FIRST, then check validity.
                                                     // true = was valid (and is now burned); false = unknown/expired (also burned).
export function purgeExpiredNonces(): void;           // sweep; called lazily by bindNonce
```
Module-level `Map<string, number>` (nonce → expiresAt). `TTL = 5 * 60 * 1000` (same as the plugin's `CHALLENGE_TTL_MS` — reuse that constant if importable, else define `NONCE_TTL_MS` with a comment referencing it). Do NOT reuse the plugin's `challenges` map — it is keyed by challengeToken+userId, neither of which exists at options time (reviewer finding #1).

- [ ] **Step 1: Install jest devDeps** — `cd plugins/basic-auth && npm install --save-dev jest ts-jest @types/jest` (versions matched to mikrotik's — check `npm ls` after).

- [ ] **Step 2: Write the failing tests** — `nonceStore.test.ts`:
  - bind then consume → `true`;
  - consume twice → second `false` (**replay pin — Review Focus #2**);
  - consume unknown nonce → `false`;
  - expiry: `jest.useFakeTimers()` (or `jest.spyOn(Date, 'now')`), bind, advance past 5 min + 1ms, consume → `false`;
  - `purgeExpiredNonces` drops expired, keeps fresh;
  - re-binding the same nonce extends its expiry (single value per nonce).

- [ ] **Step 3: Run tests to verify they fail** — Run: `cd plugins/basic-auth && npx jest` — Expected: FAIL (module missing).

- [ ] **Step 4: Implement** `nonceStore.ts` per the Interfaces block. `consumeNonce` MUST delete before checking expiry — the order IS the security property.

- [ ] **Step 5: Run tests to verify they pass** — Run: `cd plugins/basic-auth && npx jest` — Expected: PASS.

- [ ] **Step 6: Typecheck + commit** — `npx tsc --noEmit`; `git add plugins/basic-auth/src/nonceStore.ts plugins/basic-auth/src/nonceStore.test.ts plugins/basic-auth/jest.config.js plugins/basic-auth/package.json plugins/basic-auth/package-lock.json && git commit -m "feat(plugin): nonce store with burn-on-attempt consumption"` — **requires explicit user authorization.** (Add `package-lock.json` if npm updated it.)

### Task 7: Plugin passkey-login routes + UV parameter + amr merge

**Files:**
- Modify: `plugins/basic-auth/src/webauthn.ts` (`verifyAssertion` gains `requireUserVerification?: boolean`, default `false`, passed through to `verifyAssertionWebauthn` — existing step-2/revalidate/extend callers unchanged)
- Modify: `plugins/basic-auth/src/index.ts`:
  - `ChallengeEntry` interface (~line 87): add `webauthnProven?: boolean`;
  - `POST /auth/passkey/login/bind-nonce` — body `{ nonce }`: validate non-empty string → 400 otherwise; `bindNonce(nonce)`; 200 `{}`;
  - `POST /auth/passkey/login/verify` — body `{ response, nonce }` (see flow below);
  - `POST /auth/passkey/login/complete` — body `{ challengeToken }`: mirror `/auth/complete` (~line 196-230) MINUS the password-only second-factor re-check (webauthn was already proven): lookup challenge entry (401 if missing/expired, delete+401), fetch user via `getUserById` (401 if gone), parse `roles`/`permissions` from the user row JSON strings exactly like line 224-225, respond `{ identity: { userId, username, roles, permissions, amr: ['webauthn'] } }` — **amr is `['webauthn']`, never `'pwd'`** (Review Focus #7); consume the challenge;
  - `POST /auth/2fa/verify` (~line 326): change `amr: ['totp']` → `amr: entry.webauthnProven ? ['webauthn', 'totp'] : ['totp']`.

All three new routes use `requirePluginKey` like the existing `/auth/*` plugin routes (they are only reachable via the API broker; public rate limiting lives on the API's `/auth` router).

**`/auth/passkey/login/verify` flow (order is load-bearing):**
1. `if (!consumeNonce(nonce))` → 401 `'Passkey login challenge expired — please retry'`. **This is the burn-on-attempt: it happens before ANY other validation or signature checking**, so a captured assertion+nonce is dead after one presentation regardless of outcome (Review Focus #2).
2. `const credentialId = (body.response as any)?.id;` — must be a non-empty `string`, else 401 (generic). **This also rejects stale-bundle F1 payloads cleanly** (`response.id` missing → 401, never a crash/500 — Review Focus #1).
3. `const cred = await getWebauthnCredentialById(credentialId)` → null → 401 generic (no enumeration — Review Focus invariant #4; identical message for unknown credential, bad signature, wrong user).
4. `const user = await getUserById(cred.userId)` → null → 401 generic.
5. `verifyAssertion({ response: body.response, expectedChallenge: nonce, credential: cred, requireUserVerification: true })` inside try/catch → throw → 401 generic. (`expectedChallenge` is the nonce — the API bound it into `options.challenge`, so clientDataJSON.challenge === nonce on a honest client.)
6. Counter increment, best-effort try/catch — mirror lines 451-458 of the existing webauthn verify.
7. `const challengeToken = uuidv4();` → `challenges.set(challengeToken, { userId: user.id, expiresAt: Date.now() + CHALLENGE_TTL_MS, webauthnProven: true });`
8. 200 `{ challengeToken, userId: user.id, username: user.username }`.

- [ ] **Step 1: Implement the `requireUserVerification` parameter** in `webauthn.ts`.

- [ ] **Step 2: Implement `nonceStore` import + the three routes + ChallengeEntry field + amr merge** per the spec above. Keep error strings generic; log details with `logger.warn` like existing handlers do.

- [ ] **Step 3: Typecheck** — `cd plugins/basic-auth && npx tsc --noEmit` — clean. Run `npx jest` (nonceStore tests still green — this task adds no new unit tests; route wiring follows the existing untested-wiring convention and is pinned by Task 13 E2E).

- [ ] **Step 4: Review the verify flow against the invariants** — re-read your handler and confirm: nonce burned FIRST; every failure path returns the same 401 shape; no user existence leakage; `webauthnProven: true` set on the challenge entry; complete-route amr is `['webauthn']`.

- [ ] **Step 5: Commit** — `git add plugins/basic-auth/src/ && git commit -m "feat(plugin): usernameless passkey login endpoints (burn-on-attempt nonces, UV required)"` — **requires explicit user authorization.**

### Task 8: Broker functions + account-state check

**Files:**
- Modify: `api/src/auth/identityProvider.ts`

**Interfaces — PRODUCED (consumed by Task 9):**
```ts
export function checkInteractiveLoginState(user: { disabled: boolean; /* + the no-interactive-login column, copied from login() */ }):
  { code: 'user_disabled' | 'no_interactive_login' } | null;
// PURE — returns the coded error or null. Field names + error messages MUST match
// identityProvider.ts login() lines ~194-227 EXACTLY (read them first).

export async function assertCanInteractiveLogin(userId: string): Promise<void>;
// Fetches the user row (db.query.users), calls checkInteractiveLoginState,
// throws an Error with .status=403 + .code + .message matching login()'s responses.

export async function passkeyLoginOptions(): Promise<{ options: unknown; nonce: string }>;
// nonce = generateWebauthnNonce(); await callProvider(provider, '/auth/passkey/login/bind-nonce', { nonce });
// options = await buildUsernamelessAuthenticationOptions(nonce); return { options, nonce };

export async function passkeyLoginVerify(response: unknown, nonce: string):
  Promise<{ challengeToken: string; userId: string; username: string }>;
// callProvider(provider, '/auth/passkey/login/verify', { response, nonce }) — propagate plugin errors (status/message).

export async function completePasskeyLogin(challengeToken: string): Promise<IdentityAssertion>;
// callProvider(provider, '/auth/passkey/login/complete', { challengeToken }) → data.identity (same unwrap as completeLogin()).
```
`assertCanInteractiveLogin` does NOT check password expiry — that is deliberate (D7 / Review Focus #6): add a comment saying so. Do not refactor the existing `login()` — its inline check also computes policy/passwordExpired from the same row; leave working code alone.

- [ ] **Step 1: Write the failing test** — the pure checker gets a unit test in a NEW file `api/src/auth/identityProvider.loginState.test.ts` (or append to an existing identityProvider test if one exists — check first). Cases: `disabled: true` → `{ code: 'user_disabled' }`; no-interactive-login flag true → `{ code: 'no_interactive_login' }` (exact column name from login()); both false → `null`; disabled wins when both set (match login()'s order). Mock nothing — the function is pure.

- [ ] **Step 2: Run test to verify it fails** — `cd api && npx jest src/auth/identityProvider.loginState.test.ts` — Expected: FAIL (not exported).

- [ ] **Step 3: Implement** all five exports. For the three broker functions, mirror the existing `webauthnAssertionOptions`/`verifyWebauthn` structure (resolveActiveProvider, callProvider, PROVIDER_TIMEOUT_MS handling, error propagation) — read them first and copy their error-handling exactly.

- [ ] **Step 4: Run test to verify it passes + full suite** — `cd api && npx jest src/auth/identityProvider.loginState.test.ts && npx jest --passWithNoTests` — Expected: PASS, green.

- [ ] **Step 5: Typecheck** — `npx tsc --noEmit` — clean.

- [ ] **Step 6: Commit** — `git add api/src/auth/identityProvider.ts api/src/auth/identityProvider.loginState.test.ts && git commit -m "feat(api): passkey-login broker functions + interactive-login state check"` — **requires explicit user authorization.**

### Task 9: Public passkey-login routes + flow flag + OpenAPI + policy decision module

**Files:**
- Create: `api/src/auth/passkeyLoginPolicy.ts` (PURE module — no imports from db/express)
- Test: `api/src/auth/passkeyLoginPolicy.test.ts`
- Modify: `api/src/routes/auth.ts` (two new routes + `/auth/flow` field)
- Modify: `openapi/unified-network-manager.openapi.yaml` (same commit — validator 404s undocumented paths)

**Interfaces — PRODUCED:**
```ts
// api/src/auth/passkeyLoginPolicy.ts
export type PasskeyLoginOutcome = 'session' | 'totp-step' | 'no_2fa_enrolled';
export function decidePasskeyLoginOutcome(params: { requiredMethods: string[]; totpEnrolled: boolean }): PasskeyLoginOutcome;
// requiredMethods empty            → 'session'        (no 2FA configured)
// includes 'webauthn'              → 'session'        (any-of: passkey satisfies)
// else totpEnrolled                → 'totp-step'
// else                             → 'no_2fa_enrolled'
```

**Routes (both on the existing `/auth` router → inherit `authLimiter`; VERIFY the mount in Task 9 Step 1 before writing them):**

`POST /auth/passkey/login/options` (public):
1. Setting guard: `getEffectiveSettingValue('passkeyLoginEnabled')` !== true → 403 `{ error: 'Passkey login is not enabled', code: 'passkey_login_disabled' }` (Review Focus #4 — server-side, not UI-only).
2. `passkeyLoginOptions()` → 200 `{ options, nonce }`. Errors → 502/500 like neighbouring routes.

`POST /auth/passkey/login/verify` (public), body `{ response, nonce }`:
1. Setting guard (same 403).
2. Validate body shapes (both non-… strings/objects) → 400.
3. `passkeyLoginVerify(response, nonce)` → `{ challengeToken, userId, username }`; propagate plugin 401s as 401 (generic message passthrough — no enumeration).
4. `assertCanInteractiveLogin(userId)` → throws coded 403s (`user_disabled` / `no_interactive_login`) — same codes as password login (Review Focus #5).
5. Fetch the user row (`db.query.users.findFirst`) for `totpSecret` + policy inputs.
6. `const policy = await resolveCredentialPolicy(userId);` → `decidePasskeyLoginOutcome({ requiredMethods: policy.requiredMethods, totpEnrolled: Boolean(user.totpSecret) })`.
7. `'session'` → `completePasskeyLogin(challengeToken)` → `mintSession(identity)` → 200 (the `VerifyResponse` session shape — what `/auth/2fa/verify` returns).
8. `'totp-step'` → 200 `{ challengeToken, twoFactorRequired: true }` — the webapp's existing `LoginResponse` 2FA arm (`{ challengeToken, twoFactorRequired, passwordExpired? }`, client.ts:105). Do NOT add `secondFactorMethods` — the webapp TOTP form doesn't consume it; keep the response shape-identical to `/auth/login`'s 2FA arm.
9. `'no_2fa_enrolled'` → 403 `{ error: <same message the password path uses for no_2fa_enrolled — read routes/auth.ts and reuse it verbatim>, code: 'no_2fa_enrolled' }`.
10. **Do NOT check `passwordExpired`** anywhere in this route (D7 / Review Focus #6) — add a one-line comment saying why.

`GET /auth/flow` (modify): add `passkeyLogin: <boolean>` to the response — true only when the setting is on AND the active provider is the basic-auth provider (same condition as `supportsPasskey`). Read the existing handler first and extend its response object; keep `supportsPasskey` untouched.

**OpenAPI (same commit):** add `/auth/passkey/login/options` (POST; 200 `{ options: object, nonce: string }`; 403 `passkey_login_disabled`) and `/auth/passkey/login/verify` (POST; body `{ response: object, nonce: string }`; 200 oneOf session/`{ challengeToken, twoFactorRequired }`; 400/401/403) following the existing `/auth/webauthn/verify` entry's schema style (~line 343). Extend the `/auth/flow` 200 schema with `passkeyLogin: boolean`. Check whether the validator also validates responses; if `validateResponses` is on, match schemas exactly or requests will fail at runtime.

- [ ] **Step 1: Verify the limiter mount** — read `api/src/index.ts` around line 178 and the auth-router mount: confirm `authLimiter` is applied to the whole `/auth` router (so the new routes are rate-limited automatically). If it is applied per-route instead, add the limiter to both new routes explicitly. Note what you found in the commit message.

- [ ] **Step 2: Write the failing decision-matrix test** — `api/src/auth/passkeyLoginPolicy.test.ts` (pure jest, no mocks):
```ts
import { decidePasskeyLoginOutcome } from './passkeyLoginPolicy';
it('no 2FA configured → session', () => expect(decidePasskeyLoginOutcome({ requiredMethods: [], totpEnrolled: false })).toBe('session'));
it('webauthn in requiredMethods → session', () => expect(decidePasskeyLoginOutcome({ requiredMethods: ['webauthn'], totpEnrolled: false })).toBe('session'));
it('totp+webauthn → session', () => expect(decidePasskeyLoginOutcome({ requiredMethods: ['totp', 'webauthn'], totpEnrolled: false })).toBe('session'));
it('totp only + totp enrolled → totp-step', () => expect(decidePasskeyLoginOutcome({ requiredMethods: ['totp'], totpEnrolled: true })).toBe('totp-step'));
it('totp only + no totp → no_2fa_enrolled', () => expect(decidePasskeyLoginOutcome({ requiredMethods: ['totp'], totpEnrolled: false })).toBe('no_2fa_enrolled'));
```

- [ ] **Step 3: Run test to verify it fails** — `cd api && npx jest src/auth/passkeyLoginPolicy.test.ts` — Expected: FAIL (module missing).

- [ ] **Step 4: Implement** `passkeyLoginPolicy.ts`, then the routes + flow field per the spec above.

- [ ] **Step 5: Run tests + full suite + typecheck** — `npx jest src/auth/passkeyLoginPolicy.test.ts && npx jest --passWithNoTests && npx tsc --noEmit` — all green.

- [ ] **Step 6: OpenAPI sanity** — if the repo has a spec-lint/validation script (check `api/package.json` scripts for openapi/validate), run it; otherwise confirm by reading that your new paths' operationIds + schemas match the file's conventions.

- [ ] **Step 7: Commit** — `git add api/src/auth/passkeyLoginPolicy.ts api/src/auth/passkeyLoginPolicy.test.ts api/src/routes/auth.ts openapi/unified-network-manager.openapi.yaml && git commit -m "feat(api): passkey-primary login endpoints + flow flag + policy decision module"` — **requires explicit user authorization.**

### Task 10: Fix the pre-existing step-2 policy bypass

**Context (discovered during planning, verified in code):** `POST /auth/webauthn/verify` (login step-2 passkey completion, `routes/auth.ts` ~line 656-697) mints a session from the plugin identity with NO policy check. A user with `requiredMethods: ['totp']` who also has a passkey enrolled can click "Sign in with passkey" on the TOTP form and get a session with `amr: ['pwd','webauthn']` — TOTP never proven. The PolicyEditor copy is explicit: "The user must complete sign-in with one of the enrolled methods below" (checked methods = acceptable completion methods). This directly contradicts the user-facing requirement "the 2nd factor is needed, if configured in the settings", so the fix is in scope. The revalidate/extend webauthn paths are deliberately NOT changed — they re-prove a factor for an already-authenticated session and mint no new privileges (gateAmrs still apply); noted here so the reviewer doesn't flag the omission.

**Files:**
- Modify: `api/src/auth/passkeyLoginPolicy.ts` (+`webauthnSatisfiesPolicy`)
- Test: `api/src/auth/passkeyLoginPolicy.test.ts` (+matrix)
- Modify: `api/src/routes/auth.ts` (`/auth/webauthn/verify` handler)
- Modify: `openapi/unified-network-manager.openapi.yaml` (403 code on `/auth/webauthn/verify`)

**Interfaces — PRODUCED:**
```ts
export function webauthnSatisfiesPolicy(requiredMethods: string[]): boolean;
// requiredMethods empty OR includes 'webauthn' → true; otherwise false.
```

- [ ] **Step 1: Write the failing test additions**:
```ts
it('webauthn satisfies: empty → true', () => expect(webauthnSatisfiesPolicy([])).toBe(true));
it('webauthn satisfies: includes webauthn → true', () => expect(webauthnSatisfiesPolicy(['totp', 'webauthn'])).toBe(true));
it('webauthn violates: totp only → false', () => expect(webauthnSatisfiesPolicy(['totp'])).toBe(false));
```

- [ ] **Step 2: Run to verify failure** — `cd api && npx jest src/auth/passkeyLoginPolicy.test.ts` — Expected: FAIL on the new cases.

- [ ] **Step 3: Implement** — add `webauthnSatisfiesPolicy` to the module. In `/auth/webauthn/verify`, after the broker returns the identity and BEFORE `mintSession`: resolve the policy for `identity.userId`, and when `!webauthnSatisfiesPolicy(policy.requiredMethods)` respond 403 `{ error: 'Your credential policy requires a different second factor', code: 'second_factor_policy_violation' }`. (The plugin already consumed the challenge — a failed attempt simply requires a new login; that is acceptable and matches the burn semantics.)

- [ ] **Step 4: Run tests + suite + typecheck** — green.

- [ ] **Step 5: OpenAPI** — add the 403 `second_factor_policy_violation` response to the `/auth/webauthn/verify` entry.

- [ ] **Step 6: Commit** — `git add api/src/auth/passkeyLoginPolicy.ts api/src/auth/passkeyLoginPolicy.test.ts api/src/routes/auth.ts openapi/unified-network-manager.openapi.yaml && git commit -m "fix(api): enforce credential policy on login step-2 passkey completion (pre-existing bypass)"` — **requires explicit user authorization.**

---

## Phase 2 — Webapp UI

### Task 11: Client methods + Login.tsx passkey-first flow

**Files:**
- Modify: `webapp/src/api/client.ts` (`AuthFlow` interface ~line 112; api methods near `authFlow()` ~line 5141 / the auth block ~5325)
- Modify: `webapp/src/pages/Login.tsx`
- Test: `webapp/src/pages/Login.test.tsx` (create)

**Interfaces — PRODUCED:**
```ts
// client.ts — AuthFlow (line ~112) is { flow: string; supportsPasskey?: boolean; instanceName?: string };
// add exactly one field: passkeyLogin?: boolean (doc comment: setting-gated primary passkey login).
passkeyLoginOptions: () => apiFetch<{ options: Record<string, unknown>; nonce: string }>('/auth/passkey/login/options', { method: 'POST' }),
passkeyLoginVerify: (body: { response: Record<string, unknown>; nonce: string }) =>
  apiFetch<VerifyResponse | LoginResponse>('/auth/passkey/login/verify', { method: 'POST', body: JSON.stringify(body) }),
// VerifyResponse = the session shape (what verify2fa/completeLogin/verifyWebauthn return).
// LoginResponse (client.ts:105) = the 2FA arm { challengeToken, twoFactorRequired, passwordExpired? }.
// Discriminate with `'twoFactorRequired' in res` (handler below).
```

**Login.tsx changes:**
- New state: `passkeyLogin` (bool, set from `flow.passkeyLogin === true` in the existing flow effect), `showPasswordForm` (bool, default `false`), `passkeyProvenStep` (bool, default `false`).
- New handler `handlePasskeyPrimaryLogin`:
```ts
setLoading(true); setError(null);
try {
  const { options, nonce } = await api.passkeyLoginOptions();
  let assertion: PublicKeyCredential | null = null;
  try {
    assertion = await navigator.credentials.get({ publicKey: toRequestOptions(options) });
  } catch (credErr) {
    const name = credErr instanceof DOMException ? credErr.name : '';
    if (name === 'NotAllowedError') { setError('Passkey sign-in was cancelled.'); return; }
    if (name === 'InvalidStateError' || name === 'SecurityError') {
      setShowPasswordForm(true);
      setError('No passkey is available on this device — use your password instead.');
      return;
    }
    throw credErr;
  }
  if (!assertion) { setError('No passkey was presented.'); return; }
  const res = await api.passkeyLoginVerify({ response: toAuthenticationResponseJSON(assertion), nonce });
  if ('twoFactorRequired' in res && res.twoFactorRequired) {
    setChallengeToken(res.challengeToken);
    setPasskeyProvenStep(true); // hide the step-2 passkey button in the TOTP form (Review Focus #7)
    return;
  }
  finishSignIn(res); // finishSignIn ONLY takes the session shape ({accessToken, ...}) — Login.tsx:134
} catch (err) {
  setError(loginErrorMessage(err));
} finally { setLoading(false); }
```
  Error mapping: extract the EXISTING catch-mapping from `handleCredentials` (the friendly `no_2fa_enrolled` / `user_disabled` / `no_interactive_login` messages, Login.tsx:114-126) into a local helper `loginErrorMessage(err)` used by BOTH handlers — messages stay identical. Add one branch for `passkey_login_disabled`: "Passkey login is not enabled — use your password."
- Render changes (inside the `flow === 'password'` branch, before the credentials form):
  - `passkeyLogin && !challengeToken && !showPasswordForm && !forceChange` → **passkey-first card**: heading "Sign in with a passkey", primary button `Sign in with passkey` (KeyRound icon, `btnPrimaryCls`, onClick `handlePasskeyPrimaryLogin`, disabled while loading), secondary text button `Use password instead` (sets `showPasswordForm(true)`), plus a one-line hint that password sign-in remains available. Reuse the existing card/banner classes from `../components/styles` (the file already imports `bannerDangerCls`, `bannerWarningCls`, `btnPrimaryCls`, `btnSecondaryCls`).
  - The existing password form renders when `showPasswordForm` is true (or `passkeyLogin` false) — i.e. gate the CURRENT credentials-form branch with `!passkeyLogin || showPasswordForm`. Keep the `?reason=disabled`/`?reason=expired` banners working in both modes.
  - TOTP step (existing `challengeToken` branch): hide the step-2 "Sign in with passkey" button when `passkeyProvenStep` is true (Review Focus #7 — the button would re-run primary verify and mint an amr claiming `pwd`). "Back" resets `challengeToken` AND `passkeyProvenStep`.
  - `forceChange` step unchanged (password path only — passkey users never land here; D7).
- Keep ALL existing behaviour for `passkeyLogin === false` (default): identical rendering to today.

- [ ] **Step 1: Add client types/methods** per the Interfaces block (read `AuthFlow` + `LoginResponse` first; keep every existing field).

- [ ] **Step 2: Write the failing Login tests** — `webapp/src/pages/Login.test.tsx` (`// @vitest-environment jsdom`, `vi.mock('../api/client', ...)` house pattern; Login uses `useNavigate` → wrap in `MemoryRouter`; check `Login.tsx` imports for any other context needs). Cases:
  1. flow `{ flow: 'password', supportsPasskey: true, passkeyLogin: true }` → "Sign in with passkey" button visible, NO username/password inputs rendered.
  2. flow with `passkeyLogin` absent/false → password form rendered (regression pin: default unchanged).
  3. click passkey button → `passkeyLoginOptions` resolved with `{ options, nonce }`, `navigator.credentials.get` stubbed → `passkeyLoginVerify` called with `{ response: <converted: rawId is a base64url STRING>, nonce }`; mock resolves session shape → navigated/called `onAuthenticated`-equivalent (match what the password path does — read `finishSignIn`).
  4. `passkeyLoginVerify` resolves `{ challengeToken, twoFactorRequired: true }` → TOTP form shown AND the step-2 passkey button NOT shown (Review Focus #7).
  5. "Use password instead" → password form appears.
  6. `passkeyLoginVerify` rejects with `ApiError`-shaped error (`no_2fa_enrolled`) → error banner shows the message, no navigation.
  7. `credentials.get` rejects `InvalidStateError` → password form shown + "no passkey available" message (device-fallback pin).

- [ ] **Step 3: Run tests to verify they fail** — `cd webapp && npx vitest run src/pages/Login.test.tsx` — Expected: FAIL (feature missing).

- [ ] **Step 4: Implement** the Login.tsx changes per the spec above.

- [ ] **Step 5: Run tests + full suite + typecheck** — `npx vitest run && npx tsc --noEmit` — all green.

- [ ] **Step 6: Commit** — `git add webapp/src/api/client.ts webapp/src/pages/Login.tsx webapp/src/pages/Login.test.tsx && git commit -m "feat(webapp): passkey-first login flow behind passkeyLoginEnabled"` — **requires explicit user authorization.**

---

## Phase 3 — Docs + E2E verification

### Task 12: Plugin documentation

**Files:**
- Modify: `plugins/basic-auth/docs/README.md` (check the actual docs path first — `ls plugins/basic-auth/docs/`)

- [ ] **Step 1: Document** the three new internal endpoints (`/auth/passkey/login/bind-nonce|verify|complete`), the nonce semantics (challenge === options.challenge; burn-on-attempt; 5-min TTL), the `webauthnProven` challenge flag and its amr consequences (`['webauthn']` / `['webauthn','totp']`), and the `requireUserVerification` parameter. Match the existing README's tone/structure.

- [ ] **Step 2: Commit** — `git add plugins/basic-auth/docs/ && git commit -m "docs(plugin): passkey-primary login endpoints + nonce semantics"` — **requires explicit user authorization.**

### Task 13: Dev-stack E2E verification (the pin for everything without a unit-test layer)

**Files:** none in repo (verification run; record results below the task).

Load the `unm-dev-stack` skill first for the exact stack commands (agent-vm01, `~/UnifiedNetworkManager` ops). Run the stack from THIS worktree if the skill supports it; otherwise note the deviation. Scenarios (each maps to a Review Focus item):

- [ ] **E2E-1 (F1/enrollment):** enable the setting is NOT required for enrollment — enroll a passkey for a test user via the UI (PasskeyManager). Expect: succeeds; `webauthn_credentials` row exists (proves the Phase 0 fix end-to-end — before the fix this could never succeed).
- [ ] **E2E-2 (happy path, no 2FA policy):** test user's policy `requiredMethods: []`; login page shows the passkey card; passkey sign-in → session; decode the JWT → `amr: ['webauthn']` (never `pwd`).
- [ ] **E2E-3 (TOTP second factor):** policy `requiredMethods: ['totp']`, user has TOTP + passkey → passkey sign-in lands on the TOTP step; entering the code → session `amr: ['webauthn','totp']`.
- [ ] **E2E-4 (step-2 bypass fix):** same user, password login → TOTP form → click "Sign in with passkey" → expect 403 `second_factor_policy_violation` (Task 10).
- [ ] **E2E-5 (nonce replay):** capture the verify request (devtools/proxy), resend it once → second response 401; the first attempt's outcome is unaffected by the replay.
- [ ] **E2E-6 (stale payload):** POST `/auth/passkey/login/verify` with `{"response":{}, "nonce":"<valid>"}` → 401 (clean, not 500).
- [ ] **E2E-7 (setting off):** disable `passkeyLoginEnabled` → login page shows the password form (no passkey card); direct POST to options/verify → 403 `passkey_login_disabled`.
- [ ] **E2E-8 (account state):** disable the test user → passkey sign-in → 403 `user_disabled` (same code as password path).
- [ ] **E2E-9 (password expiry, D7):** set a short password expiry for the test user → passkey sign-in proceeds to a session (no forced-change step); password login still forces the change.
- [ ] **E2E-10 (gateAmrs deployment note):** with default `gateAmrs: ['totp']`, a bare-`['webauthn']` session is correctly refused by a `require2FA`-gated endpoint (e.g. plan execution) until an admin adds `'webauthn'` to gateAmrs — verify the refusal happens, and record it as the expected deployment behaviour (spec F2 note).

- [ ] **Step 1: Run all scenarios, record pass/fail + evidence (screenshots/JWT amr values) under a `## E2E Results` heading appended to this plan file** (commit the results doc with Task 12's follow-up commit or a dedicated `docs:` commit — user authorization applies).
- [ ] **Step 2: Any failure → fix forward in the owning task's files, re-run the scenario, and note the correction here.** Do not mark the task complete with a failing scenario.

---

## Self-Review (completed by plan author)

1. **Spec coverage:** F1 fix → T1/T2 ✓; setting + flow flag → T3/T9 ✓; usernameless options w/ UV required + challenge===nonce → T4 ✓; nonce store burn-on-attempt → T6/T7 ✓; plugin endpoints → T7 ✓; broker → T8 ✓; public routes + policy decision → T9 ✓; account-state codes → T8/T9 ✓; step-2 bypass fix → T10 ✓; webapp UI + client → T11 ✓; OpenAPI with routes → T9/T10 ✓; docs → T12 ✓; E2E → T13 ✓; "no new credential-policy options" → respected (policy engine untouched) ✓; phasing/commits → Global Constraints ✓.
2. **Placeholder scan:** every step has concrete paths/commands; the two "read the existing handler first" instructions (T8 error shapes, T9 no_2fa_enrolled message) are deliberate — the exact strings live in code being mirrored, and copying them verbatim IS the requirement.
3. **Type consistency:** `PasskeyLoginOutcome` values match across T9 test/impl; `webauthnProven` flag name consistent T7/T9; `passkey_login_disabled` code consistent T9/T11/E2E-7; `second_factor_policy_violation` consistent T10/E2E-4; `VerifyResponse | LoginResponse` union (verified against client.ts:105 + the verify2fa methods) keeps T9↔T11 shapes aligned; `getWebauthnCredentialById` name consistent T5/T7.

## Execution Handoff

**Plan complete and saved to `docs/superpowers/plans/2026-12-19-passkey-primary-login.md`. Two execution options:**

**1. Subagent-Driven (recommended)** — I dispatch a fresh subagent per task, review between tasks (two-stage review), fast iteration. Best fit here: tasks are small, test-gated, and mostly independent within phases.

**2. Native Session Execution** — execute tasks in this session using the executing-plans skill, batched checkpoints.

**Note on commits (user rule):** every task ends with a commit step gated on YOUR explicit authorization. Choose one: (a) pre-approve commits for all tasks as you go task-by-task ("commit approved" per task or per phase), or (b) I pause before each commit and ask. Push remains a separate explicit instruction either way.

**Which approach?**

## E2E Results (Task 13 — executed 2026-12-20, dev-stack on devvm)

**Final run: 36/36 PASS (197 s)** against the deployed branch build (api + webapp from `69d4a5c`, basic-auth plugin from `254d6ee`), driven by the zero-dependency Node harness over HTTP (`e2e-passkey-login.mjs`, SDD workspace — not committed, per pre-authorized deviation iii). Scripted WebAuthn ceremonies (ES256 P-256, hand-rolled CBOR `fmt:'none'` attestation/assertion) because headless Chrome has no platform authenticator; the UI layer is covered by Task 11's component tests (210/210 vitest) plus the wire-level flow contract (E2E-1.0/2.1/7.1).

| Scenario | Result | Key evidence |
|---|---|---|
| E2E-1 F1/enrollment | PASS (7) | flow `passkeyLogin:false` pre-enable; password login; attestation 201; DB row; public list display shape only (`id, credentialId, label, transports, createdAt`) |
| E2E-2 happy path | PASS (6) | session minted; `amr=["webauthn"]` exactly — never `pwd`; options pin `challenge===nonce`, `userVerification:"required"`, `allowCredentials:[]` |
| E2E-3 TOTP second factor | PASS (3) | passkey verify → TOTP arm; `totpCode` accepted; `amr=["webauthn","totp"]` |
| E2E-4 step-2 bypass (Task 10) | PASS (3) | password → 2FA arm → passkey at step 2 → 403 `second_factor_policy_violation` |
| E2E-5 nonce replay | PASS (2) | first verify 200; identical replay → 401 "challenge expired" (burn-on-attempt) |
| E2E-6 stale payload | PASS (1) | `{"response":{}}` → clean 401, not 500 |
| E2E-7 setting off | PASS (4) | flow false; options + verify → 403 `passkey_login_disabled`; re-enable works |
| E2E-8 disabled account | PASS (1) | 403 `user_disabled` (same code as password path) |
| E2E-9 expired password (D7) | PASS (2) | password login reports `passwordExpired:true`; passkey login proceeds to session despite it |
| E2E-10 gateAmrs | PASS (3) | bare-`["webauthn"]` session refused by require2FA gate (401 "2FA-completed session required"); admin adds webauthn to gateAmrs → gate passes |
| PIN R12 | PASS (2) | password-only challengeToken → passkey complete → 401 (cross-flow tokens rejected) |
| Cleanup | PASS | setting reset; test user + credentials + policy rows deleted (leftover rows: 0) |

**Product bug found by E2E and fixed forward (ledger R17, commit `254d6ee`):** `plugins/basic-auth/src/webauthn.ts` rejected a legitimate `newCounter === 0` via a truthiness guard — SimpleWebAuthn always returns `newCounter` equal to the response counter, which is 0 for freshly enrolled credentials and non-counting authenticators, so EVERY first-use assertion failed with the generic 401 "Passkey verification failed". Guard is now a `typeof` check; 4 regression tests added (plugin suite 10/10, tsc clean). This also un-blocks the pre-existing step-2/revalidate passkey paths, which share the same wrapper.

**Harness bugs fixed during the run (harness-side, not product):** unquoted camelCase SQL columns + missing `ON_ERROR_STOP` (silent rollback); `cborMap` pushing raw numbers instead of CBOR integers; unguarded `JSON.parse` on a non-JWT match in `jwtAmr` (now defensive); TOTP body field `code` → `totpCode` (public contract per OpenAPI + webapp; the broker translates to the plugin's internal `code` field).

**Notable behavior recorded (not a bug):** the plugin's `/auth/login` `twoFactorRequired` reflects ACTUAL enrollment (`hasAnySecondFactor`, including passkeys) — a user with an enrolled passkey gets the 2FA arm on password login even under an empty `requiredMethods` policy.

**devvm teardown:** override compose file + three transfer trees (`~/api-deploy`, `~/basic-auth-deploy`, `~/webapp-deploy`) deleted; the three services rebuilt from devvm's own checkout (`feat/configurable-ca` @ `1c94031`) to restore the pre-E2E container state. The devvm tree was never modified by this task (only untracked artifacts added).
