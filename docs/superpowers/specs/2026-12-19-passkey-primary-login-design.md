# Passkey-Primary Login (usernameless WebAuthn) — Design

Date: 2026-12-19 · Branch: `feat/passkey-primary-login` (worktree `.worktrees/feat-passkey-primary-login`, base `origin/main` @ 0c01951)

## Intent & Why

Today every session expiry forces a full username + password re-entry (then 2FA).
Passkeys exist in UNM but only as a **step-2 factor after the password**. The goal:
make the passkey the **primary** login method — tap a stored passkey, be in — while
keeping security at least as strong as today:

- gated by a UNM settings toggle (default **off**),
- a second factor is still enforced whenever the user's credential policy requires one,
- built on the existing `/auth/flow` capability mechanism so future OAuth2/OIDC
  identity-provider plugins slot into the same abstraction without rework.

## Goals

1. Usernameless passkey login: the browser offers the user's stored passkeys for the
   RP; no username, no password. Server resolves the user from the credential id.
2. Settings toggle (`passkeyLoginEnabled`, default off) controls whether the login
   screen offers passkey as the primary method. Setting off ⇒ today's behavior
   unchanged, byte-for-byte.
3. Second factor per the **existing credential policy** (any-of `requiredMethods`
   semantics — the user explicitly chose this over a strict "always second factor"
   rule): the passkey counts as the `webauthn` method; a TOTP step follows only when
   the policy is not satisfied by the passkey alone.
4. One-tap UX when no second step is needed: the verify endpoint mints the session
   directly; it only returns a challenge (TOTP step) when the policy demands it.
5. Fix the verified serialization bug (Finding F1) that makes ALL current WebAuthn
   paths fail on the wire — prerequisite for everything above.
6. Keep the identity-provider abstraction intact: OAuth2/OIDC later arrives as a new
   `identityProvider` plugin (its own `flow` + `redirectUrl` via `/discover`); the
   webapp's existing external-redirect branch already handles it.

## Non-goals

- Implementing an OAuth2/OIDC provider (future work; this design must not block it).
- Removing or disabling password login (it stays as fallback — recovery, passkey-less
  users, non-discoverable credentials).
- Changing session TTL, session extension, or in-session revalidation (those already
  support passkeys as step 2).
- Changing passkey enrollment policy (registration options stay as-is; see D8).
- Multi-instance / HA API support for challenge state (the existing plugin challenge
  store is in-memory single-instance; this design keeps the same trust model).

## Anti-goals

- No new auth mechanism outside the identity-provider plugin abstraction.
- No change to existing flow semantics (password+TOTP, password+passkey, external
  redirect) — the setting off must leave them untouched.
- No silent weakening: primary assertions require user verification (D4).

## Constraints (verified in code)

- The API owns RP identity + option generation (`api/src/auth/webauthn.ts`,
  `WEBAUTHN_RP_ID` / `WEBAUTHN_ORIGIN` env); the basic-auth plugin owns the challenge
  store + assertion verification (`plugins/basic-auth/src/`). Split must be kept.
- `webauthn_credentials.credentialId` is UNIQUE (`api/src/db/schema.ts`) ⇒ server-side
  usernameless lookup by credential id is possible.
- The plugin's user payload (`serializeUserForPlugin`, `api/src/routes/internal.ts`)
  carries NO `disabled`/permissions fields ⇒ account-state checks must run API-side.
- `api.use('/auth', authLimiter)` (10 req/min per IP, `api/src/index.ts`) applies to
  every `/auth` route ⇒ new public endpoints inherit brute-force protection.
- Default credential policy: `requiredMethods: ['totp']`, `gateAmrs: ['totp']`
  (`api/src/auth/credentialPolicy.ts`). `gateAmrs` is a SEPARATE knob evaluated live
  per request by `require2FA` (`api/src/auth/middleware.ts`).
- The plugin's `verifyAssertion` hardcodes `requireUserVerification: false`
  (`plugins/basic-auth/src/webauthn.ts`) — fine for 2FA, wrong for a primary factor.
- Login.tsx predates the design-language migration (hand-written class strings);
  per repo convention, sections touched must be brought onto `styles.ts` constants.

## Findings that shape the design

**F1 (VERIFIED BUG — prerequisite).** The webapp sends the native `PublicKeyCredential`
object straight through `JSON.stringify` (Login.tsx step-2, ReauthDialog,
ExtendSessionDialog, PasskeyManager enrollment — no conversion anywhere). All binary
fields (`rawId`, `clientDataJSON`, `authenticatorData`, `signature`,
`attestationObject`) are `ArrayBuffer`s and serialize to `{}`. @simplewebauthn/server
v14.1.0 expects the spec `*ResponseJSON` shape (base64url STRINGS — confirmed in
`types/index.d.ts`). Probe against the installed library: the mangled wire shape
throws (`Credential ID was not base64url-encoded` / undecodable fields). Therefore
**passkey enrollment and every assertion-verification path cannot succeed today**;
there are zero webapp tests touching `navigator.credentials`, and the expected state
of `webauthn_credentials` in any deployment is empty. The new flow must convert
correctly, and the fix applies to all five call sites (see Phase 0).

**F2.** `gateAmrs` interaction: a passkey-primary session carries `amr ['webauthn']`
(or `['webauthn','totp']`). Under the DEFAULT policy (`gateAmrs: ['totp']`) a bare
`['webauthn']` session FAILS `require2FA` gates (plan execution etc.) — exactly like
today's password+passkey sessions do. No code change: admins grant `'webauthn'` in
`gateAmrs` where wanted. Documented so it's a conscious deployment step, not a surprise.

**F3.** The flow mechanism the user pointed at exists and works: `GET /auth/flow` →
`{flow, supportsPasskey, instanceName}`; `Login.tsx` consumes it and already has the
external-IdP redirect branch (`GET /auth/redirect`). `supportsPasskey` today only
means "basic-auth provider is active" (step-2 availability).

## Approaches considered

- **A (chosen): extend `/auth/flow` additively + new `/auth/passkey/login/*`
  endpoints; usernameless assertion flow inside the basic-auth provider.** Passkey is
  a capability of the basic-auth provider, not a separate provider flow. Additive,
  small blast radius, reuses the flow/discovery abstraction the user already has;
  future OAuth2/OIDC arrives as a provider plugin without touching this.
- **B (rejected for now): full "methods registry"** — `/auth/flow` returns a list of
  auth methods with start endpoints; login page renders a chooser. More future-proof
  for coexisting methods on one screen, but a larger redesign of the flow contract +
  login page NOW, for a future need (OAuth2) that already has a clean path via the
  provider abstraction. Revisit only if methods must coexist on one login screen.
- **C (rejected): model passkey as its own `flow` value** (`flow: 'passkey'`). Wrong
  layer — it would replace the password form instead of complementing it, breaking
  the fallback story.

## Design

### 1. Setting

New `systemSettings` descriptor: key `passkeyLoginEnabled`, type boolean, default
`false`, category `Security`, no env-var override needed (follow the nearest existing
boolean descriptor for exact shape). The Settings page is descriptor-driven
(`webapp/src/pages/Settings.tsx`) so it appears automatically. Description should note
the operational prerequisite: production must have `WEBAUTHN_RP_ID`/`WEBAUTHN_ORIGIN`
set to the real domain (browser matches passkeys by rpId).

### 2. `/auth/flow` extension (additive)

Response gains `passkeyLogin: boolean` = `passkeyLoginEnabled` setting AND
`flow === 'password'` AND active provider === `BASIC_AUTH_PLUGIN_UUID`. Webapp
`AuthFlow` type + `Login.tsx` consume it. Existing fields unchanged.

### 3. WebAuthn serialization fix (Phase 0 — Finding F1)

`webapp/src/utils/webauthn.ts` gains (inverse of the existing `b64uToBytes`):

- `bytesToB64u(bytes: ArrayBuffer): string`
- `toAuthenticationResponseJSON(c: PublicKeyCredential)`: `{ id, rawId, type,
  clientExtensionResults: c.getClientExtensionResults(), response: { clientDataJSON,
  authenticatorData, signature, userHandle? } }` — all binary fields base64url.
- `toRegistrationResponseJSON(c: PublicKeyCredential)`: same shape for attestation
  (`response: { attestationObject, clientDataJSON, transports?, publicKeyAlgorithm?,
  publicKey? }`).

Apply at ALL FIVE call sites: `PasskeyManager.tsx` (enrollment), `Login.tsx`
(existing step-2 + the new primary flow), `ReauthDialog.tsx`, `ExtendSessionDialog.tsx`.
API/plugin need no serialization change — they already expect the JSON shape.

### 4. New API endpoints (public, under `/auth` ⇒ authLimiter applies)

**`POST /auth/passkey/login/options`** → `{ options, nonce }`
- API generates the nonce (existing `generateWebauthnNonce()`) via a NEW dedicated
  builder `buildUsernamelessAuthenticationOptions(nonce)` in `api/src/auth/webauthn.ts`:
  `challenge` = the nonce itself (SimpleWebAuthn verifies `clientDataJSON.challenge`
  against `expectedChallenge` — options.challenge and the bound nonce MUST be the same
  value), `allowCredentials: []` (discoverable), `userVerification: 'required'` (D4).
  Do NOT reuse `buildAuthenticationOptions` — it hardcodes `userVerification:
  'discouraged'` and takes user params that don't exist at options time.
- Nonce is bound server-side for replay protection via the plugin: the plugin keeps a
  SEPARATE `pendingNonces` store (`Map<nonce, { expiresAt }>` — the existing
  `challenges` map is keyed by challengeToken + userId, neither of which exists at
  options time in the usernameless flow; do not overload it).
- No user enumeration: empty `allowCredentials`; the browser only ever shows the
  device's own stored passkeys. Generic errors only.

**`POST /auth/passkey/login/verify`** `{ response, nonce }` → one of:
- `{ ...session }` (accessToken/expiresIn/username/permissions) — when no second step
  is needed (API mints it internally; see decision logic below), or
- `{ challengeToken, secondFactorRequired: true, secondFactorMethods: ['totp'] }` —
  webapp then shows the TOTP field and completes via the EXISTING
  `POST /auth/2fa/verify`.

Server-side flow of the verify route:
1. Call plugin `POST /auth/passkey/login/verify` `{ response, nonce }` — plugin
   checks+consumes the bound nonce (single-use), extracts the credential id from
   `response.id`, looks the credential up via the new internal route, loads the user,
   verifies the assertion with `requireUserVerification: true`, bumps the signature
   counter, and creates a challenge entry `{ userId, webauthnProven: true }`
   (5-min TTL, same store as today). Returns `{ challengeToken, userId, username }`.
2. API enforces account state on the resolved user (same codes as password login):
   `user_disabled` (403), `no_interactive_login` (403).
3. API resolves the user's credential policy and decides (any-of semantics, D2):
   - `requiredMethods` empty, OR includes `'webauthn'` (satisfied by the assertion
     just verified) → call plugin `POST /auth/passkey/login/complete`
     `{ challengeToken }` → identity with `amr ['webauthn']` → `mintSession` →
     return the session JSON.
   - Otherwise (policy requires `totp`): if the user has TOTP enrolled → return
     `{ challengeToken, secondFactorRequired: true, secondFactorMethods: ['totp'] }`.
     If NOT enrolled → 403 `no_2fa_enrolled` (existing code; user falls back to the
     password path).
4. `passwordExpired` is NOT enforced on this path (D7).

### 5. basic-auth plugin changes

- New `POST /auth/passkey/login/bind-nonce` `{ nonce }` → stores the nonce in the new
  `pendingNonces` store (`Map<nonce, { expiresAt }>`, TTL 5 min, swept lazily on
  access); called by the API's options route.
- New `POST /auth/passkey/login/verify` — as described in §4 step 1. **Nonce
  consumption is burn-on-attempt**: the nonce is deleted from `pendingNonces` as soon
  as a verify request presents it, BEFORE signature verification — so a captured
  assertion+nonce pair is usable at most once regardless of outcome (replay-proof).
  A legitimate retry simply starts over with a fresh options request.
- New `POST /auth/passkey/login/complete` `{ challengeToken }` → live re-check of the
  user (exists) → identity `amr ['webauthn']` → consume challenge. (Mirrors the
  existing `/auth/login/complete` pattern.)
- Existing `POST /auth/2fa/verify`: when the challenge entry carries
  `webauthnProven`, return `amr ['webauthn','totp']` instead of `['totp']`
  (challenge entry gains a `webauthnProven?: boolean` field).
- `verifyAssertion` gains a `requireUserVerification?: boolean` param (default
  `false` — existing step-2 callers unchanged); the new primary path passes `true`.
- `apiClient`: new `getWebauthnCredentialById(credentialId)`.

### 6. API internal route

`GET /plugin/webauthn/credential/:credentialId` (`pluginAuth`) → the credential row
(`{ id, credentialId, publicKey, counter, userId }`), following the existing
`GET /plugin/webauthn/user/:userId` pattern in `api/src/routes/internal.ts`.

### 7. webapp login screen (setting ON)

`Login.tsx`, `flow === 'password' && passkeyLogin`:
- Primary card: **"Sign in with passkey"** button → options →
  `navigator.credentials.get({ publicKey: toRequestOptions(options) })` →
  `toAuthenticationResponseJSON` → verify route.
  - Session response → `finishSignIn` (one tap, done).
  - `secondFactorRequired` → switch to the existing TOTP form (same challenge state
    `handleVerify` already uses).
  - Prompt cancelled (`NotAllowedError`) → "Passkey sign-in was cancelled."
    No passkey on device (`InvalidStateError`/`SecurityError`) → "No passkey found on
    this device — use your password below." and reveal the password form.
  - Reuse existing error banners for `no_2fa_enrolled` / `user_disabled` /
    `no_interactive_login`.
- Secondary: **"Use password instead"** link → the existing username/password form
  (unchanged behavior, incl. its step-2 passkey/TOTP options).
- Setting OFF ⇒ current screen exactly as today.
- Design language: the touched sections come onto `styles.ts` constants
  (`btnPrimaryCls`, field constants, etc.) per the repo's migration convention.

### 8. AMR / gate semantics

- Passkey-primary sessions: `amr ['webauthn']` (no TOTP step) or
  `['webauthn','totp']` (with TOTP step). Never bare `pwd`.
- `require2FA` needs NO change (amr ∩ gateAmrs, evaluated live). See F2 for the
  deployment note: default `gateAmrs: ['totp']` means bare-webauthn sessions don't
  pass privileged gates until an admin adds `'webauthn'` to `gateAmrs`.
- `KNOWN_AMRS` already includes `webauthn` — no change.

**Credential policies: NO new options needed (verified).** The existing policy engine
already covers everything this design uses, so the user's "add additional policy
options if needed" instruction resolves to "not needed":

- `requiredMethods: SecondFactorMethod[]` where `SecondFactorMethod = 'totp' |
  'webauthn'` — any-of semantics ("which enrolled 2nd factors satisfy login step 2";
  empty = no 2FA; none enrolled = distinct error pointing to enrollment).
  `requiredMethods: ['webauthn']` is therefore already expressible per-user or
  globally.
- `gateAmrs: AmrValue[]` accepts `'webauthn'` ("Passkey sessions" in the
  PolicyEditor UI), evaluated LIVE per request.
- Validation constraints stay as-is: `gateAmrs` non-empty; `'token'` per-user only.
- The verify route's decision logic (§4 step 3) mirrors the engine's documented
  semantics, including the "required method not enrolled" → `no_2fa_enrolled` case.

### 9. OpenAPI + docs

Add the three new public endpoints + the `/auth/flow` field to
`openapi/unified-network-manager.openapi.yaml` (repo keeps the spec in sync — the
authLimiter comment references it). Brief note in the auth plugin docs about the new
endpoints. No PERMISSIONS.md change (public endpoints, no new permission).

## Decisions made (my calls — correct me on any)

- **D1** — Approach A (extend `/auth/flow` additively); methods-registry deferred.
- **D2** — Second factor = existing policy any-of semantics (user's choice (a)):
  `requiredMethods: ['webauthn']` or `[]` → passkey alone completes login;
  `['totp']` (or any set without `webauthn`) → TOTP step after the passkey;
  `['totp','webauthn']` → satisfied by webauthn → no second step (existing any-of
  rule, unchanged).
- **D3** — verify auto-mints the session when no second step is needed (one tap →
  in); challenge+TOTP only when required.
- **D4** — `userVerification: 'required'` for primary assertions (a stolen unlocked
  device must NOT equal login). Step-2 (post-password) assertions keep `'discouraged'`
  — unchanged.
- **D5** — Nonce replay protection via plugin-side single-use bind (consistent with
  the documented `webauthnAssertionOptions` pattern), not API-side storage.
- **D6** — Phase 0 serialization fix is IN SCOPE (prerequisite; fixes enrollment +
  all existing verification paths).
- **D7** — `passwordExpired` is NOT enforced on the passkey-primary path: the
  forced-change API requires the CURRENT password, which a passkey-only user may not
  know. Follow-up (out of scope): a passkey-proven password-rotation endpoint.
- **D8** — Registration options unchanged (`residentKey: 'preferred'`). Real-world
  passkeys are discoverable in practice; non-discoverable credentials keep the
  password fallback. Follow-up: move to `'required'` if field data shows gaps.
  **No legacy-credential compatibility concern**: because of F1 (enrollment
  verification could never succeed on the wire), `webauthn_credentials` is empty in
  every deployment — there is no population of UV-'discouraged' credentials to
  migrate. Going forward, a user whose authenticator cannot perform user verification
  (no PIN/biometric) will fail the UV-'required' primary assertion and fall back to
  the password path; acceptable, revisit only if it shows up in the field.
- **D9** — Setting is global (`passkeyLoginEnabled`), Security category, default off.
  `/auth/flow` reports `passkeyLogin` only for the basic-auth provider.
- **D10** — New endpoints inherit the existing authLimiter; generic error messages;
  no user enumeration server-side.

## What's left to the builder

- Exact descriptor shape per the nearest existing boolean setting; where it sorts in
  the Security category.
- The five call-site conversions + their test doubles.
- OpenAPI spec edits; plugin doc note.
- Test scaffolding specifics per repo conventions (vitest; API handler-test pattern
  with mocked pool/db; check whether the basic-auth plugin has a test setup — add one
  if absent, following the repo's plugin test conventions).
- E2E verification on the dev stack (skill `unm-dev-stack`): enroll a passkey
  (proves the Phase 0 fix), enable the setting, sign out, sign in with passkey
  (both policy shapes: webauthn-satisfying → direct; totp-required → second step).

## Testing strategy

- **webapp unit**: conversion helpers (fake credential with ArrayBuffer fields →
  base64url assertions); Login page (jsdom per repo pattern): setting on/off
  rendering, passkey→session path, `secondFactorRequired`→TOTP path, error banners.
- **API**: new route handler tests — policy decision matrix (requiredMethods ×
  enrollment → direct session vs TOTP step vs `no_2fa_enrolled`), disabled /
  no-interactive-login rejections, nonce single-use/replay rejection, amr merge in
  `2fa/verify` for `webauthnProven` challenges.
- **plugin**: bind-nonce/verify/complete unit tests incl. UV-required enforcement and
  counter bump.
- Gate commands per repo convention (`tsc --noEmit`, vitest, build) with real exit
  codes; dev-stack E2E as above.

## Phasing

- **Phase 0** — Serialization fix (F1) + tests. Independently valuable: makes
  enrollment + existing step-2/revalidate/extend passkey paths actually work.
- **Phase 1** — Setting + `/auth/flow` flag + broker functions + plugin endpoints +
  API routes + internal route + **OpenAPI spec entries for the new endpoints**.
  (Spec entries ship WITH the routes: the API runs express-openapi-validator with
  `validateRequests: true` and it 404s any undocumented path — see the comment at
  `api/src/index.ts:299` — so routes without spec entries are dead at runtime and
  Phase 1 could not be verified on the dev stack.)
- **Phase 2** — Login.tsx UI + client methods.
- **Phase 3** — Docs + dev-stack E2E verification.

Each phase lands as its own commit (commit/push only on explicit user authorization).