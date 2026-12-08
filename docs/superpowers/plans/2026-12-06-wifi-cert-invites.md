# EAP-TLS Cert UX (passwords · root bundles · enrollment portal) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make issued EAP-TLS certificates operable: admins can retrieve P12 import passwords (role-gated, audited, encrypted at rest), the CA root bundle is downloadable as Windows `.cer`/`.p7b`, and admins can issue single-use enrollment links an end user opens once to download their cert bundle.

**Architecture:** Everything self-contained in the existing api + webapp (no sidecar). New drizzle tables (`wifi_cert_invites`, `ca_security_audit`) flow through schema sync. Secrets (P12 passwords, invite tokens) encrypted at rest with the existing `ca/keyVault.ts` AES-256-GCM master key. Public portal = unauthenticated, rate-limited, server-rendered HTML routes mounted OUTSIDE `/v1` at `/public/enrollment/*`.

**Tech Stack:** TypeScript (api: Express + Drizzle/postgres, jest; webapp: React + vite, vitest), openssl CLI (already in the api image), OpenAPI 3 spec (`openapi/unified-network-manager.openapi.yaml`, validated by `validate-openapi.cjs`).

**Spec:** `docs/superpowers/specs/2026-12-06-wifi-cert-invites-design.md`

## Global Constraints

- **NO commits without explicit user authorization** (user rule). Commit steps below are gated: stage explicit paths only, never `git add -A`, and only commit when the user has authorized commits this session.
- Never log secrets: P12 passwords, invite tokens, OTP codes, private keys.
- API type changes mirror by hand into `webapp/src/api/client.ts` in the SAME change (repo has no codegen); gate with tsc in both packages.
- Routes requiring fresh 2FA: mark `x-2fa-required: true` in OpenAPI AND apply `require2FA` middleware (pattern: `api/src/routes/plans.ts`).
- Run tests from the package directory (`cd api && npx jest ...`), never repo root.
- Webapp `InputSchemaProperty` has no minLength/maxLength — not relevant here, but remember the hand-mirrored types rule.
- All portal-visible strings HTML-escaped; OTP comparison constant-time (`crypto.timingSafeEqual`).

## Review Focus

1. **State machine holes**: a redeem request against an expired / revoked / already-redeemed invite, or a cert whose serial was revoked, must NEVER return the bundle → pinned by `redeemInvite` tests (Task 4).
2. **Password drift**: re-downloading the .p12 must reuse the stored password, else the reveal feature is useless → pinned by `p12Vault` tests (Task 1).
3. **XSS in portal page**: invite name / contact / error strings reflected into server-rendered HTML must be escaped → pinned by `renderPortalPage` tests (Task 4).
4. **OTP brute force**: verify attempts capped (5) and sends capped (3); exceeding → invite locked + audited; comparison constant-time → pinned by invites tests (Task 4).
5. **Backwards compat**: `GET /ca/root-bundle` with no `format` param must still return the PEM exactly as today (existing UI + RADIUS consumers) → pinned by route-default test (Task 2).
6. **Enumeration**: unknown vs revoked vs expired tokens must not leak which invites exist (generic page for unknown/revoked) → pinned by portalPage/route tests (Task 4).

---

### Task 1: F1 — P12 password vault, reveal route, audit foundation

**Files:**
- Modify: `api/src/db/schema.ts` — add column to `wifiClientCerts` (after `keyEncrypted`, ~line 570): `p12PasswordEncrypted: text('p12PasswordEncrypted')` (nullable); add new table `caSecurityAudit` ('ca_security_audit'): `id text pk`, `tsMs integer notNull` (bigint via text? — follow `securityEvents` convention: use `tsMs: bigint({ mode: 'number' })` if that pattern exists there, else `text`; check `securityEvents` first), `actor text notNull`, `action text notNull`, `targetType text notNull`, `targetId text notNull`, `detail text` (JSON string, nullable), `ip text`, `userAgent text`, `createdAt text notNull`.
- Create: `api/src/ca/audit.ts` — `recordCaAudit(entry: { actor: string; action: string; targetType: 'wifi-cert' | 'invite'; targetId: string; detail?: Record<string, unknown>; ip?: string | null; userAgent?: string | null }): Promise<void>` (best-effort: catch + `console.error`, never throw into the request path) and `listCaAudit(opts: { limit?: number; offset?: number }): Promise<CaAuditRow[]>` (newest first).
- Modify: `api/src/ca/pkcs12.ts` — `buildPkcs12(chainPem: string, keyPem: string, password?: string): Promise<Pkcs12Bundle>`: use the given password instead of `generateP12Password()` when provided.
- Create: `api/src/ca/p12Vault.ts`:
  - `getOrStoreP12Password(row: { id: string; p12PasswordEncrypted: string | null }): Promise<string>` — decrypt when present; else `generateP12Password()` → `encryptKeyPem` → UPDATE `wifi_client_certs.p12PasswordEncrypted` → return plaintext.
  - `buildWifiP12(row: { certPem: string; keyEncrypted: string; p12PasswordEncrypted: string | null }): Promise<Pkcs12Bundle>` — decrypt key (keyVault), `getOrStoreP12Password`, `buildPkcs12(..., password)`.
- Modify: `api/src/routes/ca.ts`:
  - `?format=p12` download path: replace inline build with `buildWifiP12(row)` (stores password lazily on first P12 download).
  - NEW `GET /ca/wifi-certs/:serial/password` — `requireAuth`, `requirePermission('ca:passwords:read')`, `require2FA`; 404 unknown serial; 409 `{ error }` when cert revoked OR no `p12PasswordEncrypted` yet ("created at the first .p12 download"); else `{ serial, cn, password }` + `recordCaAudit({ actor: user.username, action: 'password-reveal', targetType: 'wifi-cert', targetId: serial, ip, userAgent })`.
  - NEW `GET /ca/audit` — `requireAuth` + `requirePermission('ca:read')`; query params `limit` (default 50, max 200), `offset`; returns `{ entries: CaAuditRow[] }`.
- Modify: `api/src/auth/permissions.ts` — add to `PERMISSION_DESCRIPTIONS`: `'ca:passwords:read': 'Reveal the stored PKCS#12 import passwords of issued EAP-TLS certificates. Each reveal is audited and requires fresh 2FA.'`
- Test: `api/src/ca/pkcs12.test.ts` (extend), `api/src/ca/p12Vault.test.ts` (new, mock `../db` per repo pattern), `api/src/ca/audit.test.ts` (new, mock `../db`).

**Interfaces:**
- Consumes: `encryptKeyPem/decryptKeyPem` (keyVault.ts), `generateP12Password/buildPkcs12/Pkcs12Bundle` (pkcs12.ts), `require2FA` (auth/middleware.ts).
- Produces: `buildPkcs12(chainPem, keyPem, password?)`; `getOrStoreP12Password(row)`; `buildWifiP12(row)`; `recordCaAudit(entry)`; `listCaAudit(opts)`; `CaAuditRow` type; permission id `ca:passwords:read`; column `wifi_client_certs.p12PasswordEncrypted`.

- [ ] **Step 1: Failing tests** — pkcs12: `buildPkcs12(chain, key, 'fixed-password')` produces a bundle whose p12 openssl-verifies with that password (round-trip: `openssl pkcs12 -info -passin pass:fixed-password`); p12Vault: mock db — (a) row with `p12PasswordEncrypted` set → decrypt returned, NO update issued; (b) row null → generated password returned + UPDATE issued with encrypted value; audit: recordCaAudit inserts a row, and a throwing db does not propagate.
- [ ] **Step 2: Run** `cd api && npx jest src/ca/pkcs12.test.ts src/ca/p12Vault.test.ts src/ca/audit.test.ts` — expect FAIL (functions missing).
- [ ] **Step 3: Implement** schema columns/table, audit.ts, p12Vault.ts, pkcs12 password param, routes, permission.
- [ ] **Step 4: Run** same jest command — expect PASS; then `cd api && npx tsc --noEmit`.
- [ ] **Step 5: Commit (only if authorized)** — `git add api/src/db/schema.ts api/src/ca/audit.ts api/src/ca/p12Vault.ts api/src/ca/pkcs12.ts api/src/ca/pkcs12.test.ts api/src/ca/p12Vault.test.ts api/src/ca/audit.test.ts api/src/routes/ca.ts api/src/auth/permissions.ts` → `feat(ca): store P12 import passwords encrypted; role-gated audited reveal route`.

---

### Task 2: F2 — root bundle `?format=cer|p7b`

**Files:**
- Create: `api/src/ca/pkcs7.ts` — `pemToDer(pem: string): Buffer` (strip PEM armor lines, base64-decode, validate non-empty) and `buildPkcs7(certPems: string[]): Promise<Buffer>` (write PEMs to temp dir, `openssl crl2pkcs7 -nocrl -certfile <files> -outform DER -out out.p7b`, read back, rm temp dir in `finally` — mirror pkcs12.ts temp-dir discipline).
- Modify: `api/src/routes/ca.ts` root-bundle route — `format` query param (`pem` default | `cer` | `p7b`); unknown → 400. `cer`: `pemToDer(rootPem)` → `Content-Type: application/x-x509-ca-cert`, `unm-ca-root.cer`. `p7b`: root + `/data/ca/intermediate_ca.crt` when it exists (else root only) → `Content-Type: application/pkcs7-mime`, `unm-ca-root-chain.p7b`. `pem` path byte-identical to today.
- Test: `api/src/ca/pkcs7.test.ts` — pemToDer against a hardcoded PEM/DER pair (generate the fixture once with openssl and paste both); buildPkcs7: `skippedIf`-style guard when openssl missing, else `openssl pkcs7 -inform DER -print_certs` lists both certs.

**Interfaces:**
- Consumes: existing `ROOT_PEM_PATH` read in routes/ca.ts.
- Produces: `pemToDer(pem): Buffer`, `buildPkcs7(certPems: string[]): Promise<Buffer>`; route contract `GET /ca/root-bundle?format=pem|cer|p7b`.

- [ ] **Step 1: Failing test** (pemToDer fixture + p7b round-trip).
- [ ] **Step 2: Run** `cd api && npx jest src/ca/pkcs7.test.ts` — FAIL.
- [ ] **Step 3: Implement** pkcs7.ts + route formats.
- [ ] **Step 4: Run** jest + `npx tsc --noEmit` — PASS. Verify default format unchanged: `curl` the dev route without params → PEM headers (dev-stack check later in Task 7).
- [ ] **Step 5: Commit (only if authorized)** — `git add api/src/ca/pkcs7.ts api/src/ca/pkcs7.test.ts api/src/routes/ca.ts` → `feat(ca): root bundle as DER .cer and PKCS#7 .p7b downloads`.

---

### Task 3: F3a — invites schema, token vault, admin routes

**Files:**
- Modify: `api/src/db/schema.ts` — new table `wifiCertInvites` ('wifi_cert_invites'): `id text pk`, `name text notNull unique`, `serial text notNull` (FK-less ref to wifi_client_certs.serial), `tokenHash text notNull unique`, `tokenEncrypted text notNull`, `status text notNull default 'pending'` ('pending'|'redeemed'|'revoked'), `expiresAt text notNull` (ISO), `redeemedAt text`, `revokedAt text`, `revokedReason text`, `contactEmail text notNull default ''`, `contactPhone text notNull default ''`, `otpEnabled boolean notNull default false`, `otpTarget text notNull default ''`, `otpCodeHash text`, `otpExpiresAt text`, `otpSends integer notNull default 0`, `otpAttempts integer notNull default 0`, `channelId text`, `redeemedIp text`, `redeemedUserAgent text`, `createdBy text notNull`, `createdAt text notNull`.
- Create: `api/src/ca/invites.ts`:
  - `generateInviteToken(): string` — `crypto.randomBytes(16).toString('base64url')`.
  - `hashToken(token: string): string` — sha256 hex.
  - `createInvite(input: { name; serial; contactEmail?; contactPhone?; otpEnabled?; otpTarget?; channelId?; ttlHours?; createdBy }): Promise<{ invite: WifiCertInvite; token: string; url: string }>` — token generated once; stored as hash + keyVault-encrypted copy; `expiresAt = now + clamp(ttlHours ?? 72, 1, 720)`; URL = `setting caEnrollmentPublicBaseUrl` (trimmed, trailing-slash-stripped) or request-origin fallback passed in as `baseUrl`, + `/public/enrollment/<token>`; audit `invite-created`.
  - `listInvites(): Promise<SerializedInvite[]>` — serialize with computed status: `pending` + `expiresAt < now` → `expired`.
  - `getInviteByToken(token): Promise<WifiCertInvite | null>` — hash lookup.
  - `revokeInvite(id, reason, actor): Promise<void>` — status='revoked' when still pending; audit `invite-revoked`.
  - `getInviteLink(id, baseUrl): Promise<{ token: string; url: string } | null>` — decrypt stored token; pending only; audit `invite-link-viewed`.
  - `resendInvite(id, baseUrl): Promise<{ error: string | null }>` — pending only + channelId set → `sendChannelMessage` with title/body containing URL + expiry; audit `invite-resent`.
  - `SerializedInvite` / `WifiCertInvite` types exported.
- Modify: `api/src/notificationDispatch.ts` — add exported `sendChannelMessage(channelId: string, payload: { severity: string; title: string; body: string }): Promise<{ error: string | null }>` — thin wrapper over the existing private `deliverToChannel` (mirror `sendChannelTest` at line ~447).
- Modify: `api/src/systemSettings.ts` — descriptor `caEnrollmentPublicBaseUrl` (type 'string', category 'Certificate Authority', default '', envVar 'UNM_CA_ENROLLMENT_PUBLIC_BASE_URL', help: public base URL embedded into enrollment links; empty = derive from request Origin).
- Modify: `api/src/routes/ca.ts` — admin routes:
  - `POST /ca/wifi-cert-invites` — `ca:manage`; body `{ serial, name?, contactEmail?, contactPhone?, otpEnabled?, otpTarget?, channelId?, ttlHours?, baseUrl? }`; 404 unknown serial; 400 invalid ttl/otpTarget-without-otp; returns `{ invite: SerializedInvite, token, url }` ONCE.
  - `GET /ca/wifi-cert-invites` — `ca:read` → `{ invites: SerializedInvite[] }`.
  - `GET /ca/wifi-cert-invites/:id/link` — `ca:manage` + `require2FA` → `{ token, url }` (404/409 non-pending).
  - `POST /ca/wifi-cert-invites/:id/resend` — `ca:manage` → `{ ok: true } | 409 no-channel | 404`.
  - `POST /ca/wifi-cert-invites/:id/revoke` — `ca:manage`, body `{ reason? }` → `{ ok: true } | 404 | 409 already-final`.
- Test: `api/src/ca/invites.test.ts` — mock `../db` (+ `../systemSettings` if read): token hash determinism; createInvite stores hash+encrypted (never plaintext in insert params); expired computation; revoke idempotence/state guard; resend without channel → error; link decrypt round-trip.

**Interfaces:**
- Consumes: Task 1 `recordCaAudit`; keyVault; `sendChannelMessage`; `getEffectiveSettingValue('caEnrollmentPublicBaseUrl')` (settings framework — check exact read helper used elsewhere in routes; `getCachedSettingValue` is the sync variant).
- Produces: `WifiCertInvite`, `SerializedInvite`, `generateInviteToken`, `hashToken`, `createInvite`, `listInvites`, `getInviteByToken`, `revokeInvite`, `getInviteLink`, `resendInvite`; admin route contracts; setting `caEnrollmentPublicBaseUrl`.

- [ ] **Step 1: Failing tests** (list above).
- [ ] **Step 2: Run** `cd api && npx jest src/ca/invites.test.ts` — FAIL.
- [ ] **Step 3: Implement** schema + invites.ts + wrapper + setting + routes.
- [ ] **Step 4: Run** jest + `npx tsc --noEmit` — PASS.
- [ ] **Step 5: Commit (only if authorized)** — stage explicit paths → `feat(ca): single-use EAP-TLS enrollment invites (admin side)`.

---

### Task 4: F3b — public portal (page, OTP, redeem)

**Files:**
- Create: `api/src/ca/portalPage.ts` — pure `renderPortalPage(state: PortalState): string`:
  - `PortalState = { kind: 'valid'; inviteName: string; certCn: string; notAfter: string; otpEnabled: boolean; expired?: boolean } | { kind: 'invalid' } | { kind: 'expired' } | { kind: 'redeemed' } | { kind: 'revoked-cert' }`
  - Self-contained HTML (inline CSS, no external assets, mobile-friendly), platform install steps condensed (Windows/Android/iOS/macOS), Download button wired to `POST redeem` (fetch + blob save), OTP input + "Email me a code" button when `otpEnabled`. ALL interpolated strings through `escapeHtml`.
- Modify: `api/src/ca/invites.ts` — OTP + redeem state machine:
  - `OTP_TTL_MS = 10 * 60_000`, `OTP_MAX_SENDS = 3`, `OTP_MAX_ATTEMPTS = 5` (module constants, commented as sync-with-settings candidates).
  - `sendOtp(invite, baseUrl): Promise<{ error: string | null }>` — pending only; target = `otpTarget || contactEmail` (must be non-empty); sends cap → exceed = revoke(`otp-abuse`) + audit; generates 6-digit `crypto.randomInt(1000000)` padded, stores sha256 + expiry, emails via channelId; audit `otp-sent` (NEVER the code).
  - `redeemInvite(token, code, ctx: { ip?, userAgent? }): Promise<RedeemResult>` where `RedeemResult = { ok: true; p12Base64: string; password: string; fileName: string; cn: string; notAfter: string } | { ok: false; status: 'invalid' | 'expired' | 'revoked' | 'redeemed' | 'revoked-cert' | 'otp-required' | 'otp-wrong' | 'otp-locked' }`:
    1. `getInviteByToken` → null → `invalid` (audit `redeem-invalid`).
    2. status revoked → `revoked`; redeemed → `redeemed`; expiresAt past → `expired`.
    3. Cert row by serial: missing/revoked → `revoked-cert`.
    4. otpEnabled: no code → `otp-required`; code hash mismatch/expired → increment otpAttempts (cap → revoke `otp-abuse` + audit) → `otp-wrong`/`otp-locked`; match → clear OTP fields.
    5. Mark redeemed (+ip/ua) → `buildWifiP12(certRow)` (Task 1) → audit `redeem-success` → return bundle + `fileName = ${cn}-eaptls.p12`.
    Constant-time compare via `crypto.timingSafeEqual` on equal-length buffers (hash both sides first — never compare raw code to stored hash directly; compare `hash(input)` vs stored hash bytes).
- Create: `api/src/routes/publicEnrollment.ts` — Express router, NO auth:
  - Dedicated limiter: `rateLimit({ windowMs: 60_000, max: 30, keyGenerator: clientIpKeyGenerator(), standardHeaders: true })` applied to the whole router (import the generator from wherever `index.ts` gets it — check `api/src/utils/clientIp.ts`).
  - `GET /:token` → `renderPortalPage` mapped from invite/cert state (HTML, `Content-Type: text/html; charset=utf-8`).
  - `POST /:token/otp/send` → JSON `{ ok: true } | 4xx { error }`.
  - `POST /:token/redeem` → JSON `{ ok: true, ...bundle } | 4xx { error, status }`.
- Modify: `api/src/index.ts` — mount `app.use('/public/enrollment', publicEnrollmentRouter)` at APP level (outside `API_PREFIX`, so portal URLs are clean and the router carries its own limiter; `express.json` + helmet are already global).
- Test: `api/src/ca/portalPage.test.ts` — XSS: `renderPortalPage({ kind: 'valid', inviteName: '<script>alert(1)</script>', ... })` contains no raw `<script>` and contains `&lt;script&gt;`; kinds render expected headings. Extend `invites.test.ts`: redeem state machine — happy path (mock buildWifiP12/db), expired, revoked invite, redeemed invite, revoked cert, otp-required → otp-wrong ×5 → locked+revoked, otp send cap.

**Interfaces:**
- Consumes: Task 1 `buildWifiP12`; Task 3 `getInviteByToken`, `recordCaAudit`, `sendChannelMessage`, `hashToken`; `clientIpKeyGenerator`.
- Produces: `renderPortalPage(state)`, `PortalState`, `sendOtp`, `redeemInvite`, `RedeemResult`; routes `GET/POST /public/enrollment/:token[/otp/send|/redeem]`.

- [ ] **Step 1: Failing tests** (portalPage XSS + redeem state machine cases).
- [ ] **Step 2: Run** `cd api && npx jest src/ca/portalPage.test.ts src/ca/invites.test.ts` — FAIL.
- [ ] **Step 3: Implement** portalPage.ts, invites OTP/redeem, publicEnrollment.ts, index.ts mount.
- [ ] **Step 4: Run** jest + `npx tsc --noEmit` — PASS.
- [ ] **Step 5: Commit (only if authorized)** — stage explicit paths → `feat(ca): public single-use enrollment portal with optional OTP`.

---

### Task 5: OpenAPI spec

**Files:**
- Modify: `openapi/unified-network-manager.openapi.yaml` — add:
  - `GET /ca/wifi-certs/{serial}/password` (x-2fa-required: true, 200/401/403/404/409),
  - `GET /ca/audit`,
  - `GET/POST /ca/wifi-cert-invites`, `GET /ca/wifi-cert-invites/{id}/link` (x-2fa-required: true), `POST .../{id}/resend`, `POST .../{id}/revoke`,
  - `GET /ca/root-bundle` — add `format` query param (enum pem|cer|p7b, default pem) + content types,
  - Public portal paths under `/public/enrollment/{token}` (+ `/otp/send`, `/redeem`) — NO security scheme; descriptions state rate limits + single-use semantics.
  - Schemas: `WifiCertInvite`, `CaAuditEntry`, `WifiCertPasswordResponse`, `P12BundleResponse` (mirror existing `WifiP12Bundle` naming in the spec if present).
- Verify: `node validate-openapi.cjs` → exit 0.

**Interfaces:** Produces: spec paths consumed by MCP tool generation (auto-derived) and webapp type mirroring reference.

- [ ] **Step 1: Edit spec. Step 2: `node validate-openapi.cjs`. Step 3: Commit (only if authorized)** → `docs(api): OpenAPI for cert passwords, audit, root-bundle formats, enrollment invites + portal`.

---

### Task 6: Webapp — reveal, bundle formats, invites UI, audit

**Files:**
- Modify: `webapp/src/api/client.ts`:
  - Types: `WifiCertInvite` (SerializedInvite mirror), `CaAuditEntry`, extend nothing else.
  - Accessors on `api`: `caWifiCertPassword(serial) → { serial, cn, password }`; `caInvites() → { invites: WifiCertInvite[] }`; `createWifiCertInvite(body)`; `revokeWifiCertInvite(id, reason?)`; `resendWifiCertInvite(id)`; `wifiCertInviteLink(id) → { token, url }`; `caAudit(limit?)`; `caRootBundle(format?: 'pem'|'cer'|'p7b')` — extend existing accessor with optional param, default behavior unchanged.
- Modify: `webapp/src/pages/Radius.tsx`:
  - `WifiCertsSection`: per-row "Password" action gated `can('ca:passwords:read')` — ReauthDialog pattern (401 → revalidate → retry, copy the existing usage at ~line 864); dialog shows password + copy button + note "same password on every .p12 download".
  - Root-bundle download (currently `saveBlob(await api.caRootBundle(), 'unm-ca-root.pem')` at ~line 553): small format choice — PEM / Windows .cer / Chain .p7b (button group or select), filenames `unm-ca-root.pem|.cer`, `unm-ca-root-chain.p7b`; hint line about the self-signed RADIUS server cert being separate.
  - NEW `WifiInvitesSection` after `WifiCertsSection`: table (name, cert CN, status badge incl. computed expired, expires, redeemed, contact, channel) + actions per row (Copy link → `wifiCertInviteLink` + ReauthDialog, Resend, Revoke) + "New invite" dialog: cert select (from `caWifiCerts`), name, contact email/phone, OTP toggle + target, notification-channel select (reuse existing channels list query — check how Radius.tsx or Notifications page loads channels), TTL hours (default 72); on create → show token URL ONCE with copy + optional send.
  - NEW small `CaAuditSection` (or tab within invites section): `caAudit()` table (time, actor, action, target, ip).
- Test: webapp tsc is the gate; add a vitest only if a pure helper is extracted (none planned).

**Interfaces:** Consumes Tasks 1–5 contracts. Produces: UI only.

- [ ] **Step 1: client.ts types + accessors. Step 2: Radius.tsx sections. Step 3: `cd webapp && npx tsc --noEmit` PASS. Step 4: Commit (only if authorized)** → `feat(webapp): cert password reveal, root-bundle formats, enrollment invites UI`.

---

### Task 7: Full verification + dev-stack smoke

- [ ] `cd api && npx tsc --noEmit && npx jest` (full suite; OOM-prone worker suites → re-run flagged ones `--runInBand`).
- [ ] `cd webapp && npx tsc --noEmit && npx vitest run` (8 known jsdom failures pre-existing — compare against clean-tree baseline if any new failure appears).
- [ ] `node validate-openapi.cjs` → exit 0.
- [ ] Dev-stack smoke (if stack up on devvm): pull/sync worktree is NOT required for this — smoke happens after user authorization to sync; record commands instead: mint dev token, `GET /v1/ca/root-bundle?format=cer` → `openssl x509 -inform DER -inform` check; create invite via API; `GET /public/enrollment/<token>` renders; redeem flow end-to-end with a dev cert.
- [ ] Report to user: what changed, verification output, what needs prod deployment (schema sync auto-creates tables at boot; no migration files needed), remaining decisions (SMS bridging, DMZ sidecar later). NO commit/push without explicit authorization.