# EAP-TLS certificate UX: password vault, Windows root bundles, enrollment portal

Date: 2026-12-06 · Status: **approved by Michael** (approaches confirmed in conversation; deployment shape = self-contained api+webapp, sidecar possible later as deployment-only change)

## Intent

Three gaps found while operating EAP-TLS in prod:

1. The PKCS#12 import password is generated per download and never stored — once the dialog closes it is unrecoverable. Admins need a **role-gated, audited way to retrieve it**, stored securely.
2. The CA root bundle is PEM-only; Windows users need a double-clickable **.cer (DER)** and a one-file chain bundle (**.p7b**).
3. Onboarding a supplicant means: admin enrolls (plan+2FA), admin downloads, admin mails the file. Goal: **admin-issued single-use enrollment link** the end user opens once and downloads their certificate.

## Goals / non-goals

- Goals: stable retrievable P12 password (encrypted at rest, separate permission, audited); root bundle in `cer`/`p7b`; single-use invite links with optional OTP, full audit, no public self-signup.
- Non-goals (v1): MDM/SCEP/EST enrollment; SMS channel (no sender plugin exists — webhook channel can bridge); auto-purge worker for expired invites; issuing a CA-signed RADIUS *server* cert (the sidecar's `server.crt` stays self-signed — clients must still trust that cert separately; out of scope, documented in UI hint); sidecar container (deployment-only follow-up).

## Constraints (from the codebase)

- WiFi-cert **mutations** (enroll/revoke) are plan-gated through the 2FA plan workflow (`api/src/plans/systemActions.ts`, `ca/mutations.ts`). Invite creation is **not** a cert mutation → direct route, consistent with templates ("pure metadata, NOT plan-gated") — but it is delivery-enabling, so it stays behind `ca:manage` + audit.
- Secret at rest = `ca/keyVault.ts` AES-256-GCM (master key 0600 on CA volume or env). Passwords and invite tokens use the same envelope.
- RBAC is flat: permission catalog `api/src/auth/permissions.ts` → roles are DB bundles. New permission only; no new role machinery. `admin` role auto-inherits everything.
- `require2FA` middleware (JWT `amr` ∩ policy `gateAmrs`) gates privileged endpoints; webapp has `ReauthDialog` for the 401→revalidate→retry flow.
- Email delivery: `notificationDispatch.ts` `deliverToChannel(channelId, {severity,title,body})` (currently private → export a thin wrapper). basic-notifications plugin offers smtp/webhook/telegram.
- Rate limiting: `express-rate-limit` + `clientIpKeyGenerator()` already used in `index.ts`.
- New drizzle tables in `schema.ts` flow through schema sync/bootstrap automatically (pattern: `clientCertTemplates`).
- Webapp hand-mirrors API types in `webapp/src/api/client.ts`; gate with tsc on both packages.

## Design

### F1 — P12 password vault + reveal

- Schema: `wifi_client_certs.p12PasswordEncrypted text` (nullable; AES-256-GCM via keyVault, same layout as `keyEncrypted`).
- `buildPkcs12(chainPem, keyPem, password?)` — optional fixed password; still generates when absent.
- Download route `?format=p12`: reuse stored password when present, else generate → encrypt → store (lazy, at first P12 download). PEM format untouched (no password involved).
- New permission **`ca:passwords:read`** — "Reveal stored P12 import passwords of issued certificates". Deliberately separate from `ca:manage` so helpdesk roles can reveal without managing the CA.
- New route `GET /ca/wifi-certs/:serial/password` — `requireAuth` + `requirePermission('ca:passwords:read')` + `require2FA` (OpenAPI `x-2fa-required: true`). Returns `{ serial, cn, password }`. 409 when no P12 was ever downloaded ("password is created at the first .p12 download"). Every reveal writes an audit row (below). Revoked certs: reveal still allowed (the password is inert without the file; keep simple) — no, actually: mirror download, refuse 409 on revoked. *(Decision: 409 on revoked — least surprise.)*

### F2 — Root bundle formats

- `GET /ca/root-bundle?format=pem|cer|p7b` (default `pem`, backwards compatible).
  - `cer`: DER-encode the root (strip PEM armor → base64 decode; no openssl needed). `Content-Type: application/x-x509-ca-cert`, filename `unm-ca-root.cer`.
  - `p7b`: `openssl crl2pkcs7 -nocrl -certfile root+intermediate -outform DER` → `unm-ca-root-chain.p7b`, `application/pkcs7-mime`. Intermediate from `/data/ca/intermediate_ca.crt` when present (step-ca layout), root-only otherwise.
- UI hint (webapp): the RADIUS **server** cert is self-signed and separate — importing the CA root covers CA-issued chains; the self-signed server cert must still be trusted/accepted per deployment.

### F3 — Single-use enrollment links (self-contained)

**Data** — new table `wifi_cert_invites`:

| column | notes |
|---|---|
| id, name (unique label), serial | serial → the pre-enrolled `wifi_client_certs` row |
| tokenHash (unique), tokenEncrypted | sha256 lookup + keyVault copy so admins can re-show/resend a pending link |
| status | `pending \| redeemed \| revoked` (expired = computed from expiresAt) |
| expiresAt, redeemedAt, revokedAt, revokedReason | |
| contactEmail, contactPhone | phone is informational (no SMS channel exists) |
| otpEnabled, otpTarget, otpCodeHash, otpExpiresAt, otpSends, otpAttempts | OTP: 6 digits, sha256 at rest, 10-min TTL, caps 3 sends / 5 verify attempts → invite `revoked` w/ reason `otp-abuse` |
| channelId | notification channel used for invite email + OTP email (nullable → copy-link only) |
| redeemedIp, redeemedUserAgent, createdBy, createdAt | |

**Token**: 128-bit `crypto.randomBytes(16).toString('base64url')`; stored as sha256 hash (lookup) + AES-GCM encrypted copy (resend/re-show). Single use; TTL default 72 h (1–720 at creation).

**Admin routes** (all `ca:read` for list; mutations `ca:manage`):

- `POST /ca/wifi-cert-invites` `{ serial, name?, contactEmail?, contactPhone?, otpEnabled?, otpTarget?, channelId?, ttlHours? }` → mints token, inserts row, returns `{ invite, token, url }` **once**. URL base: setting `caEnrollmentPublicBaseUrl` (new system setting, default '' → fall back to request Origin).
- `GET /ca/wifi-cert-invites` — list with computed status.
- `GET /ca/wifi-cert-invites/:id/link` — re-show pending invite's URL (`ca:manage` + `require2FA`; no privilege gain over `ca:manage` which already gates key downloads).
- `POST /ca/wifi-cert-invites/:id/resend` — re-email via `channelId` (409 without channel).
- `POST /ca/wifi-cert-invites/:id/revoke` `{ reason? }` — blocks redemption; does NOT revoke the cert (separate, existing plan action).
- Invite creation for an **existing or freshly enrolled** cert: webapp orchestrates — optional `ca.client-cert.enroll` plan (2FA) → then POST invite with the returned serial. No new plan action; raw tokens never land in `plan_steps.result`.

**Public portal routes** (no session auth; dedicated per-IP limiter ~30/min on top of the general limiter; all states HTML-escaped):

- `GET /public/enrollment/:token` → self-contained server-rendered HTML page (NOT the admin SPA): shows target name, validity, platform install steps (Windows/Android/iOS/macOS, condensed from `INSTALL_PLATFORMS`), a **Download certificate** button, and (when OTP enabled) a "Email me a code" field. Unknown/revoked tokens → one generic "link is no longer valid" page (no enumeration); expired → explicit expired message.
- `POST /public/enrollment/:token/otp/send` → sends 6-digit code to `otpTarget || contactEmail` via `channelId`; per-invite send cap + cooldown.
- `POST /public/enrollment/:token/redeem` `{ code? }` → validates token hash → status/expiry → cert status (revoked cert → 409) → OTP verify (constant-time, attempt-capped) → marks `redeemed` (+IP/UA) → builds P12 (reusing/storing password per F1) → returns `{ p12Base64, password, fileName }`. Page JS saves the blob. Single use: second redeem → 409.

**Audit** — new table `ca_security_audit`: `id, tsMs, actor (userId | 'portal' | 'system'), action, targetType ('wifi-cert'|'invite'), targetId, detail (JSON), ip, userAgent`. Written for: password reveal, invite create/resend/revoke, invite link re-show, portal redeem success/failure, OTP send/verify failure, OTP abuse lock. Read route `GET /ca/audit` (`ca:read`, limit/page) — minimal UI tab on the Radius page.

**Security properties**: 128-bit single-use tokens, hash-indexed, TTL-bound; constant-time OTP comparison; attempt/send caps with lockout; per-IP + per-invite rate limits; HTML escaping; no token in logs; revoked/expired/redeemed states enforced server-side; full audit trail; admin-issued only (no self-signup).

**Deployment note**: everything lives in api+webapp. A future DMZ sidecar = thin allowlist reverse proxy for `GET /public/enrollment/*`, `POST .../otp/send`, `POST .../redeem` → API, zero code change (endpoints are proxy-ready; sidecar must never store tokens/keys/bundles).

## Approaches considered

- **Password**: (chosen) lazy-generate + store encrypted, reuse across downloads, separate permission + 2FA + audit · rejected: regenerate-only (status quo, the complaint); store plaintext (unacceptable).
- **Invite timing**: (chosen) pre-enroll at admin action, portal is pure delivery · rejected: enroll-at-redemption (portal would trigger cert mutations — breaks the plan-gating principle, adds races + CA load at redemption).
- **Token storage**: (chosen) sha256 hash for lookup + keyVault-encrypted copy for resend · rejected: hash-only (resend impossible, forces revoke+reissue); plaintext (DB leak = token leak).
- **Portal hosting**: (chosen) API-served server-rendered page + admin UI in webapp · rejected: page in admin SPA (exposes admin shell publicly); separate stateful sidecar (second source of truth, secrets in DMZ).
- **Invite creation gating**: (chosen) direct `ca:manage` route (not a cert mutation; mirrors templates) · rejected: new plan action (token would land in plan_steps.result — readable via `plans:read`).

## Left to the builder

- Exact HTML/CSS of the portal page (match UNM's visual language loosely; it must work for a non-technical end user on a phone).
- Setting descriptor placement per `references/settings-framework.md` pattern.
- Test coverage: keyVault password round-trip, p12 reuse, token hash/encrypt, redeem state machine (expired/revoked/redeemed/OTP caps), route gating. Structural SQL tests where mocks are impractical (repo pattern).