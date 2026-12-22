# WiFi Mobileconfig Enrollment — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.
>
> **Commit authorization:** the owner pre-authorized commits for THIS plan's tasks (subagent-driven, 2026-12-18). Stage explicit paths only — never `git add -A`. Do not commit unrelated dirty files.

**Goal:** Generate Apple `.mobileconfig` enrollment profiles for all common Wi-Fi types (EAP-TLS, EAP-PEAP, PSK, open), sourced from the WLAN SSID registry, with PSK/PEAP credentials stored as secrets via the plugin secrets system and resolved server-side at generation.

**Architecture:** A hand-rolled minimal Apple-plist writer composes Wi-Fi + identity + CA-anchor payloads per unique SSID (`wlanSsids` grouped by `rawName`). Network type is detected server-side: `radiusProfile` non-null → EAP (UNM's own RADIUS → EAP-TLS with a PKCS#12 identity + anchors + `TLSTrustedServerNames`; external → EAP-PEAP), null + PSK `security` → PSK, else open. PSK/PEAP credentials are stored as **secrets via the existing secrets-provider plugin system** and bound to SSIDs through a new `wlanSsidCredentials` table (the RADIUS-NAS `secretId` pattern); the generator resolves them via `getSecretFresh` — secrets never appear in request bodies, URLs, or logs.

**Tech Stack:** TypeScript/Express (API), Drizzle ORM + Postgres, React webapp, jest + ts-jest (API, run with `--maxWorkers=2`), `openssl` CLI (P12 — already used by `pkcs12.ts`), Apple Configuration Profile Reference + `apple/device-management` yaml (payload shapes). **No new runtime deps** (plist writer is hand-rolled).

**Spec:** `docs/superpowers/specs/2026-12-18-wifi-mobileconfig-design.md` (v2, in this worktree).

## Global Constraints

- **No new runtime dependencies.** The plist writer is hand-rolled; validate output with a `plistlib` round-trip (or a strict structural parser) in tests.
- **Secrets live ONLY in the plugin secrets system.** PSK/PEAP credentials are stored via `POST /secrets` (secrets-provider plugin owns the crypto) and resolved via `getSecretFresh(id)`. Never logged, never plaintext in any UNM table, never in request URLs/bodies, never in audit `detail`. Reuse existing secret types (`usernamePassword` for PEAP; a single-field type for PSK) — **do not modify the secrets-provider plugin**.
- **Generation embeds the private key + P12 password** → route requires `ca:manage` (same gate as the P12 download), `Content-Disposition: attachment`, no caching, dedicated `recordCaAudit` event. Revoked cert → 409 (mirror `ca.ts:336`).
- **API type changes mirror by hand into `webapp/src/api/client.ts` in the SAME change** (no codegen); gate with `tsc` in both `api/` and `webapp/`.
- **New routes documented in OpenAPI** — the same yaml phase 0 extended (commit `cac8908`, "4 paths, 10 schemas"); the validator 404s undocumented paths.
- **Run tests from the package directory** (`cd api && npx jest …`), never repo root. API jest uses `--maxWorkers=2` (host OOMs uncapped runs).
- **Fixtures from real device captures — never hand-written** for WLC data; secret-bearing fixture values use `REDACTED-PSK`-style placeholders.
- **`SSID_STR` must use `wlanSsids.rawName`** (broadcast SSID verbatim, case-sensitive), NEVER `name` (the logical-network key). Group by `rawName`; one Wi-Fi payload per unique `rawName`.
- **TLS bounds:** `TLSMinimumVersion: "1.2"` to match the FreeRADIUS `ecdh_curve=""` policy in `renderEapConf()`; never undercut.

## Review Focus

These are the failure modes most likely to bite a real user; each is pinned by a test in the task that owns the code:

- **SSID case sensitivity** — `ExampleNet` ≠ `EXAMPLENET` over the air. Grouping + `SSID_STR` must preserve exact case or the profile silently never joins. *(Pinned: Task 2.)*
- **`name` vs `rawName` trap** — using `wlanSsids.name` (`EXAMPLE_NET_24GHZ`) as `SSID_STR` produces an unjoinable profile. *(Pinned: Task 2 + Task 3.)*
- **Multi-SSID collapse** — two logical networks sharing one SSID (ExampleNet 2.4 GHz + 5 GHz) must become ONE Wi-Fi payload, not two. *(Pinned: Task 2.)*
- **Secret leakage** — PSK/PEAP credentials, the P12 password, and the private key must never appear in logs, DB plaintext, request URLs/bodies, or audit detail. Only the downloaded profile carries them. *(Pinned: Task 3 + Task 5 + Task 8.)*
- **Revoked certificate** — generating for a revoked cert must 409, like the download route. *(Pinned: Task 6.)*
- **Secret-not-found** — a binding whose `secretId` no longer exists must fail cleanly at generation (409/404), not throw a 500 or emit a half-profile. *(Pinned: Task 5.)*

## File Structure

- **Create** `api/src/wlan/plist.ts` — minimal Apple-plist XML writer (`toPlistXml`). One responsibility: serialize a constrained JS value tree to plist XML.
- **Create** `api/src/wlan/mobileconfig.ts` — `detectSsidGroups()` + `buildMobileconfig()` (the assembler). Consumes the registry, CA artifacts, and secret bindings.
- **Create** `api/src/wlan/mobileconfig.test.ts`, `api/src/wlan/plist.test.ts` — unit tests.
- **Modify** `api/src/db/schema.ts` — add `wlanSsidCredentials` table (near the other `wlan_*` tables, ~:3698).
- **Modify** `api/src/db.ts` — `initDb` raw DDL for `wlanSsidCredentials` (schema-bootstrap pattern, as `revokedSerials` schema.ts:324-333) so `drizzle-kit push` never sees a "created" diff.
- **Modify** `api/src/routes/wlan.ts` — `GET /wlan/mobileconfig-options` + credential-binding CRUD.
- **Modify** `api/src/routes/ca.ts` — `POST /ca/wifi-certs/:serial/mobileconfig` (mirror the `:serial/download` route at :313).
- **Modify** the OpenAPI yaml (same file phase 0 extended) — document the new paths/schemas.
- **Modify** `webapp/src/api/client.ts` — mirror types + methods.
- **Modify/Create** webapp UI — enrollment button + selection dialog (near the existing P12 download; see `Wifi.tsx` / the CA wifi-certs view).

---

### Task 1: Minimal Apple-plist writer

**Files:**
- Create: `api/src/wlan/plist.ts`
- Test: `api/src/wlan/plist.test.ts`

**Interfaces:**
- Produces: `toPlistXml(root: PlistValue): string` — serializes a constrained value tree to a full Apple plist document (`<?xml …?><!DOCTYPE plist …><plist version="1.0">…</plist>`).
  - `PlistValue = string | number | boolean | PlistValue[] | { [k: string]: PlistValue } | PlistData`
  - `PlistData` = `{ __plistData: string }` (base64 payload → `<data>` block, wrapped at 68 chars per Apple convention; the P12/CA payloads use this).
  - Mapping: `string`→`<string>` (XML-escaped), `number`→`<integer>`/`<real>`, `boolean`→`<true/>`/`<false/>`, `Array`→`<array>`, plain object→`<dict>` (keys XML-escaped, order preserved), `PlistData`→`<data>`.

- [ ] **Step 1: Write the failing test** — assert `toPlistXml` on a representative tree (nested dict + array + string + bool + `__plistData`) produces well-formed XML with correct tags/escaping; assert a string containing `<`, `&`, `"` is escaped; assert base64 data wraps.
- [ ] **Step 2: Run to verify it fails** — `cd api && npx jest src/wlan/plist.test.ts --maxWorkers=2` → FAIL (module not found).
- [ ] **Step 3: Implement `toPlistXml`** in `api/src/wlan/plist.ts`. Hand-rolled recursive serializer; no deps. Keep it ~80-120 lines.
- [ ] **Step 4: Run to verify it passes** — same jest command → PASS.
- [ ] **Step 5: Add a plistlib round-trip pin** — in the test, write the output to a temp file and (if `python3` is available in the API image; guard with a skip otherwise) parse it back with `plistlib.loads` and assert structural equality; otherwise assert with a strict structural re-parse. This guards against subtle plist bugs a hand-rolled writer can introduce.
- [ ] **Step 6: Commit** — `git add api/src/wlan/plist.ts api/src/wlan/plist.test.ts && git commit -m "feat(wlan): minimal Apple plist writer for mobileconfig assembly"`.

---

### Task 2: SSID detection + grouping

**Files:**
- Create: `api/src/wlan/mobileconfig.ts` (this task: `detectSsidGroups` only)
- Test: `api/src/wlan/mobileconfig.test.ts`

**Interfaces:**
- Consumes: `wlanSsids` rows (Drizzle `db.query.wlanSsids.findMany`). Columns (schema.ts:3652): `deviceId, vendorSsidId, name, enabled, hidden (text!), bands, security (text), wpaVersions (jsonb string[]), radiusProfile (text|null), rawName (text|null)`.
- Produces:
  ```ts
  export type SsidNetworkType = 'eap-tls' | 'eap-peap' | 'psk' | 'open';
  export interface SsidGroup {
    rawName: string;              // the over-air SSID (SSID_STR), exact case
    type: SsidNetworkType;
    encryptionType: 'None' | 'WPA2' | 'WPA3' | 'Any';
    hidden: boolean;              // wlanSsids.hidden is TEXT — normalize ('Yes'/'true'/'1' → true)
    radiusProfile: string | null;
    memberLogicalNetworks: string[]; // the `name`s collapsed into this SSID (diagnostics)
  }
  export async function detectSsidGroups(opts: { deviceId?: string } = {}): Promise<SsidGroup[]>
  export function isUnmRadiusProfile(radiusProfile: string | null): boolean // true = UNM's own RADIUS → eap-tls; false/external → eap-peap
  ```
- Detection rules (from the spec): group rows by `rawName` (skip rows with null/empty `rawName`). Per group — `radiusProfile != null` → EAP; classify with `isUnmRadiusProfile(radiusProfile)` (**this task owns this helper**): true when the profile refers to UNM's own RADIUS → `eap-tls`, else (external RADIUS) → `eap-peap`. Source of truth for "UNM's own RADIUS": UNM's radius config / the known RADIUS profile name (e.g. `RADIUS_UNM_HQ` in the fixtures); unknown → `eap-peap` (safe default). Document the mapping in a code comment and pin it with a test. `radiusProfile == null` → PSK if `security`/`wpaVersions` indicate PSK, else `open`. `encryptionType` from `wpaVersions`/`security` (WPA3 present → `WPA3`; WPA2 → `WPA2`; open → `None`). **Pin the exact `security`/`wpaVersions` vocabulary from the committed fixtures** (`plugins/lancom-lcos/test/fixtures/wlc/encryption-profiles.txt`, `network-profiles.txt`) — read them, don't guess.

- [ ] **Step 1: Read the fixtures** to pin the `security`/`wpaVersions`/`radiusProfile` value vocabulary (ExampleNet rows = RADIUS_UNM_HQ; EXAMPLENET rows = external RADIUS; any PSK rows). Note them in the test file header.
- [ ] **Step 2: Write the failing test** — feed fixture-shaped `wlanSsids` rows (ExampleNet ×2 logical networks, EXAMPLENET, a PSK row, an open row) through `detectSsidGroups`; assert: grouped by `rawName` (ExampleNet → ONE group with `memberLogicalNetworks.length === 2`); exact case preserved; types correct — ExampleNet → `eap-tls` (RADIUS_UNM_HQ = UNM's own RADIUS), EXAMPLENET → `eap-peap` (external RADIUS), a PSK row → `psk`, an open row → `open`; `hidden` text→bool normalized.
- [ ] **Step 3: Run to verify it fails.**
- [ ] **Step 4: Implement `detectSsidGroups`** (query + group + classify). Keep classification pure/testable (extract a `classifyGroup(rows)` helper if convenient).
- [ ] **Step 5: Run to verify it passes.**
- [ ] **Step 6: Commit** — `git add api/src/wlan/mobileconfig.ts api/src/wlan/mobileconfig.test.ts && git commit -m "feat(wlan): SSID registry detection + rawName grouping for mobileconfig"`.

---

### Task 3: Assembler — EAP-TLS path

**Files:**
- Modify: `api/src/wlan/mobileconfig.ts` (add `buildMobileconfig`, EAP-TLS branch)
- Test: `api/src/wlan/mobileconfig.test.ts`

**Interfaces:**
- Consumes (exact signatures, verified):
  - `buildWifiP12(row: P12VaultCertRow): Promise<Pkcs12Bundle>` — `p12Vault.ts:51`; `Pkcs12Bundle = { p12Base64: string; password: string }`; `P12VaultCertRow = { id, name?, certPem, keyEncrypted, p12PasswordEncrypted }`.
  - `getRadiusServerCertStatus(): RadiusServerCertStatus` — `serverCert.ts:209`; use `.sanDns?: string[]` for `TLSTrustedServerNames` (and `.subject` CN as fallback). Guard `.present`/`.parseError`.
  - CA bundle for anchors: the same material `GET /ca/root-bundle` serves (intermediate + root) — reuse its loader; each anchor becomes a `com.apple.security.root` payload.
  - `toPlistXml` (Task 1).
- Produces:
  ```ts
  export interface MobileconfigInput {
    cert: P12VaultCertRow & { serial: string; cn: string };
    groups: SsidGroup[];              // selected SSIDs (from detectSsidGroups)
    trustedServerNames?: string[];    // override; else derived from getRadiusServerCertStatus().sanDns
    caBundlePem?: string;             // override; else loaded from the CA bundle source
  }
  export interface MobileconfigResult { plistXml: string; }
  export async function buildMobileconfig(input: MobileconfigInput): Promise<MobileconfigResult>
  ```
- Payload composition (Apple-verified, spec): one `com.apple.wifi.managed` payload per group with `SSID_STR = rawName`, `HIDDEN_NETWORK`, `AutoJoin: true`, `EncryptionType`, and for `eap-tls`: `EAPClientConfiguration { AcceptEAPTypes: [13], TLSTrustedServerNames, PayloadCertificateAnchorUUID: [<anchor UUIDs>], TLSMinimumVersion: "1.2" }` + `PayloadCertificateUUID` → an `com.apple.security.pkcs12` identity payload (`PayloadContent: <p12Base64 as data>`, `Password: <vault password>`, `AllowAllAppsAccess: false`). CA anchors → `com.apple.security.root` payloads. **UUIDs stable per (cert serial, SSID)** (deterministic, e.g. uuidv5 of `serial|rawName|payloadKind`) so re-issuing updates instead of stacking.

- [ ] **Step 1: Write the failing test** — build an EAP-TLS mobileconfig for a fixture cert + one `eap-tls` group; assert: output parses (plistlib/strict parse); exactly one Wi-Fi payload with `SSID_STR` = the rawName (exact case) + `AcceptEAPTypes: [13]` + `TLSMinimumVersion: "1.2"`; one pkcs12 payload whose base64 decodes to the P12 and whose `Password` equals the vault password; CA anchor payloads present; `PayloadCertificateUUID` ↔ identity and `PayloadCertificateAnchorUUID` ↔ anchors wiring consistent; UUIDs deterministic across two builds.
- [ ] **Step 2: Run to verify it fails.**
- [ ] **Step 3: Implement the EAP-TLS branch** of `buildMobileconfig` (compose payloads, wire UUIDs, render). Inject `buildWifiP12` / `getRadiusServerCertStatus` / CA-bundle loader as params or module imports that tests can stub.
- [ ] **Step 4: Run to verify it passes.**
- [ ] **Step 5: Secret-leak assertion** — assert the returned `plistXml` is the ONLY place the P12 password/private key appear; assert no `console.*` call in the module logs any input field (grep the test for absence of secret values in captured logs).
- [ ] **Step 6: Commit** — `git add api/src/wlan/mobileconfig.ts api/src/wlan/mobileconfig.test.ts && git commit -m "feat(wlan): mobileconfig assembler — EAP-TLS identity + anchors + trusted server names"`.

---

### Task 4: SSID credential binding store (secrets via the plugin system)

**Files:**
- Modify: `api/src/db/schema.ts` (add `wlanSsidCredentials` after `wlanSsids`, ~:3698)
- Modify: `api/src/db.ts` (`initDb` raw DDL for the new table — schema-bootstrap pattern, as `revokedSerials`)
- Modify: `api/src/routes/wlan.ts` (binding CRUD)
- Test: `api/src/routes/wlan.credentials.test.ts` (or extend `wlan.permissions.test.ts`)

**Interfaces:**
- Produces (schema):
  ```ts
  export const wlanSsidCredentials = pgTable('wlan_ssid_credentials', {
    id: text('id').primaryKey(),
    ssidKey: text('ssidKey').notNull(),        // the SSID rawName this binding applies to
    secretId: text('secretId').notNull(),      // reference to secrets.id (validated at write)
    credentialType: text('credentialType').notNull(), // 'psk' | 'peap'
    createdAt: text('createdAt').notNull(),
    updatedAt: text('updatedAt').notNull(),
  }, (t) => ({ uqWlanSsidCredentialsSsid: uniqueIndex(...).on(t.ssidKey) }));
  ```
  Mirrors `radius_nas_clients.secretId` (schema.ts:304-307): NULL/not-present = unconfigured; **validated at write time (404 if the referenced secret does not exist)**; decrypted only at use time.
- Produces (routes, in `routes/wlan.ts`):
  - `GET /wlan/ssid-credentials?deviceId=` → list bindings (metadata: ssidKey, credentialType, secretId, secret label — NEVER decrypted values). Permission: `wifi:read` (or the overview permission).
  - `PUT /wlan/ssid-credentials` body `{ ssidKey, secretId, credentialType }` → upsert the binding; validate `secretId` exists (via `listSecrets`/provider) → 404 if not. Permission: `wifi:write`.
  - `DELETE /wlan/ssid-credentials?ssidKey=` → remove. Permission: `wifi:write`.
- **Secret storage itself is NOT built here** — operators create PSK/PEAP secrets through the EXISTING `POST /secrets` (secrets-provider plugin). This task only stores the SSID→secretId binding.

- [ ] **Step 1: Write the failing test** — PUT a binding with a valid `secretId` (stub the secret lookup) → 200 + row stored; PUT with an unknown `secretId` → 404; GET lists metadata without decrypted values; DELETE removes; permission denials → 403.
- [ ] **Step 2: Run to verify it fails.**
- [ ] **Step 3: Add the table to `schema.ts` + the `initDb` DDL in `db.ts`** (match the raw-DDL/double-definition pattern so `drizzle-kit push` sees no drift).
- [ ] **Step 4: Implement the routes** in `routes/wlan.ts` (reuse `parseDeviceId`/`scopeDenial`/permission helpers already in the file).
- [ ] **Step 5: Run to verify it passes** + `cd api && npx tsc --noEmit`.
- [ ] **Step 6: Commit** — `git add api/src/db/schema.ts api/src/db.ts api/src/routes/wlan.ts api/src/routes/wlan.credentials.test.ts && git commit -m "feat(wlan): SSID→secret credential bindings (secrets via plugin system, RADIUS-NAS pattern)"`.

---

### Task 5: Assembler — PEAP / PSK / open + secret resolution

**Files:**
- Modify: `api/src/wlan/mobileconfig.ts` (extend `buildMobileconfig`; add `isUnmRadiusProfile` + secret resolution)
- Test: `api/src/wlan/mobileconfig.test.ts`

**Interfaces:**
- Consumes: `getSecretFresh(id): Promise<DecryptedSecret>` — `secretsProvider.ts:357`; `DecryptedSecret = { type: string; fields: Record<string,string> }`. PSK secret → single field (e.g. `fields.key` or the type's field); PEAP secret → `fields.username` / `fields.password`.
- Consumes: `wlanSsidCredentials` bindings (Task 4) — `ssidKey → { secretId, credentialType }`.
- EAP-method classification (eap-tls vs eap-peap) was already done in Task 2 (`detectSsidGroups` + `isUnmRadiusProfile`); this task consumes `SsidGroup.type` and resolves secrets accordingly — do NOT re-derive the classification here.
- Produces (extended payload rules):
  - `psk` → Wi-Fi payload with `EncryptionType` (WPA2/WPA3) + `Password` = the resolved PSK. No identity/anchor payloads. If a `psk` group is selected but NO secret is bound, throw a typed "not-configured" error (route maps it to 400/409) — never emit a PSK profile without a password.
  - `eap-peap` → Wi-Fi payload with `EAPClientConfiguration { AcceptEAPTypes: [25], TLSTrustedServerNames?, PayloadCertificateAnchorUUID? }`; if a PEAP secret is bound → include `UserName`/`UserPassword` (zero-touch); if not → omit (device prompts at join). Anchors only when a CA bundle is relevant.
  - `open` → `EncryptionType None`, no password/EAP.
  - A bound `secretId` that no longer resolves → throw a typed error the route maps to 409/404 (never a 500, never a half-profile).

- [ ] **Step 1: Write the failing tests** — (a) PSK group + bound PSK secret → profile carries `Password`, no pkcs12 payload; (b) PEAP group + bound `usernamePassword` secret → `AcceptEAPTypes: [25]` + `UserName`/`UserPassword`; (c) PEAP group WITHOUT a binding → `AcceptEAPTypes: [25]`, no credentials (prompt-at-join); (d) open group → `EncryptionType None`; (e) dangling `secretId` → typed not-found error; (f) **secret-leak**: resolved PSK/password values never appear in any captured log output.
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement** secret resolution (stub `getSecretFresh` in tests) and the psk/peap/open branches (EAP classification is already done by Task 2's `detectSsidGroups`).
- [ ] **Step 4: Run to verify they pass.**
- [ ] **Step 5: Commit** — `git add api/src/wlan/mobileconfig.ts api/src/wlan/mobileconfig.test.ts && git commit -m "feat(wlan): mobileconfig PEAP/PSK/open + server-side secret resolution"`.

---

### Task 6: Routes — discovery + generation

**Files:**
- Modify: `api/src/routes/wlan.ts` (`GET /wlan/mobileconfig-options`)
- Modify: `api/src/routes/ca.ts` (`POST /ca/wifi-certs/:serial/mobileconfig`, mirror `:serial/download` at :313)
- Modify: OpenAPI yaml (document both paths + request/response schemas)
- Test: `api/src/routes/wlan.mobileconfig.test.ts`, `api/src/routes/ca.mobileconfig.test.ts` (or extend existing route tests)

**Interfaces:**
- `GET /wlan/mobileconfig-options?deviceId=` → `{ ssids: SsidGroup[] & { credentialConfigured: boolean; credentialType?: 'psk'|'peap' }[], trustedServerNames: string[] }`. Permission: `wifi:read` (or the overview permission). Reveals SSID names/types + whether a secret is bound — **never secret values**.
- `POST /ca/wifi-certs/:serial/mobileconfig` body `{ ssids: string[] }` (the selected `rawName`s — **no secrets in the body; they're resolved server-side from bindings**) → `200` `.mobileconfig` file (`Content-Type: application/x-apple-asax-mobileconfig`, `Content-Disposition: attachment; filename="<cn>-wifi.mobileconfig"`), no caching. Permission: `ca:manage`. `requireAuth`. Serial-hex validation + 404 unknown + **409 revoked** (mirror `ca.ts:318-339`). Dedicated `recordCaAudit({ action: 'mobileconfig-generate', targetType: 'wifi-cert', targetId: serial, detail: { cn, ssids } })` — **detail never includes secret values**.
- Both documented in OpenAPI (the validator 404s undocumented paths).

- [ ] **Step 1: Write the failing tests** — options route returns groups + `credentialConfigured` flags, no secret values, permission gate; generation route: valid serial + selected EAP-TLS SSID → 200 + plist + audit row; revoked → 409; unknown serial → 404; missing permission → 403; body with a secret-shaped field is ignored/rejected (secrets not accepted in the body).
- [ ] **Step 2: Run to verify they fail.**
- [ ] **Step 3: Implement both routes** + OpenAPI entries.
- [ ] **Step 4: Run to verify they pass** + `cd api && npx tsc --noEmit` + the OpenAPI validation gate.
- [ ] **Step 5: Commit** — `git add api/src/routes/wlan.ts api/src/routes/ca.ts <openapi-yaml> <test-files> && git commit -m "feat(wlan): mobileconfig discovery + generation routes (ca:manage, audited)"`.

---

### Task 7: Webapp — enrollment button + selection dialog

**Files:**
- Modify: `webapp/src/api/client.ts` (mirror types: `SsidGroup`, `MobileconfigOptions`, binding CRUD; methods: `getMobileconfigOptions`, `generateMobileconfig`, credential-binding list/upsert/delete)
- Modify/Create: webapp UI — "Enrollment profile (.mobileconfig)" button next to the existing P12 download (CA wifi-certs view) + a dialog listing discovered SSIDs with detected type + bound-credential indicator; for PSK/PEAP without a bound secret, a link/hint to create one via the existing Secrets UI; download the returned blob.
- Test: extend the relevant webapp test (e.g. `Wifi.test.tsx` pattern) for the dialog's render + the download call.

**Interfaces:**
- Consumes: the Task 6 routes. Mirrors the phase-0 hand-mirror convention (`client.ts` wlan types at ~:2627+).
- Reuses existing components (DataTable/DialogShell patterns) — no bespoke form framework.

- [ ] **Step 1: Add client.ts types + methods** (hand-mirrored; gate with `cd webapp && npx tsc --noEmit`).
- [ ] **Step 2: Write the failing UI test** — dialog renders discovered SSIDs with types + credential indicators; selecting SSIDs + confirming calls the generation method with the selected `rawName`s; the returned blob triggers a download.
- [ ] **Step 3: Run to verify it fails.**
- [ ] **Step 4: Implement the button + dialog**; wire the download.
- [ ] **Step 5: Run to verify it passes** + `cd webapp && npx tsc --noEmit`.
- [ ] **Step 6: Commit** — `git add webapp/src/api/client.ts <ui-files> <test-files> && git commit -m "feat(webapp): mobileconfig enrollment button + SSID selection dialog"`.

---

### Task 8: Integration, secret sweep, and release gates

**Files:**
- Test: `api/src/wlan/mobileconfig.integration.test.ts` (end-to-end: detect → bind → build → route)
- No production code changes expected (verification task).

- [ ] **Step 1: End-to-end test** — fixture cert + fixture SSID rows + a stubbed secret provider: generate an EAP-TLS profile and a PSK profile; assert both parse, UUID wiring is consistent, and (PSK) the profile carries the operator secret while the DB/log captures contain NO plaintext secret.
- [ ] **Step 2: Secret sweep** — grep the full diff for secret-shaped literals (credential words + values, `***`, U+FFFD); confirm no PSK/password/private-key material is committed; confirm fixtures use `REDACTED-PSK`-style placeholders.
- [ ] **Step 3: Regression** — existing P12/PEM download routes + `/wlan/*` routes unchanged (their tests pass).
- [ ] **Step 4: Full gates** — `cd api && npx jest --maxWorkers=2`; `cd api && npx tsc --noEmit`; `cd webapp && npx tsc --noEmit`; the OpenAPI validation gate; `cd mcp && npx tsc --noEmit` (if the mcp package is touched — it should not be).
- [ ] **Step 5: Commit** (test only, if any test files were added/adjusted) — explicit paths.

---

## Execution Handoff

**Plan complete, saved to `docs/superpowers/plans/2026-12-18-wifi-mobileconfig.md`.** Two execution options:

1. **Subagent-driven (recommended)** — each task dispatched to a fresh implementer session with the plan + spec as context; task reviews between dispatches; matches the phase-0 build the owner already approved.
2. **Inline execution** — this session executes tasks in sequence with checkpoints.

**Decisions made in this plan (owner, confirm or adjust at review):**
- PSK/PEAP credentials stored as **secrets via the plugin secrets system** (owner direction), bound to SSIDs via a new `wlanSsidCredentials` table following the RADIUS-NAS `secretId` pattern; resolved server-side via `getSecretFresh` — **secrets never ride in request bodies**.
- **EAP-TLS ships first** (Tasks 1-3, no secrets, immediate value for the ExampleNet deployment); PSK/PEAP follow (Tasks 4-5).
- Existing secret types reused (`usernamePassword` for PEAP; single-field for PSK) — the secrets-provider plugin is NOT modified.
- Plist writer hand-rolled (no new dependency).