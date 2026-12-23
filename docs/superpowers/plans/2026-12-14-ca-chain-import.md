# CA Chain Import Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Spec:** `docs/superpowers/specs/2026-12-14-ca-import-and-dn-templates-design.md` (§3 Import, §5 Dependency posture). This plan covers **only the import half**. DN templates (spec §4) are a second plan, written after this lands: its CA-subject half reuses the seeding path built here, and its issued-cert half builds on `8cd1eb5` (`serverCert.ts`).

**Base:** branch off `79d368676618` (v0.26.0, main tip at writing). ⚠ The **local** `main` ref in `/opt/data/UnifiedNetworkManager` is stale (`c837470`); fetch `origin/main` first (GitHub access is intermittent — retry loop) or branch directly off `79d368676618`, which exists as a local object. Use a dedicated worktree (`superpowers:using-git-worktrees`); never switch branches in the shared checkout. Carry the spec + this plan into the branch and commit them as the first (docs) commit.

**Goal:** Let an admin import an existing CA chain (root + intermediate **and their private keys**, root key optional-but-encouraged) as a `caChain` secret in the built-in secrets provider; the CA container pulls it over HTTP, validates it atomically, seeds `/pki`, and records a durable keyless marker so restarts/replicates re-seed instead of regenerating. Imported chains survive reissue, server-cert issuance, and RADIUS bundle propagation exactly like generated ones. Turnkey default is byte-identical to today.

**Architecture:** One new secret type (`caChain`) in `plugins/secrets-provider` (upload-only, no generator — the provider stores PEM fields AES-256-GCM-encrypted, same as `dockerTls`). One new trigger channel in `ca/entrypoint.sh` mirroring the proven `rebootstrap-request`/`rebootstrap-status` pattern: the API writes `/data/ca/import-request` (JSON, **secret id + provider endpoint only — never key material**), the CA container pulls the secret from the provider (`GET <endpoint>/secrets/<id>` with `x-plugin-api-key`), validates with openssl, seeds `/pki`, writes `/data/ca/import-mode` (keyless marker) and `/data/ca/import-status`. On success the API mirrors the rebootstrap post-handling: reissue all issued WiFi certs from stored keys, reissue the RADIUS server cert, request one RADIUS restart. The API never mounts `/pki`; `/data/ca` is the only API↔CA channel and stays keyless.

**Tech stack:** TypeScript (Express routes + jest), POSIX sh (Alpine, busybox ash — `sh -n` gate), openssl 3.x (already in the CA image, `ca/Dockerfile:34`), curl + jq (**added** to the CA image in Task 2), Docker Compose (dev yml is source; registry yml is generated), OpenAPI spec + validator gate, React webapp.

**Global constraints (bind every task):**
1. **Turnkey default unchanged:** no marker file → every code path behaves exactly as today.
2. **No key material ever touches a shared volume.** Trigger, status, and marker files carry only id/endpoint/public metadata (fingerprint, expiry). PEM fields live only in `/pki` (CA-only volume) and in the provider's encrypted store. Temp files: `mktemp -d` + `chmod 700` + `shred -u` trap; nothing PEM-shaped in logs or status text.
3. **Fail-safe:** a failed or invalid import leaves the existing CA serving (no partial seed). Validation failures reject the **whole** import — never half-apply. Server-cert/reissue errors after a successful seed are reported, never fatal (mirror `routes/ca.ts:818-830`).
4. **OpenAPI discipline:** every new route is documented in `openapi/unified-network-manager.openapi.yaml` or the validator 404s it (proved in #243). Permissions `ca:read` / `ca:manage` already exist in the catalogue (shipped CA routes use them); destructive operations also take `require2FA` (`api/src/auth/middleware.ts:172`), same as `POST /ca/rebootstrap`.
5. **Compose:** edit `docker-compose.dev.yml` only, then regenerate with `node scripts/generate-registry-compose.cjs`; `scripts/check-compose-sync.cjs` must pass.
6. **Git:** Conventional Commits, stage explicit paths (never `git add -A`), no force-push. Per-task commits happen on the feature branch; **push/PR require separate explicit user authorization**.
7. **Verification:** dev-VM only (`ssh devvm`; surgical `--no-deps` rebuilds, never whole-stack). Production is read-only (MCP). Synthetic test keys are test-only material — restrictive permissions, shredded afterward, never pasted into conversation.
8. **Sanitizer hygiene:** after every file write, `grep -n '\*\*\*' <file>` must return 0 matches (this repo's write path masks credential-looking assignments).

**Review focus — the five failure modes most likely to bite, each pinned to a test:**
| # | Failure mode | Pinned by |
|---|---|---|
| 1 | Provider down/unreachable at import → must fail cleanly (502/504, status `failed`), keep the request for retry, existing CA keeps serving | Task 3 harness case + Task 7 step 4 |
| 2 | Malformed/mismatched chain (key↔cert mismatch, non-CA cert, broken chain, half-filled fields, no signing key) → atomic reject, old `/pki` untouched, status `failed-validation`, request removed | Task 3 harness cases + Task 7 step 5 |
| 3 | `/pki` lost while marker present → boot re-seeds from the secret, **never** generates a fresh CA (which orphans every client); provider still down → container exits non-zero and retries | Task 3 harness cases + Task 7 step 6 |
| 4 | Imported root expired/expiring, or no root key collected → import succeeds but identity/status surface the warning (renewal disabled) | Task 3 + Task 6 display |
| 5 | `POST /ca/rebootstrap` while imported → 409 refuse (never destroys an imported chain); entrypoint refuses as defense-in-depth | Task 4 route test + Task 3 guard |

---

## File structure

| Action | Path | Responsibility |
|---|---|---|
| Modify | `plugins/secrets-provider/src/index.ts` | Add `caChain` to `SECRET_TYPES` (after `dockerTls`, ~line 161) |
| Modify | `ca/Dockerfile` | `apk add ... openssl curl jq` (line 34) + comment update |
| Modify | `docker-compose.dev.yml` | `unm-ca` environment: `PLUGIN_API_KEY` (same `${...}` pattern as every plugin service) |
| Regenerate | `docker-compose.yml` | Via `scripts/generate-registry-compose.cjs` — never hand-edit |
| Modify | `ca/entrypoint.sh` | `import_chain`, `fetch_ca_chain_secret`, `validate_ca_chain`, `seed_imported_chain`, `reseed_imported_ca`, watch-loop branch, boot gate, rebootstrap guard |
| Create | `api/src/ca/chainImport.ts` | Trigger payload builder, status parser, marker reader, path helpers (per-call env overrides — module-level `process.env` constants are untestable, lesson from `serverCert.ts`) |
| Create | `api/src/ca/chainImport.test.ts` | jest unit tests for the above |
| Modify | `api/src/routes/ca.ts` | `POST /ca/import`, `GET /ca/import-status`, `POST /ca/import/remove`, rebootstrap 409 guard, `/ca/identity` source fields |
| Modify | `openapi/unified-network-manager.openapi.yaml` | 3 new paths + schemas; extend identity response (paths 280 → 283) |
| Modify | `webapp/src/api/client.ts` | `caImport()`, `caImportStatus()`, extend `CaIdentity` (interface at :2975, helper at :6239) |
| Modify | `webapp/src/pages/Radius.tsx` | CA tab (~:2444) import card |
| Scratch (not committed) | dev-VM harness for Task 3 | Stub provider + synthetic chain; `ca-isotest.sh` pattern |

**Status vocabulary (single source of truth — Tasks 3/4/5/6 must agree):**
- `/data/ca/import-status` file content: `running` | `done` | `failed <detail>` (transient; request kept for retry) | `failed-validation <detail>` (permanent; request removed). Absent = idle.
- `/data/ca/import-request` (one line JSON): `{"secretId":"<uuid>","providerEndpoint":"http://…:4080","requestedBy":"<userId>","requestedAt":"<ISO>"}`
- `/data/ca/import-mode` marker (one line JSON, **keyless**): `{"secretId":"<uuid>","providerEndpoint":"http://…:4080","importedAt":"<ISO>","rootFingerprint":"AA:BB:…","rootNotAfter":"<date>","hasRootKey":true}`

---

### Task 1: `caChain` secret type in the secrets provider

**Files:** Modify `plugins/secrets-provider/src/index.ts` (the `SECRET_TYPES` array, entries at :107/:139/:151; `discovery` advertising it flows automatically at :191)

The type is **upload-only**: no `generatable` flag, no entry in `keygen.ts`' generator registry. Field completeness (intermediate cert+key as a pair; a signing key must exist) is enforced by the importer with clear errors — the same division of labor as `dockerTls` ("docker plugin enforces client-cert completeness at runtime", comment at :151-153).

- [ ] **Step 1: Add the type entry** after the `dockerTls` object, following the exact `SecretField` shape (`packages/plugin-sdk/src/types.ts:365-374`; `textarea` is documented for "PEM private keys, certificate bundles"; `secret: true` = never echoed):

```ts
  // --- External CA chain import -----------------------------------------------
  // Upload-only (no generator): the admin pastes an existing chain; the provider
  // stores the PEM fields encrypted (aes-256-gcm, advertised in /discover). The
  // CA container pulls the secret at import time (see ca/entrypoint.sh); field
  // completeness — intermediate cert+key as a pair, at least one signing key —
  // is enforced by the importer with clear errors, the same division of labor as
  // dockerTls above.
  {
    type: 'caChain',
    label: 'CA Chain for Import (root + intermediate certs and private keys)',
    fields: [
      { name: 'rootCert', label: 'Root Certificate (PEM)', input: 'textarea', secret: true, required: true },
      { name: 'intermediateCert', label: 'Intermediate Certificate (PEM — leave empty for a single-root CA)', input: 'textarea', secret: true, required: false },
      { name: 'intermediateKey', label: 'Intermediate Private Key (PEM — required together with the intermediate cert)', input: 'textarea', secret: true, required: false },
      { name: 'rootKey', label: 'Root Private Key (PEM — optional; needed for intermediate re-issue/rotation and disaster re-seed)', input: 'textarea', secret: true, required: false },
    ],
  },
```

- [ ] **Step 2: Build gate** — `cd plugins/secrets-provider && npm run build` → exit 0 (the plugin has no test runner — no `test` script, no test files; its functional round-trip is verified in Task 7 against the dev stack).
- [ ] **Step 3: Sanitizer check** — `grep -n '\*\*\*' src/index.ts` → 0 matches.
- [ ] **Step 4: Commit** — `git add plugins/secrets-provider/src/index.ts` → `feat(secrets): add caChain secret type for external CA chain import`

---

### Task 2: CA image gains pull capability (curl + jq) and the plugin API key

**Files:** Modify `ca/Dockerfile` (line 34), `docker-compose.dev.yml` (`unm-ca` environment block, :102-106); regenerate `docker-compose.yml`

Facts verified during planning: the plugin's HTTP surface is plain `http://secrets-provider-plugin:4080` with `tlsLive=f` on every plugin (dev DB `plugins` table) — no mTLS in the pull path; `requirePluginKey` (`packages/plugin-sdk/src/server.ts:531-539`) compares `x-plugin-api-key` against `PLUGIN_API_KEY` and **skips entirely when unset** (so dev without the var still works, prod with it enforces); no top-level `networks:` in the dev compose → all services share the default network → the CA resolves the plugin's DNS name.

- [ ] **Step 1: Dockerfile** — change line 34 from `&& apk add --no-cache openssl` to `&& apk add --no-cache openssl curl jq` and extend the comment block (:31-33) to note curl+jq are used by the chain-import pull path (`import_chain` in the entrypoint).
- [ ] **Step 2: dev compose** — in the `unm-ca` service `environment:` list, after `- UNM_CA_NAME=…`, add (same interpolation pattern the plugin services already use — copy the exact `${PLUGIN_API_KEY:-…}` default from an existing plugin service in the same file; do not invent a new default):

```yaml
      # Lets the CA container pull an imported CA chain directly from the
      # secrets-provider at import time (keys never transit a shared volume).
      # Same shared key every plugin service receives; requirePluginKey on the
      # plugin side compares against it (skipped when unset — dev behavior).
      # [add here: the shared plugin API key env entry — same variable name and
      #  same ${…:-…} default every plugin service in this file already uses]
```

- [ ] **Step 3: Regenerate + sync gate** — `node scripts/generate-registry-compose.cjs` (resolves `yaml` from `api/node_modules`) then `node scripts/check-compose-sync.cjs` → pass.
- [ ] **Step 4: Image build check** — `docker build -f ca/Dockerfile -t unm-ca-task2 .` → exit 0; then `docker run --rm --entrypoint sh unm-ca-task2 -c 'curl --version | head -1 && jq --version'` → both print versions.
- [ ] **Step 5: Commit** — `git add ca/Dockerfile docker-compose.dev.yml docker-compose.yml` → `feat(ca): add curl+jq to CA image and plugin API key env for chain pull`

---

### Task 3: Entrypoint import mechanism in `ca/entrypoint.sh` (pull → validate → seed → marker)

**Files:** Modify `ca/entrypoint.sh`; scratch harness on the dev VM (not committed)

This is the heart of the feature. Mirror the existing rebootstrap machinery exactly in structure: handler functions called from the 2-second watch loop (`:368-390`), status file written as `running` at entry (`:291`), request removed only on success or permanent failure, transient failures keep the request for retry (`:390` comment), step-ca stopped/restarted around PKI changes. Read `rebootstrap_ca()` (:284-351) first and mirror its wipe set, step-ca stop/wait/start, and health-wait idioms.

**Contract (exact):**

- Paths, next to the rebootstrap ones (:279-280): `IMPORT_REQUEST="$CFG_DIR/import-request"`, `IMPORT_STATUS="$CFG_DIR/import-status"`, `IMPORT_MARKER="$CFG_DIR/import-mode"`.
- `fetch_ca_chain_secret <secret_id> <endpoint> <tmpdir>` — `curl -fsS --max-time 15 -H "x-plugin-api-key: $PLUGIN_API_KEY" "$endpoint/secrets/$secret_id"` into `$tmpdir/secret.json`. Confirm the exact response shape against the plugin's `GET /secrets/:id` handler (`plugins/secrets-provider/src/index.ts:266-286`) before coding — expect `{ type, fields: { rootCert, intermediateCert, intermediateKey, rootKey } }`. Extract with `jq -r`; write each present, non-empty PEM field to its own file. Return codes: `0` ok · `1` **transient** (curl error, timeout, 5xx, unreadable JSON, `type != caChain` because the provider is unreachable… note: wrong type is permanent → `2`) · `2` **permanent/validation** (type mismatch, missing `rootCert`, `intermediateCert` without `intermediateKey` or vice-versa, no signing key at all: neither the intermediate pair nor `rootKey`). Reason goes to stderr and into a `$tmpdir/reason` file — never into the status file verbatim if it could contain PEM (sanitize: reason strings are fixed vocabulary, no field contents).
- `validate_ca_chain <tmpdir>` — openssl 3.x checks, all-or-nothing:
  - parse: `openssl x509 -inform PEM -in "$f" -noout` for every cert and key present;
  - CA constraint on root (and intermediate when present): `openssl x509 -in "$f" -noout -text | grep -q 'CA:TRUE'`;
  - key↔cert match for each pair: compare `openssl pkey -in "$key" -pubout | openssl dgst -sha256` against `openssl x509 -in "$cert" -noout -pubkey | openssl dgst -sha256` (both normalized through `awk '{print $NF}'`);
  - chain: `openssl verify -CAfile "$tmpdir/root_ca.crt" "$tmpdir/intermediate_ca.crt"` exit 0 (skipped in single-root mode);
  - expiry metadata (warnings only, recorded into the marker): `openssl x509 -in root -noout -enddate`; `openssl x509 -in root -noout -checkend 0` — non-zero ⇒ append `WARNING root expired` to status detail and marker note; expired roots do **not** block import (the trust anchor cannot be extended; spec §3.4).
  - Return `0` ok · `1` fail with fixed-vocabulary reason (`not-a-certificate`, `root-not-a-ca`, `intermediate-not-a-ca`, `key-mismatch-root`, `key-mismatch-intermediate`, `chain-does-not-verify`, …).
- `seed_imported_chain <tmpdir>` — the destructive part, mirroring `rebootstrap_ca()`: stop step-ca (`kill $STEPCA_PID`, bounded wait) → wipe `/pki` contents **and** the issuance DB `/data/ca/db` (mirror rebootstrap's wipe set exactly; `admin-jwk.pem`, `ca.json`, and everything else outside those stay — the `unm-admin` JWK provisioner is stateless and must survive) → copy from tmpdir: `root_ca.crt`, `intermediate_ca.crt`, `intermediate_ca_key`, and `root_ca_key` when present; **single-root mode** (no intermediate fields): `intermediate_ca.crt` = the root cert and `intermediate_ca_key` = the root key (step-ca then serves the root directly — same fields, per spec §3.4) → `chmod 600` keys, `644` certs → re-mirror `root_ca.crt` + `intermediate_ca.crt` into `/data/ca` (boot logic at :95-109) → write the marker JSON (schema above; `rootFingerprint` via `openssl x509 -noout -fingerprint -sha256 | cut -d= -f2`; `hasRootKey` true/false; `rootNotAfter` from `-enddate`) → start step-ca with the same wait/health idiom as rebootstrap. Return `0`/`1` (fixed-vocabulary reasons: `step-ca-restart-failed`, `seed-write-failed`).
- `import_chain` — orchestrator: parse the request JSON with `jq` (missing/corrupt ⇒ `failed-validation corrupt-request` + remove request) → `tmpdir=$(mktemp -d)` + `chmod 700` + trap `shred -u` cleanup → fetch → validate → seed → write `done` / `failed <reason>` / `failed-validation <reason>`. **Request removal rule:** removed on `done` and on any `failed-validation`; **kept** on transient `failed` (watch loop retries with the rebootstrap cooldown pattern).
- Watch-loop branch (:368-390): before/alongside the rebootstrap check — `if [ -f "$IMPORT_REQUEST" ]` → cooldown-guarded `import_chain`.
- Boot gate (reuse logic at :36-72): if `$IMPORT_MARKER` exists:
  - `/pki` complete (`root_ca.crt` + `intermediate_ca.crt` + `intermediate_ca_key` all present) → normal reuse, no action;
  - `/pki` partial → wipe the partial files (mirror :40-44), then re-seed;
  - `/pki` empty/missing → `reseed_imported_ca`: fetch+validate+seed from the marker's `secretId`/`providerEndpoint`, retried 30 × 2 s (provider may still be booting); if still failing → `echo 'FATAL: imported-CA marker present but re-seed failed — refusing to generate a fresh CA' >&2; exit 1`. **Never fall through to `step ca init`** — a fresh CA orphans every enrolled client and breaks the trust anchor.
- Rebootstrap defense-in-depth: in the rebootstrap handler, first line: marker present ⇒ write `failed rebootstrap-refused-imported-ca` to the rebootstrap status, remove the rebootstrap request, return (the API also refuses with 409 — Task 4; this is belt-and-braces).
- `PLUGIN_API_KEY` unset (dev without the var): the plugin skips its check, so pull still works — no special-casing needed.

- [ ] **Step 1: Implement** the functions + gate + watch branch + guard in `ca/entrypoint.sh`.
- [ ] **Step 2: Syntax gate** — `sh -n ca/entrypoint.sh` → exit 0. (Also re-run `sh -n radius/entrypoint.sh` — untouched but cheap.)
- [ ] **Step 3: Sanitizer check** — `grep -n '\*\*\*' ca/entrypoint.sh` → 0 matches.
- [ ] **Step 4: Isolated harness on the dev VM** (scratch, `ca-isotest.sh` pattern — this is the task's independent test cycle): generate a synthetic root+intermediate chain with openssl (test-only keys, `chmod 600`, shredded at the end), run a tiny stub provider (python3 one-liner HTTP server) serving `GET /secrets/<test-id>` with the chain JSON, and drive the entrypoint functions in a throwaway container with the real `/pki` + `/data/ca` layout. Cases: (a) happy two-level chain → seeded, marker written, step-ca healthy, `openssl verify` of a test leaf against the seeded intermediate passes; (b) single-root chain (no intermediate fields) → seeded, intermediate files = root; (c) key↔cert mismatch → `failed-validation key-mismatch-*`, `/pki` untouched; (d) stub provider stopped → `failed` (transient), request kept; (e) marker present + `/pki` wiped + container restarted → re-seeds from stub, same root fingerprint; (f) marker present + `/pki` wiped + provider down → container exits non-zero, does **not** generate. All synthetic material shredded afterward (`shred -u`; verify with `ls`).
- [ ] **Step 5: Commit** — `git add ca/entrypoint.sh` → `feat(ca): import external CA chain — pull, atomic validation, /pki seeding, durable marker`

---

### Task 4: API — `chainImport.ts` module + routes + rebootstrap guard + identity source

**Files:** Create `api/src/ca/chainImport.ts`, `api/src/ca/chainImport.test.ts`; modify `api/src/routes/ca.ts`

There is no existing test file for `routes/ca.ts` — unit tests target the pure module (TDD); route handlers follow the established rebootstrap pattern (`routes/ca.ts:700-820`) and are verified functionally in Task 7.

**`chainImport.ts` (write tests first):**

- [ ] **Step 1: Failing tests** in `chainImport.test.ts` (jest; temp-dir fs fixtures; follow `src/ca/enroll.test.ts` harness style):
  - `buildImportTriggerPayload({secretId, providerEndpoint, requestedBy})` → single-line JSON with exactly the four keys (schema above); `requestedAt` is a valid ISO timestamp.
  - `parseImportStatus('')`/missing file → `{ state: 'idle', detail: '' }`; `'running'` → running; `'done'` → done; `'failed provider unreachable'` → `{ state:'failed', detail:'provider unreachable' }`; `'failed-validation key-mismatch-root'` → `{ state:'failed-validation', detail:'key-mismatch-root' }`.
  - `readImportMarker()` → `null` when absent; `null` on corrupt JSON; parsed object on valid marker.
  - Path helpers honor per-call env overrides (e.g. `UNM_CA_IMPORT_DIR`) — module-level constants are the known anti-pattern here.
- [ ] **Step 2: Run tests, watch them fail** — `cd api && npx jest src/ca/chainImport.test.ts` → red.
- [ ] **Step 3: Implement `chainImport.ts`** to green: exported `CaImportMarker` + `ImportStatus` interfaces (schemas exactly as in the contract block above), `buildImportTriggerPayload`, `parseImportStatus`, `readImportMarker`, path helpers (`importTriggerPath()`, `importStatusPath()`, `importMarkerPath()`), `IMPORT_POLL_INTERVAL_MS = 2000`, `IMPORT_POLL_DEADLINE_MS = 150_000`. `readImportMarker` never throws (corrupt ⇒ null). Re-run jest → green.
- [ ] **Step 4: Routes** in `api/src/routes/ca.ts`, each mirroring the rebootstrap handler's middleware chain and error shape:
  - `POST /ca/import` — `requireAuth` + `requirePermission('ca:manage')` + `require2FA`. Body `{ secretId }` (UUID-checked). Pre-flight: `getSecretFields(secretId)` (from `api/src/secretsProvider.ts:418`) → provider unreachable ⇒ 502 `secrets provider unavailable`; `.type !== 'caChain'` ⇒ 400. Resolve endpoint via `resolveSecretsProvider()` (`.endpoint`). Write the trigger (remove stale status first). Poll `importStatusPath()` every 2 s up to 150 s: `done` → run the **same post-handling as rebootstrap** — `reissueIssuedWifiCerts()`, `issueRadiusServerCert({ restart: false })`, write the RADIUS restart marker, `recordCaAudit('ca-import', …)` — each post-step wrapped so its failure is reported, not fatal (mirror :798-830); respond `{ ok: true, identity, reissue, reissueError, serverCert, serverCertError, restartRequested, note }`. `failed-validation …` ⇒ 400 + audit + the fixed reason. `failed …`/timeout ⇒ 502/504 with `requestPending: true` + audit (the request stays for CA-side retry).
  - `GET /ca/import-status` — `requireAuth` + `requirePermission('ca:read')` → `{ status: ImportStatus, marker: CaImportMarker | null }`.
  - `POST /ca/import/remove` — `requireAuth` + `ca:manage` + `require2FA` + body `{ confirm: true }` (anything else ⇒ 400). No marker ⇒ 409. Otherwise remove the marker file; **the imported chain stays active** (regeneration is the existing rebootstrap's job) ⇒ respond `{ ok: true, note }`.
  - `POST /ca/rebootstrap` guard — at the top of the existing handler: `readImportMarker()` non-null ⇒ 409 `{ error: 'The CA is externally managed (imported chain). Re-import a new chain, or remove import mode first (POST /ca/import/remove).' }`.
  - `GET /ca/identity` (:80-99) — extend the response with `source: marker ? 'imported' : 'generated'` plus `importedAt`, `rootFingerprint`, `rootNotAfter`, `hasRootKey` from the marker (nulls when generated). Existing fields unchanged.
- [ ] **Step 5: Gates** — `cd api && npx tsc --noEmit -p tsconfig.json` → 0; `npx jest src/ca` → all green (existing 13 suites + new); `grep -n '\*\*\*' api/src/ca/chainImport.ts api/src/ca/chainImport.test.ts api/src/routes/ca.ts` → 0 matches.
- [ ] **Step 6: Commit** — `git add api/src/ca/chainImport.ts api/src/ca/chainImport.test.ts api/src/routes/ca.ts` → `feat(ca): chain-import API routes, rebootstrap guard, identity source fields`

---

### Task 5: OpenAPI spec for the three new routes

**Files:** Modify `openapi/unified-network-manager.openapi.yaml`

- [ ] **Step 1: Add paths** `/ca/import` (post), `/ca/import-status` (get), `/ca/import/remove` (post), documenting: request/response schemas, and the 403/409/502/504 responses in the same style as the rebootstrap docs (:11174-11225). Schemas: `CaImportRequest` (`secretId`, uuid), `CaImportStatusResponse` (`status.state` enum `idle|running|done|failed|failed-validation`, `status.detail`, `marker` ref), `CaImportMarker` (the six marker fields), `CaImportRemoveRequest` (`confirm`, boolean). Extend the `/ca/identity` response schema with `source` (enum `generated|imported`) + the four marker-derived nullable fields.
- [ ] **Step 2: Validator gate** — `NODE_PATH=/tmp/yamldeps/node_modules node validate-openapi.cjs` → exit 0, **paths=283**.
- [ ] **Step 3: Commit** — `git add openapi/unified-network-manager.openapi.yaml` → `feat(ca): document chain-import routes in OpenAPI spec`

---

### Task 6: Webapp — CA tab import card

**Files:** Modify `webapp/src/api/client.ts` (CaIdentity interface :2975, `caIdentity()` :6239), `webapp/src/pages/Radius.tsx` (CA tab ~:2444)

- [ ] **Step 1: client.ts** — extend `CaIdentity` with `source?: 'generated' | 'imported'`, `importedAt?: string | null`, `rootFingerprint?: string | null`, `rootNotAfter?: string | null`, `hasRootKey?: boolean | null`; add `CaImportStatus` interface + `caImport(secretId: string)` (POST `/ca/import`, long timeout — the route polls up to 150 s) + `caImportStatus()` (GET `/ca/import-status`) + `caImportRemove()` (POST `/ca/import/remove`), following the file's existing `apiFetch` idioms.
- [ ] **Step 2: Radius.tsx CA tab** — locate the existing rebootstrap UI first and **mirror its 2FA interaction flow** (the rebootstrap route takes `require2FA`; whatever token/flow it uses, reuse it verbatim):
  - Source badge next to the CA name: `generated` / `imported`; when imported show `rootNotAfter` (red when past, amber < 30 days) and, when `hasRootKey === false`, a persistent warning: "No root key collected — intermediate re-issue and disaster re-seed are disabled. Import a chain that includes the root key."
  - Import card (visible in both modes; the API refuses nothing here — importing over a generated CA is the replacement flow): secret picker listing `caChain` secrets (`api.secrets()` filtered by `type === 'caChain'` — the Secrets page renders the `caChain` form automatically from the provider's `/discover`, so the empty state just links there with a hint); "Import chain" button → confirm dialog stating the chain is replaced, clients get re-issued automatically, and the action needs 2FA → `caImport(secretId)` → progress/polling → result summary (reissue counts, server-cert status) or the fixed validation reason.
  - When `source === 'imported'`: show "Remove import mode" (confirm dialog → `caImportRemove()`) and note that re-bootstrap is blocked until then.
- [ ] **Step 3: Gates** — `cd webapp && npx tsc --noEmit` → 0; `grep -n '\*\*\*' webapp/src/api/client.ts webapp/src/pages/Radius.tsx` → 0 matches.
- [ ] **Step 4: Commit** — `git add webapp/src/api/client.ts webapp/src/pages/Radius.tsx` → `feat(webapp): CA tab chain-import card and identity source display`

---

### Task 7: Integration gates + dev-VM functional proof

**Files:** none new (verification task; fix-forward commits if gates expose defects)

- [ ] **Step 1: Full local gate battery:**
  ```
  cd api && npx tsc --noEmit -p tsconfig.json && npx jest src/ca && npm run build
  cd webapp && npx tsc --noEmit
  cd plugins/secrets-provider && npm run build
  NODE_PATH=/tmp/yamldeps/node_modules node validate-openapi.cjs        # paths=283
  node scripts/check-compose-sync.cjs
  sh -n ca/entrypoint.sh && sh -n radius/entrypoint.sh
  ```
- [ ] **Step 2: Surgical dev deploy** — on devvm, rebuild/recreate only `secrets-provider-plugin`, `unm-ca`, `api` with `--no-deps` (never whole-stack); wait for healthy. Run `scripts/ca-smoke.sh` **first** (it wipes the CA volumes and proves the turnkey path is untouched — must pass before any import test).
- [ ] **Step 3: Happy path** — generate a synthetic root+intermediate chain (test-only keys, restrictive perms); create the secret via the API (`POST /v1/secrets`, type `caChain`); `POST /ca/import`. Verify: status `done`; `GET /ca/identity` → `source: imported`, fingerprint matches the synthetic root; enrolled test client re-issued (new serial, same key/subject, chains to the imported root); RADIUS server cert re-issued and `openssl verify` passes against the imported root; `/data/ca/bundle.pem` rebuilt; **marker keyless check**: `docker exec … sh -c 'grep -c BEGIN /data/ca/import-mode'` → 0. ⚠ If `require2FA` blocks scripted admin JWTs, resolve how the existing CA e2e (`scripts/e2e-ca-wifi.ts`, **dev only**) satisfies it, or drive the UI on dev — do not weaken the middleware.
- [ ] **Step 4: Failure paths** — import a second secret with a deliberately mismatched intermediate key → 400 `failed-validation key-mismatch-intermediate`, original chain still serving; stop the plugin container → import attempt returns 502/`failed` cleanly, CA keeps serving; restart plugin → retry succeeds (request-retention behavior).
- [ ] **Step 5: Guard** — `POST /ca/rebootstrap` while imported → 409 with the refuse message; `POST /ca/import/remove` (confirm) → marker gone; rebootstrap then works again (turnkey regeneration).
- [ ] **Step 6: Disaster re-seed** — with import mode active again: wipe the `/pki` volume contents, restart `unm-ca` → container re-seeds from the secret (same fingerprint, no fresh CA). Then repeat with the plugin stopped → container exits non-zero and does not generate; bring the plugin back → it recovers on restart.
- [ ] **Step 7: Hygiene** — shred all synthetic keys/certs on devvm and locally (`shred -u`; confirm with `ls`); confirm no PEM material in `/data/ca` beyond the public cert mirrors; report results to the user with fingerprints/serials only (metadata, never keys).
- [ ] **Step 8: Commit (only if fix-forward changes were needed)** — explicit paths, Conventional Commit.

---

## Out of scope (deliberately)

- DN templates (spec §4) → Plan B, written after this lands.
- Switching an imported CA back to generated *and wiping it* — `import/remove` + the existing rebootstrap compose the safe two-step; no destructive one-click.
- Root-expiry remediation (cannot extend an external trust anchor) — surfaced, not solved (spec §3.4).
- mTLS transport for the pull (plugins are `tlsLive=f`; `pluginAxios`/`requirePluginKey` would need a client cert the CA container doesn't have pre-import). If the secrets plugin ever enrolls TLS, revisit — the status vocabulary already reports the failure cleanly.

## Self-review (per writing-plans skill)

- Every task ends in an independently verifiable artifact with its own gate; Tasks 1-2 are prerequisites consumed by 3; 4-6 depend on 3's file contract; 7 integrates.
- The trigger/marker/status schemas appear once (contract block) and are cross-referenced by Tasks 3/4/5/6 — no drift.
- Review-focus modes 1-5 each map to at least one automated or scripted test.
- Scope: one PR, one subsystem (import), templates explicitly deferred.
