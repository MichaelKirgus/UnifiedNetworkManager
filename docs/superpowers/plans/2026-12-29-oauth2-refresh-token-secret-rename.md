# OAuth2 Refresh Token Secret Type Rename — Implementation Plan

> **Required sub-skill:** using **superpowers:executing-plans** (native, in-session) — user authorized at handoff 2026-12-29 ("native, go").
> **Spec:** none — small refactor; design agreed in session 2026-12-29 ("option 3"). Rationale + flagged decisions recorded below.

**Goal:** replace the vendor-named secret type `scpRefreshToken` ("netcup SCP Refresh Token") in the built-in secrets provider with the generic `oauth2RefreshToken` ("OAuth2 Refresh Token"), restoring the rule that the provider declares only generic credential shapes — netcup auto-refresh behavior unchanged.

**Architecture:** a secret type is a field-schema container only (`{type, label, fields}` in the provider's `SECRET_TYPES`); all netcup-specific logic (Keycloak realm "scp" token exchange, in-process cache, retry) lives in the netcup-scp plugin, which dispatches auth mode by **field name** (`refreshToken` vs `apiKey`), never by type string. The rename is therefore: declaration swap + consumer reference sweep + one prod row migration (operator SQL; prod tally 2026-12-29 via read-only MCP, verified against the full untruncated response (single occurrence of the type string; no pagination fields): exactly **1 row**, id `b20d4e49-b079-47bf-a98c-c65a64f58c0e`, label "netcup SCP API Key", owner `admin`).

**Tech stack:** TypeScript (plugin packages), plugin-test-kit contract suite (plain Node — runs the **built** plugin) + jest unit tests (netcup-scp), operator psql for the one-row data migration.

**Base:** worktree `/opt/data/UnifiedNetworkManager-wt/oauth2-refresh-token-type`, branch `refactor/oauth2-refresh-token-type` @ `origin/main` (2a1a289b — fast-forwarded 2026-12-29; the 3 intervening commits are docs/CI only, verified no overlap with touched files). Provision per skill `unm-local-dev` (build `packages/plugin-sdk` first — both plugins depend on it via `file:../../packages/plugin-sdk`; `npm install --legacy-peer-deps` in each touched plugin). The contract-suite runner tests the **built** plugin (`dist/src/index.js`): `npm run build` in each touched plugin before every kit run — rebuild after every src edit; `test/config.mjs` edits need no rebuild (interpreted by the runner). The shared checkout `/opt/data/UnifiedNetworkManager` sits on another session's branch — never switch branches there; work only in this worktree.

## Design rationale (why this is safe)

- **Origin:** commit `1219f294` (2026-10-27) added `scpRefreshToken` for netcup OAuth2 auto-refresh. The type exists because (a) the plugin dispatches credential mode by field name — a refresh token stored in `apiKeyNoSecret`'s `apiKey` field would be sent as a static Bearer token and fail auth; (b) the declared type drives the Secrets page create/edit form and the device credential picker (`requiredSecretTypes`).
- **The vendor name was never functionally required:** the type is a static literal; the token endpoint, `client_id 'scp'`, exchange/retry/cache all live in `plugins/netcup-scp/src/client/scpClient.ts`. It is the only vendor-named type among the 12 declared (others: apiKey, apiKeyNoSecret, usernamePassword, snmp, wireguardKeyPair, tunnelPsk, wireguardPsk, openvpnProfile, sshKeyPair, dockerTls, caChain — all generic/technology-level).
- **Runtime independence verified:** netcup `resolveCredentials()` reads `credentials['apiKey']` / `credentials['refreshToken']` — never the type string. Device bindings store the secret **id**, not the type; the API's `POST /secrets` accepts any type string (documented type-validation gap). No runtime read keys on `scpRefreshToken`/`oauth2RefreshToken` specifically: the two API sites that branch on `secret.type` — the legacy apiKey shim in `api/src/workers/telemetry.ts:299` and `pickRadiusSharedSecret` in `api/src/radius/radiusConfig.ts` — handle both ids via their default/else branches, unchanged by this rename. The type string affects only: Secrets page form rendering, credential-picker filtering, and the `/discover` advertisement.

## Global Constraints

- **Commits are user-gated.** Standing rule: no commit without explicit authorization (e.g. standalone "Commit."). Commit steps below are checkpoints — **ask before executing them**. Never `git add -A`; stage explicitly by path. House doc-first: the plan doc itself is committed first as its own commit on the branch (`git add docs/superpowers/plans/2026-12-29-oauth2-refresh-token-secret-rename.md` → `docs(plan): oauth2 refresh-token secret rename`), before Task 1's code commit.
- **Field name `refreshToken` does NOT change** (D3) — in the declaration, in test fixtures, and inside the existing prod row's encrypted ciphertext.
- **No OpenAPI change:** `type` is a free-form string in `openapi/unified-network-manager.openapi.yaml` (verified: no enum; `scpRefreshToken` appears nowhere under `openapi/`). No request/response contract changes.
- **No DB schema change:** `secrets.type` is a free-form column; the migration is data-only (one UPDATE). No managed-migrations dir exists in the repo.
- **No webapp change:** forms/pickers render from the provider's discovered `secretTypes` + the plugin's `requiredSecretTypes`; no hardcoded type references (verified by grep).
- **Tests:** netcup-scp **contract suite** = plugin-test-kit: `cd plugins/netcup-scp && npm run build`, then from repo root `node packages/plugin-test-kit/bin/run.mjs netcup-scp` — NOT `npm test` (that runs jest unit tests only; the kit is the 28-check suite in `test/config.mjs`). Jest unit tests are complementary: `cd plugins/netcup-scp && npm test`. Plugin typecheck `npx tsc --noEmit` per touched plugin. API change is comment-only → `cd api && npx tsc --noEmit` suffices (no jest sweep; zero runtime delta — note in the commit message). If any jest run is needed elsewhere: `--maxWorkers=2` (8 GiB cgroup).
- **Grep gate (Task 3):** `git grep -in 'scpRefreshToken'` and `git grep -in 'netcup SCP Refresh'` must return zero hits outside this plan doc.

## Flagged decisions (proposed defaults — approval is one read)

- **D1 — Clean cut, no deprecated alias.** Remove `scpRefreshToken` from `SECRET_TYPES` in the same change that adds `oauth2RefreshToken`; migrate the single prod row via operator SQL after deploy. Rationale: exactly 1 prod row, user-controlled deploy timing; an alias keeps the rule violation alive until cleanup. Cost if wrong: between image deploy and SQL the row shows its raw type id ("scpRefreshToken") and its edit form renders the "owning provider not reachable" warning with zero field inputs (label/expiry still editable; stored fields preserved in state) — create-mode forms fall back to the first declared type, and the picker doesn't offer the old type for new bindings. Normalizes once the SQL runs; device auth unaffected throughout.
- **D2 — New id `oauth2RefreshToken`, label "OAuth2 Refresh Token".** Describes the shape (single password field `refreshToken` holding an OAuth2 refresh token from any authorization server), reusable by future OAuth2 vendors. Alternative `refreshToken` collides with the field name. Cost if wrong: cosmetic — another rename later.
- **D3 — Field name `refreshToken` unchanged.** It is both the plugin's mode-dispatch key and the JSON key inside the existing prod row's encrypted ciphertext. Cost if wrong: prod netcup device auth fails until fixed — do not touch.
- **D4 — Rule enforcement via code comment, not a new test harness.** `plugins/secrets-provider` has no test infrastructure (no test script/files on origin/main); adding jest for one static-literal guard is disproportionate. The rule sentence goes in the `SECRET_TYPES` doc comment; the kit's T2 descriptor validation (Task 1 Step 3) structurally validates the renamed declaration post-build. Cost if wrong: a future vendor-named type could be added without CI catching it — advisory only. Opt-in alternative: a minimal jest declaration-guard test, if you want it.

## Review focus (failure modes most likely to bite)

1. **Existing netcup device binding keeps working across the rename** — bindings store the secret id; the plugin dispatches by field name; no runtime read keys on the type string (the two API sites that branch on `secret.type` use default/else branches — see design rationale). — Task 2 (contract-suite refresh-mode checks pass unchanged + new `/discover` pin).
2. **Prod row migration ordering** — code deploys before SQL; between the two the row is temporarily undeclared (cosmetic Secrets-page gap); after SQL everything is consistent. — Task 4 runbook (ordered steps + verification).
3. **Stale references anywhere** — any remaining `scpRefreshToken` / "netcup SCP Refresh Token" string in code, tests, docs, or UI copy. — Task 3 grep gate.
4. **RADIUS shared-secret picker unaffected** — `pickRadiusSharedSecret`'s default branch handles any single-field type; the field map is identical post-rename; comment-only touch. — Task 3 (comment accuracy; reasoning recorded).
5. **Secrets page still renders the type for manual creation** — the new entry must keep the exact field schema (`refreshToken` / password / secret / required); the form is driven from `/discover`. — Task 1 (declaration diff review + typecheck) and Task 4 step 3 (UI verification).

---

### Task 1: Rename the declared type in secrets-provider

**Files:**
- Modify: `plugins/secrets-provider/src/index.ts` (the `scpRefreshToken` block, ~lines 61–71 on origin/main)

**Interfaces:**
- Produces: type id `oauth2RefreshToken` (Task 2's `requiredSecretTypes` references it); label "OAuth2 Refresh Token"; field schema unchanged: `{ name: 'refreshToken', label: 'Refresh Token', input: 'password', secret: true, required: true }`.

- [ ] **Step 1: Provision** (if not already): build `packages/plugin-sdk`; `npm install --legacy-peer-deps` in `plugins/secrets-provider` (per skill `unm-local-dev`).
- [ ] **Step 2: Replace the entry** — swap `type: 'scpRefreshToken'` / label for the following, and replace the 4-line netcup comment with a generic one plus the rule sentence (D4):

```ts
  {
    // Generic OAuth2 refresh token — a single password field holding the
    // refresh token from an OAuth2 authorization server. The consuming plugin
    // exchanges it for short-lived access tokens on demand (e.g. netcup SCP's
    // Keycloak realm "scp"); the secret only lapses when the refresh token
    // goes unused (~30 days for netcup).
    type: 'oauth2RefreshToken',
    label: 'OAuth2 Refresh Token',
    fields: [
      { name: 'refreshToken', label: 'Refresh Token', input: 'password', secret: true, required: true },
    ],
  },
```

  Add to the `SECRET_TYPES` doc comment above the list: *"Rule: every type declared here must be a generic credential shape — no vendor- or product-named types; vendor-specific auth logic (token endpoints, exchanges, retries) lives in the consuming plugin."*
- [ ] **Step 3: Typecheck + descriptor smoke** — `cd plugins/secrets-provider && npx tsc --noEmit` (expected: clean), then `npm run build` and from repo root `node packages/plugin-test-kit/bin/run.mjs secrets-provider` — the kit's T1 (healthz) + T2 (/discover validation) must pass, proving the renamed declaration still yields a structurally valid descriptor. (No test script exists for this package — verified from its package.json; the semantic pin is Task 2's `/discover` check.)
- [ ] **Step 4: Commit (user-gated)**

```bash
git add plugins/secrets-provider/src/index.ts
git commit -m "refactor(secrets): replace vendor-named scpRefreshToken with generic oauth2RefreshToken"
```

### Task 2: netcup-scp consumer update + contract-suite `/discover` pin (TDD)

**Files:**
- Modify: `plugins/netcup-scp/test/config.mjs` (refresh-mode section, ~line 197)
- Modify: `plugins/netcup-scp/src/index.ts` (~:177–180 comment + `requiredSecretTypes`; ~:219 doc comment; ~:228 error string)
- Modify: `plugins/netcup-scp/src/monitoring.ts` (~:321 error string)
- Modify: `plugins/netcup-scp/src/client/scpClient.ts` (~:297 comment)
- Modify: `plugins/netcup-scp/docs/README.md` (~:8, :19, :33)

**Interfaces:**
- Consumes: Task 1's type id `oauth2RefreshToken`.
- Produces: `/discover` advertises `requiredSecretType: 'apiKeyNoSecret'` and `requiredSecretTypes: ['apiKeyNoSecret', 'oauth2RefreshToken']` (the API's `getRequiredSecretTypes` — `api/src/secretsProvider.ts` — and the webapp picker read these; re-fetched live by the API, never persisted).

- [ ] **Step 1: Write the failing check (RED)** — in `config.mjs`'s refresh-mode section (next to the :197 comment), following the existing `rec.check('X', …)` pattern, add a `/discover` pin: fetch `${url}/discover` (`url` is in scope inside `extraChecks`; the kit also passes the parsed `discover` payload — either form works) → assert `requiredSecretTypes` deep-equals `['apiKeyNoSecret', 'oauth2RefreshToken']` and `requiredSecretType === 'apiKeyNoSecret'`.
- [ ] **Step 2: Run → RED** — `cd plugins/netcup-scp && npm run build`, then from repo root `node packages/plugin-test-kit/bin/run.mjs netcup-scp` (the kit runs the built plugin; config.mjs itself is interpreted — no rebuild needed for later check edits). Expected: the new check FAILS (plugin still declares `scpRefreshToken`) while every pre-existing check passes — config.mjs carries 28 `rec.check` sites at 2a1a289b plus the kit-internal checks; none may regress. (The historical "20/20" from `1219f294` predates later additions — do not trust it as the expected total.)
- [ ] **Step 3: Update the plugin (GREEN)**
  - `src/index.ts`: `requiredSecretTypes: ['apiKeyNoSecret', 'oauth2RefreshToken']` — keep the legacy `requiredSecretType: 'apiKeyNoSecret'` line (declare-both rule, `docs/PLUGIN-DEVELOPMENT.md:419`); update the discovery comment and the `resolveCredentials` doc comment (`scpRefreshToken` → `oauth2RefreshToken`).
  - `src/index.ts` error string (~:228), pinned exactly: `'Missing SCP credential — bind either an "API Key (without secret)" containing a static access token, or an "OAuth2 Refresh Token" secret (preferred: it auto-refreshes and only lapses after ~30 days of non-use).'`
  - `src/monitoring.ts` (~:321): replace `the "netcup SCP Refresh Token" secret` with `the "OAuth2 Refresh Token" secret` (rest of the template literal unchanged).
  - `src/client/scpClient.ts` (~:297) and `test/config.mjs` (~:197): comment-only `scpRefreshToken` → `oauth2RefreshToken`.
  - `docs/README.md`: :8 → `- **Secret types:** *OAuth2 Refresh Token* (preferred, auto-refreshing) or *API Key (without secret)* (static access token)`; :19 → `…into an UNM secret of type **OAuth2 Refresh Token**`; :33 → `| Secret | *OAuth2 Refresh Token* (preferred) **or** *API Key (without secret)* containing a static access token |`.
- [ ] **Step 4: Suite → GREEN** — `cd plugins/netcup-scp && npm run build` (the kit runs `dist/` — rebuild after the src edits), then `node packages/plugin-test-kit/bin/run.mjs netcup-scp`: all checks green including the new `/discover` pin; the refresh-mode exchange / exchanged-token-carriage / cache-reuse checks pass unchanged. Then `npm test` (jest unit) and `npx tsc --noEmit` clean.
- [ ] **Step 5: Commit (user-gated)**

```bash
git add plugins/netcup-scp/src/index.ts plugins/netcup-scp/src/monitoring.ts plugins/netcup-scp/src/client/scpClient.ts plugins/netcup-scp/test/config.mjs plugins/netcup-scp/docs/README.md
git commit -m "refactor(netcup-scp): bind generic oauth2RefreshToken secret type"
```

### Task 3: Comment sweep + repo-wide grep gate

**Files:**
- Modify: `api/src/radius/radiusConfig.ts` (~:103, `pickRadiusSharedSecret` doc comment)

- [ ] **Step 1: Update the comment** — example list `apiKeyNoSecret (apiKey), tunnelPsk (psk), scpRefreshToken (refreshToken) …` → `… oauth2RefreshToken (refreshToken) …`. Comment-only: the function's default branch already handles any single-field type; no behavior change.
- [ ] **Step 2: API typecheck** — `cd api && npx tsc --noEmit`. Expected: clean (comment-only change; no jest sweep needed — zero runtime delta; note this in the commit message).
- [ ] **Step 3: Grep gate** — from the worktree root: `git grep -in 'scpRefreshToken'` and `git grep -in 'netcup SCP Refresh'`. Expected: zero hits outside `docs/superpowers/plans/2026-12-29-oauth2-refresh-token-secret-rename.md` (this plan). Any hit = fix it in the owning task before proceeding.
- [ ] **Step 4: Commit (user-gated)**

```bash
git add api/src/radius/radiusConfig.ts
git commit -m "docs(api): update radiusConfig secret-type example comment"
```

### Task 4: Prod rollout runbook (operator — user runs; nothing committed)

Ordered steps; **code first, data second**:

- [ ] **Step 1:** Build + deploy the `secrets-provider` and `netcup-scp` plugin images per the house release process (skill `unm-release-prod`).
- [ ] **Step 2:** Migrate the single prod row on the UNM core DB (user-side, KIRGUSBANDE):

```sql
-- pre-flight: list the actual rows and reconcile against the expected tally
-- (1 row: id b20d4e49-b079-47bf-a98c-c65a64f58c0e, label "netcup SCP API Key");
-- if the rows differ, stop and re-scope D1 before updating:
SELECT id, type, label FROM secrets WHERE type = 'scpRefreshToken';
-- type-wide on purpose (migrates stragglers too); expect UPDATE 1 when the tally matches:
UPDATE secrets SET type = 'oauth2RefreshToken' WHERE type = 'scpRefreshToken';
-- verify:
SELECT type, count(*) FROM secrets WHERE type IN ('scpRefreshToken', 'oauth2RefreshToken') GROUP BY type;
```

- [ ] **Step 3: Verify in the UNM UI** — Secrets page lists the row ("netcup SCP API Key") under type **OAuth2 Refresh Token** with the edit form rendering the Refresh Token field; the netcup device's credential picker offers both "API Key (without secret)" and "OAuth2 Refresh Token"; the netcup device's monitoring health stays `ok` (refresh exchange still working). Note: the Secrets-page type list comes from the API's provider cache (TTL ≤ 5 s, `api/src/secretsProvider.ts:29`), while the credential picker is fetched live — if the form still shows the old type right after deploy, re-check after a few seconds before investigating.
- [ ] **Step 4: Rollback note** — only if the new images misbehave: revert both plugin images **and** `UPDATE secrets SET type = 'scpRefreshToken' WHERE type = 'oauth2RefreshToken';` **together** — reverting only the images leaves the row as `oauth2RefreshToken` (undeclared by the old provider), reverting only the SQL leaves it as `scpRefreshToken` (undeclared by the new provider); either half alone strands the row's edit-form rendering until the other half is reverted. Device auth is unaffected by the type string either way.

## Out of scope

- No new test harness for `plugins/secrets-provider` (none exists; D4 — declaration is a static literal).
- No webapp, OpenAPI, or DB-schema changes (verified: free-form `type`, no hardcoded references, no enums).
- No change to the other 11 declared secret types.
- The prod row's label ("netcup SCP API Key") stays — user-owned cosmetic.
- Unmerged `feat/netcup-dns-plugin` branch: re-verified at 2a1a289b — its diff vs origin/main does not touch any renamed file — the merge takes this branch's versions cleanly; no action needed here.
- No `docs/PLUGIN-DEVELOPMENT.md` change: no natural home for the rule note (only the discovery-table rows at :418–419); the rule is recorded in the provider's `SECRET_TYPES` comment instead.

## Implementation notes (deviations from plan text)

- 2026-12-29 execution (native, superpowers:executing-plans): Tasks 1–3 complete and verified; nothing committed yet (user gate). Ledger: `.superpowers/sdd/2026-12-29-oauth2-refresh-token-secret-rename/progress.md` (gitignored).
- Contract-suite counts: netcup-scp baseline at 2a1a289b = **43 passed / 0 failed / 2 skipped** (kit-internal + config.mjs checks); with the new `/discover` pin, GREEN = **44 passed / 0 failed / 2 skipped**. The historical "20/20" from `1219f294` indeed predates later additions. RED observed exactly as planned: 43 passed / 1 failed (the new pin failing on `requiredSecretTypes=["apiKeyNoSecret","scpRefreshToken"]`).
- Task 2's `/discover` pin uses the fetch form (`GET ${url}/discover`) — one of the two forms the brief allowed; exact-order deep-equal via `JSON.stringify` comparison.
- Provisioning side effect: `npm install --legacy-peer-deps` in `plugins/secrets-provider` re-synced its `package-lock.json` metadata (ssh2/typescript/ws ranges vs package.json); restored with `git restore` — deliberately NOT part of the branch (ledgered ruling; can be redone as a separate chore commit).
- D1–D4: proposed defaults exercised as recorded rulings (clean cut; naming as planned; field name `refreshToken` frozen; generic-types rule via doc comment only).
- Env note: container node v26.15.1 vs engines `>=24 <25` — npm EBADENGINE warnings only; all builds/tests green.
- Final whole-branch review (fresh read-only reviewer, 2026-12-29): **VERDICT ship** — all axes clean; one nit declined (the `/discover` pin re-fetches over HTTP although the kit also passes a parsed payload — the fetch form is sanctioned here and pins the live endpoint; no change). The plan reviewer's earlier findings were folded into this doc (D1 window wording, runtime-read precision, runbook pre-flight/cache/rollback fixes).