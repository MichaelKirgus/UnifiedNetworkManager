# Action Retention Policy for Repo-Writing Actions — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every UNM action (or scheduled automation) that WRITES to the central file repository gains an optional "retention policy" selector, so the user chooses which retention-policy template is assigned to the stored file at creation time — with the existing default-policy resolution unchanged when no choice is made.

**Architecture:** The API already persists `repo_files.retentionPolicyId` (arg on `addRepoFile`, `api/src/fileRepo.ts:317`) and enforces policies with the hourly sweep (`workers/fileRepoRetention.ts`); the internal plugin upload route already computes a policy from the global default setting (`resolveDefaultPolicyId`, `api/src/routes/files.ts:423`). This plan extends that exact seam: the SDK client learns to target a policy on upload (new `x-file-retention-policy` header), the internal `/plugin/files` route accepts it with strict validation (explicit beats default; unknown id is a hard 400), and every repo-writing action declares an optional `retentionPolicyId` input rendered by the webapp's SchemaForm as a dynamic select fed from `GET /files/retention-policies` (permission relaxed to any authenticated session, mirroring the `GET /files/providers` relaxation). Read paths, the sweep worker, the Files-page assignment UI, and the `retentionSweep` internal action need NO change — enforcement already exists; this plan only wires per-task ASSIGNMENT.

**Tech Stack:** TypeScript (Node), Express API (drizzle/Postgres), React webapp (react-query, jest+jsdom), jest+ts-jest per package/plugin.

**Spec:** No formal spec document — the originating request (2026-12-28): *"We need the option to define in actions and schedules page also an retention policy if for example i add an periodic backup tasks. we can define the file repo plugin instance, but we need also to define the retention policy…"* Resolved scope (user decision, 2026-12-28): **device config backups (repo files) first**; retention for the internal "Backup UNM database" action (`backups` table — no retention concept exists there) is an explicit follow-up, OUT of this plan. The precedent contract is the just-merged file-repo instance selection (`docs/superpowers/plans/2026-12-18-file-repo-instance-selection.md`) — naming, strictness, and failure semantics mirror it 1:1. Resolved design decisions are recorded under **Global Constraints** (including the flagged-decision rulings) and inline.

## Scope — what is and isn't in scope

**IN (the nine actions that already declare `FILE_REPO_PROVIDER_INPUT` — the identical set gets `retentionPolicyId`):**

| Surface | Action / code (line anchors verified at base 023b9fe4) |
|---|---|
| Plugin action | `opnsense config.backup.download` (`plugins/opnsense/src/actions/configBackup.ts` — id :56, input :67, upload :124, fail-branch :128) |
| Plugin action | `shelly.config.backup` (`plugins/shelly/src/actions.ts` — id :199, input :210, upload :227) |
| Plugin action | `ix-truenas config.backup.download` (`plugins/ix-truenas/src/actions.ts` — id :482, input :496, upload :563) |
| Plugin action | `lancom-lcos config.backup.download` (`plugins/lancom-lcos/src/actions/registry.ts` — id :338, input :349, upload :383) |
| Plugin action | `lancom-lx config.backup.download` (`plugins/lancom-lx/src/actions.ts` — id :1527, input :1538, upload :1556) |
| Plugin action | `lancom-lx firmware.update` repo fleet-cache upload (`plugins/lancom-lx/src/actions.ts` — id :1820, input :1838, cache upload :1955) + rollback-step inheritance (`plugins/lancom-lx/src/plan.ts:42-50`) |
| Plugin action | `mikrotik-routeros config.backup.download` (`plugins/mikrotik-routeros/src/actions/backup.ts` — id :38, input :49, upload :78, details :87, fail-branch :91) |
| Plugin action | `mikrotik-swos swos.backup.download` (`plugins/mikrotik-swos/src/actions/registry.ts` — id :142, input :153, upload :164) |
| Plugin action | `wled.config.backup` (`plugins/wled/src/actions.ts` — id :245, input :256, upload :273) |

**OUT (deliberately unchanged — record in docs):**
- **Internal "Backup UNM database" action** (`kind: 'backup'`, `destination: 'repo'`) — writes the `backups` table, which has NO retention concept. Follow-up feature: `backups.retentionPolicyId` + sweep extension + Backups-page UI. `InternalAction`/`InternalActionEditor` untouched here.
- **Public `POST /files`** (manual webapp upload) — gets NO retention header; manual files stay "no policy → kept forever" unless assigned on the Files page (the documented intent at `routes/files.ts:418-421`).
- **Read paths** (`config.restore`, ISO/firmware consumption) — policy assignment does not affect reads; nothing to select.
- **Sweep worker + `retentionSweep` internal action + hourly cadence** — enforcement already exists and is unchanged.
- **Files-page policy CRUD, per-file assignment (`PATCH /files/:id/retention`), bulk apply** — unchanged.
- **`daily-config-backup` automation templates** (`api/src/automations/templates.ts` + plugin `/discover` payloads): keep `input: {}` → default resolution. Users pick a policy by editing the rule (Task 3 makes the picker appear there).
- **Default-policy setting** (`fileRepoDefaultRetentionPolicyId` + Settings `retentionPolicyPicker`) — unchanged; remains the fallback when an action chooses nothing.

## File Structure

- `packages/plugin-sdk/src/fileRepo.ts` — `RETENTION_POLICY_INPUT` fragment; `upload` meta `retentionPolicyId` → `x-file-retention-policy` header; `FileRepoEntry.retentionPolicyId`.
- `packages/plugin-sdk/src/types.ts` — widen `InputSchemaProperty.dynamicOptions` union.
- `packages/plugin-sdk/src/index.ts` — re-export the fragment.
- `api/src/fileRepoRetention.ts` — new `resolveUploadPolicyId()` (explicit-vs-default resolution + strict 400).
- `api/src/routes/files.ts` — `readRetentionPolicyHeader()`; `pluginFileUploadHandler` wiring; `RetentionError` catch branch; `GET /files/retention-policies` → `requireAuth`.
- `webapp/src/api/client.ts` — widen the `InputSchemaProperty.dynamicOptions` mirror.
- `webapp/src/components/SchemaForm.tsx` — `RetentionPolicySelect` + the `Field` branch.
- The eight plugin files + `plugins/lancom-lx/src/plan.ts` (Task 4).
- `docs/PLUGIN-DEVELOPMENT.md`, `docs/PLANS-AUTOMATIONS.md` (Task 5).
- Tests: `packages/plugin-sdk/src/fileRepo.test.ts` (extend), `api/src/fileRepoRetention.upload.test.ts` (new), `webapp/src/components/SchemaForm.test.tsx` (extend), per-plugin action tests (extend).

## Global Constraints

- Worktree: `/opt/data/UnifiedNetworkManager-wt/action-retention-policy` on branch `feat/action-retention-policy` (base 023b9fe4 = origin/main). The shared checkout `/opt/data/UnifiedNetworkManager` sits on another session's branch — never switch it. This plan file lands with Task 1's commit (already listed in that task's `git add`).
- **Naming (locked):** action input key `retentionPolicyId`; SDK export `RETENTION_POLICY_INPUT`; schema marker `dynamicOptions: 'retentionPolicies'`; upload header `x-file-retention-policy`; SDK entry field `FileRepoEntry.retentionPolicyId: string | null` (REQUIRED, mirrors `providerId`); action-result details key `repoRetentionPolicyId`. No new internal endpoints — plugins pass the value through; the API is the only validator.
- **Selection semantics (locked):** absent/empty `retentionPolicyId` → today's default resolution (`resolveDefaultPolicyId`: global setting → enabled → matchers fit) unchanged. Explicit id that exists → assigned AS-IS: matchers bypassed, `enabled` NOT required (a disabled policy is assignable; the sweep skips it until re-enabled). Explicit id that does not exist → **hard 400 `Retention policy "<id>" not found`, never silent fallback**. Identical content already in the repo (global sha256 dedupe) → no new row, the EXISTING row keeps its policy; the result reports the row's ACTUAL `retentionPolicyId`.
- **Action failure semantics (locked):** the per-plugin `if (providerId)` hard-fail branch stays byte-for-byte and keeps priority; a parallel `if (retentionPolicyId)` branch follows it (same shape, message names the policy). When NEITHER is set, today's best-effort/warning behavior is preserved exactly. Exception: `lancom-lx firmware.update` repo store stays best-effort even when explicit (the flash is primary, the store is a cache) — an explicit-policy rejection is reported as `details.repoStoreWarning`, never fails the flash.
- Git hygiene: never `git add -A` — stage files explicitly by path. Commit per task (plan approval = commit authorization); push only on separate explicit instruction.
- SDK change discipline: after editing `packages/plugin-sdk`, run `npm run build` there AND refresh the file:-linked `node_modules/@unm/plugin-sdk` copies in every touched plugin before running that plugin's tests (stale dist = bogus TS errors).
- No new dependencies anywhere.
- Test fixtures: benign placeholder strings only — never token/credential-shaped literals.
- OpenAPI: NO yaml change expected — `/plugin/files` is an internal (plugin-auth) route not present in the spec, and the `RepoFileEntry` schema already declares `retentionPolicyId` (yaml :18103). `node validate-openapi.cjs` still runs as the parity gate.

### Flagged decisions (rulings — approval is one read)

1. **Explicit policy bypasses the matchers.** Rationale: category/namePattern matchers gate AUTOMATIC assignment (the global default setting) and bulk backfill; an explicit user choice wins. Cost if wrong: a policy whose category doesn't fit lands on files the user didn't picture — but they picked it deliberately, and the Files page can reassign any file.
2. **A disabled policy is explicitly assignable.** Rationale: mirrors the Files-page per-file picker (`setFileRetentionPolicy` validates existence only); the sweep skips disabled policies, so files simply wait. Cost if wrong: user picks a disabled policy, wonders why nothing is deleted — the picker renders `(disabled)` on such options to signal it.
3. **`FileRepoEntry.retentionPolicyId` is required (`string | null`), not optional.** Rationale: mirrors `providerId`; the API always returns it (yaml :18103); optional invites undefined-vs-null confusion. Cost if wrong: every stub fixture constructing a `FileRepoEntry` across SDK + plugin tests must add the field (mechanical, enumerated in Task 1/4 steps).
4. **Public `POST /files` gets no retention header.** Rationale: manual webapp uploads stay policy-less by documented intent; assignment for manual files lives on the Files page. Cost if wrong: an API power-user wanting upload-time assignment on a manual upload must PATCH after — one extra call, acceptable.
5. **The strict 400 lives in `resolveUploadPolicyId` (`fileRepoRetention.ts`), not in `addRepoFile`.** Rationale: `addRepoFile` stays a dumb persister (it already persists whatever policy id it is given, :317); the explicit-vs-default decision is route-level, and the helper is unit-testable without HTTP. Cost if wrong: a FUTURE caller passing `retentionPolicyId` straight to `addRepoFile` bypasses validation — only the plugin route passes a policy today; the docs task calls this out.

## Review Focus

Input classes the request implies that no single task's happy-path test covers — each is pinned by the named test:

1. **Deleted/unregistered policy saved in a rule (stale input or hand-edit)** → the run must fail loudly with the 400 naming the policy, never silently keep files forever. → Task 2 (`resolveUploadPolicyId` 400 test + handler test) + Task 4 (explicit-rejection test per plugin).
2. **Disabled policy explicitly chosen** → assignment succeeds (user intent); the sweep skips it until re-enabled. → Task 2 (disabled-assignable test).
3. **Duplicate content already stored (global sha256 dedupe, possibly in a DIFFERENT instance)** → no new row, no reassignment; the action result reports the EXISTING row's actual policy. → Task 1 (entry passthrough test) + Task 2 (dedupe handler test) + Task 4 (`details.repoRetentionPolicyId` assertion).
4. **No retention policies defined at all** → the webapp picker renders the hint instead of an empty select; an action without the input keeps default resolution byte-for-byte. → Task 3 (empty-list render test) + Task 2 (null-when-no-default test).
5. **BOTH `providerId` and `retentionPolicyId` explicit, and the upload is rejected** → the PROVIDER branch fires first (message names the instance); the retention branch must never misattribute a provider failure. → Task 4 (dual-selection test).
6. **Legacy local-volume deployment (no fileRepo plugin registered) with a policy chosen** → policy assignment is provider-independent: the local row still carries it. → Task 2 (local-path insert carries the resolved policy).

---

### Task 1: SDK — policy targeting on upload, entry field, shared input fragment, marker widening

**Files:**
- Modify: `packages/plugin-sdk/src/fileRepo.ts` (`FileRepoEntry` :34-52, `upload` meta :102-106, header block :170-180, new fragment after `FILE_REPO_PROVIDER_INPUT` :68-74)
- Modify: `packages/plugin-sdk/src/types.ts:432` (`dynamicOptions` union)
- Modify: `packages/plugin-sdk/src/index.ts:66` (re-export)
- Test: `packages/plugin-sdk/src/fileRepo.test.ts` (extend — the stub-server pattern from the instance-selection work is already there)

**Interfaces:**
- Consumes: nothing (foundation task).
- Produces (Tasks 2-5 build on these exact names):
  - `FileRepoClient.upload(data, meta, timeoutMs?)` — `meta` gains optional `retentionPolicyId?: string`; when set, the client sends header `x-file-retention-policy: <id>` on `POST /plugin/files`.
  - `FileRepoEntry.retentionPolicyId: string | null` (new REQUIRED field — the API always returns it; flagged decision 3).
  - `export const RETENTION_POLICY_INPUT: InputSchemaProperty` — exactly `{ type: 'string', label: 'Retention policy', description: 'Retention policy assigned to the stored file. Leave empty for the system default (global retention setting).', dynamicOptions: 'retentionPolicies' }`.
  - `InputSchemaProperty.dynamicOptions?: 'fileRepoProviders' | 'retentionPolicies'` (types.ts — widen the union; update its doc comment to name both markers).

- [ ] **Step 1: Write the failing test** — extend `fileRepo.test.ts`:
  - stub server records request headers; `upload(Buffer.from('x'), { name: 'n', retentionPolicyId: 'pol-1' })` → stub saw `x-file-retention-policy: pol-1`; the returned entry carries `retentionPolicyId` from the stub response.
  - upload WITHOUT `meta.retentionPolicyId` → stub saw NO `x-file-retention-policy` header.
  - `RETENTION_POLICY_INPUT` shape: `.type === 'string'`, `.dynamicOptions === 'retentionPolicies'`, `.label === 'Retention policy'`.
  - update the existing stub responses/fixtures to include `retentionPolicyId` (required field — flagged decision 3).

- [ ] **Step 2: Run test to verify it fails**

Run: `cd packages/plugin-sdk && npx jest src/fileRepo.test.ts`
Expected: FAIL (compile error — `retentionPolicyId` not in meta type; `RETENTION_POLICY_INPUT` not exported).

- [ ] **Step 3: Implement**
  - `fileRepo.ts`: add `retentionPolicyId?: string` to the upload `meta` type; in `upload()`, add `...(meta.retentionPolicyId ? { 'x-file-retention-policy': meta.retentionPolicyId } : {})` to the headers; add `retentionPolicyId: string | null` to `FileRepoEntry` (doc comment: "Assigned retention policy id (null = none — the file is kept forever).").
  - `types.ts`: widen the union to `'fileRepoProviders' | 'retentionPolicies'` and extend the doc comment ("…'retentionPolicies' sources from GET /files/retention-policies; '' / absent = system default resolution.").
  - `fileRepo.ts`: `RETENTION_POLICY_INPUT` const exactly as specified in Interfaces.
  - `index.ts`: re-export `RETENTION_POLICY_INPUT` next to `FILE_REPO_PROVIDER_INPUT` (:66).

- [ ] **Step 4: Run test to verify it passes**

Run: `cd packages/plugin-sdk && npx jest src/fileRepo.test.ts && npm run build`
Expected: PASS; build clean (plugins consume `dist/`).

- [ ] **Step 5: Commit**

```bash
git add packages/plugin-sdk/src/fileRepo.ts packages/plugin-sdk/src/types.ts packages/plugin-sdk/src/index.ts packages/plugin-sdk/src/fileRepo.test.ts docs/superpowers/plans/2026-12-28-action-retention-policy.md
git commit -m "feat(plugin-sdk): file-repo retention-policy targeting on upload + shared policy-input fragment"
```

---

### Task 2: API — internal upload accepts an explicit policy; explicit beats default; unknown is a hard 400; policy list reachable by action-form users

**Files:**
- Modify: `api/src/fileRepoRetention.ts` (new export after `resolveDefaultPolicyId` :280-287)
- Modify: `api/src/routes/files.ts` (`readRetentionPolicyHeader` after `readProviderHeader` :80-84; `pluginFileUploadHandler` :407-438 — call site :422-423, catch :434-437; `GET /files/retention-policies` :188)
- Test: `api/src/fileRepoRetention.upload.test.ts` (new — follows the house pattern of `api/src/fileRepo.provider.test.ts`: no supertest, pin the exported `pluginFileUploadHandler` seam with `jest.mock` on `../fileRepo` (`addRepoFile`) and the db layer; `jest.mock('uuid', ...)` for the ESM uuid issue)

**Interfaces:**
- Consumes: `getRetentionPolicy`, `resolveDefaultPolicyId`, `RetentionError` (all `./fileRepoRetention`); `pluginFileUploadHandler` export (routes/files.ts).
- Produces (Tasks 3-5 build on these):
  - `export async function resolveUploadPolicyId(opts: { name: string; category: string; explicitPolicyId?: string | null }): Promise<string | null>` — explicit non-empty (trimmed): the policy must EXIST (enabled or disabled — flagged decision 2) → return its id, matchers bypassed (flagged decision 1); unknown → `throw new RetentionError(400, \`Retention policy "<id>" not found\`)`. Explicit empty/absent → `return resolveDefaultPolicyId(opts.name, opts.category)` unchanged.
  - `POST /plugin/files` accepts `x-file-retention-policy` → resolved through the helper → passed as `retentionPolicyId` to `addRepoFile` (the arg already persists, fileRepo.ts:317 — `addRepoFile` itself is NOT modified).
  - `GET /files/retention-policies` becomes reachable by ANY authenticated session (drop `requirePermission('files:read')`) — mirrors the `GET /files/providers` relaxation (:116-123): the payload is policy-template metadata + assigned-file counts only, no file names; action-dialog / rule-builder users hold `plugins:read`, not necessarily `files:read`.

- [ ] **Step 1: Write the failing tests** — `api/src/fileRepoRetention.upload.test.ts`:
  - `resolveUploadPolicyId` (pin via mocked db): explicit known + enabled → the id; explicit known + **disabled** → the id (no enabled check); explicit unknown → rejects `RetentionError` status 400, message contains the id; explicit `''` + default setting set + matchers fit → the default id; explicit `''` + no default → `null`; explicit `''` + default set but matchers don't fit → `null`.
  - Handler wiring: fake req carrying `x-file-name` + `x-file-retention-policy: 'pol-1'` (db mock resolves the policy) → `addRepoFile` called with `retentionPolicyId: 'pol-1'`.
  - Handler strictness: header `pol-gone` (db resolves nothing) → response 400 with the error text containing `pol-gone`; `addRepoFile` NOT called.
  - Dedupe reporting: `addRepoFile` mock returns `{ entry: <existing row incl. retentionPolicyId 'pol-old'>, deduplicated: true }` → the response entry carries `pol-old` (the handler passes the entry through — pins the "report the ACTUAL policy" contract).
  - Local path: no provider registered, explicit policy resolves → `addRepoFile` receives the policy id (assignment is provider-independent — Review Focus 6).
  - Regression: NO header + default setting set → `addRepoFile` receives the default-resolved id (today's behavior byte-for-byte).
  - Permission: `GET /files/retention-policies` registered with `requireAuth` only (assert against the router stack the way the instance-selection tests pinned the providers route).

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd api && npx jest src/fileRepoRetention.upload.test.ts`
Expected: FAIL (helper not exported; header ignored; route still `files:read`-gated).

- [ ] **Step 3: Implement**
  - `fileRepoRetention.ts`: add `resolveUploadPolicyId` exactly per the Interfaces signature, placed after `resolveDefaultPolicyId`. Body: trim `explicitPolicyId`; when non-empty → `getRetentionPolicy` → miss throws `RetentionError(400, ...)` naming the id, hit returns `policy.id` (no `enabled` check, no `policyMatches` call); when empty → `resolveDefaultPolicyId(opts.name, opts.category)`.
  - `routes/files.ts`: add `readRetentionPolicyHeader(req): string | null` mirroring `readProviderHeader` (:80-84) — reads `x-file-retention-policy`, first array element, trimmed, `slice(0, 128)`, `null` when empty.
  - `pluginFileUploadHandler`: replace the :422-423 pair with `const retentionPolicyId = await resolveUploadPolicyId({ name, category: sanitizeCategory(category), explicitPolicyId: readRetentionPolicyHeader(req) });` and update the :418-421 comment to describe explicit-vs-default (explicit = assign as-is, matchers bypassed, unknown = 400; absent = global default resolution; webapp uploads still get neither automatically). Extend the catch (:434-437) with `if (err instanceof RetentionError) return void res.status(err.status).json({ error: err.message });` before the `throw err` (the `RetentionError` import already exists for `sendRetentionError`).
  - `routes/files.ts` :188: drop `requirePermission('files:read')` → `requireAuth` only; update the route comment to state why (mirrors the providers-route comment at :116-123).
  - Import `resolveUploadPolicyId` in routes/files.ts from `../fileRepoRetention`.

- [ ] **Step 4: Run tests + api suite to verify they pass**

Run: `cd api && npx jest src/fileRepoRetention.upload.test.ts && npx jest --maxWorkers=2 && node ../validate-openapi.cjs`
Expected: PASS; full api suite green (cap workers per container memory rule); openapi parity clean (no yaml change expected — see Global Constraints).

- [ ] **Step 5: Commit**

```bash
git add api/src/fileRepoRetention.ts api/src/routes/files.ts api/src/fileRepoRetention.upload.test.ts
git commit -m "feat(api): plugin uploads can pin a retention policy; explicit unknown policy is a hard 400"
```

---

### Task 3: Webapp — SchemaForm renders the dynamic retention-policy picker

**Files:**
- Modify: `webapp/src/api/client.ts:4372` (the `InputSchemaProperty` mirror — widen `dynamicOptions`)
- Modify: `webapp/src/components/SchemaForm.tsx` (`Field` renderer branch :128-131; new `RetentionPolicySelect` mirroring `FileRepoProviderSelect` :186-193)
- Test: `webapp/src/components/SchemaForm.test.tsx` (extend)

**Interfaces:**
- Consumes: `dynamicOptions: 'retentionPolicies'` marker (Task 1); existing `api.listRetentionPolicies()` (`GET /files/retention-policies`, react-query key `['retentionPolicies']` — the SAME key Files.tsx/Settings.tsx use, so the cache is shared; relaxed to `requireAuth` in Task 2); the `RetentionPolicy` type (client.ts — already exported, consumed by Files.tsx/Settings.tsx).
- Produces: every SchemaForm consumer (ActionDialog, BulkActionDialog, RuleBuilderDialog intent inputs, PlanDetail step inputs, quick-action prefill forms) renders the picker with ZERO further changes. No new props on SchemaForm.

- [ ] **Step 1: Write the failing test** — extend `SchemaForm.test.tsx` (jsdom; stub the api module, same stubbing the file-repo-provider cases use):
  - schema `{ retentionPolicyId: { type: 'string', dynamicOptions: 'retentionPolicies', label: 'Retention policy' } }`, policies mock `[{ id: 'pol1', name: 'Keep 30 days', maxAgeDays: 30, keepLatestPerDevice: null, enabled: true }, { id: 'pol2', name: 'Keep 5 per device', maxAgeDays: null, keepLatestPerDevice: 5, enabled: false }]` → renders a `<select>`; options include `''` (labeled "System default"), `pol1`, and `pol2` rendered WITH a `(disabled)` marker but still selectable (flagged decision 2); selecting `''` reports `undefined` via onChange.
  - a saved value `'pol-gone'` not in the list → renders as an extra option `pol-gone (not found)` and stays selected (stale convention — the run fails loudly at fire time via the API 400).
  - policies mock empty (`policies: []`) or fetch rejecting → renders the disabled hint ("No retention policies defined — the system default is used.") and NO select; onChange never fires with a policy id.
  - a plain `{ type: 'string' }` property still renders a text input (regression guard); the existing `fileRepoProviders` cases still pass (regression guard).

- [ ] **Step 2: Run test to verify it fails**

Run: `cd webapp && npx jest src/components/SchemaForm.test.tsx`
Expected: FAIL (marker ignored — renders a text input).

- [ ] **Step 3: Implement**
  - `client.ts`: widen the mirror to `dynamicOptions?: 'fileRepoProviders' | 'retentionPolicies';`.
  - `SchemaForm.tsx`: in `Field`, extend the dynamicOptions branch (:129-131) — `prop.dynamicOptions === 'retentionPolicies' ? <RetentionPolicySelect id={id} value={value} onValue={onValue} prop={prop} /> : …` keeping the existing `fileRepoProviders` branch first.
  - New `RetentionPolicySelect` in the same file, mirroring `FileRepoProviderSelect`'s conventions: `useQuery({ queryKey: ['retentionPolicies'], queryFn: api.listRetentionPolicies })`; loading → disabled select "Loading…"; error or empty list → the disabled hint text, no select. Otherwise options: `''` → `System default` (selected when value is undefined/null/''; onChange `''` → `undefined`), then each policy `{p.name}` + a compact summary built from the enforcement dimensions (e.g. `30d max age`, `keep 5 per device`, or `30d max age · keep 5 per device` — a small local helper, ~6 lines, NOT imported from Files.tsx) + ` (disabled)` when `!p.enabled` (still selectable), then any saved value not in the list as an extra option `<id> (not found)`. Reuse the existing select/className constants from SchemaForm.
  - Do NOT touch `validateSchema` — `retentionPolicyId` is a plain optional string; `''` is normalized to `undefined` at the onChange boundary.

- [ ] **Step 4: Run test to verify it passes**

Run: `cd webapp && npx jest src/components/SchemaForm.test.tsx && npm run build`
Expected: PASS; webapp typechecks.

- [ ] **Step 5: Commit**

```bash
git add webapp/src/api/client.ts webapp/src/components/SchemaForm.tsx webapp/src/components/SchemaForm.test.tsx
git commit -m "feat(webapp): SchemaForm dynamic retention-policy picker for dynamicOptions-marked inputs"
```

---

### Task 4: Plugin config-backup + firmware actions — optional `retentionPolicyId` input on all nine

**Files (all under `plugins/`):**
- Modify: `opnsense/src/actions/configBackup.ts` (input :67, upload :124, fail-branch :128, details :126)
- Modify: `shelly/src/actions.ts` (input :210, upload :227, fail-branch, details)
- Modify: `ix-truenas/src/actions.ts` (input :496, upload :563, fail-branch, details :599)
- Modify: `lancom-lcos/src/actions/registry.ts` (input :349, upload :383, fail-branch, details :393)
- Modify: `lancom-lx/src/actions.ts` (`config.backup.download` input :1538, upload :1556 — ONLY that action; `firmware.update` input :1838, cache upload :1955 is the exception branch)
- Modify: `lancom-lx/src/plan.ts` (rollback-step builder :42-50 — inherit the policy)
- Modify: `mikrotik-routeros/src/actions/backup.ts` (input :49; upload/fail-branch — locate by identifier, PR #386 shifted lines)
- Modify: `mikrotik-swos/src/actions/registry.ts` (input :153, upload :164, fail-branch, details :174)
- Modify: `wled/src/actions.ts` (input :256, upload :273, fail-branch, details :309; ALSO the action `description` at :248 — it enumerates the result fields)
- Test: each plugin's existing action test file that covers the action (locate per plugin: `git grep -l "config.backup.download\|config.backup\|swos.backup" plugins/<name>/test` — extend, don't parallel-file; these are the same files the instance-selection work touched).

**Interfaces:**
- Consumes: `RETENTION_POLICY_INPUT` (Task 1); upload meta `retentionPolicyId` (Task 1); strict 400 + dedupe reporting (Task 2); `FileRepoEntry.retentionPolicyId`.
- Produces: identical contract in all nine actions — action input `retentionPolicyId` (optional string); result `details.repoRetentionPolicyId: string | null` (the row's ACTUAL policy, next to the existing `repoProviderId`); explicit-selection failure semantics per Global Constraints.

**Per-plugin procedure (repeat for all nine; the shape is identical — opnsense shown as the template):**

- [ ] **Step 1: Extend the plugin's action test (RED)** — using the plugin's stub file-repo client (`__setFileRepoForTests` seam where present, else the module's injectable client):
  - run the action with `{ retentionPolicyId: 'pol-1' }` → assert the stub's `upload` received `meta.retentionPolicyId === 'pol-1'`; result `details.repoRetentionPolicyId` equals the stub entry's `retentionPolicyId`.
  - run WITHOUT retentionPolicyId → assert `meta.retentionPolicyId` is undefined (default resolution untouched).
  - run with `{ retentionPolicyId: 'pol-gone' }` where the stub upload REJECTS (simulating the API 400) → action returns `success: false` and the error text names the policy (NOT the old success-with-warning shape).
  - run with `{ providerId: 'p-1', retentionPolicyId: 'pol-1' }` where the stub upload REJECTS → the PROVIDER branch fires first: error names the INSTANCE (Review Focus 5).
  - run without either where upload rejects → assert TODAY's behavior is preserved byte-for-byte (warning + `backupBase64` fallback shape per plugin).
  - registry-shape test (asserts exact action-id/module lists): unchanged ids — no edit needed unless it pins inputSchema key sets (then add `retentionPolicyId`).

- [ ] **Step 2: Run the plugin test to verify the new cases fail**

Run: `cd plugins/<name> && npx jest <testfile>`
Expected: new cases FAIL (schema lacks the input; execute ignores it).

- [ ] **Step 3: Implement in the plugin**
  - `inputSchema`: add `retentionPolicyId: { ...RETENTION_POLICY_INPUT }` (import from `@unm/plugin-sdk`; rebuild+refresh the SDK dist copy first per Global Constraints).
  - `execute`: `const retentionPolicyId = typeof input.retentionPolicyId === 'string' && input.retentionPolicyId.trim() !== '' ? input.retentionPolicyId.trim() : undefined;` — pass `retentionPolicyId` inside the upload `meta` object.
  - Upload error handling: the `if (providerId)` hard-fail branch stays byte-for-byte; add a parallel branch AFTER it:
    ```ts
    if (retentionPolicyId) {
      return { success: false, error: `Could not store the backup with retention policy "${retentionPolicyId}": ${e instanceof Error ? e.message : String(e)}` };
    }
    ```
    When NEITHER is set, keep the existing warning/best-effort branch byte-for-byte.
  - Success `details`: add `repoRetentionPolicyId: entry.retentionPolicyId ?? null` next to the existing `repoProviderId`.
  - `wled`: extend the action `description` (:248) to mention the policy selection + `repoRetentionPolicyId` in the result fields it enumerates.
  - **lancom-lx `firmware.update` exception:** the cache store stays best-effort ALWAYS — an explicit-policy rejection adds `repoStoreWarning: \`Could not cache the firmware with retention policy "${retentionPolicyId}": <msg>\`` to details (flash never fails); on success add `repoRetentionPolicyId`.
  - **lancom-lx `plan.ts`:** read `inputs.retentionPolicyId` exactly like `rawProviderId` (:46-47); the rollback step becomes `input: { ...(providerId ? { providerId } : {}), ...(retentionPolicyId ? { retentionPolicyId } : {}) }` — the rollback backup carries the same policy as the firmware action input.
  - Do NOT add the input to any `config.restore` action (reads are unaffected by assignment).

- [ ] **Step 4: Run tests + build to verify green**

Run: `cd plugins/<name> && npx jest && npm run build`
Expected: PASS. (SDK dist must be rebuilt/refreshed first — stale dist fakes TS errors.)

- [ ] **Step 5: Commit (one commit per plugin is fine; or one commit for all if reviewed together)**

```bash
git add plugins/opnsense/src/actions/configBackup.ts plugins/opnsense/test/... (explicit paths per plugin)
git commit -m "feat(plugins): config-backup + firmware actions accept an optional retention policy (retentionPolicyId)"
```

---

### Task 5: Docs — contract + user-facing notes

**Files:**
- Modify: `docs/PLUGIN-DEVELOPMENT.md` (the file-repo seam section added by e1026254)
- Modify: `docs/PLANS-AUTOMATIONS.md` (short note near the automation-template / rule-builder sections)
- Test: none (doc gate = `node validate-openapi.cjs` still passing from Task 2).

- [ ] **Step 1: Update `docs/PLUGIN-DEVELOPMENT.md`** — document the retention contract: `RETENTION_POLICY_INPUT` fragment on every repo-WRITING action; `upload` meta `retentionPolicyId` → `x-file-retention-policy`; semantics (absent = default-policy resolution via the global setting; explicit = assign as-is — matchers bypassed, disabled allowed; explicit unknown = 400, never silent fallback — validation lives in `resolveUploadPolicyId`, and `addRepoFile` itself does NOT validate, so future direct callers must resolve first, flagged decision 5); global sha256 dedupe means assignment applies to NEW content and the result reports the ACTUAL policy; public `POST /files` deliberately has NO retention header; the `firmware.update`-style best-effort-cache exception pattern.

- [ ] **Step 2: Update `docs/PLANS-AUTOMATIONS.md`** — scheduled config-backup rules carry `retentionPolicyId` through the rule-builder input picker (SchemaForm `dynamicOptions: 'retentionPolicies'`, fed from `GET /files/retention-policies`, any authenticated session); the internal "Backup UNM database" action does NOT carry retention (the `backups` table has no retention concept — recorded follow-up).

- [ ] **Step 3: Verify + commit**

Run: `node validate-openapi.cjs && git diff --stat`
Expected: clean.

```bash
git add docs/PLUGIN-DEVELOPMENT.md docs/PLANS-AUTOMATIONS.md
git commit -m "docs: retention-policy contract for repo-writing actions and automations"
```

---

## Post-implementation verification (whole branch)

- [ ] `cd packages/plugin-sdk && npm test && npm run build`
- [ ] `cd api && npx jest --maxWorkers=2` (full suite)
- [ ] `cd webapp && npx jest --maxWorkers=1 && npm run build`
- [ ] Each touched plugin: `npx jest && npm run build`
- [ ] Repo-wide `make test` (note: does NOT run per-plugin jest; that's covered above)
- [ ] Dev-stack deploy check (skill `unm-dev-stack`): create two policies on the Files page (e.g. "Keep 30 days" maxAgeDays 30; "Keep 5 per device" keepLatestPerDevice 5); run one `config.backup.download` with a policy picked in the action dialog → `repo_files.retentionPolicyId` set and the Files page shows the policy; run the `daily-config-backup` automation with a policy picked in the rule builder; hand-edit a rule input to a since-deleted policy id → the run fails with the 400 naming the policy; re-run an unchanged backup (same sha256) → dedupe: the existing row keeps its policy and the result reports it.
- [ ] Update skill `unm-plugin-development` → `references/config-backup-pattern.md` with the retention seam (fragment + header + `resolveUploadPolicyId` strictness) — done by the orchestrating session, not part of the branch.

## Open questions (do not block)

- Follow-up (separate plan, user-approved direction): retention for the internal "Backup UNM database" action — shape: `backups.retentionPolicyId` + a backups-aware sweep (or a keep-latest-N/max-age prune on the `backups` table) + Backups-page + `InternalActionEditor` picker. Whether it REUSES the same policy templates or gets its own is that plan's first decision.