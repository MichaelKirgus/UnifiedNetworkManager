# File-Repo Instance Selection for Repo-Writing Actions — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every UNM action (or scheduled automation) that WRITES to the central file repository gains an optional "file-repo instance" selector, so the user chooses which `fileRepo` plugin instance stores the bytes — with the system-default resolution unchanged when no choice is made.

**Architecture:** The API already owns all repo metadata (`repo_files.providerId` routes bytes per-instance) and already supports explicit provider targeting for MANUAL uploads (`x-file-provider` header, `GET /files/providers`, Backups page picker, auto-backup worker settings). This plan extends that existing seam to the ACTION path: the SDK client learns to target a provider on upload, the internal `/plugin/files` upload route accepts `x-file-provider`, every repo-writing action declares an optional `providerId` input (rendered by the webapp's SchemaForm as a dynamic select fed from `GET /files/providers`), and the automation internal-backup action honors its already-declared `destination: 'repo'` with a `providerId`. Read paths (restore, ISO/firmware consumption) need NO change — the stored row's `providerId` routes reads automatically, and listings span all instances.

**Tech Stack:** TypeScript (Node), Express API (drizzle/Postgres), React webapp (react-query, jest+jsdom), jest+ts-jest per package/plugin.

**Spec:** No formal spec document — the originating request (2026-12-18): *"If I schedule an action (backup or other file repo plugin related actions) I want the option to select on which file repo plugin instance the backup is saved. In all actions which access or write to file repos this option needs to be added."* Resolved design decisions are recorded under **Global Constraints** and inline; the originating request's "access or write" is implemented as **write** (reads auto-route — see Scope).

## Scope — what is and isn't in scope

**IN (writes get the selector):**

| Surface | Action / code | Current repo write |
|---|---|---|
| Plugin action | `opnsense config.backup.download` (`plugins/opnsense/src/actions/configBackup.ts:56`) | upload :119 |
| Plugin action | `shelly.config.backup` (`plugins/shelly/src/actions.ts:199`) | upload :222 |
| Plugin action | `ix-truenas config.backup.download` (`plugins/ix-truenas/src/actions.ts:482`) | upload :558 |
| Plugin action | `lancom-lcos config.backup.download` (`plugins/lancom-lcos/src/actions/registry.ts:336`) | upload :376 |
| Plugin action | `lancom-lx config.backup.download` (`plugins/lancom-lx/src/actions.ts:1527`) | upload :1550 |
| Plugin action | `lancom-lx firmware.update` repo fleet-cache upload (`plugins/lancom-lx/src/actions.ts:~1924`) | upload (best-effort) |
| Plugin action | `mikrotik-routeros config.backup.download` (`plugins/mikrotik-routeros/src/actions/backup.ts:38`) | upload :73 |
| Plugin action | `mikrotik-swos swos.backup.download` (`plugins/mikrotik-swos/src/actions/registry.ts:142`) | upload :159 |
| Automation action | internal `backup` kind (`api/src/automations/actions.ts:146-171`) — type already carries `destination?: 'local'|'repo'` but the executor hardcodes local and `InternalAction` has no `providerId` | storeLocalBackup |

**OUT (deliberately unchanged — record in docs):**
- **Read paths**: all `config.restore` actions (opnsense, shelly, ix-truenas, lancom-lcos, lancom-lx, mikrotik-routeros, mikrotik-swos), `ix-truenas vms.iso-upload`, `lancom-lx` firmware listing (`src/firmwareFiles.ts`). Reads fetch by file id and route to the instance stored on the row (`openRepoFile`); listings span all instances. There is nothing to select.
- **`wled.config.backup`** — does NOT write to the repo (returns base64 in the step result). No selector.
- **API-internal workers** (geoip, threat-intel, map basemap, flows, diagnostics capture artifacts via `addRepoFile`): not user-schedulable actions; they keep default provider resolution. If a provider is selected nowhere, behavior is identical to today.
- **`generic-ssh`/`openwrt` `snapshot.*`** — on-device snapshots, not file-repo files.
- **Already-done surfaces (precedents, do not rebuild):** manual backup (`POST /backups` + `webapp/src/pages/Backups.tsx` destination/provider picker), auto-backup worker settings (`autoBackupDestination`/`autoBackupProviderId` in `api/src/systemSettings.ts:163-181`), manual file upload (`x-file-provider` on `POST /files`, Files page picker), `resolveFileRepoProvider` broker.
- **`daily-config-backup` automation templates** (per-plugin `index.ts`): keep `input: {}` → default resolution. Users pick an instance by editing the rule (Task 3 makes the picker appear there).

## Global Constraints

- Worktree: the shared checkout `/opt/data/UnifiedNetworkManager` is on another session's branch — never switch it. Create a git worktree from `origin/main` (superpowers:using-git-worktrees) and work there. Copy this plan file into the worktree — it lands with Task 1's commit (already listed in that task's `git add`).
- **Naming (locked):** action input key `providerId`; SDK export `FILE_REPO_PROVIDER_INPUT`; schema marker `dynamicOptions?: 'fileRepoProviders'`; public provider-list endpoint stays `GET /files/providers` (permission relaxed to any authenticated session — see Task 2); SDK `FileRepoEntry.providerId: string | null`; upload meta field `providerId?: string`. No new internal endpoints — plugins pass `providerId` through; the API is the only validator.
- **Selection semantics (locked):** absent/empty `providerId` → today's default resolution (`FILE_REPO_PLUGIN_ID` env → reserved built-in → any online fileRepo plugin → local fallback). Explicit id that is not a registered `fileRepo` plugin → **hard 400 error, never silent fallback** (current `addRepoFile` silently falls back to local for unresolvable explicit ids — this is fixed). Explicit id registered but offline → clear upload failure. Identical content already in the repo → global sha256 dedupe wins (`uq_repo_files_sha256` is unique across ALL repos): the selection cannot create a second copy; the result reports the row's ACTUAL `providerId`.
- **Action failure semantics (locked):** when `providerId` is explicitly set and the upload fails → the action returns `success: false` (the user asked for that instance; silent degradation is a lie). When absent → existing per-plugin best-effort/warning behavior is preserved exactly. Exception: `lancom-lx firmware.update` repo store stays best-effort even when explicit (the flash is primary, the store is a cache) — failure is reported as `details.repoStoreWarning`, never fails the flash.
- Git hygiene: never `git add -A` — stage files explicitly by path. Commit per task (plan approval = commit authorization); push only on separate explicit instruction.
- SDK change discipline: after editing `packages/plugin-sdk`, run `npm run build` there AND refresh the file:-linked `node_modules/@unm/plugin-sdk` copies in every touched plugin before running that plugin's tests (stale dist = bogus TS2307/missing-export failures).
- No new dependencies anywhere. `npm install --legacy-peer-deps` only if a lockfile drift forces it (inspect the diff).
- Test fixtures: benign placeholder strings only — never token/credential-shaped literals (write-path redactor masks them).

## Review Focus

Input classes the request implies that no single task's happy-path test covers — each is pinned by the named test:

1. **Deleted/unregistered instance selected** (stale rule or hand-edited input) → must fail loudly with a clear message, never write to the default/local volume. → Task 2 (`addRepoFile` 400 test) + Task 4 (explicit-selection upload-failure test).
2. **Selected instance offline at execution time** → explicit selection fails the action/run with the provider's error; absent selection keeps today's behavior. → Task 4 + Task 6 tests.
3. **Duplicate content already stored in a DIFFERENT repo** (global sha256 dedupe) → selection cannot duplicate bytes; action result and Files page must report the actual hosting instance, not the requested one. → Task 2 (dedupe-with-provider test) + Task 4 (result `repoProviderId` assertion).
4. **No fileRepo plugin registered at all** (legacy local-volume deployment) → default resolution and local fallback untouched; webapp hides the selector instead of rendering an empty select. → Task 2 (fallback test) + Task 3 (empty-provider render test).
5. **Automation internal backup `destination: 'repo'` without `providerId`, or with an unbound/offline provider** → the run fails with an actionable error and NO orphan `backups` row. → Task 6 tests.

---

### Task 1: SDK — provider targeting, entry.providerId, shared input fragment, schema marker

**Files:**
- Modify: `packages/plugin-sdk/src/fileRepo.ts`
- Modify: `packages/plugin-sdk/src/types.ts:400-417` (`InputSchemaProperty`)
- Modify: `packages/plugin-sdk/src/index.ts` (export the new fragment)
- Test: `packages/plugin-sdk/src/fileRepo.test.ts` (new)

**Interfaces:**
- Consumes: nothing (foundation task).
- Produces (Tasks 2-5 build on these exact names):
  - `FileRepoClient.upload(data, meta, timeoutMs?)` — `meta` gains optional `providerId?: string`; when set, the client sends header `x-file-provider: <id>` on `POST /plugin/files` (internal) / `POST /files` (public — same client code path).
  - `FileRepoEntry.providerId: string | null` (new field; the API already returns it).
  - `export const FILE_REPO_PROVIDER_INPUT: InputSchemaProperty` — `{ type: 'string', label: 'File-repo instance', description: 'File-repo plugin instance that stores the file. Leave empty for the system default.', dynamicOptions: 'fileRepoProviders' }`.
  - `InputSchemaProperty.dynamicOptions?: 'fileRepoProviders'` (types.ts).

- [ ] **Step 1: Write the failing test** — `packages/plugin-sdk/src/fileRepo.test.ts`: start a `node:http` stub server on an ephemeral port that records request headers and answers `201 {"id":"f1","name":"n","category":"config-backup","tags":[],"sizeBytes":1,"sha256":"aa","uploadedBy":null,"createdAt":"2026-12-18T00:00:00Z","providerId":"prov-1"}`. Then:
  - `createFileRepoClient({ baseUrl: stubUrl })` → `upload(Buffer.from('x'), { name: 'n', providerId: 'prov-1' })` → assert the stub saw `x-file-provider: prov-1`, and the returned entry has `providerId === 'prov-1'`.
  - upload WITHOUT `meta.providerId` → assert the stub saw NO `x-file-provider` header.
  - Assert `FILE_REPO_PROVIDER_INPUT.dynamicOptions === 'fileRepoProviders'` and `.type === 'string'`.

- [ ] **Step 2: Run test to verify it fails**

Run: `cd packages/plugin-sdk && npx jest src/fileRepo.test.ts`
Expected: FAIL (compile error — `providerId` not in meta type; `FILE_REPO_PROVIDER_INPUT` not exported).

- [ ] **Step 3: Implement**
  - `fileRepo.ts`: add `providerId?: string` to the upload `meta` type; in `upload()`, add `...(meta.providerId ? { 'x-file-provider': meta.providerId } : {})` to the headers; add `providerId: string | null` to `FileRepoEntry`.
  - `types.ts`: add `dynamicOptions?: 'fileRepoProviders'` with a doc comment ("Webapp renders this property as a dynamic picker sourced from GET /files/providers; values are provider ids, '' / absent = system default.").
  - `fileRepo.ts` (or a small `fileRepoInput.ts` if you prefer file focus): `FILE_REPO_PROVIDER_INPUT` const exactly as specified in Interfaces.
  - `index.ts`: re-export `FILE_REPO_PROVIDER_INPUT`.

- [ ] **Step 4: Run test to verify it passes**

Run: `cd packages/plugin-sdk && npx jest src/fileRepo.test.ts && npm run build`
Expected: PASS; build clean (plugins consume `dist/`).

- [ ] **Step 5: Commit**

```bash
git add packages/plugin-sdk/src/fileRepo.ts packages/plugin-sdk/src/types.ts packages/plugin-sdk/src/index.ts packages/plugin-sdk/src/fileRepo.test.ts docs/superpowers/plans/2026-12-18-file-repo-instance-selection.md
git commit -m "feat(plugin-sdk): file-repo provider targeting on upload + shared provider-input fragment"
```

---

### Task 2: API — plugin upload route targets a provider; explicit provider is strict; provider list accessible to action-form users

**Files:**
- Modify: `api/src/fileRepo.ts` (`addRepoFile`, ~line 213)
- Modify: `api/src/routes/files.ts` (internal `POST /plugin/files` ~line 395; public `GET /files/providers` permission, line 119)
- Modify: `openapi/unified-network-manager.openapi.yaml` (~line 4540, `x-file-provider` description)
- Test: `api/src/fileRepo.provider.test.ts` (new)

**Interfaces:**
- Consumes: `resolveFileRepoProvider`, `listFileRepoProviders`, `defaultFileRepoProviderId` (from `./fileRepoBroker`), `addRepoFile({ providerId })` (existing arg), `readProviderHeader(req)` (existing helper in routes/files.ts).
- Produces (Tasks 3-6 build on these):
  - `POST /plugin/files` accepts `x-file-provider` → passed to `addRepoFile` as `providerId`.
  - `GET /files/providers` (existing endpoint, unchanged payload) becomes reachable by ANY authenticated session — the action dialog / rule builder render for users who have `plugins:read` but not `files:read`; the payload is plugin-registration metadata only (id/name/online/default — no file names, sizes or paths), the same visibility class `GET /plugins` already returns under `plugins:read`.
  - `addRepoFile` with an explicit `providerId` that resolves to no registered fileRepo plugin throws `FileRepoError(400, ...)` — for BOTH the public and internal upload routes.

- [ ] **Step 1: Write the failing tests** — `api/src/fileRepo.provider.test.ts`, following the house pattern of `api/src/routes/diagnostics.runs.test.ts` (no supertest — pin the exported `addRepoFile` seam with `jest.mock('../db')` + `jest.mock('./fileRepoBroker')`; `jest.mock('uuid', ...)` for the ESM uuid issue). Cases:
  - explicit `providerId: 'p-missing'`, broker mock resolves it to `null` → `addRepoFile` rejects with `FileRepoError` status 400 and message containing `p-missing`; NO local-volume write attempted (assert the db mock receives no insert).
  - explicit `providerId: 'p-ok'` resolving to a provider record → provider path taken; inserted row carries `providerId: 'p-ok'` (assert via the mocked `storeBlobViaProvider` call args + the db insert payload).
  - dedupe: existing row with same sha256 but `providerId: 'p-other'` → function returns `{ entry: <existing row incl. providerId 'p-other'>, deduplicated: true }` and does NOT insert.
  - no explicit provider, no online provider → local fallback path unchanged (row inserted with `providerId: null`).
  - Route-level: internal `POST /plugin/files` handler with a fake req carrying `x-file-provider: 'p-ok'` → `addRepoFile` called with `providerId: 'p-ok'` (pin the internal router's handler export the way diagnostics route tests pin theirs; if no handler seam is exported, export one — same pattern).
  - Permission: `GET /files/providers` route registered with `requireAuth` only (assert against the router stack / handler wiring the way the file's existing tests pin registration; if no seam exists, pin via the exported router's stack inspection).

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd api && npx jest src/fileRepo.provider.test.ts`
Expected: FAIL (no 400 thrown; header ignored; providers route still `files:read`-gated).

- [ ] **Step 3: Implement**
  - `fileRepo.ts` in `addRepoFile`, right after `const provider = await resolveFileRepoProvider(args.providerId ?? null);`:
    ```ts
    const explicit = typeof args.providerId === 'string' ? args.providerId.trim() : '';
    if (explicit && !provider) {
      throw new FileRepoError(400, `File repo instance "${explicit}" is not registered as a file-repo plugin`);
    }
    ```
  - `routes/files.ts` internal `POST /plugin/files`: add `providerId: readProviderHeader(req)` to the `addRepoFile` call.
  - `routes/files.ts` line 119: `GET /files/providers` → `requireAuth` (drop `requirePermission('files:read')`); update the route comment to state why (action-form picker needs it for plugins:read-level users; payload is registration metadata only).
  - openapi yaml: extend the `x-file-provider` description (~line 4540): "…omitted = default; an unknown instance id is rejected with 400 (no silent fallback)." Run `node validate-openapi.cjs`.

- [ ] **Step 4: Run tests + api suite to verify they pass**

Run: `cd api && npx jest src/fileRepo.provider.test.ts && npx jest && node ../validate-openapi.cjs`
Expected: PASS; full api suite green (if an existing test asserted silent fallback for unknown explicit providers, or `files:read` on the providers route, update it to the new contract and note it in the commit).

- [ ] **Step 5: Commit**

```bash
git add api/src/fileRepo.ts api/src/routes/files.ts api/src/fileRepo.provider.test.ts openapi/unified-network-manager.openapi.yaml
git commit -m "feat(api): plugin file uploads can target a file-repo instance; explicit unknown instance is a hard 400"
```

---

### Task 3: Webapp — SchemaForm renders the dynamic file-repo instance picker

**Files:**
- Modify: `webapp/src/api/client.ts:4019-4031` (`InputSchemaProperty` mirror)
- Modify: `webapp/src/components/SchemaForm.tsx` (`Field` renderer, ~line 128)
- Test: `webapp/src/components/SchemaForm.test.tsx` (new)

**Interfaces:**
- Consumes: `dynamicOptions` marker (Task 1), existing `api.repoFileProviders()` (`GET /files/providers`, react-query key `['repoFileProviders']` — same key Files.tsx/Backups.tsx use, so the cache is shared).
- Produces: every SchemaForm consumer (ActionDialog, BulkActionDialog, RuleBuilderDialog intent inputs, PlanDetail step inputs, quick-action prefill forms) renders the picker with ZERO further changes. No new props on SchemaForm.

- [ ] **Step 1: Write the failing test** — `SchemaForm.test.tsx` (jsdom; follow existing component-test stubs, e.g. `DeviceScopeEditor.test.tsx`; stub the api module):
  - schema `{ providerId: { type: 'string', dynamicOptions: 'fileRepoProviders', label: 'File-repo instance' } }`, providers mock `{ providers: [{ id: 'p1', name: 'Site A', online: true }, { id: 'p2', name: 'Site B', online: false }], defaultProviderId: 'p1' }` → renders a `<select>`; options include the default (`p1`, labeled with "default"), `p2` rendered and DISABLED (offline); selecting `''` reports `undefined` via onChange.
  - providers mock empty (`providers: []`) or fetch rejecting → renders the disabled hint ("No file-repo instances registered — the system default is used.") and NO select; onChange never fires with a provider id.
  - a plain `{ type: 'string' }` property still renders a text input (regression guard).

- [ ] **Step 2: Run test to verify it fails**

Run: `cd webapp && npx vitest run src/components/SchemaForm.test.tsx`
Expected: FAIL (marker ignored — renders a text input).

- [ ] **Step 3: Implement**
  - `client.ts`: add `dynamicOptions?: 'fileRepoProviders';` to `InputSchemaProperty`.
  - `SchemaForm.tsx`: in `Field`, before the `prop.enum` branch: when `prop.dynamicOptions === 'fileRepoProviders'`, render a `<FileRepoProviderSelect value={value} onValue={onValue} prop={prop} />` — a small component in the same file: `useQuery({ queryKey: ['repoFileProviders'], queryFn: api.repoFileProviders })`; loading → disabled select "Loading…"; error or empty list → the disabled hint text; otherwise options: `''` → `System default` (selected when value is undefined/null/''; onChange `''` → `undefined`), then each provider `{p.name}{!p.online ? ' (offline)' : ''}{p.id === defaultProviderId ? ' — default' : ''}` (the "— default" marker sits on the DEFAULT PROVIDER'S OWN option, same format as the Files.tsx upload picker) with `disabled={!p.online && value !== p.id}` (keep a currently-saved offline value visible but marked), then any value not in the list (stale id) as an extra option labeled `<id> (not registered)`. Reuse the existing select/input className constants from SchemaForm.
  - Do NOT touch `validateSchema` — `providerId` is a plain optional string; `''` is normalized to `undefined` at the onChange boundary.

- [ ] **Step 4: Run test to verify it passes**

Run: `cd webapp && npx vitest run src/components/SchemaForm.test.tsx && npm run build`
Expected: PASS; webapp typechecks.

- [ ] **Step 5: Commit**

```bash
git add webapp/src/api/client.ts webapp/src/components/SchemaForm.tsx webapp/src/components/SchemaForm.test.tsx
git commit -m "feat(webapp): SchemaForm dynamic file-repo instance picker for dynamicOptions-marked inputs"
```

---

### Task 4: Plugin config-backup actions — optional `providerId` input on all seven

**Files (all under `plugins/`):**
- Modify: `opnsense/src/actions/configBackup.ts` (schema :56 ff., upload :119)
- Modify: `shelly/src/actions.ts` (schema :199 ff., upload :222)
- Modify: `ix-truenas/src/actions.ts` (schema :482 ff., upload :558)
- Modify: `lancom-lcos/src/actions/registry.ts` (schema :336 ff., upload :376)
- Modify: `lancom-lx/src/actions.ts` (schema :1527 ff., upload :1550 — `config.backup.download` ONLY; `firmware.update` is Task 5)
- Modify: `mikrotik-routeros/src/actions/backup.ts` (schema :38 ff., upload :73)
- Modify: `mikrotik-swos/src/actions/registry.ts` (schema :142 ff., upload :159)
- Test: each plugin's existing action test file that covers `config.backup.download` / `shelly.config.backup` (locate per plugin: `git grep -l "config.backup.download" plugins/<name>/test` — extend, don't parallel-file).

**Interfaces:**
- Consumes: `FILE_REPO_PROVIDER_INPUT` (Task 1); `upload` meta `providerId` (Task 1); strict 400 + dedupe reporting (Task 2); `FileRepoEntry.providerId`.
- Produces: identical contract in all seven plugins — action input `providerId` (optional string); result `details.repoFileId` (existing) + NEW `details.repoProviderId: string | null` (the row's ACTUAL hosting instance); explicit-selection failure semantics per Global Constraints.

**Per-plugin procedure (repeat for all seven; the shape is identical — opnsense shown as the template):**

- [ ] **Step 1: Extend the plugin's action test (RED)** — in the existing config-backup test, using the plugin's stub file-repo client (`__setFileRepoForTests` seam where present, else the module's injectable client):
  - run the action with `{ providerId: 'p-site-b' }` → assert the stub's `upload` received `meta.providerId === 'p-site-b'`; result `details.repoProviderId` equals the stub entry's `providerId`.
  - run WITHOUT providerId → assert `meta.providerId` is undefined (default resolution untouched).
  - run with `{ providerId: 'p-gone' }` where the stub upload REJECTS (simulating the API 400) → action returns `success: false` and the error text mentions the instance (NOT the old success-with-warning shape).
  - run without providerId where upload rejects → assert TODAY's behavior is preserved (opnsense: `success: true` + `details.warning`; other plugins: keep their current fallback exactly as-is).
  - registry-shape test (asserts exact action-id/module lists): unchanged ids — no edit needed unless it pins inputSchema key sets (then add `providerId`).

- [ ] **Step 2: Run the plugin test to verify the new cases fail**

Run: `cd plugins/<name> && npx jest <testfile>`
Expected: new cases FAIL (schema lacks the input; execute ignores it).

- [ ] **Step 3: Implement in the plugin**
  - `inputSchema`: add `providerId: { ...FILE_REPO_PROVIDER_INPUT }` (import from `@unm/plugin-sdk`; rebuild+refresh the SDK dist copy first if Task 1 isn't yet in this plugin's node_modules).
  - `execute`: `const providerId = typeof input.providerId === 'string' && input.providerId.trim() !== '' ? input.providerId.trim() : undefined;` — pass `providerId` inside the upload `meta` object.
  - Upload error handling: wrap as now, but when `providerId` is set, a rejection returns `{ success: false, error: \`Could not store the backup in file-repo instance "${providerId}": <msg>\` }`; when absent, keep the existing warning/best-effort branch byte-for-byte.
  - Success `details`: add `repoProviderId: entry.providerId ?? null` next to the existing `repoFileId`.
  - Do NOT add the input to any `config.restore` action (reads auto-route).

- [ ] **Step 4: Run tests + build to verify green**

Run: `cd plugins/<name> && npx jest && npm run build`
Expected: PASS. (Reminder: SDK dist must be rebuilt/refreshed before this — stale dist fakes TS errors.)

- [ ] **Step 5: Commit (one commit per plugin is fine; or one commit for all seven if reviewed together)**

```bash
git add plugins/opnsense/src/actions/configBackup.ts plugins/opnsense/test/... (etc. per plugin)
git commit -m "feat(plugins): config-backup actions accept an optional file-repo instance (providerId)"
```

---

### Task 5: lancom-lx `firmware.update` — repo fleet-cache targets the selected instance; rollback step inherits it

**Files:**
- Modify: `plugins/lancom-lx/src/actions.ts` (`firmware.update` schema :1805 ff., cache upload ~:1924)
- Modify: `plugins/lancom-lx/src/plan.ts` (rollback-step builder — read the `finalizePlan` call site first)
- Test: `plugins/lancom-lx/test/` — the existing firmware-action test + the plan-shape test.

**Interfaces:**
- Consumes: Task 1 fragment + upload meta; Task 4 semantics (with the firmware exception).
- Produces: `firmware.update` input `providerId` (optional); prepended `config.backup.download` rollback step carries `{ providerId }` when the firmware action input carried one.

- [ ] **Step 1: Write the failing tests (RED)**
  - Action test: `firmware.update` with a URL source (no repo hit) + `{ providerId: 'p-site-b' }`, repo upload succeeds → cache upload received `meta.providerId === 'p-site-b'`; details include `repoProviderId`. With upload rejecting → flash still SUCCEEDS (best-effort cache) and details carry `repoStoreWarning` mentioning the instance.
  - Plan-shape test: build the firmware plan with action input `{ providerId: 'p-site-b' }` → the auto-prepended `config.backup.download` rollback step's `input` equals `{ providerId: 'p-site-b' }`; with no providerId in the input → rollback step input `{}` (unchanged). Assert against the ACTUAL `finalizePlan` output shape (skill rule: plan shapes come from real output, never an interleaved guess).

- [ ] **Step 2: Run to verify fail**

Run: `cd plugins/lancom-lx && npx jest`
Expected: new cases FAIL.

- [ ] **Step 3: Implement**
  - `actions.ts`: add `providerId: { ...FILE_REPO_PROVIDER_INPUT }` to `firmware.update`'s inputSchema; read it like Task 4; pass into the cache upload meta. Keep the store best-effort ALWAYS (Global Constraints exception) — on rejection when explicit, add `repoStoreWarning: \`Could not cache the firmware in file-repo instance "${providerId}": <msg>\`` to details; on success add `repoProviderId`.
  - `plan.ts`: capture the firmware action input's `providerId` in the closure that builds `rollbackStep` (the `finalizePlan` callback receives `deviceId`; extend what the plan builder already receives from the /plan route — read the route handler to see how input reaches `buildPlan`); rollback step input becomes `providerId ? { providerId } : {}`.

- [ ] **Step 4: Run tests + build**

Run: `cd plugins/lancom-lx && npx jest && npm run build`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add plugins/lancom-lx/src/actions.ts plugins/lancom-lx/src/plan.ts plugins/lancom-lx/test/...
git commit -m "feat(lancom-lx): firmware fleet-cache + rollback backup can target a file-repo instance"
```

---

### Task 6: Automation internal backup — honor `destination: 'repo'` with `providerId`

**Files:**
- Modify: `api/src/automations/types.ts:300-311` (`InternalAction` — add `providerId?: string`)
- Modify: `api/src/automations/actions.ts:146-171` (executor) + dry-run summary ~:404
- Modify: `webapp/src/api/client.ts` (the webapp `AutomationActionBlock` internal mirror — add `providerId?: string`)
- Modify: `webapp/src/pages/RuleBuilderDialog.tsx:867-907` (`InternalActionEditor`)
- Test: `api/src/automations/` — extend/add an executor test following the worker-harness pattern (skill `unm-worker-test-harness`: full db/uuid mock harness exists there); `webapp/src/pages/RuleBuilderDialog.test.tsx` if a test file exists for it (else pin via the existing dialog-test convention — one test file per component).

**Interfaces:**
- Consumes: `resolveBoundProvider`, `storeRepoBackup` (from `../backup` — the exact helpers `POST /backups` uses; "No fallback to siblings", 409 when unbound); `api.repoFileProviders()` (webapp).
- Produces: `InternalAction.providerId`; rule runs can store automation backups into a chosen instance with `source: 'repo'` rows (readable/deletable through the existing bound-provider paths).

- [ ] **Step 1: Write the failing tests (RED)**
  - Executor: `kind: 'backup'`, `destination: 'repo'`, `providerId: 'p-1'` (broker resolves) → `storeRepoBackup` called with the gzip buffer; `backups` insert carries `source: 'repo'`, `providerId: 'p-1'`; result `{ ok: true }`.
  - `destination: 'repo'` WITHOUT providerId → `{ ok: false, error }` mentioning providerId is required; NO insert, NO store call.
  - `providerId: 'p-gone'` (resolveBoundProvider throws) → `{ ok: false, error }` containing the instance id; NO insert (store-first-then-insert ordering means a failed store leaves no row).
  - `destination` absent/`'local'` → existing local path byte-for-byte (regression).
  - Dry-run preview: repo destination → summary names the destination + provider (e.g. `repo (Site A)`), not `local backup (...)`.
  - Webapp: InternalActionEditor with kind=backup → destination select (Local volume / File-repo instance); choosing repo reveals the provider select fed from `repoFileProviders` (offline disabled); saving keeps `destination` + `providerId` in the block; local choice clears/ignores providerId.

- [ ] **Step 2: Run to verify fail**

Run: `cd api && npx jest src/automations` (or the new test file) ; `cd webapp && npx vitest run RuleBuilderDialog`
Expected: new cases FAIL.

- [ ] **Step 3: Implement**
  - `types.ts`: `InternalAction` gains `/** backup only: file-repo instance id — REQUIRED when destination is 'repo'. */ providerId?: string;`.
  - `actions.ts` executor: mirror `routes/backups.ts:155-176` exactly — parse/trim providerId; `destination === 'repo'` requires it; `resolveBoundProvider(providerId)` inside try/catch → `{ ok: false, error: <msg> }`; `storeRepoBackup(provider, buffer)` → insert row with `source: 'repo'`, `providerId: provider.id` (store first, insert second — identical ordering to the manual path, so a failed store leaves no row). Local path untouched.
  - Dry-run summary (~:404): include destination + provider name (lookup via `listFileRepoProviders()`; unknown id → the raw id).
  - `client.ts`: add `providerId?: string` to the internal-action mirror type.
  - `RuleBuilderDialog.tsx` InternalActionEditor: destination `<select>` (values `local`/`repo`, default `local`); when `repo`: provider select from `useQuery(['repoFileProviders'], api.repoFileProviders)` — offline options disabled, required marker, and replace the static "Stored on the local volume…" hint with destination-aware text. When switching back to `local`, drop `providerId` from the block.

- [ ] **Step 4: Run tests to verify pass**

Run: `cd api && npx jest src/automations && npx jest` ; `cd webapp && npx vitest run`
Expected: PASS; full suites green.

- [ ] **Step 5: Commit**

```bash
git add api/src/automations/types.ts api/src/automations/actions.ts api/src/automations/<test> webapp/src/api/client.ts webapp/src/pages/RuleBuilderDialog.tsx webapp/src/pages/RuleBuilderDialog.test.tsx
git commit -m "feat(automations): scheduled internal backups can target a file-repo instance (destination=repo + providerId)"
```

---

### Task 7: Docs — contract + user-facing notes

**Files:**
- Modify: `docs/PLUGIN-DEVELOPMENT.md` (file-repo seam section)
- Modify: `docs/PLANS-AUTOMATIONS.md` (internal backup action)
- Test: none (doc gate = `node validate-openapi.cjs` still passing from Task 2; docs build/lint if the repo has one).

- [ ] **Step 1: Update `docs/PLUGIN-DEVELOPMENT.md`** — document the instance-selection contract: `FILE_REPO_PROVIDER_INPUT` fragment on every repo-WRITING action; `upload` meta `providerId` → `x-file-provider`; semantics (absent = default resolution chain; explicit unknown = 400, never silent fallback; global sha256 dedupe means selection applies to NEW content and the result reports the ACTUAL `providerId`); reads auto-route (restore/ISO/firmware consumption need no selector); the `firmware.update`-style best-effort-cache exception pattern.

- [ ] **Step 2: Update `docs/PLANS-AUTOMATIONS.md`** — internal backup action: `destination` + `providerId` fields, strict-binding behavior, failure semantics.

- [ ] **Step 3: Verify + commit**

Run: `node validate-openapi.cjs && git diff --stat`
Expected: clean.

```bash
git add docs/PLUGIN-DEVELOPMENT.md docs/PLANS-AUTOMATIONS.md
git commit -m "docs: file-repo instance selection contract for actions and automations"
```

---

## Post-implementation verification (whole branch)

- [ ] `cd packages/plugin-sdk && npm test && npm run build`
- [ ] `cd api && npx jest` (full suite)
- [ ] `cd webapp && npx vitest run && npm run build`
- [ ] Each touched plugin: `npx jest && npm run build`
- [ ] Repo-wide `make test` (ip-math + contract kit + api + webapp — note: does NOT run per-plugin jest; that's covered above)
- [ ] Dev-stack deploy check (skill `unm-dev-stack`): register two file-repo instances (`PLUGIN_INSTANCE_ID` site-a/site-b), run one `config.backup.download` per instance via the action dialog, confirm `repo_files.providerId` differs per run and the Files page shows both; run the `daily-config-backup` automation once with an instance picked in the rule builder; confirm an automation internal backup with `destination=repo` lands with `source='repo'`.
- [ ] Update skill `unm-plugin-development` → `references/config-backup-pattern.md` with the new seam (providerId input + fragment + strict-400 rule) — done by the orchestrating session, not part of the branch.
