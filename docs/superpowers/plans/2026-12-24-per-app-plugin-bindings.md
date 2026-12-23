# Per-Application Plugin Bindings — Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make `application_plugins` a live credential-binding flow: bind a plugin + secret to an individual **application** row (one container/VM/service instance), and dispatch read actions with that instance's own credentials and address — so N instances of one app on one host each get their own credential set instead of sharing a single device-bound set.

**Architecture:** Purely additive. A new broker `api/src/applicationPlugins.ts` mirrors `devicePlugins.ts`; four REST routes on the existing applications router (`apps:read` / `apps:write` — the first consumer of `apps:write`); the SDK gains an optional `application` context on `/config` bodies (additive, backward-compatible); `dispatchPluginActionForApplication()` resolves the binding's freshly-decrypted credentials plus instance address (the health engine's live `containers.extra` join) and POSTs `/config`; the ad-hoc read-execute route accepts `applicationId`; NPM is the pilot consumer (prefers the application's ips/ports for endpoint derivation); Application Detail gains a bindings section. Device-scoped bindings and flows are untouched — no migration, no behavior change when no app binding exists.

**Tech Stack:** TypeScript (Express 5 + Drizzle, api), React + TanStack Query + vitest (webapp), jest (api + plugins), OpenAPI-validated routes.

**Spec:** `docs/superpowers/specs/2026-12-21-app-observability-design.md` — §6.2 (`application_plugins` binding table), §10 (NPM-class plugins bind to the **application** with its own credentials, not the host's), §12 (writes gated by `apps:write` + plan/2FA). The schema comment at `api/src/db/schema.ts` (~:2561) already declares this plan's subject: "Schema-only in Plan 1; the per-app credential flow lands later."

## Global Constraints

- **No new tables or columns** — `application_plugins` already exists (`api/src/db/schema.ts` ~:2561: `applicationId` cascade FK, `pluginId`, nullable `secretId`, `extraCredentials` JSON `'{}'`, `isPrimary`, `order`, `createdAt`; unique `(applicationId, pluginId)`). Additive schema sync picks up nothing new. No migration files.
- **Fresh decryption at dispatch** (`getSecretFresh`, `api/src/secretsProvider.ts`) — credentials referenced by id only; never persist or log plaintext; never echo secret values in test fixtures or PR bodies.
- **Core stays vendor-agnostic** — all NPM-specific logic lives in `plugins/nginxproxymanager/`; the core dispatch path is generic (unm-feature-design rule 6).
- **OpenAPI parity is a CI gate** — every new/changed route must be added to `openapi/unified-network-manager.openapi.yaml`; run `node validate-openapi.cjs` from the repo root and make it pass before committing. Routes mounted after express-openapi-validator 404 at runtime without a spec entry.
- **TDD** — failing test first (jest for api + plugins, vitest for webapp); no supertest — route handlers via exported seams with fake `req`/`res`; `npx tsc --noEmit` in `api/` and `npm run build` in `webapp/` run separately from test runs (vitest does not typecheck).
- **Express 5 param coercion** — wildcard/route params can be `string | string[]`; `String(req.params.…) ` before use (house pattern).
- **Git hygiene** — explicit `git add <path>` only (never `-A`); commit and push only on explicit authorization.
- **Worktree setup** — this worktree lacks gitignored artifacts: copy `api/node_modules` and the built `packages/plugin-sdk/dist` from a sibling worktree (`/opt/data/UnifiedNetworkManager-wt/app-metrics-support`) before the first test run, or ~25 suites fail on `cors` / `@unm/plugin-sdk` (known gap from the 2026-12-23 Task-4 run).

## Review Focus

1. Binding CRUD on a STALE app, or an app with `sourceDeviceId === null` (host gone), must not crash; app-scoped dispatch must fail explicitly (Tasks 1, 4).
2. Slot binds with a wrong secret type → 400 naming the allowed types, mirroring the device flow's message (Tasks 1, 2).
3. App-scoped dispatch with **no binding** for the target plugin → explicit error; never silently fall back to device-bound credentials — that is the multi-instance bug this feature exists to kill (Task 4, F1).
4. Plugins that don't know `application` must ignore the extra field; NPM **without** `body.application` behaves exactly as today (Tasks 3, 5).
5. App with no live containers-inventory row → `ips`/`ports` empty → endpoint derivation falls back to `managementAddress` (Tasks 4, 5, F5).
6. `apps:read`-only roles: GET bindings 200, mutations 403; OpenAPI spec parity (Tasks 2, 6).

## Flagged Decisions (defaults proposed — confirm or override before execution)

- **F1 — No silent fallback.** App-scoped dispatch with no binding for the target plugin returns an explicit error instead of using the device-bound secret. *Why:* a silent fallback could authenticate against the **wrong instance** on a multi-instance host. *Cost if wrong:* reads that "worked" by accident fail until the app is bound — a one-click fix in the new UI.
- **F2 — `isPrimary`/`order` stay dormant.** The unique constraint is `(applicationId, pluginId)`; multiple plugins may bind to one app. v1 enforces no primary invariant and renders no ordering UI; columns keep their defaults. *Why:* no v1 consumer reads primary/order, and a half-built invariant is worse than none. *Cost if wrong:* ordering UI added later; the columns already exist.
- **F3 — The write path stays device-scoped.** Plan/2FA plugin steps keep targeting devices; app-scoped **writes** (step-level `applicationId`, executor branch, 2FA preview, plan-builder UI) are a **follow-up plan**. v1 delivers bindings + app-scoped **read** dispatch. *Why:* the executor/2FA/plan-builder surface is the riskiest path in the repo and deserves its own review wave; NPM write actions (`npm.proxyhost.enable/disable/create/update/delete`) remain device-scoped until then. *Cost if wrong:* multi-instance hosts still need the device-credential workaround for writes.
- **F4 — Slot descriptors come from the plugin's declared `credentialSlots`** (the same source the device flow validates against), not `app_profiles.credentialSchema` — which stays reserved (seeded `[]`, zero consumers). *Why:* one slot source = one validation path. *Cost if wrong:* profile-level credential declarations wait for a consumer.
- **F5 — Instance address = live `containers.extra` join**, the health engine's exact pattern (`selectHealthCandidates` joins `(sourceDeviceId, sourcePluginId, sourceLocator)` → containers `(deviceId, pluginId, name)`, then `parseContainerExtra`), **not** `applications.extra` (seeded `'{}'` — `api/src/applications/rows.ts:75`) and **not** a live host-plugin workload resolve (extra round-trip per dispatch). Degrades to `managementAddress` when no inventory row exists. *Why:* grounded, free, already trusted by the health engine; staleness = inventory cadence. *Cost if wrong:* a just-recreated container's stale ip reaches the plugin → connection error → plugin falls back/reports; the next inventory poll heals it.

## File Structure

| Action | Path | Purpose |
|---|---|---|
| Create | `api/src/utils/credentialBinding.ts` | Shared `AssignmentError` + `validateExtraCredentials` (moved out of `devicePlugins.ts`; second consumer = app broker) |
| Modify | `api/src/devicePlugins.ts` | Import + re-export the moved symbols; delete local copies (zero call-site churn) |
| Create | `api/src/applicationPlugins.ts` | Binding broker: list/add/update/remove + serialized view |
| Create | `api/src/applicationPlugins.test.ts` | Broker unit tests |
| Modify | `api/src/routes/applications.ts` | 4 binding handler seams + routes |
| Modify | `api/src/routes/applications.test.ts` | Binding route seam tests |
| Modify | `openapi/unified-network-manager.openapi.yaml` | 4 new paths + schemas |
| Modify | `packages/plugin-sdk/src/types.ts` | `ApplicationRef` + optional `application` on `ConfigRequestBody` |
| Modify | `api/src/utils/pluginDispatch.ts` | `dispatchCore` extraction + `dispatchPluginActionForApplication` |
| Modify | `api/src/routes/plugins.ts` | Execute route: `applicationId` support, handler extracted to a seam |
| Create | `api/src/routes/plugins.test.ts` | Execute-route seam tests (file does not exist today) |
| Modify | `plugins/nginxproxymanager/src/connection.ts` | `urlCandidatesForApplication` |
| Modify | `plugins/nginxproxymanager/src/index.ts` | Monitoring + config handlers prefer application address |
| Modify | `plugins/nginxproxymanager/src/connection.test.ts`, `index.test.ts` | Pilot tests |
| Modify | `webapp/src/api/client.ts` | Binding endpoint functions + types |
| Modify | `webapp/src/pages/ApplicationDetail.tsx` | "Plugin bindings" section |
| Modify | `webapp/src/pages/ApplicationDetail.test.tsx` | Section tests |
| Modify | `docs/APP-PLUGINS.md`, `docs/PERMISSIONS.md`, `api/src/db/schema.ts` (comment), spec §6.2 | Docs + spec status |

---

### Task 1: Shared slot-validation extraction + application binding broker

**Files:**
- Create: `api/src/utils/credentialBinding.ts`
- Modify: `api/src/devicePlugins.ts`
- Create: `api/src/applicationPlugins.ts`
- Create: `api/src/applicationPlugins.test.ts`

**Interfaces:**
- Moved (signature unchanged): `class AssignmentError extends Error { status: number }`; `async function validateExtraCredentials(pluginId: string, input: { secretId?: string | null; extraCredentials?: Record<string, string> }): Promise<void>` — throws `AssignmentError(400, …)` naming allowed slot types on mismatch (uses `parseExtraCredentials` / `slotAcceptsType` / `CredentialSlotDescriptor` from `api/src/types/credentialSlots.ts`, `getSecretFresh`-adjacent secret-type lookup, and the `plugins` table's `credentialSlots` JSON — exactly what the private copy in `devicePlugins.ts` does today).
- `devicePlugins.ts` re-exports both symbols so existing importers (e.g. `routes/devices.ts`) keep working untouched.
- New broker exports: `class ApplicationBindingError extends Error { status: number }`; `interface ApplicationPluginBinding` (row shape); `interface SerializedApplicationPluginBinding extends ApplicationPluginBinding { pluginName: string | null; secretLabel: string | null; slots: { name: string; secretLabel: string | null; bound: boolean }[] }`; pure `buildBindingView(binding, plugin, secret, slotDescriptors): SerializedApplicationPluginBinding`; `listBindings(applicationId)`; `addBinding(applicationId, pluginId, { secretId, extraCredentials })`; `updateBinding(applicationId, pluginId, …)`; `removeBinding(applicationId, pluginId)`.
- Broker semantics: duplicate `(applicationId, pluginId)` → `ApplicationBindingError(409)`; unknown application or plugin → 404; slot validation delegates to the shared `validateExtraCredentials`; **no** primary/order logic (F2); bindings on STALE apps are allowed (durable identity — the spec's whole point).

**Steps:**
- [ ] Read `api/src/devicePlugins.ts` (private `validateExtraCredentials`, `toAssignment`, `buildAssignmentView`) and `api/src/routes/applications.test.ts` (db-mocking conventions) before writing anything.
- [ ] RED: write `applicationPlugins.test.ts` — buildBindingView purity (slot chips bound/unbound, secret label, null plugin/secret); addBinding duplicate → 409; slot-type mismatch → 400 naming allowed types; removeBinding unknown → 404; STALE app binding allowed. Run `cd api && npx jest src/applicationPlugins.test.ts` — verify failure.
- [ ] GREEN: create `credentialBinding.ts` (move the two symbols verbatim); re-export from `devicePlugins.ts`; implement `applicationPlugins.ts` mirroring the device broker's query shape. Run focused jest — verify pass.
- [ ] `cd api && npx tsc --noEmit`; then full `cd api && npx jest --maxWorkers=2` — verify 1749+1 tests, 0 failures (baseline: 1749/1749 at `39f86b6a`).
- [ ] Commit: `feat(plugins): application binding broker with shared credential-slot validation` — stage exactly the four files above.

**Review focus:** moved code is verbatim (diff the moved region); re-export keeps every existing importer compiling; no primary/order leakage.

---

### Task 2: Binding REST routes + OpenAPI

**Files:**
- Modify: `api/src/routes/applications.ts`
- Modify: `api/src/routes/applications.test.ts`
- Modify: `openapi/unified-network-manager.openapi.yaml`

**Interfaces:**
- New exported handler seams (style matches the file's existing `listApplications` etc.): `listApplicationBindings`, `addApplicationBinding`, `updateApplicationBinding`, `removeApplicationBinding`.
- Routes on the existing router (mounted at `api/src/index.ts:353` — no index.ts change):
  - `GET /applications/:id/plugins` → `requirePermission('apps:read')` → 200 serialized bindings array
  - `POST /applications/:id/plugins` → `requirePermission('apps:write')` → 201 created binding; body `{ pluginId, secretId?, extraCredentials? }`
  - `PATCH /applications/:id/plugins/:pluginId` → `apps:write` → 200 updated
  - `DELETE /applications/:id/plugins/:pluginId` → `apps:write` → 204
- Error mapping mirrors `routes/devices.ts:1032-1114` (`sendAssignmentError` shape): `ApplicationBindingError.status` → HTTP status; `String(req.params.id)` / `String(req.params.pluginId)` coercion.
- OpenAPI: 4 path entries + request/response schemas; run `node validate-openapi.cjs` from repo root — must pass (CI 'Validate OpenAPI spec' gate).

**Steps:**
- [ ] RED: extend `applications.test.ts` — handler seams: 200 list; 201 add; 409 duplicate; 400 slot-type mismatch; 404 unknown app/plugin; 403 paths asserted per the file's existing permission-test conventions (`apps:read` vs `apps:write`). Run focused jest — verify failure.
- [ ] GREEN: implement handlers + routes + OpenAPI entries. Focused jest — verify pass.
- [ ] `node validate-openapi.cjs` (repo root) — verify pass. `npx tsc --noEmit`; full api jest.
- [ ] Commit: `feat(plugins): REST binding routes for applications (apps:read/apps:write) + OpenAPI` — stage exactly the three files.

**Review focus:** `apps:write` is finally gated somewhere real (permissions.ts:81-85 declared it, zero consumers); error statuses match the device flow; OpenAPI schemas match handler behavior exactly.

---

### Task 3: SDK — optional `application` context on `/config`

**Files:**
- Modify: `packages/plugin-sdk/src/types.ts`

**Interfaces:**
- `export interface ApplicationRef { id: string; name?: string; locator?: string; ips?: string[]; ports?: string[] }`
- `ConfigRequestBody` (types.ts:772) gains `application?: ApplicationRef` with JSDoc: instance context for per-application dispatch; absent = device-scoped dispatch (unchanged); plugins that don't read it are unaffected (additive field — old plugins ignore it).
- **No runtime change** — `packages/plugin-sdk/src/server.ts:566` validation (managementAddress + credentials required on /config) stays as-is; `MonitoringRequestBody` (:587) and `ProbeRequestBody` (:633) are deliberately **not** touched in v1 (no consumer yet — YAGNI; follow-up plans add them with their consumption).

**Steps:**
- [ ] Add the type + field; rebuild the SDK (`packages/plugin-sdk` build — check its package.json scripts); verify existing SDK tests green and api `tsc --noEmit` green (type-only change).
- [ ] Commit: `feat(sdk): optional application context on ConfigRequestBody` — stage exactly `packages/plugin-sdk/src/types.ts`.

**Review focus:** additive-only; no validation loosening; JSDoc states the backward-compat contract plugin authors rely on.

---

### Task 4: App-scoped dispatch + execute route

**Files:**
- Modify: `api/src/utils/pluginDispatch.ts`
- Modify: `api/src/routes/plugins.ts`
- Modify: `openapi/unified-network-manager.openapi.yaml` (execute route's request schema gains optional `applicationId`)
- Create: `api/src/routes/plugins.test.ts` (does not exist today)

**Interfaces:**
- `pluginDispatch.ts`: extract the current body-building/POST logic of `dispatchPluginAction` into an internal `dispatchCore(...)`; **new export** `dispatchPluginActionForApplication(applicationId: string, pluginId: string, actionId: string, input: Record<string, unknown>, timeoutMs?: number): Promise<PluginDispatchResult>`. `dispatchPluginAction`'s signature and behavior are unchanged (4 existing callers — `routes/plugins.ts:439`, `automations.ts`, `notifications.ts`, `wlan/import.ts` — untouched).
- App-dispatch resolution order: load application (missing → `PluginDispatchResult` error, never throw); `sourceDeviceId === null` → explicit error (host gone); load `application_plugins` binding for `(applicationId, pluginId)` — **missing binding → explicit error, no device-secret fallback (F1)**; fresh-decrypt binding credentials (`getSecretFresh` + slot resolution — same code path the device flow uses); instance address via the containers join: `(sourceDeviceId, sourcePluginId, sourceLocator)` → `containers(deviceId, pluginId, name)` → `parseContainerExtra` (import the exported function from `api/src/workers/appObservability.ts:78`; no inventory row → `ips: [], ports: []`).
- POST `/config` body: `{ deviceId: <sourceDeviceId>, managementAddress, credentials, actionId, input, deviceName, model, application: { id, name, locator: <sourceLocator>, ips, ports } }`; `settingsHeaders(plugin.id, device.id)` unchanged (settings stay device-scoped).
- `routes/plugins.ts` execute handler (currently inline at :404): extract to exported seam `executePluginAction(req, res)`; body accepts **exactly one** of `deviceId` / `applicationId` (both or neither → 400); the read-gate is unchanged (persisted catalog entry, `riskLevel === 'read'`, `deviceCount === 1`); `applicationId` present → `dispatchPluginActionForApplication`. Permission gate stays as-is (`containers:read` — noted, unchanged, minimal diff).

**Steps:**
- [ ] Read `pluginDispatch.ts` fully + one existing fake-axios test pattern (e.g. `devicePlugins.telemetryBind.test.ts`) before writing.
- [ ] RED: `plugins.test.ts` — both/neither id → 400; app path without binding → explicit error naming the plugin (F1); app path with binding → fake plugin captures the `/config` body: `application` context present with ips/ports from a seeded containers row, credentials = the **binding's** secret; app with `sourceDeviceId === null` → explicit error; no inventory row → `ips: []`/`ports: []` and dispatch still proceeds. Run focused jest — verify failure.
- [ ] GREEN: implement `dispatchCore` extraction + `dispatchPluginActionForApplication` + route seam. Focused jest — verify pass; `dispatchPluginAction` callers' tests unchanged and green.
- [ ] `npx tsc --noEmit`; `node validate-openapi.cjs` (repo root) — verify pass; full api jest.
- [ ] Commit: `feat(plugins): application-scoped action dispatch + applicationId on ad-hoc execute route` — stage exactly the four files above.

**Review focus:** the four existing `dispatchPluginAction` callers compile untouched; credentials come **only** from the binding (audit the code path for any device-secret leak); error results are `PluginDispatchResult`-shaped, never thrown across the route boundary.

---

### Task 5: NPM pilot — application-aware endpoint derivation

**Files:**
- Modify: `plugins/nginxproxymanager/src/connection.ts`
- Modify: `plugins/nginxproxymanager/src/index.ts`
- Modify: `plugins/nginxproxymanager/src/connection.test.ts`, `plugins/nginxproxymanager/src/index.test.ts`

**Interfaces:**
- `connection.ts`: new `urlCandidatesForApplication(app: { ips?: string[]; ports?: string[] }, managementAddress: string, settings: NpmEndpointSettings): string[]` — when `app.ips?.[0]` is present, build candidates from **that host** with the settings' port/transport semantics (httpPort default 81 / httpsPort default 443 / `transport` auto-http-https, identical to `urlCandidates`); bracket bare IPv6 literals (litellm `resolveBaseUrl` precedent, `plugins/litellm/src/client.ts:90-130`); otherwise delegate to `urlCandidates(managementAddress, settings)`. `urlCandidates` itself unchanged.
- `index.ts`: monitoring handler (:208-222) and config/action handler (:256-326) read `body.application` (typed `ApplicationRef | undefined`) and route through `urlCandidatesForApplication` when present; the missing-address error paths stay as-is (`managementAddress` remains the host-level fallback and is still required in the body).
- No credential changes — the plugin already reads credentials from the dispatch body (credential-source-agnostic by design); this task is endpoint derivation only.

**Steps:**
- [ ] RED: `connection.test.ts` — app ip preferred over managementAddress; settings ports applied to the app host; transport auto ordering preserved; no-app → identical to `urlCandidates`; IPv6 bracketing. `index.test.ts` — monitoring + config routes use the app-derived candidates when `body.application` present; behavior byte-identical without it. Run focused plugin jest — verify failure.
- [ ] GREEN: implement. Focused jest — verify pass; full NPM plugin suite green.
- [ ] Note for the PR body: rollout smoke test against a real NPM container on KIRGUSBANDE is pending (dev docker daemon is down) — same follow-up class as the profile smoke tests.
- [ ] Commit: `feat(nginxproxymanager): prefer application instance address for endpoint derivation` — stage exactly the four files.

**Review focus:** without `body.application`, every derived URL is byte-identical to today's output (diff the candidate arrays in tests); settings/port defaults untouched.

---

### Task 6: Webapp — bindings section on Application Detail

**Files:**
- Modify: `webapp/src/api/client.ts`
- Modify: `webapp/src/pages/ApplicationDetail.tsx`
- Modify: `webapp/src/pages/ApplicationDetail.test.tsx`

**Interfaces:**
- `client.ts` (apiFetch pattern, near the existing applications endpoints ~:6015): `applicationBindings(id)` → GET; `addApplicationBinding(id, body)` → POST; `updateApplicationBinding(id, pluginId, body)` → PATCH; `removeApplicationBinding(id, pluginId)` → DELETE; `SerializedApplicationPluginBinding` type mirroring the broker's serializer.
- `ApplicationDetail.tsx`: new "Plugin bindings" section (`data-testid="app-bindings-section"`), placed after the existing logs/metrics sections: rows = plugin name + secret label + per-slot chips (bound/unbound) + unbound marker; "Add binding" modal mirroring DeviceDetail's assignment modal — plugin picker (discovered plugins), secret picker (enabled only when `can('apps:write') && can('secrets:read')`, mirroring DeviceDetail's secretsQuery gate), slot inputs rendered from the plugin's `credentialSlots` descriptors; Remove button. All mutation controls render only when `can('apps:write')`; `apps:read`-only users see the section read-only (Review Focus 6).
- TanStack Query keys + invalidation follow the file's existing patterns.

**Steps:**
- [ ] Read `ApplicationDetail.tsx` + `DeviceDetail.tsx`'s assignment modal + `ApplicationDetail.test.tsx` conventions first.
- [ ] RED: extend `ApplicationDetail.test.tsx` — section renders bindings from mocked api; add-binding flow submits the right body; read-only role (`apps:read` only, no `apps:write`) sees no mutation controls. Run `cd webapp && npx vitest run src/pages/ApplicationDetail.test.tsx` — verify failure.
- [ ] GREEN: implement client + section. Focused vitest — verify pass.
- [ ] `cd webapp && npm run build` — verify clean (vitest doesn't typecheck); `npm install --legacy-peer-deps --no-audit --no-fund` first if node_modules is stale.
- [ ] Commit: `feat(webapp): per-application plugin bindings on Application Detail` — stage exactly the three files.

**Review focus:** no hardcoded vendor logic in the webapp (slot labels come from plugin descriptors); permission gates match the API's; no secret values ever rendered (labels/ids only).

---

### Task 7: Docs, spec status note, drift check

**Files:**
- Modify: `docs/APP-PLUGINS.md`
- Modify: `docs/PERMISSIONS.md`
- Modify: `api/src/db/schema.ts` (applicationPlugins comment only)
- Modify: `docs/superpowers/specs/2026-12-21-app-observability-design.md` (§6.2 status line)

**Content:**
- `APP-PLUGINS.md`: new "Per-application bindings" section — mechanism (bind plugin+secret to an application row → app-scoped read dispatch carries `application` context + the binding's credentials); plugin-author guidance: single-device **read** actions become app-readable via `applicationId` on the execute route; consume `body.application` (`ips`/`ports`) for instance-targeted endpoint derivation, falling back to `managementAddress`; **write** actions remain device-scoped until the follow-up plan (F3). Replace the standing "zero consumers — do not build UI or routes against `application_plugins`" warning with the shipped-flow description.
- `PERMISSIONS.md`: `apps:write` first consumer = binding CRUD (note the plan-workflow-write description now partially exercised).
- `schema.ts` comment: "Schema-only in Plan 1; the per-app credential flow lands later" → binding + read-dispatch flow shipped (this plan); plan/2FA write targeting + `/monitoring` app polling are follow-ups. Comment-only edit — no schema semantics change.
- Spec §6.2: append a status line (flow shipped 2026-12; write targeting deferred) — the spec-update close task required by unm-feature-design rule 7.
- Run the docs drift check both ways (committed spec vs code) per the unm-docs-freshness workflow.

**Steps:**
- [ ] Make the four doc edits; verify drift check clean.
- [ ] Commit: `docs(plugins): per-application binding flow shipped — APP-PLUGINS, permissions, spec status` — stage exactly the four files.

---

## Out of Scope (follow-ups — do not build here)

- **Plan/2FA write targeting** (F3): `plan_steps.applicationId` + executor branch + 2FA preview + plan-builder UI. Separate plan, separate review wave.
- **App-scoped `/monitoring` polling** + per-app telemetry storage (worker + retention). v1 reads ride the ad-hoc execute route; health stays with the declarative engine.
- **App-scoped probe** + `MonitoringRequestBody`/`ProbeRequestBody` SDK fields (added with their consumption, not before).
- **LiteLLM / EasyReservation adoption** as additional pilot consumers (after the NPM pilot proves out in prod).
- **`app_profiles.credentialSchema` consumer** (F4 — stays reserved) and **isPrimary/order UI** (F2 — dormant).

## Execution Handoff

**Two execution options:**

1. **Subagent-Driven (recommended)** — fresh implementer subagent per task + task review gate + one final whole-branch review. Recommended because this plan touches the credential path (secret resolution, dispatch bodies) where a silent mistake is a security-adjacent bug, and the task interfaces are dense enough that fresh context per task beats carried-over context.
2. **Native** — implement tasks in-session with one final reviewer. Faster wall-clock, but the whole plan shares one context window.

Standing gates apply regardless: no push, no PR, no merge without explicit authorization; CI must be green before any merge.