# App Observability — Plan 2: Workload Access + Health Engine

**Date:** 2026-12-21
**Status:** Draft for review
**Depends on:** Plan 1 (`feat/app-observability-foundation` @ `fc352ab`, 6/6 tasks complete)
**Spec:** `docs/superpowers/specs/2026-12-21-app-observability-design.md` (§4 D3/D4, §7, §8, §9, §12)
**Execution:** native (in-session), per-task TDD commits — gated on user authorization. Push remains separately gated.

---

## Goal

Give applications **health validation** with a stable, capability-gated access path to their workloads:

1. Host plugins (docker, ix-truenas, generic-ssh) advertise a `workloadAccess` capability and serve standardized `/workload/resolve` + `/workload/exec` routes over their existing access paths (Engine API / SSH).
2. The core API brokers those routes (`deviceWorkload.ts`, mirroring `deviceProbe.ts`) with fresh credentials + capability gating.
3. A pure health-evaluation engine runs the profile-declared `healthChecks` (http / tcp / exec) and derives `applications.status` (UNKNOWN | HEALTHY | UNHEALTHY; STALE stays owned by `appAutoSeed`).
4. A leader-elected `appObservability` worker drives the cycle; exec-based checks are gated behind an opt-in system setting (default OFF).
5. The webapp grows an **Application Detail** view (health panel) and the list page links to it.

Logs and metrics are **not** in this plan (see Scope decisions). This plan produces working, demonstrable software: seeded apps with profiles get real health status, visible in the API and the UI.

---

## Architecture

```
webapp ApplicationDetail ──► GET /applications/:id  (status + healthReasons)
                                   ▲
                     applications.status / healthReasons
                                   ▲  (worker writes)
              appObservability worker (leader-elected, 60 s beat)
                                   ▲  runs
        evaluateHealthChecks(checks, targets, transports)   ← pure, db-free
                                   ▲  targets from containers.extra (live join)
                                   ▲  exec checks via (opt-in gate)
              deviceWorkload broker  ──►  host plugin  POST /workload/resolve|exec
              (mirrors deviceProbe.ts:      docker: Engine API inspect / exec
               capability gate, fresh       ix-truenas: SSH docker inspect / exec
               creds, settings headers)     generic-ssh: SSH docker inspect / exec
```

Network-first (spec D4): http/tcp checks run **from the API container** against the workload's resolved address — no host-plugin round-trip. Exec is the narrow, opt-in fallback for CLI-in-container cases.

---

## Scope decisions & deviations from the spec (flagged for review)

1. **Metrics collectors → Plan 3.** Spec §14 lists "health/metrics collectors" under Plan 2. Metrics need the telemetry-ingest plumbing that pairs naturally with the tier-2 log data plane (Plan 3). Plan 2 ships **health only**. Docker containers already have live stats via the existing `probe` path (`containerStats`/`containerStates`) — no new machinery needed for basic metrics visibility.
2. **`/workload/logs` + `/workload/files` routes → Plan 3.** Their only consumers are the log collectors (Plan 3). YAGNI: Plan 2 ships the routes that have a consumer now (resolve, exec). The SDK contract types for all four primitives land in Plan 2 (Task 1) so Plan 3 adds routes without touching the SDK again.
3. **Exec gate: new system setting `appExecHealthEnabled`, default OFF.** Profile-declared `exec` checks run arbitrary commands on the host/container. `apps:write` holders could otherwise weaponize the catalog. http/tcp are the safe default path; exec requires explicit opt-in and is audited. (Spec §12: "read-only, credential-gated, risk-rated" — the opt-in setting is the "risk-rated" enforcement point.)
4. **Health vantage point = the API container** for http/tcp. Assumes the API can route to the app network (true for this deployment: UNM prod runs on KIRGUSBANDE alongside the workloads). Segmented networks → status UNKNOWN with an explanatory reason, **not** UNHEALTHY (absence of evidence ≠ unhealthy). Host-plugin-side vantage (a `/workload/health` route) is a later option, not v1.
5. **Preset `healthChecks` get populated in this plan** (Task 6). Plan 1 shipped all 10 builtin presets with `healthChecks: []`; without populating them the engine has nothing to run. Conservative network checks only (tcp/http), no exec in any builtin.
6. **The worker skips STALE applications.** A STALE app's host locator is gone; health checks would fail for the wrong reason. STALE is surfaced by `appAutoSeed`; health only runs on apps with a live inventory match.
7. **Containers only in v1.** All three host plugins serve workload access for containers; VM locators get no checks (status stays UNKNOWN). WinRM for generic-windows and virsh for TrueNAS VMs are known gaps (spec §12).
8. **`healthReasons` shape = SDK `HealthReason`** (`{severity: 'warning'|'critical', message}`, `packages/plugin-sdk/src/types.ts:29-34`) — not the spec §6.1 `{pluginId, severity, message}`. App-level checks have no owning plugin; the SDK shape is the shared vocabulary (device status uses it already). Deviation noted; column unchanged (`text`, default `'[]'`).

---

## Grounding map (verified 2026-12-21 @ fc352ab)

| Fact | Anchor |
|---|---|
| Capability union (add `'workloadAccess'` after `'diagnostics'`) | `packages/plugin-sdk/src/types.ts:37-158` |
| SDK `HealthReason` shape | `packages/plugin-sdk/src/types.ts:29-34` |
| Broker template (copy shape: gate → fresh creds → headers → error map) | `api/src/deviceProbe.ts` (131 lines) |
| Plugin HTTP primitive | `api/src/utils/pluginHttp.ts` (`pluginAxios`) |
| Descriptor normalization precedent | `api/src/plugins/discovery.ts` (`PluginDiagnosticsDescriptor` import :16) |
| docker capabilities (no `ssh`; Engine-API-first) | `plugins/docker/src/index.ts:122-125` |
| docker logs via Engine API, demux in-process | `plugins/docker/src/actions.ts:749-753` + index.ts:75-77 version notes |
| docker probe keys (existing live-stats precedent) | `plugins/docker/src/index.ts:721` |
| ix-truenas capabilities (`ssh`, `filesystem`, `sshConsole`) | `plugins/ix-truenas/src/index.ts:349` |
| ix-truenas container console = `docker exec -it` over SSH | `plugins/ix-truenas/src/index.ts:754` (and :743) |
| generic-ssh capabilities (`ssh`, `filesystem`, `sshConsole`, `diagnostics`) | `plugins/generic-ssh/src/index.ts:150` |
| `containers.extra` JSON carries `networks[]`, `ips[]`, `ports[]`, `volumeMounts[]` | `api/src/db/schema.ts:2538-2540` |
| `applications.healthReasons` column exists (`text`, default `'[]'`) | `api/src/db/schema.ts` (Plan 1, `fa20c49`) |
| `serializeApplication` does NOT emit healthReasons | `api/src/applications/rows.ts:80-110` |
| Presets ship `healthChecks: []` | `api/src/applications/presets.ts:17` |
| System-settings registry (add exec-gate descriptor) | `api/src/systemSettings.ts:115` (`SETTING_DESCRIPTORS`) |
| Leader worker registration pattern | `api/src/workers/leader.ts` (appAutoSeed trigger, Plan 1 `73423fa`) |
| Worker shell + pure-core test pattern | `api/src/workers/appAutoSeed.ts` + `appAutoSeed.test.ts` (`jest.mock('../db')`) |
| Route seam-test pattern | `api/src/routes/applications.test.ts` (Plan 1 `90e3abf`) |
| Page-test pattern | `webapp/src/pages/Groups.test.tsx` (Layout→div, client importActual mock) |

**Verify at implementation time** (not re-verified for this plan): exact `containers.extra.ports[]` string shape (plugin emit side — affects port parsing in Task 6); whether the plugins table stores a diagnostics-descriptor column or re-reads /discover (Task 1 mirrors whatever `PluginDiagnosticsDescriptor` does); contract-kit expectations for newly advertised capabilities (skill rule: capability advertising gates contract-kit tests); docker plugin test infra (TS7/ts-jest); `api.application(id)`-style single-resource client method precedent in `webapp/src/api/client.ts`.

---

## Tasks

Every task: **RED** (failing test first) → **GREEN** → **VERIFY** (targeted tests + `npx tsc --noEmit`) → **COMMIT** (explicit paths, never `-A`). Commits happen only under the execution authorization the user grants; each task is independently reviewable.

### Task 1 — SDK: `workloadAccess` capability + contract types

**Files:**
- `packages/plugin-sdk/src/types.ts` — add `'workloadAccess'` to `CAPABILITIES` (after `'diagnostics'`, :157) with a doc comment in the house style (what it means, which routes, network-first note).
- `packages/plugin-sdk/src/workload.ts` (NEW) — contract types:
  - `WorkloadAccessDescriptor { resolve: boolean; logs: boolean; files: boolean; exec: boolean }` — advertised in `/discover` under `workloadAccess`.
  - Requests/responses: `WorkloadResolveRequestBody { locator: string }` → `WorkloadResolveResult { ips: string[]; ports: string[]; volumeMounts: Array<{ source: string; destination: string; mode?: string }>; containerId?: string }`; `WorkloadExecRequestBody { locator: string; command: string[]; timeoutMs?: number }` → `WorkloadExecResult { exitCode: number; stdout: string; stderr: string; truncated: boolean }`. Logs/files contracts (`WorkloadLogsRequestBody/Result`, `WorkloadFilesRequestBody/Result`) land now for Plan 3, clearly marked "served from Plan 3".
- `packages/plugin-sdk/src/index.ts` — export the new module.
- `api/src/plugins/discovery.ts` — normalize + validate `workloadAccess` from `/discover` exactly the way `PluginDiagnosticsDescriptor` is handled (mirror that path; whatever storage/derivation diagnostics uses, workloadAccess uses).
- `api/src/plugins/discovery.test.ts` (or wherever diagnostics normalization is tested — mirror the location).

**RED:** test that a `/discover` payload with `workloadAccess: {resolve:true, logs:false, files:false, exec:true}` normalizes and that a malformed descriptor (non-boolean primitive) is rejected/normalized to absent — follow the diagnostics test precedent.
**GREEN:** implementation; SDK `npm run build` (api imports from `dist/`).
**VERIFY:** SDK tests (if any — check `packages/plugin-sdk` for a test script; if none, the api-side normalization test carries it), targeted discovery test, `tsc --noEmit` in `api/` and `packages/plugin-sdk/`.
**COMMIT:** `feat(sdk): workloadAccess capability + workload contract types (Plan 2 Task 1)`

### Task 2 — docker plugin: serve `/workload/resolve` + `/workload/exec`

**Files:**
- `plugins/docker/src/index.ts` — `capabilities` += `'workloadAccess'` (:124); identity descriptor `workloadAccess: { resolve: true, logs: false, files: false, exec: true }` (files: Engine API cannot read host files and the plugin has no default SSH path — honest degradation; bump the plugin version comment block per house convention, :73-77).
- `plugins/docker/src/index.ts` (routes) or a new `plugins/docker/src/workload.ts`:
  - `POST /workload/resolve` — Engine API `GET /containers/{name}/json` → map `NetworkSettings.Networks[*].IPAddress`/`IPAMConfig` → `ips`, `HostConfig.PortBindings`/`NetworkSettings.Ports` → `ports` (string form — pin the exact emit form in the test), `Mounts` → `volumeMounts` + `hostPaths` source. Unknown locator → 404 `{ error }`.
  - `POST /workload/exec` — Engine API `POST /containers/{id}/exec` (AttachStdout/Stderr, `Cmd: command`) then `POST /exec/{id}/start`; demux the multiplexed stream with the existing logs demuxer (actions.ts:749+ machinery); cap output (see Task 3 `capOutput` — until then, a local const cap, e.g. 64 KB, extracted in Task 3); enforce `timeoutMs` (default 10 s); never TTY.
- Tests per the docker plugin's existing test infra (check `plugins/docker/src/*.test.ts` — TS7/ts-jest pattern; mock the Engine API server like existing route tests do).

**RED:** resolve test (mocked inspect JSON → ips/ports/volumeMounts), exec test (mocked exec create+start → stdout/stderr/exitCode, output cap, timeout), unknown-container 404.
**GREEN:** implementation reusing the Engine API client + demuxer already in the plugin.
**VERIFY:** targeted docker plugin tests, plugin `tsc`/build per its package scripts.
**COMMIT:** `feat(docker): workload-access resolve + exec routes (Plan 2 Task 2)`

### Task 3 — SDK shared helpers (second consumer) + ix-truenas routes

**Files:**
- `packages/plugin-sdk/src/workload.ts` — add the helpers the second consumer forces out (spec §7: extraction justified at docker + ix-truenas):
  - `parseDockerInspect(json: unknown): WorkloadResolveResult` — the docker-inspect JSON → resolve-result mapper (Engine API and SSH `docker inspect` return the same document).
  - `capOutput(text: string, maxBytes: number): { text: string; truncated: boolean }` — tail-preserving output cap.
  - Export from the SDK; docker plugin refactored to consume both (replaces Task 2's local consts/inline mapping — small, test-covered).
- `plugins/ix-truenas/src/index.ts` — `capabilities` += `'workloadAccess'` (:349); descriptor `{ resolve: true, logs: false, files: false, exec: true }`; routes over the existing SSH path (console precedent :754):
  - `POST /workload/resolve` — SSH `docker inspect <locator>` → `parseDockerInspect`.
  - `POST /workload/exec` — SSH `docker exec <locator> <command…>` (non-TTY, shell-quoted args), `capOutput` + timeout. Reuse the plugin's SSH client + credential resolution exactly as the console/inventory paths do.
- SDK unit tests for `parseDockerInspect` (fixture inspect JSON) + `capOutput`; ix-truenas route tests per its existing test infra (mock SSH exec like existing tests do).

**RED:** parser tests (fixture → expected resolve result; malformed → throw), capOutput tests, ix-truenas route tests.
**GREEN:** implementation; SDK rebuild; docker refactor keeps Task 2 tests green.
**VERIFY:** SDK tests, ix-truenas targeted tests, docker targeted tests (refactor), `tsc --noEmit` api + sdk.
**COMMIT:** `feat(ix-truenas): workload-access routes + SDK workload helpers (Plan 2 Task 3)`

### Task 4 — generic-ssh: workload routes

**Files:**
- `plugins/generic-ssh/src/index.ts` — `capabilities` += `'workloadAccess'` (:150); descriptor `{ resolve: true, logs: false, files: false, exec: true }` (all via the plugin's SSH client; containers only).
- Routes mirroring Task 3: SSH `docker inspect` → `parseDockerInspect`; SSH `docker exec` (non-TTY) with `capOutput` + timeout. Locator = container name on the SSH host.
- Tests per the plugin's existing infra (mock SSH like existing generic-ssh tests).

**RED/GREEN/VERIFY/COMMIT:** same shape; commit `feat(generic-ssh): workload-access routes (Plan 2 Task 4)`.

### Task 5 — API: `deviceWorkload` broker

**Files:**
- `api/src/deviceWorkload.ts` (NEW) — mirror `deviceProbe.ts` structure line-for-line where it applies:
  - `class DeviceWorkloadError extends Error { status }` (404 device/app not found, 400 plugin not assigned, 501 capability absent, 502 plugin failed).
  - Internal `callWorkload(deviceId, pluginId, op: 'resolve'|'exec', body)` — device → `devicePlugins` assignment → `plugins` row → capability gate (`capabilities.includes('workloadAccess')`, else 501) → secondary IPs → **fresh** credentials (`getSecretFresh` + `decryptCredentialSlots` + `withSlots`, same merge as deviceProbe :85-89) → `settingsHeaders(pluginId, deviceId)` → `pluginAxios(plugin.endpoint).post('/workload/'+op, { deviceId, managementAddress, ipAddresses, model, firmwareVersion, credentials, …body }, { timeout, headers })` → 404→501 mapping, upstream error → 502.
  - `fetchWorkloadResolve(deviceId, pluginId, locator)` / `fetchWorkloadExec(deviceId, pluginId, locator, command, timeoutMs?)`.
  - `resolveWorkloadForApplication(applicationId)` — load the `applications` row, require `sourceDeviceId`/`sourcePluginId` (null host → 410 `{ error: 'application host is gone' }`), return `{ deviceId, pluginId, locator }` for the broker calls. No STALE filtering here (worker decides).
  - Timeout: resolve 10 s; exec `body.timeoutMs` + 5 s headroom (cap 60 s).
- `api/src/deviceWorkload.test.ts` — `jest.mock('../db')` pattern per `appAutoSeed.test.ts`; fake `pluginAxios` (jest.mock of `./utils/pluginHttp`): capability-gate 501, missing assignment 400, fresh-credential merge called, error mapping, `resolveWorkloadForApplication` null-host 410.

**VERIFY:** targeted test, `tsc --noEmit` api.
**COMMIT:** `feat(api): deviceWorkload broker (Plan 2 Task 5)`

### Task 6 — API: health-evaluation engine (pure) + populate preset checks

**Files:**
- `api/src/applications/health.ts` (NEW, db-free pure module per skill rule):
  - `AppHealthCheck` type: `{ type:'http'; url: string; expectStatus?: number; timeoutMs?: number } | { type:'tcp'; host?: string; port: number; timeoutMs?: number } | { type:'exec'; command: string[]; timeoutMs?: number }` with `{ip}`/`{port}` placeholder substitution in `url`/`host`.
  - `parseHealthChecks(raw: string): AppHealthCheck[]` — defensive parse of the profile JSON column; malformed entries dropped (never throw into the worker).
  - `HealthTarget { ips: string[]; ports: string[] }` — from `containers.extra` (live join) or a resolve result.
  - `evaluateHealthChecks(checks, target, exec: { enabled: boolean; run: (command, timeoutMs) => Promise<WorkloadExecResult> }, transports?: { fetchFn, tcpConnectFn }) → { status: 'HEALTHY'|'UNHEALTHY'|'UNKNOWN'; reasons: HealthReason[] }` — http: fetch with timeout, pass = status in `expectStatus` (default 2xx); tcp: connect with timeout; exec: skipped with a `warning` reason when `enabled === false`; missing target (no ips / no port) → that check contributes `UNKNOWN` + warning reason. Derivation: any hard fail → `UNHEALTHY` (critical reasons); nothing failed but something unrunnable → `UNKNOWN` (warning reasons); all pass → `HEALTHY`.
  - Transports injected (defaults: global fetch / `net.connect`); tests use fakes — no real sockets.
- `api/src/applications/health.test.ts` — RED first: http pass/fail/timeout/expectStatus, tcp pass/refused, exec gated-off vs exit≠0, UNKNOWN derivation (no target, mixed fail+unrunnable), malformed check entries dropped, placeholder substitution.
- `api/src/applications/presets.ts` — populate `healthChecks` for the 10 builtins (Task 1's `healthChecks: []` at :17): conservative network checks only — e.g. nextcloud `http http://{ip}:{port}/status.php` (expectStatus 200), postgres `tcp {port 5432}`, nginx `tcp 80`, redis `tcp 6379`, etc. — matching each preset's actual published ports; **no exec checks in any builtin**. Update the preset/catalog tests that asserted `healthChecks: []`.

**VERIFY:** targeted health tests + preset tests, `tsc --noEmit` api.
**COMMIT:** `feat(api): health evaluation engine + builtin preset health checks (Plan 2 Task 6)`

### Task 7 — API: `appObservability` worker + exec-gate setting

**Files:**
- `api/src/systemSettings.ts` — add descriptor `appExecHealthEnabled` (boolean, default `false`, label/description per house style) to `SETTING_DESCRIPTORS` (:115).
- `api/src/workers/appObservability.ts` (NEW) — mirror `appAutoSeed.ts` shell:
  - Pure core `computeApplicationHealth(...)` — input: candidate applications (profile with checks, not STALE, inventory match present), target resolution from `containers.extra` (live join on `(sourceDeviceId, sourcePluginId, sourceLocator)`), exec gate value, injected `evaluate` + broker fakes; output: per-app `{ status, reasons }` deltas. Unit-tested with `jest.mock('../db')` per the appAutoSeed precedent.
  - Worker shell: leader-elected (register a trigger in `api/src/workers/leader.ts` next to appAutoSeed — distinct offset, e.g. 9035; verify the existing registration shape), beat `APP_HEALTH_INTERVAL_MS` env-overridable, default **60_000**; per cycle: select candidates → resolve targets → `evaluateHealthChecks` (exec via `deviceWorkload.fetchWorkloadExec` only when the setting is on) → write `status`/`healthReasons`/`updatedAt` **only on change**; per-app failures logged, never fatal to the cycle.
  - `api/src/index.ts` — start the worker where appAutoSeed is started (Plan 1 pulled that registration forward; mirror it).
- `api/src/workers/appObservability.test.ts` — RED first: status transitions (UNKNOWN→HEALTHY, →UNHEALTHY, recovery), STALE skipped, no-profile skipped, exec gate off → exec checks unrunnable, write-only-on-change, one app's error doesn't abort the cycle.

**VERIFY:** targeted worker tests, leader/settings tests if the repo has them for those modules, `tsc --noEmit` api, regression sweep of `applications/*` + `workers/appAutoSeed*` tests.
**COMMIT:** `feat(api): appObservability worker + exec health gate (Plan 2 Task 7)`

### Task 8 — API: expose health on the read surface

**Files:**
- `api/src/applications/rows.ts` — `SerializedApplication` += `healthReasons: HealthReason[]` (parse the `text` column defensively — malformed → `[]`); `serializeApplication` emits it (:94-110).
- `api/src/routes/applications.ts` + `routes/applications.test.ts` — `GET /applications/:id` (exists since Plan 1 `90e3abf`) returns healthReasons; extend the seam tests (list + detail) with a healthReasons assertion.
- `webapp/src/api/client.ts` — `SerializedApplication` mirror += `healthReasons` (keep field-for-field parity with the api rows.ts, per the Task 6 ruling).

**VERIFY:** routes test, `tsc --noEmit` api + webapp.
**COMMIT:** `feat(api): healthReasons on application serialization (Plan 2 Task 8)`

### Task 9 — webapp: Application Detail view + list link

**Files:**
- `webapp/src/api/client.ts` — `application: (id: string) => apiFetch<SerializedApplication>(\`/applications/${id}\`)` (plain resource name per the client.ts convention ruling; verify the single-resource precedent, e.g. how device detail is fetched, and mirror it).
- `webapp/src/pages/ApplicationDetail.tsx` (NEW) — `Layout` + `useQuery(['application', id])`; health panel: status badge (HEALTHY green / UNHEALTHY red / UNKNOWN gray / STALE amber-dim — reuse existing status-chip styling if one exists, else a small local badge), healthReasons list (severity dot + message), lastSeen/staleSince, profile card (name, kind, image), source card (device, plugin, locator). Back link to `/applications`.
- `webapp/src/pages/Applications.tsx` — name cell becomes a `<Link>` to `/applications/:id`; keep the rest of the list as-is.
- `webapp/src/App.tsx` — `<Route path="/applications/:id" element={<Page permission="apps:read"><ApplicationDetail /></Page>} />` next to the list route.
- Tests: `ApplicationDetail.test.tsx` (Groups.test.tsx pattern: Layout→div, client importActual mock with `application` + `me` mocks; assert heading, status badge, a reason row, device name) + update `Applications.test.tsx` for the link.

**VERIFY:** targeted tests, full webapp suite, `tsc --noEmit` webapp, `vite build`.
**COMMIT:** `feat(webapp): application detail view with health panel (Plan 2 Task 9)`

---

## Plan-level verification gate (after Task 9)

- `api/`: full `npx jest` (expect the 4 known parallel-load flakes to pass in isolation), `npx tsc --noEmit`.
- `webapp/`: full `npx vitest run`, `npx tsc --noEmit`, `npx vite build`.
- `packages/plugin-sdk/`: build + tests.
- Plugins touched: docker, ix-truenas, generic-ssh — each plugin's own test suite + build.
- Ledger: `.superpowers/sdd/2026-12-21-app-observability-workload-access/progress.md` — one completion line per task with commit range + rulings, same as Plan 1.

## Execution logistics (on authorization)

- New branch `feat/app-observability-workload-access` **from** `feat/app-observability-foundation` @ `fc352ab` (stacked PR; foundation merges first).
- New worktree `/opt/data/UnifiedNetworkManager-wt/app-observability-wa` (main checkout stays untouched — another session's branch lives there).
- New SDD workspace `.superpowers/sdd/2026-12-21-app-observability-workload-access/` (briefs per task, `task-start`/`task-done` ledger).
- Deps: `packages/plugin-sdk` + `api/` + `webapp/` + each touched plugin need installs in the fresh worktree (`--legacy-peer-deps` where Plan 1 required it); plugin-sdk must be built before api tsc.
- Commits per task (explicit paths); **no push** without separate authorization.

## Out of scope (Plan 3/4)

- `/workload/logs` + `/workload/files` routes, log collection, parsers, `app_log_micro` tier-2, push ingest, log view (Plan 3).
- Declarative metrics collectors + telemetry ingest (Plan 3, per scope decision 1).
- logRules/Sigma detection over app logs, `nginxproxymanager` plugin, per-app credentials UX, canonical intents (Plan 4).
- VM workload access (virsh/WinRM), host-plugin-side health vantage, docker-plugin SSH file access.