# Network Diagnostics — Plan 2: Unified API Layer Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Expose Plan 1's device-originated diagnostics through the unified API — six run endpoints (ping, port-check, traceroute, dns-check, route-lookup, capture), run history, and artifact download — with persistence, permissions, retention, and spec-first OpenAPI, so the webapp (next plan) and MCP agents can drive real-vantage troubleshooting.

**Architecture:** A new broker (`api/src/deviceDiagnostics.ts`) resolves device → plugin assignment (cached `/discover` descriptor) → shallow-validates params against the plugin's advertised limits → resolves credentials from the assignment's existing bindings (no new credential system) → enforces an in-memory per-device in-flight guard → forwards to the plugin's `POST /diagnostics/{type}` → persists every attempt to `diagnostic_runs`. Capture additionally uploads the pcap to the file repo and emits a `securityEvents` audit row. Nine endpoints total; the webapp type mirrors (`webapp/src/api/client.ts`) land with each endpoint group per the repo's same-change rule.

**Tech Stack:** TypeScript, Express (api), Drizzle ORM + PostgreSQL, jest, hand-maintained OpenAPI 3 yaml, webapp type mirrors (Vite/React — types only here).

**Spec:** `docs/superpowers/specs/2026-12-09-network-diagnostics-design.md` — §2 (routes, schema, settings), §4 (capture design), §5 (OpenAPI/MCP rules), §6 (webapp decision C — UI is OUT of scope here, next plan). Plan 1 (merged, `main` @ `4d31209`) delivered the SDK contract + generic-ssh implementation this plan consumes.

## Global Constraints

- **Commits require explicit user authorization** (user rule — every commit step below says so). When authorized: stage explicit paths only (never `git add -A`), conventional-commit style with component scope (`feat(api): …`, `feat(openapi): …`, `docs: …`), identity is already configured repo-locally.
- **OpenAPI spec-first** (repo rule): every new public route is added to `openapi/unified-network-manager.openapi.yaml` BEFORE its implementation; validate after EVERY edit with `node validate-openapi.cjs` from the repo root; expect exit 0 and no errors. The 700 KB yaml is hand-maintained — bad indentation corrupts parsing.
- **Schema conventions** (builder-verified): `text` PKs everywhere, no `uuid(` columns; timestamps as TEXT ISO-8601 (lexicographically comparable — matches `plugin_logs.emittedAt`, which the retention machinery relies on); FK constraints are rare in `api/src/db/schema.ts` (only 2 `references()` in the whole file) — use plain text columns for device/plugin references; `jsonb` has precedent (`schema.ts:3349`) but JSON-as-text (`telemetry.metrics`, `default('{}')`) is the dominant house style.
- **No SDK changes in this plan.** `packages/plugin-sdk` is untouched — no rebuild constraint. The API validates against the cached `/discover` descriptor (JSON in the plugins table), never by importing SDK types. The plugin's SDK validator stays the deep validation authority; API-side checks are shallow (required-param presence, numeric caps vs advertised limits, capture-filter presence).
- **Settings defaults equal hardcoded behavior** (standing requirement): `diagnosticTimeoutMs` default `0` = per-type built-in caps; `diagnosticMaxConcurrentPerDevice` default `2`; `diagnosticRetentionDays` default `14`.
- **Neither new permission is 2FA-gated** (decision — captures must stay AI-callable via MCP per the spec's goal; capture sensitivity is handled by the separate `diagnostics:capture` permission + the `securityEvents` audit row). Record this in `docs/PERMISSIONS.md`.
- **The pcap never travels inline through the API or MCP**: `pcapBase64` is never persisted in `diagnostic_runs.result` and never returned in any response body — the artifact leaves only via the file repo through `GET /diagnostics/runs/{id}/artifact` (spec §4).
- **In-memory guards are sound**: single api instance in dev and prod (builder-verified) — no distributed lock, no new leader worker, no beat machinery beyond the existing worker-trigger pattern.
- Run jest/tsc from the **package directory** only (`cd api && npx jest …`) — the repo root has no jest config. npm installs need `--legacy-peer-deps` (TS7/ts-jest peer conflict).
- **Every run attempt that resolves an assignment persists a `diagnostic_runs` row — including rejected ones** (audit value). Rejections that happen BEFORE assignment resolution (unknown device, no advertising assignment) persist no row — there is nothing to attribute them to.
- The API forwards to plugins with the same helpers `api/src/deviceQuickAction.ts` uses: `pluginAxios` from `api/src/utils/pluginHttp.ts`, `settingsHeaders(pluginId, deviceId)` from `api/src/pluginSettings.ts` (carries `x-unm-settings` + the plugin API key), and the error-class pattern (`export class XError extends Error { status: number }`).

## File Structure

| File | Responsibility |
|---|---|
| Modify `openapi/unified-network-manager.openapi.yaml` | 9 new paths (6 POST run, 3 GET history/artifact) + component schemas (Task 1) |
| Modify `api/src/db/schema.ts` | `diagnosticRuns` table + `plugins.diagnosticsDescriptor` column (Task 2) |
| Modify `api/src/plugins/discovery.ts` | Persist `identity.diagnostics` from `/discover` into the cache column (Task 2) |
| Modify `api/src/systemSettings.ts` | 3 settings entries: timeout cap, max concurrent, retention days (Task 2) |
| Modify `api/src/auth/permissions.ts` | `diagnostics:execute` + `diagnostics:capture` catalog entries (Task 2) |
| Modify `docs/PERMISSIONS.md` | Catalog rows (~58 → ~60) + not-2FA-gated note (Task 2) |
| Create `api/src/diagnosticsGuard.ts` | Per-device in-flight counter + capture exclusivity (Task 3) |
| Create `api/src/deviceDiagnostics.ts` | The broker: resolve → validate → credentials → guard → forward → persist (Task 3; capture steps extend it in Task 4) |
| Create `api/src/routes/diagnostics.ts` | `diagnosticsRouter()` — 5 probe POSTs (Task 3), capture POST + artifact GET (Task 4), history GETs (Task 5) |
| Modify `api/src/index.ts` | Mount `diagnosticsRouter()`; start the retention worker (Tasks 3, 5) |
| Create `api/src/workers/diagnosticRetention.ts` | Retention sweeper — `logRetention.ts` sibling (Task 5) |
| Modify `webapp/src/api/client.ts` | Type mirrors per endpoint group, same change as the API (repo rule) (Tasks 3, 4, 5) |
| Create tests: `api/src/db.diagnosticRuns.test.ts`, `api/src/diagnosticsGuard.test.ts`, `api/src/deviceDiagnostics.test.ts`, `api/src/deviceDiagnostics.capture.test.ts`, `api/src/routes/diagnostics.runs.test.ts`, `api/src/workers/diagnosticRetention.test.ts` | One jest suite per responsibility, house style (`jest.mock` for db/transport — the repo has no supertest; HTTP middleware is existing infrastructure) |

## Review Focus

Failure modes the spec implies that no happy-path test exercises — each is pinned by a named test in the owning task:

1. **Assignment with no credential source** (no `secretId`, no bound slots) → clean 409 naming the plugin's declared credential slots, ZERO plugin calls. → Task 3 broker test.
2. **Concurrency over the cap / a second concurrent capture** → clean 409, never queued; the guard slot is released on EVERY exit path, including plugin failure. → Task 3 guard tests + Task 4 exclusivity test.
3. **Filterless or blank capture request** → 400 + persisted `rejected` row, zero plugin calls. → Task 4 capture test.
4. **Test type the plugin does not advertise** (or plugin without the `diagnostics` capability) → clean 409 listing the advertised types, `rejected` row, zero plugin calls. → Task 3 broker test.
5. **Plugin transport failure or hang** → 502/504 with a persisted row (`error`/`timeout`), never a hung request and never a lost row. → Task 3 outcome-mapping tests.
6. **Scoped (non-unrestricted) caller sees cross-device history** → `GET /diagnostics/runs` filters to allowed device ids; detail/artifact for an out-of-scope run → 404 (no existence leak). → Task 5 tests.

---

### Task 1: OpenAPI paths + component schemas (+ docs commit)

Spec-first per the repo rule: the yaml lands before any implementation. This task also commits the already-approved spec §6 dual-surface rewrite (currently uncommitted on `main`) together with this plan file.

**Files:**
- Modify: `openapi/unified-network-manager.openapi.yaml`
- Commit also: `docs/superpowers/specs/2026-12-09-network-diagnostics-design.md` (uncommitted §6 rewrite), `docs/superpowers/plans/2026-12-10-network-diagnostics-plan-2.md` (this file)

**Interfaces:**
- Consumes: nothing (first task).
- Produces: the 9 paths + component schemas that Tasks 3–5 implement; component names `DiagnosticRunSummary`, `DiagnosticRunDetail`, `DiagnosticPingResult`, `DiagnosticPortCheckResult`, `DiagnosticTracerouteResult`, `DiagnosticDnsCheckResult`, `DiagnosticRouteLookupResult`, `DiagnosticCaptureSummary`.

- [ ] **Step 0: Record baselines** (so pre-existing failures are never attributed to this work)

Run from the repo root `/opt/data/UnifiedNetworkManager`:
```bash
node validate-openapi.cjs; echo "exit=$?"
cd api && npx jest 2>&1 | tail -5; cd ..
cd webapp && npx tsc --noEmit; echo "exit=$?"; cd ..
```
Expected: validator exits 0; note the api jest pass/fail counts and webapp tsc result in your task report.

- [ ] **Step 1: Add the 6 run paths**

In the yaml, add under `/devices/{id}` siblings (anchor: existing `/devices/{id}/plugins` at ~line 1277):
`/devices/{id}/diagnostics/ping`, `/devices/{id}/diagnostics/port-check`, `/devices/{id}/diagnostics/traceroute`, `/devices/{id}/diagnostics/dns-check`, `/devices/{id}/diagnostics/route-lookup`, `/devices/{id}/diagnostics/capture` — each a POST.

Path naming is load-bearing: MCP tool names auto-derive from paths (`post_devices_id_diagnostics_ping`, …), so the concrete per-type paths are required — never a `/{type}` template.

Operation shape mirrors the existing convention (see the `groups` operations at ~lines 45–110): description ends with `Requires permission \`diagnostics:execute\`.` (capture: `` `diagnostics:capture` ``), and each operation has a 403 response described as `Missing diagnostics:execute permission` (capture: `Missing diagnostics:capture permission`).

Request bodies are flat per-type param objects — inline schemas, no free-form objects (Zod-friendly rule, spec §5). Exact param fields + required flags come from `validateDiagnosticsRequest()` in `packages/plugin-sdk/src/diagnostics.ts` — read its per-type validation and copy the fields (e.g. ping: `host` required, `count` optional; capture: `filter` required, plus optional `interface`/`durationMs`/`maxPackets`/`maxBytes`). Do NOT include `credentials`, `limits`, `sshPort`, or `managementAddress` — those are API-internal and never client-supplied.

- [ ] **Step 2: Add the 3 history paths + component schemas**

Paths: `/diagnostics/runs` (GET — query params `deviceId`, `testType`, `status`, `from`, `to` plus the same pagination params the existing device-list route documents; response mirrors the existing list-route envelope), `/diagnostics/runs/{id}` (GET), `/diagnostics/runs/{id}/artifact` (GET — 200 `application/octet-stream` pcap download, 404 when the run has no artifact).

Permissions: the two GET history paths require `` `diagnostics:execute` ``; the artifact path requires `` `diagnostics:capture` `` (viewing a capture is capture-level sensitivity — decision recorded here and in PERMISSIONS.md).

Components: `status` is the enum `ok | error | timeout | rejected`. Result components copy field names/types EXACTLY from the corresponding result interfaces in `packages/plugin-sdk/src/diagnostics.ts` (`DiagnosticsPingResult`, `DiagnosticsPortCheckResult`, `DiagnosticsTracerouteResult`, `DiagnosticsDnsCheckResult`, `DiagnosticsRouteLookupResult`). `DiagnosticCaptureSummary` = the capture result's summary fields WITHOUT `pcapBase64` (the pcap never travels inline — Global Constraints). `DiagnosticRunSummary`: `id, deviceId, deviceName, pluginId, testType, status, error?, startedAt, finishedAt?, durationMs?, executedBy?, artifactAvailable?`. `DiagnosticRunDetail` = summary + `params` + `result` (anyOf the six result components) + `executedByName?`.

- [ ] **Step 3: Validate**

Run: `node validate-openapi.cjs`
Expected: exit 0, no errors. If indentation broke parsing, fix before proceeding — every later task depends on this file.

- [ ] **Step 4: Commit docs first, then the spec change** (commits require explicit user authorization)

```bash
git add docs/superpowers/specs/2026-12-09-network-diagnostics-design.md docs/superpowers/plans/2026-12-10-network-diagnostics-plan-2.md
git commit -m "docs: network diagnostics Plan 2 + spec §6 dual-surface decision"
git add openapi/unified-network-manager.openapi.yaml
git commit -m "feat(openapi): diagnostics run/history/artifact paths + schemas"
```

---

### Task 2: Persistence + settings + permissions + discover cache

**Files:**
- Modify: `api/src/db/schema.ts` (plugins table column area ~line 460–485; new table near the other event/log tables)
- Modify: `api/src/plugins/discovery.ts:509,564,589` (the `metricDescriptors` cache pattern — mirror it exactly for diagnostics)
- Modify: `api/src/systemSettings.ts` (settings entries; Retention-category example at ~lines 391–404)
- Modify: `api/src/auth/permissions.ts` (`PERMISSION_DESCRIPTIONS` record)
- Modify: `docs/PERMISSIONS.md` (catalog rows; keep in sync — the file states it mirrors `api/src/auth/permissions.ts`)
- Test: `api/src/db.diagnosticRuns.test.ts` (structural — mirror an existing `api/src/db.*.test.ts` suite's pattern)

**Interfaces:**
- Consumes: nothing beyond existing repo patterns.
- Produces (Tasks 3–5 rely on these exact names):
  - `schema.diagnosticRuns` — table `diagnostic_runs`: `id: text PK`, `deviceId: text notNull`, `pluginId: text notNull`, `testType: text notNull`, `params: jsonb notNull`, `status: text notNull` (`'ok'|'error'|'timeout'|'rejected'`), `result: jsonb` nullable, `error: text` nullable, `artifactFileId: text` nullable, `executedBy: text` nullable, `startedAt: text notNull` (ISO-8601), `finishedAt: text` nullable (ISO-8601), `durationMs: integer` nullable. Indexes mirroring the `idx_telemetry_device_plugin_collected` style: `idx_diagnostic_runs_device_started` on `(deviceId, startedAt)`, `idx_diagnostic_runs_type_started` on `(testType, startedAt)`. No FK constraints (house style). New tables are applied by the existing additive schema-sync at startup (`api/src/schemaBootstrap.ts`) — no migration file.
  - `schema.plugins.diagnosticsDescriptor: text('diagnosticsDescriptor')` nullable — JSON of the `PluginDiagnosticsDescriptor` (`{ types: string[], limits?: Record<type, Record<string, number>> }`, see `packages/plugin-sdk/src/diagnostics.ts:71-74`), with a house-style comment.
  - Settings keys (read via `getEffectiveSettingValue(key)` from `api/src/systemSettings.ts`): `diagnosticTimeoutMs` (integer, category `'Diagnostics'`, unit `ms`, min 0, max 600000, default 0, envVar `DIAGNOSTIC_TIMEOUT_MS`; 0 = per-type built-in caps), `diagnosticMaxConcurrentPerDevice` (integer, category `'Diagnostics'`, min 1, max 16, default 2, envVar `DIAGNOSTIC_MAX_CONCURRENT_PER_DEVICE`), `diagnosticRetentionDays` (integer, category `'Retention'`, unit `days`, min 1, max 365, default 14, envVar `DIAGNOSTIC_RETENTION_DAYS`). Entry object shape mirrors the existing entries verbatim.
  - Permissions: `'diagnostics:execute': 'Run device-originated diagnostics (ping, port-check, traceroute, DNS check, route/ARP lookup) and view diagnostic history'` and `'diagnostics:capture': 'Run packet captures on managed devices and download capture artifacts'` in `PERMISSION_DESCRIPTIONS`. The admin backfill in `api/src/db.ts` picks new catalog entries up automatically — no backfill code change.

- [ ] **Step 1: Write the failing structural test**

`api/src/db.diagnosticRuns.test.ts` — mirror an existing `db.*.test.ts` structural suite. Assertions:
```ts
expect(schema.diagnosticRuns).toBeDefined();
// columns: id (text PK), deviceId, pluginId, testType (notNull), params (jsonb notNull),
// status (notNull), result (nullable), error, artifactFileId, executedBy,
// startedAt (notNull), finishedAt, durationMs (integer)
// indexes: idx_diagnostic_runs_device_started (deviceId, startedAt),
//          idx_diagnostic_runs_type_started (testType, startedAt)
// plugins.diagnosticsDescriptor column exists (text, nullable)
```
Use the same introspection approach the existing structural suites use (they assert on the drizzle table definition object / generated SQL shape).

- [ ] **Step 2: Run it to verify it fails**

Run: `cd api && npx jest db.diagnosticRuns`
Expected: FAIL — `schema.diagnosticRuns` undefined.

- [ ] **Step 3: Declare the table + column in `api/src/db/schema.ts`**

Exact columns/indexes per the Interfaces block. House style: explanatory comment above the table (what it is, who writes it — the broker in Task 3), comment style matching neighboring tables.

- [ ] **Step 4: Wire the discover cache in `api/src/plugins/discovery.ts`**

Mirror the `metricDescriptors` pattern exactly (three touch points ~lines 509, 564, 589):
```ts
const diagnosticsDescriptor = identity.diagnostics ? JSON.stringify(identity.diagnostics) : null;
```
plus the conditional spread in the update path and the value in the insert path. `identity.diagnostics` already arrives on `/discover` (Plan 1's `server.ts` spread) — discovery.ts currently has zero references to diagnostics.

- [ ] **Step 5: Run the structural test to verify it passes**

Run: `cd api && npx jest db.diagnosticRuns`
Expected: PASS.

- [ ] **Step 6: Add the three settings entries + a defaults test**

Add the entries per the Interfaces block (mirror the Retention-category entries at `systemSettings.ts:391-404`). Then add assertions to an existing settings test suite if one exists (check `api/src/*.test.ts` for `systemSettings` imports); otherwise create `api/src/systemSettings.diagnostics.test.ts` asserting each key's `default`, `min`, `max`, and `category`. Run: `cd api && npx jest systemSettings` — Expected: PASS (write the test first, watch it fail, then add the entries).

- [ ] **Step 7: Add the two permissions + PERMISSIONS.md rows**

Add both entries to `PERMISSION_DESCRIPTIONS` (exact strings in Interfaces). In `docs/PERMISSIONS.md`: add the two catalog rows to the permission table (count ~58 → ~60) and a note that neither is 2FA-gated — `diagnostics:capture` is sensitive (a capture can contain plaintext credentials) but stays AI-callable via MCP by design; sensitivity is handled by the separate permission + the `securityEvents` audit row (Task 4). If a small permissions catalog test exists, extend it to assert both ids are present; otherwise the structural check is the PERMISSIONS.md diff itself. Run: `cd api && npx tsc --noEmit` — Expected: clean.

- [ ] **Step 8: Full api gate + commit** (commits require explicit user authorization)

```bash
cd api && npx tsc --noEmit && npx jest 2>&1 | tail -5
git add api/src/db/schema.ts api/src/plugins/discovery.ts api/src/systemSettings.ts api/src/auth/permissions.ts docs/PERMISSIONS.md api/src/db.diagnosticRuns.test.ts
git commit -m "feat(api): diagnostic_runs table, diagnostics settings, permissions, discover cache column"
```
(Add the settings/permissions test files to the `git add` list if you created them.) Expected: tsc clean; jest count ≥ baseline from Task 1 Step 0.

---

### Task 3: Diagnostics broker + in-flight guard + five probe endpoints

The core task. The broker is the single code path every run endpoint uses; capture (Task 4) and history (Task 5) extend around it.

**Files:**
- Create: `api/src/diagnosticsGuard.ts` + `api/src/diagnosticsGuard.test.ts`
- Create: `api/src/deviceDiagnostics.ts` + `api/src/deviceDiagnostics.test.ts`
- Create: `api/src/routes/diagnostics.ts` (five probe POSTs only)
- Modify: `api/src/index.ts` (mount `diagnosticsRouter()` next to `api.use(internalRouter())` ~line 298)
- Modify: `webapp/src/api/client.ts` (type mirrors: `DiagnosticRunSummary` + the five probe result types — same change as the API, repo rule; mirror the file's existing `export interface` pattern; if the file also carries per-resource fetch helpers, add none yet — UI comes in the webapp plan)

**Interfaces:**
- Consumes: Task 2's `schema.diagnosticRuns`, `schema.plugins.diagnosticsDescriptor`, the three settings keys, the two permissions. Plugin-side contract (Plan 1, already merged): `POST {plugin.endpoint}/diagnostics/{type}` with body `{ ...params, managementAddress: string, credentials: Record<string, unknown>, limits?: Record<string, number> }` → 200 typed result (device-side failures folded as an `error` field), 400 client problem, 502 internal. `resolveSshCredentials` semantics: `credentials.slots.ssh` wins over primary fields.
- Produces (Tasks 4–5 rely on these exact names):
```ts
// api/src/diagnosticsGuard.ts
export type DiagnosticGuardAcquire =
  | { ok: true; release: () => void }
  | { ok: false; reason: 'limit' | 'capture-exclusive' };
export function tryAcquireDiagnosticSlot(deviceId: string, testType: string, maxConcurrent: number): DiagnosticGuardAcquire;
export function __resetDiagnosticsGuard(): void; // test hook only

// api/src/deviceDiagnostics.ts
export class DiagnosticsError extends Error {
  status: number; // 400 | 404 | 409 | 502 | 504
  constructor(status: number, message: string);
}
export interface DeviceDiagnosticInput {
  deviceId: string;
  pluginId?: string;                 // explicit assignment selector; omitted = first advertising assignment
  testType: string;                  // 'ping' | 'port-check' | 'traceroute' | 'dns-check' | 'route-lookup' | 'capture'
  params: Record<string, unknown>;   // flat per-type params from the request body
  actor: string | null;              // req.user?.sub ?? null (audit)
}
export interface DeviceDiagnosticOutcome {
  runId: string;
  status: 'ok' | 'error' | 'timeout' | 'rejected';
  result: Record<string, unknown> | null; // plugin result body minus pcapBase64 (Task 4)
  artifactFileId: string | null;          // Task 4 populates; null here
}
export async function runDeviceDiagnostic(input: DeviceDiagnosticInput): Promise<DeviceDiagnosticOutcome>;
// Throws DiagnosticsError for every rejection and transport failure; persists a diagnostic_runs
// row for every attempt that resolved an assignment (including rejected ones).
export function mapPluginOutcome(pluginStatus: number, pluginBody: unknown):
  { rowStatus: 'ok' | 'error' | 'timeout' | 'rejected'; httpStatus: number }; // pure, exported for tests

// api/src/routes/diagnostics.ts
export function diagnosticsRouter(): import('express').Router;
// Load-bearing permission map — the router builds every route's gate from it,
// so a unit test on the map pins the execute-vs-capture distinction (spec §7):
export const DIAGNOSTIC_ROUTE_PERMISSIONS: Record<string, string> = {
  ping: 'diagnostics:execute', 'port-check': 'diagnostics:execute',
  traceroute: 'diagnostics:execute', 'dns-check': 'diagnostics:execute',
  'route-lookup': 'diagnostics:execute', capture: 'diagnostics:capture',
  artifact: 'diagnostics:capture', runs: 'diagnostics:execute', 'run-detail': 'diagnostics:execute',
};
```
(Task 4 adds the `capture`/`artifact` entries' routes; Task 5 the `runs`/`run-detail` routes — the map is declared complete here so its test lands in Task 3.)

**Guard semantics** (pin exactly — Task 4 depends on them): a slot is held per `(deviceId)` while a run is in flight. `tryAcquireDiagnosticSlot` returns `{ok:false, reason:'limit'}` when the device already holds `maxConcurrent` slots; for `testType === 'capture'` it returns `{ok:false, reason:'capture-exclusive'}` when ANY capture is already in flight on the device (captures are exclusive — a second concurrent capture is rejected 409, never queued), otherwise it must also take a free slot. `release()` decrements; it is idempotent-safe (double release must not go negative — guard with a flag).

**Broker sequence** (pin the order — the tests assert it):

1. Load device (`db.query.devices.findFirst({ where: eq(schema.devices.id, deviceId) })` — drizzle query style per `deviceQuickAction.ts`). Not found → `DiagnosticsError(404, 'device not found')`, NO row.
2. Resolve assignment: `db.query.devicePlugins.findMany` for the device, join `schema.plugins` rows, keep assignments whose cached `plugin.capabilities` JSON includes `'diagnostics'` (parse defensively — malformed/absent capabilities = does not advertise, same clean-error stance as `deviceQuickAction.ts`). Explicit `pluginId` must be among them, else `DiagnosticsError(409, ...)` naming the problem; omitted → first in the same order the existing device-plugins list route returns (mirror that query's ordering). None → `DiagnosticsError(409, 'no plugin assignment with diagnostics capability')`, NO row. From here on, every rejection persists a `rejected` row.
3. Capability/type gate on the cached descriptor: `JSON.parse(plugin.diagnosticsDescriptor ?? 'null')`; null or `types` not containing `testType` → 409 listing the advertised types in the message. Row `rejected`.
4. `managementAddress` gate: empty/missing → 409 `'device has no management address — diagnostics run from the device itself'`. Row `rejected`.
5. Effective limits: `effectiveLimits = { ...(descriptor.limits?.[testType] ?? {}) }` (flat `Record<string, number>` — exactly the shape the plugin's envelope expects). If setting `diagnosticTimeoutMs` > 0, cap the timeout limit key (verify the exact key name in `DEFAULT_DIAGNOSTIC_LIMITS`, `packages/plugin-sdk/src/diagnostics.ts` — assumed `maxTimeoutMs`): `effectiveLimits[key] = Math.min(effectiveLimits[key] ?? Infinity, setting)`.
6. Shallow param validation (API side; the plugin's SDK validator stays the deep authority): required params per type present (copy the required-field list from `validateDiagnosticsRequest` per type); numeric params within `effectiveLimits` caps (copy the limit-key→param mapping from the validator); for capture (Task 4 wires it, but the broker branch exists now): `params.filter` a non-empty string after trim. Failure → 400 with the descriptive message. Row `rejected`.
7. Credentials (deviceConsole.ts:100-114 pattern): `assignment.secretId ? await getSecretFresh(assignment.secretId) : null` → primary fields; `decryptCredentialSlots(assignment.extraCredentials, { fresh: true })` (from `api/src/utils/slotCredentials.ts`) → bound slots; `credentials = withSlots(primaryFields ?? {}, slots)`. Pre-check: `!assignment.secretId` AND no bound slots → 409 naming the plugin's declared slots (parse `plugins.credentialSlots` JSON for names; fallback wording `'an SSH credential'`), message ends `'— bind the slot or a primary secret to run diagnostics'`. Row `rejected`. Field-level invalidity (secret present but empty fields) is NOT pre-checked — the plugin's 400 `'credentials required'` passes through and lands as a `rejected` row (Global Constraints: shallow only).
8. Guard: `tryAcquireDiagnosticSlot(device.id, testType, Number(getEffectiveSettingValue('diagnosticMaxConcurrentPerDevice')) || 2)` → `!ok` → 409 (`limit`: `'device already has ${maxConcurrent} diagnostics running'`; `capture-exclusive`: `'a capture is already running on this device — captures are exclusive'`). Row `rejected`. On `ok`: `release()` in a `finally` around the forward.
9. Forward: `pluginAxios(plugin.endpoint).post('/diagnostics/' + testType, { ...params, managementAddress: device.managementAddress, credentials, limits: effectiveLimits }, settingsHeaders(plugin.id, device.id))` — mirror `deviceQuickAction.ts`'s forwarding setup exactly (headers incl. plugin API key). Per-request axios `timeout` = `(effectiveLimits.timeoutKey ?? 30000) + 10000` (transport margin; if `deviceQuickAction` shows a timeout-config convention, follow it).
   - axios timeout (`ECONNABORTED`/`ETIMEDOUT`) → `DiagnosticsError(504, 'diagnostics timed out')`, row `timeout`.
   - other transport errors → `DiagnosticsError(502, 'plugin unreachable: <msg>')`, row `error`.
10. Map + persist: `mapPluginOutcome(pluginStatus, pluginBody)`:
    - 2xx, body has no truthy `error` → `{ rowStatus: 'ok', httpStatus: 200 }`
    - 2xx, body has truthy `error` → `{ rowStatus: 'error', httpStatus: 200 }` (Plan 1 semantics preserved — device-side failures pass through as HTTP 200)
    - 4xx → `{ rowStatus: 'rejected', httpStatus: <plugin's status> }` (pass-through)
    - 5xx → `{ rowStatus: 'error', httpStatus: 502 }`
    Persist ONE row after the call resolves (no insert-then-update): `id` = uuid v4 (mirror `fileRepo.ts`'s uuid import; jest tests mock `uuid` like `fileRepo.tags.test.ts:8` does), `params` = the request params as received, `result` = plugin body (Task 4 strips `pcapBase64` for capture), `error` = `body.error ?? null`, `executedBy` = actor, `startedAt`/`finishedAt` = ISO-8601 strings captured around the forward, `durationMs` = integer diff. Then the route returns the plugin body unchanged for 2xx (the typed result — webapp renders per type); for mapped 4xx/5xx the broker throws `DiagnosticsError(httpStatus, body.error ?? 'plugin error')` and the route answers `{ error: message }`.
    Return `{ runId, status, result, artifactFileId: null }`.

**Route file:** `diagnosticsRouter()` with five POSTs: `/devices/:id/diagnostics/ping|port-check|traceroute|dns-check|route-lookup`, each `requireAuth, requirePermission(DIAGNOSTIC_ROUTE_PERMISSIONS[type])` (middleware from `api/src/auth/middleware.ts`, pattern per `routes/automations.ts:15`), then in-handler device-scope enforcement via `canAccessDevice(req, id)` from `api/src/deviceAccess.ts` — mirror how an existing device-scoped route calls it (find one in `routes/devices.ts`). Handler: `actor = req.user?.sub ?? null`; `runDeviceDiagnostic({ deviceId: req.params.id, pluginId: req.query.pluginId as string | undefined, testType, params: req.body ?? {}, actor })`; `DiagnosticsError` → `res.status(err.status).json({ error: err.message })`; success → `res.json(outcome.result)`. Capture/history routes are appended by Tasks 4–5 in the same file, each gated through the same map.

- [ ] **Step 1: Write the failing guard tests**

`api/src/diagnosticsGuard.test.ts` (call `__resetDiagnosticsGuard()` in `beforeEach`):
```ts
it('allows up to maxConcurrent runs then rejects with reason limit')      // 2 acquires ok, 3rd → { ok:false, reason:'limit' } at maxConcurrent=2
it('release frees a slot — next acquire succeeds')                        // acquire×2, release one, acquire → ok
it('rejects a second concurrent capture with reason capture-exclusive')   // capture acquire ok; second capture → 'capture-exclusive'
it('allows a capture alongside a non-capture when a slot is free')        // probe + capture both ok at maxConcurrent=2
it('double release does not corrupt the counter')                         // release() twice, then maxConcurrent fresh acquires all ok
```
Run: `cd api && npx jest diagnosticsGuard` — Expected: FAIL (module missing).

- [ ] **Step 2: Implement `api/src/diagnosticsGuard.ts`** per the pinned semantics (module-level `Map<string, { probes: number; captures: number }>` + release flags; exported types/functions exactly as in Interfaces). Run the guard tests — Expected: PASS.

- [ ] **Step 3: Write the failing broker tests**

`api/src/deviceDiagnostics.test.ts` — house style: `jest.mock` the db (`api/src/db`), `pluginAxios` (`api/src/utils/pluginHttp`), `getSecretFresh` (`api/src/secretsProvider`), `decryptCredentialSlots` (`api/src/utils/slotCredentials`), and `uuid`; seed fixture rows mirroring prod shape (a device with `managementAddress`, an assignment with `secretId`, a plugin row with `capabilities` JSON containing `'diagnostics'` + a `diagnosticsDescriptor` `{ types: ['ping','capture',...], limits: { ping: { maxCount: 10 } } }`). One test per behavior, exact expectations:
```ts
it('forwards the flat envelope and persists an ok row')        // pluginAxios.post called with '/diagnostics/ping',
                                                               // body { host, managementAddress, credentials, limits },
                                                               // headers from settingsHeaders; row: status 'ok',
                                                               // result = plugin body, executedBy = actor, durationMs int
it('404s an unknown device without persisting a row')          // db query returns undefined → DiagnosticsError(404), insert never called
it('409s when no assignment advertises diagnostics, no row')   // plugin capabilities lack 'diagnostics' → 409, insert never called
it('409s when the explicit pluginId is not an advertising assignment')
it('409s when testType is not in the descriptor types, persists a rejected row listing advertised types')
it('409s a device with an empty managementAddress, rejected row, never forwards')
it('400s a missing required param and persists a rejected row, never forwards')   // ping without host
it('400s a numeric param over the advertised limit (count > maxCount), rejected row, never forwards')
it('409s when the assignment has no credential source, naming the declared slots, never forwards')
                                                               // secretId null + extraCredentials {} → message contains the
                                                               // credentialSlots names; insert called with status 'rejected'
it('caps effectiveLimits.maxTimeoutMs with the diagnosticTimeoutMs setting')     // setting 5000 + descriptor 30000 →
                                                               // forwarded limits.maxTimeoutMs === 5000
it('maps a plugin 200-with-error body to row status error and HTTP 200 pass-through')
it('maps plugin 4xx to rejected + pass-through status; 5xx to 502 + row error')
it('maps an axios timeout to 504 + row timeout; a network error to 502 + row error')
it('releases the guard slot when the plugin call fails')       // after a 502, __reset-free: a fresh acquire for the device succeeds
```
Plus `mapPluginOutcome` unit tests for all four mapping rows. In the same step, create `api/src/routes/diagnostics.ts` containing ONLY the `DIAGNOSTIC_ROUTE_PERMISSIONS` map (the router itself comes in step 6), plus `api/src/routes/diagnostics.permissions.test.ts`:
```ts
it('maps the five probe types and history to diagnostics:execute')   // ping/port-check/traceroute/dns-check/route-lookup/runs/run-detail
it('maps capture and artifact to diagnostics:capture')               // the sensitive pair (spec §7 gate distinction)
it('has exactly the nine known purposes as keys')
```
This is the spec §7 "permission gates (diagnostics:execute vs diagnostics:capture)" test — the router (step 6) builds every gate from the map, so the wiring is review-verifiable one-liners against a tested map. Run: `cd api && npx jest deviceDiagnostics diagnosticsGuard diagnostics.permissions` — Expected: FAIL (broker module missing).

- [ ] **Step 4: Implement `api/src/deviceDiagnostics.ts`** following the pinned broker sequence 1–10 exactly. Keep it one focused file; the route file stays thin.

- [ ] **Step 5: Run broker tests to verify they pass**

Run: `cd api && npx jest deviceDiagnostics diagnosticsGuard diagnostics.permissions` — Expected: PASS.

- [ ] **Step 6: Add the router + mount + webapp mirrors**

Add `diagnosticsRouter()` to the existing `api/src/routes/diagnostics.ts` (the permission map was created in step 3) per the Route file paragraph (five probe POSTs, each gated through the map). Mount in `api/src/index.ts`: `api.use(diagnosticsRouter())` beside `api.use(internalRouter())` (~line 298). Add the `webapp/src/api/client.ts` mirrors: `DiagnosticRunSummary` (copy the Task 1 OpenAPI component fields verbatim) + `DiagnosticPingResult`, `DiagnosticPortCheckResult`, `DiagnosticTracerouteResult`, `DiagnosticDnsCheckResult`, `DiagnosticRouteLookupResult` (field names/types copied from the same SDK source as Task 1 — identical shapes in both files).

- [ ] **Step 7: Gates + commit** (commits require explicit user authorization)

```bash
cd api && npx tsc --noEmit && npx jest 2>&1 | tail -5
cd ../webapp && npx tsc --noEmit && cd ..
git add api/src/diagnosticsGuard.ts api/src/diagnosticsGuard.test.ts api/src/deviceDiagnostics.ts api/src/deviceDiagnostics.test.ts api/src/routes/diagnostics.ts api/src/index.ts webapp/src/api/client.ts
git commit -m "feat(api): diagnostics broker, in-flight guard, and probe run endpoints"
```
Expected: both tsc clean; jest ≥ baseline.

---

### Task 4: Capture end-to-end — artifact, exclusivity, audit

**Files:**
- Modify: `api/src/deviceDiagnostics.ts` (capture branch inside the broker)
- Modify: `api/src/routes/diagnostics.ts` (capture POST + artifact GET)
- Create: `api/src/deviceDiagnostics.capture.test.ts`
- Modify: `webapp/src/api/client.ts` (capture mirror types)

**Interfaces:**
- Consumes: Task 3's broker (guard already handles `capture-exclusive`), Task 2's settings/schema, `addRepoFile`/`openRepoFile` from `api/src/fileRepo.ts` (`addRepoFile({ data, name, category, uploadedBy, tags }) → { entry, deduplicated }` at ~line 195; `openRepoFile(id) → { entry, stream } | null` at ~line 316), the download-response pattern in `api/src/routes/files.ts:318-324` (octet-stream + Content-Disposition), `schema.securityEvents` insert pattern (`api/src/routes/internal.ts:972` — but a plain insert, no onConflict).
- Produces: `GET /v1/diagnostics/runs/{id}/artifact` (Task 5's history detail links to it); response shapes the webapp plan consumes: capture run response = plugin result minus `pcapBase64`, plus `artifactId: string | null`.

- [ ] **Step 1: Write the failing capture tests**

`api/src/deviceDiagnostics.capture.test.ts` — same mock style as Task 3, plus `jest.mock` for `fileRepo` and the db securityEvents insert. Capture descriptor fixture: `types` includes `'capture'`, capture `limits` per `DEFAULT_DIAGNOSTIC_LIMITS` (`packages/plugin-sdk/src/diagnostics.ts`). Plugin fixture response: `{ ...summaryFields, pcapBase64: '<base64>', packetCount: N }` (copy exact field names from `DiagnosticsCaptureResult` in the SDK). Tests:
```ts
it('400s a missing filter before any forward, persists a rejected row')     // params {} → DiagnosticsError(400); post never called
it('400s a whitespace-only filter')
it('409s a second concurrent capture (capture-exclusive), rejected row')    // first capture in flight → second gets 409
it('uploads the pcap, strips pcapBase64, returns artifactId')               // addRepoFile called with
                                                                             // { data: Buffer.from(pcapBase64,'base64'),
                                                                             //   name: `diagnostic-<runId>.pcap`,
                                                                             //   category: 'diagnostics', tags: ['diagnostics','capture'] };
                                                                             // persisted result has NO pcapBase64 key;
                                                                             // row.artifactFileId === returned id
it('persists no artifact and returns artifactId null when the result carries an error and no pcapBase64')
it('inserts a securityEvents audit row when a capture ran')                 // pluginId, deviceId, tsMs number, level 'info',
                                                                             // message contains device id, the exact filter,
                                                                             // packet/byte counts, artifact id, actor
it('does NOT insert a securityEvents row for a rejected capture')           // filterless 400 → securityEvents never inserted
it('GET artifact streams bytes with octet-stream + attachment; 404 when artifactFileId is null or file missing')
it('GET artifact 404s for a run whose device is out of scope')              // canAccessDevice false → 404, openRepoFile never called
```
Run: `cd api && npx jest deviceDiagnostics.capture` — Expected: FAIL.

- [ ] **Step 2: Implement the capture branch in the broker**

Inside `runDeviceDiagnostic`, after the shared sequence (steps 1–8) and BEFORE the forward: for `testType === 'capture'`, enforce `params.filter` presence + non-blank (shallow — the plugin's `captureFilterProblem` char rules stay the plugin's; the API checks presence only, spec §1 "the API rejects filterless requests"). After a successful plugin response: `const { pcapBase64, ...rest } = result` when `pcapBase64` is a non-empty string → `addRepoFile({ data: Buffer.from(pcapBase64, 'base64'), name: 'diagnostic-' + runId + '.pcap', category: 'diagnostics', uploadedBy: actor ?? undefined, tags: ['diagnostics', 'capture'] })` → `artifactFileId = entry.id`; persist `result = rest` (NEVER the pcap — Global Constraints). When `pcapBase64` is absent/empty (e.g. an error result): no upload, `artifactFileId = null`, persist the result as-is. Audit: when a capture actually ran (plugin response received — ok OR error result), insert one `securityEvents` row: `id` uuid v4, `pluginId`, `deviceId`, `tsMs: Date.now()`, `level: 'info'`, nullable fields left null, `message` = `` `diagnostics capture on device ${device.id} (${device.name}): filter="${params.filter}", durationMs=${durationMs}, packets=${rest.packetCount ?? '?'}, artifact=${artifactFileId ?? 'none'}, by=${actor ?? 'unknown'}` `` (adjust field names to the actual `DiagnosticsCaptureResult` summary fields). Rejected captures (no plugin call) get NO securityEvents row — the `rejected` run row is their audit. Outcome returns `{ runId, status, result: rest, artifactFileId }` where `rest` = the plugin result minus `pcapBase64` (same shape as persisted); the capture route responds `res.json({ ...outcome.result, artifactId: outcome.artifactFileId })`.

- [ ] **Step 3: Add the capture POST + artifact GET routes**

`POST /devices/:id/diagnostics/capture` — `requireAuth, requirePermission('diagnostics:capture')` + `canAccessDevice`, same handler shape as Task 3's probes with `testType: 'capture'`.
`GET /diagnostics/runs/:id/artifact` — `requireAuth, requirePermission('diagnostics:capture')` + `canAccessDevice` (row's deviceId): load the run row → 404 `{ error: 'run not found' }` when unknown OR out of scope OR `artifactFileId` null → `openRepoFile(artifactFileId)` → 404 `'artifact missing'` when null → mirror `routes/files.ts:318-324`: `Content-Type: application/octet-stream`, `Content-Disposition: attachment; filename="<entry name>"`, pipe the stream; call `recordRepoFileUse` if the files download route does (mirror it).

- [ ] **Step 4: Webapp mirrors + gates + commit** (commits require explicit user authorization)

`webapp/src/api/client.ts`: add `DiagnosticCaptureSummary` (Task 1 component fields verbatim, no `pcapBase64`) + the capture request param type. Then:
```bash
cd api && npx tsc --noEmit && npx jest 2>&1 | tail -5
cd ../webapp && npx tsc --noEmit && cd ..
git add api/src/deviceDiagnostics.ts api/src/deviceDiagnostics.capture.test.ts api/src/routes/diagnostics.ts webapp/src/api/client.ts
git commit -m "feat(api): capture endpoint with file-repo artifact, exclusivity, and security audit"
```

---

### Task 5: History routes + retention sweeper

**Files:**
- Modify: `api/src/routes/diagnostics.ts` (three GETs)
- Create: `api/src/workers/diagnosticRetention.ts` + `api/src/workers/diagnosticRetention.test.ts`
- Modify: `api/src/index.ts` (start the worker beside `startLogRetentionWorker()` ~line 462)
- Create: `api/src/routes/diagnostics.runs.test.ts`
- Modify: `webapp/src/api/client.ts` (history mirror types)

**Interfaces:**
- Consumes: Task 2's table + `diagnosticRetentionDays` setting; `allowedDeviceIds(req): Promise<Set<string> | null>` from `api/src/deviceAccess.ts` (null = unrestricted, `devices:all` carriers); `deleteRepoFile(id)` from `api/src/fileRepo.ts:345`; the `logRetention.ts` worker template (BusyGuard, `batchedDelete`, `retentionSweepBatchRows` from `./retentionSweep`; `trackBeat`, `registerWorkerTrigger`/`unregisterWorkerTrigger` from `./stats`/`./trigger`); the username-resolution pattern in `api/src/routes/plans.ts:70-77` (one extra query per list call, fall back to the raw id).
- Produces: `GET /v1/diagnostics/runs` + `GET /v1/diagnostics/runs/{id}` (the webapp history page consumes these next plan); `startDiagnosticRetentionWorker(): () => void`.

- [ ] **Step 1: Write the failing history route tests**

`api/src/routes/diagnostics.runs.test.ts` — the repo has no supertest, so test the query-composition + scope helpers the handlers use (export them from `routes/diagnostics.ts` or a small `diagnosticsHistory.ts` helper module — your call, but they must be unit-testable):
```ts
it('filters runs by deviceId/testType/status/from/to in one query')        // drizzle where-clause composition
it('applies the device-scope IN filter for scoped callers')                // allowedDeviceIds → Set{a} filters to a;
                                                                            // → null applies no filter
it('resolves executedBy to usernames with raw-id fallback')                // plans.ts pattern
it('404s run detail for unknown ids and out-of-scope devices')             // canAccessDevice false → 404, no existence leak
```
Run: `cd api && npx jest diagnostics.runs` — Expected: FAIL.

- [ ] **Step 2: Implement the three GET routes**

`GET /diagnostics/runs` — `requireAuth, requirePermission('diagnostics:execute')`; query filters `deviceId`, `testType`, `status`, `from`, `to` (ISO strings, lexicographic comparison against the TEXT timestamps — same convention `logRetention.ts` relies on) + pagination params mirroring the existing device-list route (copy its exact query-param names and response envelope — the webapp `useServerTable` consumes that shape); scope via `allowedDeviceIds(req)`; join device names (mirror an existing devices-name join, e.g. in `routes/devices.ts`); `executedByName` via the plans.ts resolution. `GET /diagnostics/runs/:id` — row + `deviceName` + `executedByName` + `result` + `artifactAvailable: boolean`; 404 unknown/out-of-scope. Both return the shapes defined in the Task 1 OpenAPI components (`DiagnosticRunSummary` list items, `DiagnosticRunDetail`).

- [ ] **Step 3: Write the failing retention tests**

`api/src/workers/diagnosticRetention.test.ts` — mock the db + `deleteRepoFile`; fake or real short intervals as the existing worker tests do (check whether `logRetention` has a test and mirror its harness):
```ts
it('deletes runs past the cutoff and their artifacts')          // rows older than cutoff (now - 14d default):
                                                                // deleteRepoFile called once per artifactFileId;
                                                                // batchedDelete invoked on diagnostic_runs with the
                                                                // startedAt < cutoff ISO predicate + sweep batch budget
it('keeps recent runs')                                          // rows inside the cutoff survive
it('a failing deleteRepoFile is logged and does not block row deletion')
it('respects the diagnosticRetentionDays setting override')      // setting 3 → cutoff 3d, not 14d
```
Run: `cd api && npx jest diagnosticRetention` — Expected: FAIL.

- [ ] **Step 4: Implement `api/src/workers/diagnosticRetention.ts`**

Clone `logRetention.ts` structure verbatim where possible: `SWEEP_INTERVAL_MS = 3_600_000`; `BusyGuard` tryStart/end around the sweep; cutoff = `new Date(Date.now() - days * 24 * 60 * 60 * 1000).toISOString()` with `days = Number(getEffectiveSettingValue('diagnosticRetentionDays')) || 14`; per batch: SELECT the `artifactFileId`s of rows past the cutoff (bounded by `retentionSweepBatchRows`), `deleteRepoFile` each best-effort (log failures, continue — a file-repo failure must not wedge the sweeper; comment the orphan trade-off), then `batchedDelete('diagnostic_runs', '"startedAt" < $1', [cutoff], batchRows)`; `trackBeat('diagnostics-retention', sweep)` + initial sweep + `setInterval` + `registerWorkerTrigger('diagnostics-retention', ...)` + returned stop fn unregisters and clears. Mount in `api/src/index.ts` exactly where `startLogRetentionWorker()` is started (~line 462), pushing the stop fn into the same `workerStops` collection. Run tests — Expected: PASS.

- [ ] **Step 5: Webapp mirrors + full gates + commit** (commits require explicit user authorization)

`webapp/src/api/client.ts`: `DiagnosticRunDetail` + the runs-list envelope type (Task 1 components verbatim). Then:
```bash
node validate-openapi.cjs
cd api && npx tsc --noEmit && npx jest 2>&1 | tail -5
cd ../webapp && npx tsc --noEmit && cd ..
git add api/src/routes/diagnostics.ts api/src/routes/diagnostics.runs.test.ts api/src/workers/diagnosticRetention.ts api/src/workers/diagnosticRetention.test.ts api/src/index.ts webapp/src/api/client.ts
git commit -m "feat(api): diagnostics history routes + retention sweeper"
```

---

## Whole-branch verification

Run after Task 5, before requesting the merge decision (this is what `superpowers:finishing-a-development-branch` consumes):

```bash
node validate-openapi.cjs                          # exit 0
cd api && npx tsc --noEmit                        # clean
cd api && npx jest 2>&1 | tail -5                 # all pass, count ≥ Task 1 baseline
cd webapp && npx tsc --noEmit                     # clean
node packages/plugin-test-kit/bin/run.mjs generic-ssh   # OPTIONAL spot check — still 27/27 (no plugin code changed)
```

Live end-to-end against the dev stack (start api, run a real ping through `POST /v1/devices/{id}/diagnostics/ping` on a linux device with the generic-ssh plugin) is a manual verification step, not a task gate — the dev stack runs on agent-vm01 (see the `unm-dev-stack` skill).

## Out of scope

- **Webapp UI** — the DeviceDetail diagnostics section + top-level history page (decision C, spec §6). Next plan; this plan lands only the `client.ts` type mirrors it needs.
- **Vendor plugin implementations** (ix-truenas, mikrotik-routeros, opnsense, openwrt, lancom-lcos/lx) — Plan 3. Until then, `GET /diagnostics/runs` only ever holds generic-ssh rows (the only advertising plugin).
- **Kit T2 diagnostics-descriptor shape check** — Plan 3 prerequisite (before a second advertising plugin ships).
- MCP tool guidance/docs, MTR, pcap over MCP (spec anti-goals), artifact retention policies beyond run-lifetime deletion, the opnsense jest TS6-wrapper chore, and the stale `capture.ts:63-68` doc comment (Plan 1 carry-forwards — none belong here).