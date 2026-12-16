# Diagnostics Web UI Implementation Plan (Plan 3 — webapp)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship the user-facing web UI for device-originated network diagnostics per design §6 (decision C, user 2026-12-09): a capability-gated "Network diagnostics" section on DeviceDetail (primary run entry) plus a top-level Diagnostics history page with run detail — humans get the same real-vantage troubleshooting the API/MCP layer already serves.

**Architecture:** Pure frontend work against the already-merged Plan 2 API (9 endpoints on `origin/main` @ `84c1aec`), except ONE small spec-first exposure: the plugin's cached `diagnosticsDescriptor` (types + per-type limits, stored in `plugins.diagnosticsDescriptor` since discovery) is not serialized by `GET /plugins`, so Task 1 adds it to the list response + OpenAPI + the webapp `Plugin` mirror. Everything else lives in `webapp/`: client.ts fetch helpers, shared result renderers under `components/diagnostics/`, a `DeviceDiagnosticsSection` component wired into DeviceDetail via the proven `sshConsole`/`filesystem` capability pattern, and a history page + run-detail page following the `DataTable`/`useServerTable` + `TimeRangeFilter` house patterns.

**Tech Stack:** React 19 + Vite + Tailwind, TanStack Query 5, react-router 7, lucide-react (`Stethoscope` icon — export verified in the installed version), DataTable/useServerTable, vitest (node for pure helpers, per-file `// @vitest-environment jsdom` docblock for components), `tsc --noEmit` gate in both packages. No new dependencies.

**Spec:** `docs/superpowers/specs/2026-12-09-network-diagnostics-design.md` §6 (Webapp v1 — dual-surface, decision C) — the UI contract this plan implements. API contracts: the merged Plan 2 endpoints (`openapi/unified-network-manager.openapi.yaml` paths `/devices/{id}/diagnostics/*` + `/diagnostics/runs*` on `origin/main`), type shapes in `packages/plugin-sdk/src/diagnostics.ts` and the existing verbatim mirrors in `webapp/src/api/client.ts` (~lines 4630–4830 on `origin/main`).

## Global Constraints

- **Spec-first (repo rule):** any OpenAPI edit lands BEFORE its implementation; run `node validate-openapi.cjs` from the repo root after EVERY spec edit — expect exit 0. The 700 KB yaml is hand-maintained; bad indentation corrupts parsing.
- **Hand-mirrored types (repo rule):** client.ts type additions are copied VERBATIM from `packages/plugin-sdk/src/diagnostics.ts` (or the OpenAPI component) — no drift, no re-invention.
- **No schema changes** — `plugins.diagnosticsDescriptor` column already exists (schema.ts:468, cached verbatim from `/discover` by discovery.ts). **No new endpoints, no new dependencies.**
- **Permission gating is UX only:** UI hides/disables on `can('diagnostics:execute')` (probes + history) and `can('diagnostics:capture')` (capture + artifact download) from `webapp/src/auth/permissions.ts`; the server stays the authority (403 regardless).
- **Capability gating:** the DeviceDetail section renders only when an assigned plugin advertises `'diagnostics'` — exact same `useMemo` pattern as `consoleAssignment`/`filesystemAssignment` in DeviceDetail.tsx (~lines 274–306 on origin/main).
- **Errors show the server's `error` text, never raw JSON** (design §6). Client helpers throw `ApiError(message, status)` (already exported, client.ts:14) with the server's message; UI surfaces `err.message`.
- **Gates run from package dirs:** `cd api && npx tsc --noEmit && npx jest`; `cd webapp && npx tsc --noEmit && npx vitest run`; `node validate-openapi.cjs` from root.
- **Git hygiene (house rules):** stage explicit paths only (never `git add -A`); conventional-commit messages; **commit ONLY on explicit user authorization** — commit steps below are marked "(after authorization)"; Plan 2 precedent: one feature commit at integration. Lockfile churn is excluded from commits (Plan 2 ruling — `api/package-lock.json` anomaly, follow-up ticket #2).
- **Standing UNM rule:** never expose the webapp or any diagnostic endpoint to the public internet; verification stays local/dev-stack only.
- **Worktree:** branch `feat/diagnostics-webui` from `origin/main` (contains Plan 2), created at execution time via superpowers:using-git-worktrees. Main checkout stays on `feat/plugin-sdk-slimming` — untouched.
- **Webapp test style:** pure helpers → node-env vitest; components/pages → `// @vitest-environment jsdom` docblock; page tests follow `webapp/src/pages/Groups.test.tsx` (QueryClientProvider wrapper + mocked Layout + REAL `can()` with `localStorage` set the way login does — no mocked permission store).

## Review Focus

Failure modes the spec implies but no single task's happy path exercises — each pinned by the named test in the owning task:

1. **Plugin without the `'diagnostics'` capability must not show a broken/empty diagnostics box on DeviceDetail** — the section resolves to null, exactly like the Shell/Files buttons do today. → pinned by `findDiagnosticsPlugin` unit tests (Task 4, step 1) + the section's null-render test.
2. **Device-side failure or the per-device in-flight guard rejection (4xx) must surface the server's error text with the form re-enabled — never raw JSON, never a stuck spinner.** → pinned by section test "runProbe rejects" (Task 4) + `DiagnosticResult` error-prop test (Task 3).
3. **A user without `diagnostics:capture` must never see a capture option or download button** (server would 403 anyway; hiding is the §6 contract). → pinned by section test (Task 4) + run-detail test (Task 5).
4. **Runs outlive devices:** a history row whose device was deleted (`deviceName: null`) must render the device id, not crash or print "undefined". → pinned by history-page test (Task 5).
5. **A capture with no artifact** (`artifactId: null` / `artifactAvailable: false` — failed or empty capture) must still show its summary, with NO download button and no broken link. → pinned by `DiagnosticResult` capture test (Task 3) + run-detail test (Task 5).
6. **Stale/missing descriptor cache** (capability present but `diagnosticsDescriptor` null — e.g. plugin discovered before this feature): the section must still work, offering all six types with DEFAULT limits (server validates regardless). → pinned by section test "descriptor null" (Task 4).

## Design rulings made while planning

- **R1 — descriptor exposure via the LIST route, not a new endpoint.** `GET /plugins` already ships per-plugin catalogs (deviceModels, credentialSlots, notificationChannels); adding `diagnosticsDescriptor` costs zero extra fetches (DeviceDetail already holds the plugins query) and avoids a new path + permission + MCP tool.
- **R2 — descriptor-null fallback = all six types + DEFAULT limits** (Review Focus #6). Strict §6 hiding would break a working setup over a stale cache; the server validates every param against the plugin's real limits anyway.
- **R3 — run detail is a separate route page** (`/diagnostics/runs/:runId`), matching the house `/plans/:id` + `/devices/:id` precedent; §6's "row click → run detail" is satisfied by row navigation.
- **R4 — no free-text search box on the history page:** `runsListHandler` supports `deviceId/testType/status/from/to` + pagination only (no `q` param) — inventing one client-side would mislead.
- **R5 — no new api test file for Task 1:** the serializer addition copies the established inline-parse pattern (notificationChannels/declaredMetricCount in the same function); no `plugins.test.ts` exists to extend, and building a route-test harness for one JSON.parse guard is disproportionate. Regression is guarded by the full jest suite + tsc + spec validation.
- **R6 — nav icon `Stethoscope`** (verified exported by the installed lucide-react; `Activity` is taken by /workers).

## File Structure

| File | Responsibility |
|---|---|
| Modify `openapi/unified-network-manager.openapi.yaml` | Plugin component gains nullable `diagnosticsDescriptor` (Task 1) |
| Modify `api/src/routes/plugins.ts` | List serializer parses + emits `diagnosticsDescriptor` (Task 1) |
| Modify `webapp/src/api/client.ts` | Descriptor types + `DEFAULT_DIAGNOSTIC_LIMITS` mirror + `Plugin.diagnosticsDescriptor` field (Task 1); five fetch helpers + `DiagnosticProbeResult` union (Task 2) |
| Create `webapp/src/components/diagnostics/format.ts` | Pure formatters: duration/latency/bytes + `STATUS_LABELS` (Task 3) |
| Create `webapp/src/components/diagnostics/DiagnosticResult.tsx` | Result dispatcher + six per-type panels + status badge (Task 3) |
| Create `webapp/src/components/diagnostics/params.ts` | Pure `initialParamsFor(testType, limits)` form-state builder (Task 4) |
| Create `webapp/src/components/DeviceDiagnosticsSection.tsx` | The DeviceDetail run surface: picker, forms, mutations, result, recent-runs link (Task 4) |
| Modify `webapp/src/pages/DeviceDetail.tsx` | `findDiagnosticsPlugin` + section render (~15 lines) (Task 4) |
| Create `webapp/src/pages/Diagnostics.tsx` | History page: DataTable + filters + prefilter (Task 5) |
| Create `webapp/src/pages/DiagnosticRunDetail.tsx` | Run detail: params + result + artifact download (Task 5) |
| Modify `webapp/src/App.tsx` | Two routes + PAGE_PERMISSIONS entries (Task 5) |
| Modify `webapp/src/components/navItems.ts` | Nav entry (Task 5) |
| Tests | `format.test.ts`, `params.test.ts` (node); `DiagnosticResult.test.tsx`, `DeviceDiagnosticsSection.test.tsx`, `findDiagnosticsPlugin` cases, `Diagnostics.test.tsx`, `DiagnosticRunDetail.test.tsx` (jsdom) |

---

### Task 1: Expose the cached diagnostics descriptor (spec → api → mirror)

**Files:**
- Modify: `openapi/unified-network-manager.openapi.yaml` — `Plugin` component (~line 17036 on origin/main)
- Modify: `api/src/routes/plugins.ts` — list serializer (~lines 55–100, inside the object literal returned per row)
- Modify: `webapp/src/api/client.ts` — `Plugin` interface (~line 3587) + type mirrors near the diagnostics section (~line 4630)

**Interfaces:**
- Consumes: nothing (first task).
- Produces: `Plugin.diagnosticsDescriptor?: PluginDiagnosticsDescriptor | null` (webapp) served by `GET /plugins`; `export type DiagnosticsTestType = 'ping' | 'port-check' | 'traceroute' | 'dns-check' | 'route-lookup' | 'capture'`; `export interface PluginDiagnosticsDescriptor { types: DiagnosticsTestType[]; limits?: Partial<Record<DiagnosticsTestType, Partial<...>>> }`; `export const DEFAULT_DIAGNOSTIC_LIMITS` — all Tasks 2–5 depend on these exact names.

- [ ] **Step 1: OpenAPI — add `diagnosticsDescriptor` to the `Plugin` component**

Add to the Plugin component's properties, styled after the neighbouring nullable fields (e.g. `deviceSupport`): a nullable object with `types` (array of string, enum = the six test types) and optional `limits` (nullable object, per-type partial caps: `maxCount`, `maxHops`, `maxPort`, `maxDurationMs`, `maxPackets`, `maxBytes` integers, `defaultTimeoutMs` integer). Description: "Diagnostics descriptor cached verbatim from the plugin's /discover response — which device-originated tests it can run and with which per-type limits. Null when the plugin advertises no 'diagnostics' capability or has not been discovered yet."

- [ ] **Step 2: Validate the spec**

Run: `node validate-openapi.cjs; echo "exit=$?"` (repo root)
Expected: `exit=0`, no errors.

- [ ] **Step 3: api — parse + emit the field in the list serializer**

In `api/src/routes/plugins.ts`, inside the per-row serializer object literal, add a `diagnosticsDescriptor` entry copying the established `notificationChannels` IIFE pattern verbatim: if `row.diagnosticsDescriptor` is a non-empty string → `JSON.parse` in try/catch → return the parsed object, `null` on any failure or when absent/empty. One-line comment: "Diagnostics descriptor (capability 'diagnostics') — cached verbatim from /discover; drives the webapp's test-type picker + form limits."

- [ ] **Step 4: webapp — mirror the types + extend `Plugin`**

In `webapp/src/api/client.ts`: near the existing diagnostics section (~line 4630), add `DiagnosticsTestType`, `PluginDiagnosticsDescriptor`, and `DEFAULT_DIAGNOSTIC_LIMITS` copied VERBATIM from `packages/plugin-sdk/src/diagnostics.ts` (lines 25, 71–75 for the types; lines 58–66 for the limits values: ping `{maxCount: 20, defaultTimeoutMs: 30000}`, port-check `{maxPort: 65535, defaultTimeoutMs: 10000}`, traceroute `{maxHops: 30, defaultTimeoutMs: 60000}`, dns-check `{defaultTimeoutMs: 15000}`, route-lookup `{defaultTimeoutMs: 10000}`, capture `{maxDurationMs: 60000, maxPackets: 20000, maxBytes: 10485760, defaultTimeoutMs: 60000}`). Type `DEFAULT_DIAGNOSTIC_LIMITS` as `Record<DiagnosticsTestType, { maxCount?: number; maxHops?: number; maxPort?: number; maxDurationMs?: number; maxPackets?: number; maxBytes?: number; defaultTimeoutMs: number }>`. Add to the `Plugin` interface: `/** Diagnostics descriptor (capability 'diagnostics') — cached verbatim from /discover; null when the plugin advertises none or has not been discovered. Drives the DeviceDetail diagnostics picker. */ diagnosticsDescriptor?: PluginDiagnosticsDescriptor | null;`

- [ ] **Step 5: Gates**

Run: `cd api && npx tsc --noEmit && npx jest 2>&1 | tail -5` — Expected: tsc clean; jest green (75 suites / 913 tests baseline; no new tests per ruling R5 — regression guard only).
Run: `cd ../webapp && npx tsc --noEmit; echo "exit=$?"` — Expected: `exit=0`.
Run: `node validate-openapi.cjs; echo "exit=$?"` — Expected: `exit=0`.

- [ ] **Step 6: Commit (after authorization)**

```bash
git add openapi/unified-network-manager.openapi.yaml api/src/routes/plugins.ts webapp/src/api/client.ts
git commit -m "feat(plugins): expose cached diagnostics descriptor in plugin list + webapp mirror"
```

---

### Task 2: client.ts fetch helpers

**Files:**
- Modify: `webapp/src/api/client.ts` — the `api` object, appended after the files/repo block (~line 5440, after `downloadRepoFile`/`deleteRepoFile`) under a section comment `// --- Device diagnostics (webapp plan) ---`

**Interfaces:**
- Consumes: Task 1 types; existing mirrors `DiagnosticRunsPagedResponse`, `DiagnosticRunDetail`, `DiagnosticCaptureResponse`, `DiagnosticCaptureParams`, the five result interfaces; existing `apiFetch<T>` + `ApiError` + `getToken()` patterns.
- Produces (exact names/signatures Tasks 3–5 call):
  - `export type DiagnosticProbeResult = DiagnosticPingResult | DiagnosticPortCheckResult | DiagnosticTracerouteResult | DiagnosticDnsCheckResult | DiagnosticRouteLookupResult;` (exported at module level, next to the other diagnostics mirrors)
  - `api.runProbe(deviceId: string, testType: Exclude<DiagnosticsTestType, 'capture'>, body: Record<string, unknown>): Promise<DiagnosticProbeResult>`
  - `api.runCapture(deviceId: string, body: DiagnosticCaptureParams): Promise<DiagnosticCaptureResponse>`
  - `api.listDiagnosticRuns(params: { deviceId?: string; testType?: string; status?: string; from?: string; to?: string; page?: number; pageSize?: number }): Promise<DiagnosticRunsPagedResponse>`
  - `api.getDiagnosticRun(id: string): Promise<DiagnosticRunDetail>`
  - `api.downloadDiagnosticArtifact(runId: string): Promise<Blob>`

- [ ] **Step 1: Implement the five helpers**

`runProbe` → `apiFetch<DiagnosticProbeResult>('/devices/${encodeURIComponent(deviceId)}/diagnostics/${testType}', { method: 'POST', body: JSON.stringify(body) })`. `runCapture` → same with `/capture` + `DiagnosticCaptureParams` body. `listDiagnosticRuns` → `apiFetch<DiagnosticRunsPagedResponse>` on `/diagnostics/runs` with a `URLSearchParams` query string built only from DEFINED params (follow the `deviceProbe` helper's URLSearchParams pattern at ~line 4962; params: deviceId, testType, status, from, to, page, pageSize). `getDiagnosticRun` → `apiFetch<DiagnosticRunDetail>('/diagnostics/runs/${encodeURIComponent(id)}')`. `downloadDiagnosticArtifact` → copy the `downloadRepoFile` pattern (~line 5429) exactly: token'd `fetch` on `/diagnostics/runs/${encodeURIComponent(runId)}/artifact`, non-ok → parse `{ error }` → `throw new ApiError(message, res.status)`, ok → `return res.blob()`.

- [ ] **Step 2: Gate**

Run: `cd webapp && npx tsc --noEmit; echo "exit=$?"` — Expected: `exit=0`. No unit tests: thin `apiFetch` wrappers, house rule is the tsc gate (wifi-cert plan precedent: "webapp tsc is the gate; add a vitest only if a pure helper is extracted").

- [ ] **Step 3: Commit (after authorization)**

```bash
git add webapp/src/api/client.ts
git commit -m "feat(webapp): diagnostics fetch helpers + probe result union"
```

---

### Task 3: Shared result renderers + pure formatters (TDD)

**Files:**
- Create: `webapp/src/components/diagnostics/format.ts`
- Create: `webapp/src/components/diagnostics/DiagnosticResult.tsx`
- Test: `webapp/src/components/diagnostics/format.test.ts` (node env)
- Test: `webapp/src/components/diagnostics/DiagnosticResult.test.tsx` (`// @vitest-environment jsdom` docblock)

**Interfaces:**
- Consumes: Task 1/2 types (`DiagnosticsTestType`, the five result interfaces, `DiagnosticCaptureSummary`).
- Produces:
  - `formatDurationMs(ms: number | undefined): string` — `<1000` → `` `${ms} ms` ``; `≥1000` → one-decimal seconds (`1234` → `"1.2 s"`); `undefined` → `"—"`
  - `formatLatencyMs(ms: number | null): string` — `null` → `"—"`; else one-decimal + `" ms"` (`12.34` → `"12.3 ms"`)
  - `formatByteCount(n: number): string` — 1024-based B/KB/MB/GB, one decimal above B (`512` → `"512 B"`, `1536` → `"1.5 KB"`, `1048576` → `"1.0 MB"`)
  - `STATUS_LABELS: Record<'ok' | 'error' | 'timeout' | 'rejected', string>` → `{ ok: 'OK', error: 'Error', timeout: 'Timeout', rejected: 'Rejected' }`
  - `DiagnosticResult({ testType, result, error, artifactAvailable, onDownloadArtifact }: { testType: DiagnosticsTestType; result: DiagnosticProbeResult | DiagnosticCaptureSummary | null; error?: string | null; artifactAvailable?: boolean; onDownloadArtifact?: () => void })` — component; six panels are internal (not exported).

- [ ] **Step 1: Write the failing format tests**

`format.test.ts` (node env — no docblock needed): exact assertions for every value listed in the Produces block above, including `formatDurationMs(0)` → `"0 ms"`, `formatDurationMs(60000)` → `"60.0 s"`, `formatLatencyMs(0)` → `"0.0 ms"`, `formatByteCount(0)` → `"0 B"`, `formatByteCount(10737418240)` → `"10.0 GB"`, and all four `STATUS_LABELS` values.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd webapp && npx vitest run src/components/diagnostics/format.test.ts`
Expected: FAIL — module not found.

- [ ] **Step 3: Implement `format.ts`**

Pure functions per the signatures above. No imports beyond the `DiagnosticRunSummary`-adjacent status union type if desired (inline the union — keep format.ts dependency-free).

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd webapp && npx vitest run src/components/diagnostics/format.test.ts` — Expected: PASS.

- [ ] **Step 5: Write the failing renderer tests**

`DiagnosticResult.test.tsx` (jsdom docblock; plain `@testing-library/react` render — no providers needed, the component is prop-driven). Fixtures inline. Cases:
1. ping `{reachable: true, avgMs: 12.3, jitterMs: 1.2, lossPercent: 0, sent: 4, received: 4}` → renders `"4/4"`-style sent/received, `"12.3 ms"` avg, loss `"0%"`.
2. ping unreachable `{reachable: false, avgMs: null, jitterMs: null, lossPercent: 100, sent: 4, received: 0}` → renders a not-reachable indication + `"100%"`.
3. port-check `{host: '10.0.0.1', port: 443, protocol: 'tcp', open: true, latencyMs: 5.5}` → renders host, `443`, `"tcp"`, open indication, `"5.5 ms"`.
4. traceroute `{target: 'example.com', completed: false, hops: [{hop: 1, ip: '192.168.1.1', rttMs: [1, 2, 3]}, {hop: 2, ip: null, rttMs: null}]}` → renders hop `"1"`, `"192.168.1.1"`, and a `"*"` row for the timed-out hop; renders a not-completed indication.
5. dns-check `{name: 'example.com', addresses: ['93.184.216.34'], serversUsed: ['10.0.0.53'], latencyMs: 8.2}` → renders name, the address, the server, `"8.2 ms"`.
6. route-lookup `{target: '8.8.8.8', route: {interface: 'wan', gateway: '10.0.0.1', source: 'connected'}, arp: [{ip: '8.8.8.8', mac: 'aa:bb:cc:dd:ee:ff', interface: 'wan'}]}` → renders gateway + mac; then `{target: 'x', route: null, arp: []}` → renders a no-route indication, no crash.
7. capture `{packetCount: 120, byteCount: 15360, durationMs: 5000, filter: 'tcp port 80', truncated: true, topTalkers: [{ip: '10.0.0.1', count: 80}], protocols: [{proto: 'tcp', count: 120}]}` with `artifactAvailable: true` + `onDownloadArtifact` → renders counts, the filter, a truncated indication, the top talker, and a download button; with `artifactAvailable: false` (or `onDownloadArtifact` undefined) → NO download button (Review Focus #5).
8. `result: null` + `error: 'device refused'` → renders `"device refused"` and NO panel content (Review Focus #2 — error text, never raw JSON); `result` present + `error` present → renders BOTH the result and the error text (capture passes `error` through 200).
9. No raw JSON anywhere: assert the rendered text does NOT contain `"{` (catches accidental JSON dumps).

- [ ] **Step 6: Run tests to verify they fail**

Run: `cd webapp && npx vitest run src/components/diagnostics/DiagnosticResult.test.tsx` — Expected: FAIL — module not found.

- [ ] **Step 7: Implement `DiagnosticResult.tsx`**

Dispatcher per the signature. When `error` is set (or `result == null`): render the error text (and `"No result recorded."` when both are absent). Otherwise switch on `testType` to the six panels; every numeric goes through the format helpers; tables use the house `DataTable`-free plain `<table>` style already present in DeviceDetail (~lines 594–712) or simple definition lists — implementer's choice, consistency over novelty. Capture panel's download button renders only when `artifactAvailable === true && onDownloadArtifact` is provided; label `"Download pcap"`. Status badge for history rows: export a small `RunStatusBadge({ status })` from the same file using `STATUS_LABELS` + theme text tokens (`text-danger-fg` exists; find the success/warning/muted equivalents in `webapp/src/theme/` — visual only, not unit-tested).

- [ ] **Step 8: Run tests to verify they pass + gate**

Run: `cd webapp && npx vitest run src/components/diagnostics/ && npx tsc --noEmit; echo "exit=$?"` — Expected: all PASS, `exit=0`.

- [ ] **Step 9: Commit (after authorization)**

```bash
git add webapp/src/components/diagnostics/format.ts webapp/src/components/diagnostics/format.test.ts webapp/src/components/diagnostics/DiagnosticResult.tsx webapp/src/components/diagnostics/DiagnosticResult.test.tsx
git commit -m "feat(webapp): shared diagnostics result renderers + formatters"
```

---

### Task 4: DeviceDiagnosticsSection + DeviceDetail wiring (TDD)

**Files:**
- Create: `webapp/src/components/diagnostics/params.ts` — pure form-state builder
- Create: `webapp/src/components/DeviceDiagnosticsSection.tsx`
- Modify: `webapp/src/pages/DeviceDetail.tsx` — capability resolution + section render (~15 lines; placed after the SSH-console/Files button block, ~line 486, as an `<h2>` "Network diagnostics" section)
- Test: `webapp/src/components/diagnostics/params.test.ts` (node env)
- Test: `webapp/src/components/DeviceDiagnosticsSection.test.tsx` (jsdom docblock; `vi.mock('../api/client')` for the run helpers; real `can()` via localStorage — Groups.test.tsx pattern)

**Interfaces:**
- Consumes: Task 1 (`PluginDiagnosticsDescriptor`, `DEFAULT_DIAGNOSTIC_LIMITS`, `DiagnosticsTestType`, `Plugin.diagnosticsDescriptor`), Task 2 (`api.runProbe`, `api.runCapture`), Task 3 (`DiagnosticResult`, formatters).
- Produces:
  - `initialParamsFor(testType: DiagnosticsTestType, limits: Partial<typeof DEFAULT_DIAGNOSTIC_LIMITS[DiagnosticsTestType]> | undefined): Record<string, string | boolean>` — ALL fields empty strings except `protocol: 'tcp'` (port-check) and `arp: false` (route-lookup); field sets: ping `host,count,timeoutMs`; port-check `host,port,protocol,timeoutMs`; traceroute `target,maxHops,timeoutMs`; dns-check `name,server,timeoutMs`; route-lookup `target,arp`; capture `filter,interface,durationMs,maxPackets,maxBytes`. `limits` only affects placeholders/caps shown in the UI, NOT the returned values.
  - `findDiagnosticsPlugin(assignments: Array<{ pluginId: string; pluginCapabilities?: string[] | null }>, plugins: Plugin[] | undefined): { pluginId: string; descriptor: PluginDiagnosticsDescriptor | null } | null` — first assignment whose plugin advertises `'diagnostics'` (checking `pluginCapabilities` first, then the `Plugin.capabilities` fallback — the consoleAssignment pattern); descriptor from the matching `Plugin.diagnosticsDescriptor ?? null`. Exported from `DeviceDiagnosticsSection.tsx` (or a tiny sibling module — implementer's choice; tests import it from wherever it lives).
  - `DeviceDiagnosticsSection` default export: `(props: { deviceId: string; pluginId: string; descriptor: PluginDiagnosticsDescriptor | null }) => JSX.Element | null`.

- [ ] **Step 1: Write the failing params + capability-resolution tests**

`params.test.ts` (node): for each of the six types, `initialParamsFor(type, undefined)` returns exactly the field set above with the documented empty-string/`'tcp'`/`false` defaults; `initialParamsFor('ping', { maxCount: 5 })` returns the SAME shape (limits never mutate values).
`findDiagnosticsPlugin` cases (same file or the section test file — node/pure): (a) assignment with `pluginCapabilities: ['diagnostics']` + plugins list containing it → `{ pluginId, descriptor: <cached value> }`; (b) assignment WITHOUT the capability (and no other assignment has it) → `null`; (c) capability only visible via `Plugin.capabilities` fallback (assignment `pluginCapabilities: null`) → found; (d) found but `diagnosticsDescriptor` null → `descriptor: null` (Review Focus #6 input).

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd webapp && npx vitest run src/components/diagnostics/params.test.ts` (and the capability cases) — Expected: FAIL — modules not found.

- [ ] **Step 3: Implement `params.ts` + `findDiagnosticsPlugin`**

Per the Produces block. `findDiagnosticsPlugin` copies the consoleAssignment `useMemo` logic as a pure function (the component then calls it inside its own useMemo).

- [ ] **Step 4: Write the failing section tests**

`DeviceDiagnosticsSection.test.tsx` (jsdom; mock `../api/client`'s `api` object with `runProbe`/`runCapture` vi.fn(); set `localStorage['unm:permissions']` per case like Groups.test.tsx). Cases:
1. No `diagnostics:execute` in localStorage → renders `null` (Review Focus #1/#3 family).
2. `descriptor: { types: ['ping', 'port-check'] }` + execute permission → picker offers EXACTLY ping + port-check (+ no capture even though the SDK default allows it — §6 restriction).
3. Execute but NOT capture permission + `descriptor: { types: [all six] }` → picker has no capture option (Review Focus #3).
4. Fill ping `host` = `"example.com"`, submit → `runProbe` called with `('dev-1', 'ping', { host: 'example.com' })` — empty numeric fields OMITTED from the body; success renders the ping panel (fixture result).
5. `runProbe` rejects with `new ApiError('a diagnostics run is already in flight for this device', 409)` → the error text renders, the form is re-enabled (no stuck spinner — Review Focus #2).
6. Capture tab with `filter` filled + capture permission → `runCapture` called with the params; fixture `DiagnosticCaptureResponse` `{ summary, artifactId: 'f-1' }` → summary panel + Download pcap button; `artifactId: null` → no button (Review Focus #5).
7. `descriptor: null` + execute permission → picker offers all six types (Review Focus #6 / ruling R2).
8. A "Recent runs" link exists pointing at `/diagnostics?deviceId=dev-1`.

- [ ] **Step 5: Run tests to verify they fail**

Run: `cd webapp && npx vitest run src/components/DeviceDiagnosticsSection.test.tsx` — Expected: FAIL — module not found.

- [ ] **Step 6: Implement `DeviceDiagnosticsSection.tsx`**

Structure: permission reads via `can()`; `types = descriptor?.types ?? (all six in SDK order)`; `limits = { ...DEFAULT_DIAGNOSTIC_LIMITS[type], ...(descriptor?.limits?.[type] ?? {}) }` per selected type; form state = `initialParamsFor(...)` reset when the type changes; per-type inputs with placeholders showing advertised caps (e.g. count `≤ ${limits.maxCount}`, port `1–${limits.maxPort}`, capture durationMs `≤ ${limits.maxDurationMs}`); capture BPF `filter` input MANDATORY (server 400s without it — mark required in the form); submit builds the body by dropping empty strings and parsing the numeric fields, keeps `protocol`/`arp`; TanStack `useMutation` on `api.runProbe`/`api.runCapture` (invalidates nothing — history is polled on navigation); busy state disables the form + shows `"Run in progress…"`; success stores `{ testType, result, artifactId }` → renders `<DiagnosticResult>`; error stores `err.message` → error banner above the form (re-enabled). Recent-runs `<Link>`. No raw JSON rendering anywhere.

- [ ] **Step 7: Wire DeviceDetail**

In `DeviceDetail.tsx`: `const diagnosticsPlugin = useMemo(() => findDiagnosticsPlugin(assignments, pluginsQuery.data), [assignments, pluginsQuery.data]);` then, after the console/filesystem block, render `{diagnosticsPlugin && <DeviceDiagnosticsSection deviceId={deviceId} pluginId={diagnosticsPlugin.pluginId} descriptor={diagnosticsPlugin.descriptor} />}` inside a titled section. Match the surrounding section markup exactly.

- [ ] **Step 8: Run tests to verify they pass + gate**

Run: `cd webapp && npx vitest run src/components/ && npx tsc --noEmit; echo "exit=$?"` — Expected: all PASS, `exit=0`.

- [ ] **Step 9: Commit (after authorization)**

```bash
git add webapp/src/components/diagnostics/params.ts webapp/src/components/diagnostics/params.test.ts webapp/src/components/DeviceDiagnosticsSection.tsx webapp/src/components/DeviceDiagnosticsSection.test.tsx webapp/src/pages/DeviceDetail.tsx
git commit -m "feat(webapp): DeviceDetail network-diagnostics section (capability-gated)"
```

---

### Task 5: History page + run detail + routes + nav (TDD)

**Files:**
- Create: `webapp/src/pages/Diagnostics.tsx`
- Create: `webapp/src/pages/DiagnosticRunDetail.tsx`
- Modify: `webapp/src/App.tsx` — routes (beside the `/devices` entries, ~line 189–194) + `PAGE_PERMISSIONS` (~line 70)
- Modify: `webapp/src/components/navItems.ts` — entry in `NAV_ITEMS`
- Test: `webapp/src/pages/Diagnostics.test.tsx` (jsdom; `vi.mock('../api/client')`, mocked `react-router-dom` `useNavigate`/`useSearchParams`, Groups.test.tsx pattern)
- Test: `webapp/src/pages/DiagnosticRunDetail.test.tsx` (jsdom; same mocking style)

**Interfaces:**
- Consumes: Task 2 (`api.listDiagnosticRuns`, `api.getDiagnosticRun`, `api.downloadDiagnosticArtifact`), Task 3 (`DiagnosticResult`, `STATUS_LABELS`, `RunStatusBadge`, formatters), existing `useServerTable`/`DataTable`/`TimeRangeFilter`/`Page`/`can`.
- Produces: routes `/diagnostics` (permission `diagnostics:execute`) and `/diagnostics/runs/:runId` (same permission); nav entry `{ to: '/diagnostics', label: 'Diagnostics', icon: Stethoscope, requiresPermission: 'diagnostics:execute' }`; `saveBlob(blob, name)` local helper in DiagnosticRunDetail.tsx copied from Backups.tsx:25–30; artifact filename `diagnostic-<runId>.pcap`.

- [ ] **Step 1: Write the failing page tests**

`Diagnostics.test.tsx` (mock `api.listDiagnosticRuns` resolving `{ rows: [...fixtures], total: 2, page: 1, pageSize: 50 }`):
1. Filters map to the API call: choose device `"dev-1"` + status `"error"` + a time range → `listDiagnosticRuns` called with `{ deviceId: 'dev-1', status: 'error', from: <iso>, to: <iso>, page: 1, pageSize: <current> }` (empty selections omitted).
2. A row with `deviceName: null` renders its `deviceId` text and does not crash or print `"undefined"` (Review Focus #4).
3. Clicking a row navigates to `/diagnostics/runs/<id>` (mocked `useNavigate`).
4. `useSearchParams` returning `deviceId=dev-2` pre-fills the device filter (select shows dev-2; the first fetch carries it).
5. Status cells render `STATUS_LABELS` text for ok/error/timeout/rejected fixtures.

`DiagnosticRunDetail.test.tsx` (mock `api.getDiagnosticRun`):
6. Fixture run `{ testType: 'capture', status: 'ok', artifactAvailable: true, result: <capture summary>, params: { filter: 'tcp port 80' }, executedBy: 'admin' }` + capture permission in localStorage → renders the summary counts, the params JSON block, and a Download button; clicking it calls `api.downloadDiagnosticArtifact('<id>')` (mock `URL.createObjectURL`/`revokeObjectURL` — jsdom lacks them).
7. Same fixture WITHOUT `diagnostics:capture` in localStorage → NO download button (Review Focus #3).
8. `artifactAvailable: false` → no download button, summary still rendered (Review Focus #5).
9. `getDiagnosticRun` rejects with `ApiError('Run not found', 404)` → renders `"Run not found."`-style error text + a link back to `/diagnostics` (no crash).

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd webapp && npx vitest run src/pages/Diagnostics.test.tsx src/pages/DiagnosticRunDetail.test.tsx` — Expected: FAIL — modules not found.

- [ ] **Step 3: Implement `Diagnostics.tsx`**

`useServerTable<Extra, DiagnosticRunSummary>` with the fetcher calling `api.listDiagnosticRuns({ ...filters, page, pageSize })` (map `ALL_PAGES` sentinel per the hook's contract — check how Logs.tsx/Flows.tsx do it and copy). Controls row: device `<select>` (options from the same devices fetch the Devices page uses — identify its helper at implementation; if no lightweight list helper exists, fall back to a `deviceId` text input and NOTE the choice in the task report), testType select (six + "All types"), status select (four + "All statuses"), `<TimeRangeFilter>` (copy usage from Logs.tsx). `<DataTable>` columns — Device (`deviceName ?? deviceId`; when non-null render a link to `/devices/<deviceId>`), Type, Status (`RunStatusBadge`), Duration (`formatDurationMs`), Started (same formatting the Logs page uses for timestamps), Executed by (`executedBy ?? '—'`); ALL columns `sortable: false` (the API sorts `startedAt` DESC only — ruling R4: no search box). Row click → `navigate('/diagnostics/runs/' + row.id)`. Prefill device filter from `useSearchParams().get('deviceId')`.

- [ ] **Step 4: Implement `DiagnosticRunDetail.tsx`**

`useParams` + `useQuery(['diagnostic-run', runId], () => api.getDiagnosticRun(runId))`. Loading → house spinner pattern; error → error text (`err.message`) + back link. Header: device link (or id when `deviceName` null), type, `RunStatusBadge`, started/finished/duration, `executedByName ?? executedBy ?? '—'`. Params block: `<pre className=...>{JSON.stringify(run.params, null, 2)}</pre>` (persisted params ARE meant to be shown verbatim — this is the audit view, not an error path). Result: `<DiagnosticResult testType={run.testType} result={run.result} error={run.error} artifactAvailable={!!run.artifactAvailable && can('diagnostics:capture')} onDownloadArtifact={run.artifactAvailable ? handleDownload : undefined} />`. `handleDownload`: `const blob = await api.downloadDiagnosticArtifact(runId); saveBlob(blob, `diagnostic-${runId}.pcap`);` with `saveBlob` copied from Backups.tsx:25–30. Back link to `/diagnostics`.

- [ ] **Step 5: Routes + nav**

`App.tsx`: import both pages; add `<Route path="/diagnostics" element={<Page permission="diagnostics:execute"><Diagnostics /></Page>} />` and `<Route path="/diagnostics/runs/:runId" element={<Page permission="diagnostics:execute"><DiagnosticRunDetail /></Page>} />` in the authenticated block; add both paths to `PAGE_PERMISSIONS` with `diagnostics:execute`. `navItems.ts`: add the entry after the Firewall Events entry (operational cluster); import `Stethoscope` from lucide-react.

- [ ] **Step 6: Run tests to verify they pass + gate**

Run: `cd webapp && npx vitest run src/pages/ && npx tsc --noEmit; echo "exit=$?"` — Expected: all PASS, `exit=0`.

- [ ] **Step 7: Commit (after authorization)**

```bash
git add webapp/src/pages/Diagnostics.tsx webapp/src/pages/Diagnostics.test.tsx webapp/src/pages/DiagnosticRunDetail.tsx webapp/src/pages/DiagnosticRunDetail.test.tsx webapp/src/App.tsx webapp/src/components/navItems.ts
git commit -m "feat(webapp): diagnostics history page + run detail + nav entry"
```

---

### Task 6: Whole-branch gates + integration prep

**Files:** none new — verification only.

- [ ] **Step 1: Full gates on the exact tree**

```bash
cd webapp && npx tsc --noEmit && npx vitest run && npx vite build
cd ../api && npx tsc --noEmit && npx jest 2>&1 | tail -5
cd .. && node validate-openapi.cjs
```

Expected: tsc clean ×2; vitest green (baseline suite + the new format/params/section/pages tests); `vite build` succeeds (same as CI); jest green (913 baseline + no regressions from Task 1); validator exit 0. Known flake `enrollmentOtp.test.ts` (~12%/run, pre-existing, follow-up ticket #1) — one re-run to clear, note it.

- [ ] **Step 2: Diff audit vs the plan's file list**

Run: `git diff --stat origin/main...HEAD` — Expected: ONLY the files in the File Structure table. Any `package-lock.json` churn is EXCLUDED from the commit (Plan 2 ruling; follow-up ticket #2). Stage explicitly.

- [ ] **Step 3: Ledger entry + handoff**

Append the completion entry to `.superpowers/sdd/<plan>/progress.md`; report to the user: gates, test counts, the R1–R6 rulings exercised, and the commit/PR proposal (merge ONLY on CI green, per the standing instruction).

---

## Out of scope (parked, noted for the record)

- Retention-settings UI (server config; no API surface for it beyond settings — v2 candidate).
- Live capture progress/streaming (the API is request/response; the form busy state covers v1).
- MCP tooling changes (auto-generated from the OpenAPI spec — Task 1's field addition flows through automatically; no MCP work).
- CI changes: **none needed** — the webapp CI job already runs `vitest` (jsdom via per-file docblocks) + `tsc && vite build`; the api job covers Task 1's route change; the built-in CodeQL default-setup question is a repo-settings matter (user-side, documented in the Plan 2 ledger).
