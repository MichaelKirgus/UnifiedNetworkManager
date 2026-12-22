# App Metrics Collectors Implementation Plan (Plan 3b — SD1)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Consume the catalog's previously-unconsumed `app_profiles.metrics` declarations: a leader-gated collector scrapes/parses declared numeric metrics per application into a new core `app_metric_samples` table, serves them over a read API, and renders them on the Application Detail page.

**Architecture:** Mirrors the Plan-2/3 pattern — declarative profile-driven collectors (no per-app code), injectable transports, defensive JSON parsing that drops malformed entries. Metrics are low-volume (apps × 60 s snapshots), so storage is a plain core table with batched-delete retention — **not** tier-2 partitioning; the tier-2 migration path stays open if volume ever demands it (flagged, not built).

**Tech Stack:** TypeScript (api, Express, Drizzle/pg), React + @tanstack/react-query + vitest (webapp), jest (api/SDK).

**Spec:** `docs/superpowers/specs/2026-12-21-app-observability-design.md` — §6.1 (`app_profiles.metrics` column: "JSON array of metric declarations"), §9 (workers), §11 (Application Detail shows "health, logs, metrics, actions, credentials"), §4 D3 (reads/metrics → declarative collectors), §14 phasing. This plan is the SD1 follow-up flagged in Plan 3 (`docs/superpowers/plans/2026-12-21-app-observability-log-tier2.md`).

## Global Constraints

- **No Docker image modification** — collection is network reads (http) or workload-access exec; the app's image stays untouched.
- **Network-first reads; exec is opt-in and read-only** — exec metrics reuse the existing `appExecHealthEnabled` gate (SD3 below); http metrics are ungated network reads like health http checks.
- **Generic abstraction lives in core** (catalog + engine + read API + webapp); vendor-specific metric sources ship as vendor plugins later — nothing per-app hardcoded here.
- **Never hang durable state on ephemeral inventory rows** — samples key on `applicationId` (stable identity), never on container/inventory rows.
- **TDD Iron Law** — failing test first, verify fail, minimal green, full gate; docker/ix-truenas plugins have no jest harness (tsc-only gate) — this plan touches neither.
- **Commit cadence** — one commit per task, explicit paths only (`git add <paths>`, never `-A`); no push without explicit authorization.
- **Date anchor:** 2026-12-21. Branch: `feat/app-observability-metrics` (stacked on Plan-3 HEAD `c9167ef7`, pushed).

## Review Focus

Input classes / failure modes the spec implies that no existing task exercises — each is pinned by a test in the owning task:

1. **Malformed metric declarations** (non-numeric `name`, missing `fields`, bad `jsonPath`/`regex`, unknown `type`) → dropped at parse time, never thrown into the worker cycle (Task 2 test).
2. **Non-finite scrape values** (`NaN`/`Infinity`/strings in JSON payloads, regex miss, empty body) → field skipped; remaining fields still produce a sample; an all-bad scrape yields no sample rather than a garbage row (Task 2/3 tests).
3. **Unreachable endpoint / failing exec for one app** → per-app error isolation: the cycle continues, other apps still collected, failure logged once per app per cycle (Task 3/4 tests).
4. **Retention over large history** → batched delete (`batchedDelete` from `workers/retentionSweep.ts`), never one unbounded `DELETE` (Task 4 test).
5. **Timestamp convention** → `collectedAt` is ISO-8601 UTC, matching the `telemetry` table's convention (Task 3 test).

## Flagged decisions (for user review — defaults proposed)

- **SD1 (this plan's namesake):** metrics storage = **core** `app_metric_samples` table. Rationale: volume is apps × interval snapshots (hundreds of rows/hour), not log-scale; partitioning would be dead weight. Tier-2 migration stays open.
- **SD2:** new permission **`appmetrics:read`** (additive, mirrors `apps:read`/`applogs:read` precedent) vs reusing `applogs:read`.
- **SD3:** exec metrics **reuse `appExecHealthEnabled`** (one switch for "exec into workloads is allowed") vs a separate `appExecMetricsEnabled`.
- **SD4:** Prometheus text-format scraping is covered by v1 **regex fields** (`regex: 'nginx_connections_active (\\d+)'`); a dedicated Prometheus parser is deferred until a real consumer exists.
- **SD5:** builtin presets ship `metrics: []` (unchanged) until real endpoints are known — e.g. a postgres `exec` psql collector needs `psql` inside the container, which is out of scope. User-created profiles declare metrics through the existing app-profiles API.

---

### Task 1 — Storage: `app_metric_samples` table

**Files:**
- Modify: `api/src/db/schema.ts` (after the `applications` block, next to `app_log_cursors`)
- Test: `api/src/db/schema.test.ts` (extend existing — or create if absent; match house pattern)

**Interfaces:**
- Produces: `appMetricSamples` Drizzle table — columns `id` (text PK, `crypto.randomUUID()` in app code), `applicationId` (text notNull, → `applications.id`, `onDelete: 'cascade'`), `collectedAt` (text notNull, ISO-8601 UTC), `metrics` (text notNull default `'{}'`, JSON object `name → number`). Indexes: `idx_app_metric_samples_app_collected` on `(applicationId, collectedAt)`.

- [ ] **Step 1: Write the failing test** — assert the table syncs with the expected columns/indexes (house additive-sync test pattern used for `app_log_cursors`): `expect(appMetricSamples.id).toBeDefined()` + column set + index names.
- [ ] **Step 2: Run to verify fail** — `cd api && npx jest src/db/` → module/symbol missing.
- [ ] **Step 3: Implement** the `pgTable('app_metric_samples', {...})` block in `schema.ts`. No partitioning (SD1); plain table + composite index.
- [ ] **Step 4: Run to verify pass** + `npx tsc -p . --noEmit`.
- [ ] **Step 5: Commit** — `git add api/src/db/schema.ts api/src/db/schema.test.ts && git commit -m "feat(api): app_metric_samples table (Plan 3b Task 1)"`

### Task 2 — Declaration schema + extraction parser

**Files:**
- Create: `api/src/applications/metrics.ts`
- Test: `api/src/applications/metrics.test.ts`

**Interfaces:**
- Produces:
  - `export interface MetricField { name: string; jsonPath?: string; regex?: string; unit?: string }`
  - `export type AppMetricDecl = { type: 'http'; url: string; fields: MetricField[]; timeoutMs?: number } | { type: 'exec'; command: string[]; fields: MetricField[]; timeoutMs?: number }`
  - `export function parseMetricDecls(raw: string): AppMetricDecl[]` — defensive parse of the `metrics` JSON column; malformed entries DROPPED (never thrown), mirroring `parseHealthChecks` (health.ts:86).
  - `export function extractMetrics(body: string, fields: MetricField[]): Record<string, number>` — for each field: `jsonPath` → `JSON.parse(body)` + dot-walk (`'a.b.c'`), value must be a finite number; else `regex` → `new RegExp(regex).exec(body)`, capture group 1 (or whole match when no group), `Number(...)` must be finite; else skip the field. Non-finite/missing → skipped, never NaN.
  - `export const DEFAULT_METRIC_TIMEOUT_MS = 5_000` (mirrors `DEFAULT_CHECK_TIMEOUT_MS`).

- [ ] **Step 1: Write the failing tests** — parse: valid http/exec decls survive; `{type:'bogus'}`, missing `fields`, empty `fields`, non-array raw, `'not json'` → dropped/`[]`; bad `timeoutMs` ignored (entry survives). Extract: dot-path JSON hit/miss, nested miss, regex with capture group, regex without group, regex miss, string-numeric JSON value (`"42"` → 42), `NaN`/`Infinity`/`null`/bool → skipped, mixed payload keeps good fields, empty body → `{}`.
- [ ] **Step 2: Run to verify fail** — `npx jest src/applications/metrics.test.ts` → module missing.
- [ ] **Step 3: Implement** `metrics.ts` (pure functions only — no I/O, no imports beyond types).
- [ ] **Step 4: Run to verify pass** + `npx tsc -p . --noEmit`.
- [ ] **Step 5: Commit** — `git add api/src/applications/metrics.ts api/src/applications/metrics.test.ts && git commit -m "feat(api): app metric declarations + extraction parser (Plan 3b Task 2)"`

### Task 3 — Collector engine (pure, injectable transports)

**Files:**
- Create: `api/src/applications/metricCollect.ts`
- Test: `api/src/applications/metricCollect.test.ts`

**Interfaces:**
- Consumes: Task 2's `AppMetricDecl`, `extractMetrics`, `DEFAULT_METRIC_TIMEOUT_MS`.
- Produces:
  - `export interface MetricCandidate { applicationId: string; decls: AppMetricDecl[] }`
  - `export interface MetricSample { applicationId: string; collectedAt: string; metrics: Record<string, number> }`
  - `export interface MetricTransports { httpGet?: (url: string, timeoutMs: number) => Promise<string>; execRun?: (command: string[], timeoutMs: number) => Promise<{ stdout: string; exitCode: number }> }`
  - `export interface MetricExecGate { enabled: boolean; run: (command: string[], timeoutMs: number) => Promise<{ stdout: string; exitCode: number }> }`
  - `export async function collectAppMetrics(input: { candidates: MetricCandidate[]; httpGet: NonNullable<MetricTransports['httpGet']>; execGate: MetricExecGate; nowMs: number }): Promise<MetricSample[]>`
  - Default http transport: axios `get(url, { timeout, responseType: 'text', validateStatus: () => true })` → `res.data` for 2xx, throw otherwise (house pattern: health.ts:58 — ES2020 lib, no fetch types).
  - Per-candidate: merge fields across decls of the same type; exec decls skipped entirely when `execGate.enabled === false`; per-app try/catch — one app's failure (http throw, exec failure, empty extraction) logs `console.warn('[app-metrics] …')` once and yields no sample for that app; others proceed. `collectedAt = new Date(nowMs).toISOString()` — one `nowMs` per cycle (single-timestamp discipline, same as Plan-3's `cycleNowMs`).
  - Samples with zero extracted fields are NOT emitted (Review Focus #2).

- [ ] **Step 1: Write the failing tests** — fake transports (no axios): happy http sample; regex-decl sample; exec decl with gate enabled/disabled; http 500 → no sample for that app, sibling app still collected; exec nonzero exit → no sample; all-fields-bad → no sample; `nowMs` propagates to every sample's `collectedAt`; warn logged per failed app.
- [ ] **Step 2: Run to verify fail.**
- [ ] **Step 3: Implement** `metricCollect.ts`.
- [ ] **Step 4: Run to verify pass** + `npx tsc -p . --noEmit`.
- [ ] **Step 5: Commit** — `git add api/src/applications/metricCollect.ts api/src/applications/metricCollect.test.ts && git commit -m "feat(api): app metric collector engine (Plan 3b Task 3)"`

### Task 4 — `appMetricCollect` worker + retention

**Files:**
- Create: `api/src/workers/appMetricCollect.ts`
- Test: `api/src/workers/appMetricCollect.test.ts`
- Modify: `api/src/workers/leader.ts` (add `appMetricCollect: 9038`), `api/src/index.ts` (registration), `api/src/systemSettings.ts` (retention setting)

**Interfaces:**
- Consumes: Task 1 table, Task 2 `parseMetricDecls`, Task 3 `collectAppMetrics`/`MetricCandidate`; `BusyGuard` + `batchedDelete` + `retentionSweepBatchRows` from `workers/retentionSweep.ts` (house pattern, ingest.ts:4); `fetchWorkloadExec` + `resolveWorkloadForApplication` from `deviceWorkload.ts`; `getEffectiveSettingValue` from `systemSettings.ts`.
- Produces: `export function startAppMetricCollectWorker(): () => void` (stop handle); `LEADER_KEYS.appMetricCollect = 9038`; setting `appMetricRetentionDays` (integer, category `Retention`, unit `days`, min 1, max 365, **default 30** — SD1 rationale: metrics are cheap to keep).
- Candidate selection (pure, exported as `selectMetricCandidates` for tests): non-STALE applications (`status !== 'STALE'`, `sourceDeviceId !== null` for exec decls — http decls need no host) whose profile parses to ≥1 metric decl; profile lookup batched (one query for all referenced profileIds).
- Cycle: `APP_METRIC_INTERVAL_MS` env override, default 60_000 (mirrors `APP_HEALTH_INTERVAL_MS`, appObservability.ts:33-36); BusyGuard overlap skip; per cycle: select candidates → build candidates (resolve locators only for exec decls via `resolveWorkloadForApplication`) → `collectAppMetrics` with exec gate = `{ enabled: appExecHealthEnabled, run: (cmd, ms) => fetchWorkloadExec(deviceId, pluginId, locator, cmd, ms) }` (SD3) → insert samples (one multi-row INSERT, `crypto.randomUUID()` ids, `metrics` JSON-stringified) → retention sweep: `batchedDelete('app_metric_samples', '"collectedAt" < $1', [cutoffIso], rows, activePool())` where cutoff = now − retentionDays; pool routing `isTelemetrySplit ? poolTelemetry : pool` is NOT used here (core table — always `pool`; documented so nobody "fixes" it later).
- STALE apps are skipped (standing decision); a host-less app with only http decls still collects (host is not needed for a declared URL).

- [ ] **Step 1: Write the failing tests** — Drizzle-level `../db` state-mock (house pattern from `appLogs/collect.test.ts`): candidates filter (STALE skipped, no-decl skipped, exec decl w/o host skipped, http decl w/o host kept); gate off → exec decls dropped; insert shape (ids, JSON, collectedAt ISO); retention cutoff math + batchedDelete called with table/predicate; overlap → second cycle skipped while first runs; stop handle clears timer.
- [ ] **Step 2: Run to verify fail.**
- [ ] **Step 3: Implement** worker + leader key + setting + `index.ts` registration (`void runAsLeader(LEADER_KEYS.appMetricCollect, 'appMetricCollect', () => startAppMetricCollectWorker()).then((stop) => workerStops.push(stop));` — house pattern).
- [ ] **Step 4: Run to verify pass** + full `npx jest src/applications/ src/workers/ src/db/` sweep + `npx tsc -p . --noEmit`.
- [ ] **Step 5: Commit** — `git add api/src/workers/appMetricCollect.ts api/src/workers/appMetricCollect.test.ts api/src/workers/leader.ts api/src/index.ts api/src/systemSettings.ts && git commit -m "feat(api): appMetricCollect worker + retention (Plan 3b Task 4)"`

### Task 5 — Read API `GET /applications/:id/metrics`

**Files:**
- Modify: `api/src/routes/applications.ts` (handler seam `getApplicationMetrics` + route), `api/src/auth/permissions.ts` (add `'appmetrics:read'` — SD2)
- Test: `api/src/routes/applications.test.ts` (extend — same seam pattern as `getApplicationLogs`)

**Interfaces:**
- Consumes: Task 1 table via `db.query.appMetricSamples`.
- Produces: route `GET /applications/:id/logs`-style: `router.get('/applications/:id/metrics', requireAuth, requirePermission('appmetrics:read'), getApplicationMetrics)`; response `{ latest: { collectedAt: string; metrics: Record<string, number> } | null, history: Array<{ collectedAt: string; metrics: Record<string, number> }> }` — `latest` = newest sample (or null), `history` = up to `limit` newest samples (`collectedAt DESC`), `limit` query param default 60, cap 500, invalid → default. Unknown app → 404 (same lookup as logs). `metrics` text column parsed defensively (malformed JSON → `{}`, entry kept with empty metrics — viewer degrades, never 500s).

- [ ] **Step 1: Write the failing tests** — 404 unknown app; latest+history ordering (findMany orderBy desc, limit); `metrics` JSON parsed per row; malformed JSON row → `{}`; limit default 60 / cap 500 / invalid → 60; empty table → `{ latest: null, history: [] }`.
- [ ] **Step 2: Run to verify fail** (`TS2724` — no exported member).
- [ ] **Step 3: Implement** seam + route + permission catalog entry.
- [ ] **Step 4: Run to verify pass** + `npx tsc -p . --noEmit`.
- [ ] **Step 5: Commit** — `git add api/src/routes/applications.ts api/src/routes/applications.test.ts api/src/auth/permissions.ts && git commit -m "feat(api): app metrics read API (Plan 3b Task 5)"`

### Task 6 — webapp Metrics section

**Files:**
- Modify: `webapp/src/api/client.ts` (`AppMetricSample` type + `api.appMetrics(id, params?)`), `webapp/src/pages/ApplicationDetail.tsx` (Metrics section), `webapp/src/pages/ApplicationDetail.test.tsx` (extend)

**Interfaces:**
- Consumes: Task 5 response shape.
- Produces: `export interface AppMetricSample { collectedAt: string; metrics: Record<string, number> }`; `appMetrics: (id: string, params?: { limit?: number }) => apiFetch<{ latest: AppMetricSample | null; history: AppMetricSample[] }>` (URLSearchParams pattern, mirrors `appLogs`); section gated `can('appmetrics:read')` — hidden + never fetched when absent (same test pattern as the Logs section).
- UI: `data-testid="app-metrics-section"`; latest snapshot as chips (`name: value` + unit unknown in v1 — plain numbers); below, a compact table of recent samples (time + each metric name column, max ~10 rows shown, `limit: 60` fetched); empty state "No metrics collected for this application yet."; error state "Failed to load metrics."; loading state.

- [ ] **Step 1: Write the failing tests** — section hidden without permission + no fetch; renders latest chips + table with permission; empty state; error state; `api.appMetrics` called with the id.
- [ ] **Step 2: Run to verify fail.**
- [ ] **Step 3: Implement** client method + section.
- [ ] **Step 4: Run to verify pass** + `npx tsc -p . --noEmit` + `npx vite build`.
- [ ] **Step 5: Commit** — `git add webapp/src/api/client.ts webapp/src/pages/ApplicationDetail.tsx webapp/src/pages/ApplicationDetail.test.tsx && git commit -m "feat(webapp): application metrics section (Plan 3b Task 6)"`

### Task 7 — Docs + ledger close

**Files:**
- Modify: `docs/superpowers/specs/2026-12-21-app-observability-design.md` (§6.1 `metrics` row: note the shipped declaration shape `{type, url|command, fields[{name, jsonPath?, regex?, unit?}], timeoutMs?}`; §14 phasing table: add Plan 3b row)
- Modify: `.superpowers/sdd/2026-12-21-app-observability-metrics/progress.md` (ledger — create at plan approval; intentionally uncommitted, same as Plans 2/3)

- [ ] **Step 1: Update spec** §6.1 + §14.
- [ ] **Step 2: Full gate sweep** — api tsc + jest (`src/applications/ src/workers/ src/db/ src/routes/`), webapp tsc + vitest + vite build, SDK jest (untouched but cheap), generic-ssh jest (untouched), ix-truenas/docker tsc (untouched).
- [ ] **Step 3: Commit** — `git add docs/superpowers/specs/2026-12-21-app-observability-design.md && git commit -m "docs: app metric declaration shape + Plan 3b ledger close (Plan 3b Task 7)"`.
- [ ] **Step 4: Ledger close** — all tasks DONE with SHAs + gate summary; branch left unpushed pending explicit authorization.

---

## Out of scope (explicit)

- Tier-2/partitioned metrics storage (SD1 — core table only; migration path open).
- Dedicated Prometheus text parser (SD4 — regex fields cover v1).
- Builtin preset metric declarations (SD5 — `metrics: []` until real endpoints exist).
- Metrics charts/sparklines (chips + table only; a chart lib is a webapp decision for later).
- Metrics-driven alerting/automation triggers (Plan 4 territory — logRules/detection).
- Per-app ingest-style bounded queue for samples (volume does not warrant one; direct INSERT per cycle).