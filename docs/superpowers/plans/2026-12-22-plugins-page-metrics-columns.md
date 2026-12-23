# Plugins Page Restructure — Single Sortable Table (Metrics as Columns)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the Plugins page structured: remove the always-visible per-row self-metrics strip (today every plugin row pushes a ~10-stat strip + sparklines underneath it via `renderRowDetail`) and put all runtime metrics **as sortable columns in the one Plugins table** — one row per plugin, identity + health side by side, every metric sortable.

**Architecture:** Webapp-only, single table. The catalog DataTable keeps its identity columns, loses `renderRowDetail`, and gains 10 metric columns. Per-plugin metric data keeps riding the existing `GET /plugins/:id/self-metrics` endpoint via a per-row `useQuery` component rendered inside the metric cells (`enabled: isOnline` — offline plugins show `—` and fetch nothing). No API changes (an optional fleet endpoint, Task 5, is user-gated). No tabs: health is the same rows as the catalog, not a separate surface — one table shows name and health together.

**Tech Stack:** React + TypeScript + Tailwind (webapp), `@tanstack/react-query`, existing `DataTable` component, vitest + @testing-library.

**Current state (verified 2026-12-22):** `webapp/src/pages/Plugins.tsx` (481 lines) — catalog DataTable (Name/ID/Version/Build/Vendors/Capabilities/Metrics-declared/Endpoint/Status/Actions) + `renderRowDetail={<PluginMetricsRow/>}` rendering CPU/Heap/RSS/Lag/In-flight/Last-poll/Errors/Metrics-per-poll/Log-queue/Uptime + sparklines under every row; each row lazily fetches `api.pluginSelfMetrics(plugin.id)` (30 s refetch). **No `Plugins.test.tsx` exists** — the page is untested; this plan adds the test file. API surface: only per-plugin `GET /plugins/:id/self-metrics` (`plugins:read`), returns `{ pluginId, latest, history }`; sample fields: `cpuPercent, heapUsedBytes, rssBytes, eventLoopLagMs, inFlight, lastPollMs, errorRatePercent, emittedMetricsCount, logQueueDepth, uptimeSeconds` (all nullable).

**Width precedent:** wide tables are normal in this app — Containers has 22 columns, Devices 16; DataTable provides sticky headers, horizontal scroll, per-table column reorder + resize persistence (`storageKey`), quick search, CSV/JSON export. The merged table lands at ~18 columns — inside the established range.

## Global Constraints

- **No API changes in Tasks 1–4** — no OpenAPI/CI-parity work; Task 5 (fleet endpoint) is explicitly optional and user-gated.
- **Single table — no tabs, no second view.** The Plugins page keeps exactly one DataTable; metrics are columns in it.
- **Design language**: control classes from `webapp/src/components/styles.ts`; `text-xs` floor; design tokens only (no hex).
- **Hooks rule**: no `useQuery` in a loop — metric cells live in their own component (`MetricCells`) called from each metric column's `render`.
- Commit after each task, explicit paths only (`git add <files>`), never `-A`. TDD: failing test first, verify fail, green, webapp build gate + full vitest suite (`--maxWorkers=2`).
- Test authoring rules (webapp skill 4/5/9/10): jsdom docblock; mock `../components/Layout`; partial `vi.mock('../api/client')` exposing `plugins` + `pluginSelfMetrics`; DataTable renders a real `<table>` → column assertions via `th` index + `closest('tr')`; first `findBy*` targets data-dependent content; fixture values < 1000 (no locale grouping); each asserted token in its own span.

## Design decisions

- **D1 — One table, metrics as columns** (revised 2026-12-22 after user challenge: two tabs for the same rows was wrong — health is the same entities as the catalog). Catalog columns kept: Name, ID, Version, Build, Vendors, Capabilities, Endpoint, Status, Actions. Metric columns added: CPU, Heap, RSS, Lag, In-flight, Last poll, Errors (20), Metrics emitted, Log queue, Uptime.
- **D2 — The declared "Metrics" column is folded into "Metrics emitted"** (`x/y` where y = `declaredMetricCount`; `x` alone with a "dynamic descriptors" title when the count is null — the old chip's information, one column instead of two). No information loss.
- **D3 — Sparklines dropped.** Per-cell sparklines × N rows fight a sortable table and add SVG weight; the history stays available through the existing API for a future chart.
- **D4 — Per-plugin queries kept (Task 5 optional).** N short queries per 30 s while the page is mounted, `enabled: isOnline(plugin)` so offline plugins fetch nothing; react-query dedupes by `['pluginSelfMetrics', id]`. The fleet endpoint (one request, server-side join) is deferred unless asked.
- **D5 — Column set order** (left→right): Name · ID · Version · Build · Vendors · Capabilities · Status · CPU · Heap · RSS · Lag · In-flight · Last poll · Errors · Metrics emitted · Log queue · Uptime · Endpoint · Actions. Identity first, health in the middle, wide mono strings (Endpoint) and Actions last. Endpoint may move to the Details modal in a follow-up if the table feels wide — out of scope here.

## Tasks

### Task 1 — Test scaffolding for the Plugins page (new file)

- [ ] Create `webapp/src/pages/Plugins.test.tsx` (none exists): jsdom docblock; `vi.mock('../components/Layout')` bare fragment; partial `vi.mock('../api/client')` with `plugins: vi.fn()` returning 2 fixture plugins (one online with `lastSeenAt` now, one offline) + `pluginSelfMetrics: vi.fn()`; check whether the page needs a router (no `<Link>` today — verify before adding).
- [ ] Test: page renders the catalog table with both plugin names and the existing column headers.
- Commit: `test(webapp): Plugins page test scaffolding`.

### Task 2 — Remove the per-row metrics strip

- [ ] RED: assert the strip is GONE — no strip text (`Uptime`/`Log queue` labels) rendered as a sub-row, and `renderRowDetail` no longer produces child rows; the catalog still renders its rows.
- [ ] GREEN: delete `renderRowDetail` from the DataTable usage; delete `PluginMetricsRow` and `Sparkline` (D3); keep `formatBytes`/`formatUptime` (Task 3 reuses them).
- [ ] Keep every catalog column untouched for now (metric columns arrive in Task 3).
- [ ] Gates: `npx vitest run src/pages/Plugins.test.tsx`; `npm run build` (tsc gate — vitest does not typecheck); full suite `--maxWorkers=2`.
- Commit: `feat(webapp): drop per-row self-metrics strip from Plugins table`.
- NOTE: after Task 2 the declared "Metrics" column still exists; Task 3 folds it per D2.

### Task 3 — Metric columns (the sortable fleet view)

- [ ] RED: tests — after load: metric column headers present (CPU/Heap/RSS/Lag/In-flight/Last poll/Errors/Metrics emitted/Log queue/Uptime); the ONLINE fixture's metric values render in their cells (e.g. `42%`, fixture < 1000 per rule 9); the OFFLINE fixture's cells render `—` and `pluginSelfMetrics` was called ONLY for the online plugin; clicking the CPU header reorders the rows (sortable assertion: order flips); formatted cells present (`MB`, uptime `h m`); "Metrics emitted" shows `x/y` for the online plugin and `—`/`x` handling for a null-declared plugin.
- [ ] GREEN:
  - `MetricCells` component (per-row, own `useQuery`, queryKey `['pluginSelfMetrics', plugin.id]`, `enabled: isOnline(row)`, `refetchInterval: 30_000`); loading cell `…`; error/offline cell `—` with a `title` carrying the reason.
  - 10 metric columns per D1/D5, each with a numeric `sortAccessor` (raw values; nulls sink) and an `exportValue` returning the formatted string; "Metrics emitted" per D2.
  - Reuse `formatBytes`/`formatUptime`/`formatMs`; design-language constants for any control styling.
- [ ] Gates: per-file vitest; `npm run build`; full suite.
- Commit: `feat(webapp): plugin self-metrics as sortable columns in the Plugins table`.

### Task 4 — Polish + edge cases

- [ ] Empty states: no plugins → existing empty message; all offline → table renders with `—` cells, zero fetches (pin in a test).
- [ ] Error state: one plugin's query fails → that row `—` (title = error message), siblings unaffected (test).
- [ ] Partial sample (null fields) render `—` (test with a partial fixture).
- [ ] Manual refresh: small "Refresh" button above the table (right-aligned, `btnIconCls` + `RefreshCw`) invalidating `['plugins']` + `['pluginSelfMetrics']`; the 30 s `refetchInterval` stays.
- [ ] Final gate pass + fresh numbers in the commit message (never copy old counts).
- Commit: `feat(webapp): Plugins table polish (states, manual refresh)`.

### Task 5 — OPTIONAL (user-gated): fleet self-metrics endpoint

- [ ] Only if the user wants N→1 queries: `GET /plugins/self-metrics` (requireAuth + `plugins:read`) returning `{ plugins: [{ pluginId, latest }] }` (latest sample per plugin, server-side join); **must** be added to `openapi/unified-network-manager.openapi.yaml` (CI parity gate) or it 404s at runtime; webapp client mirror field-for-field; switch the table to the single query (drop the per-row component).
- [ ] API tests (route + permission) + webapp test update; OpenAPI validate script green.
- Commit: `feat(api,webapp): fleet plugin self-metrics endpoint + single-query table`.

## Verification (end of plan)

1. `cd webapp && npx vitest run src/pages/Plugins.test.tsx` — all green.
2. `npm run build` — tsc gate clean (vitest transpiles without typechecking).
3. Full webapp suite `--maxWorkers=2` — no regressions (contention flakes per skill rule 3: re-run isolated, then full).
4. No OpenAPI/compose changes for Tasks 1–4 (`git diff --stat` confirms webapp-only; Task 5 adds the yaml).
5. Manual sanity (user side): one Plugins table — identity columns unchanged, every metric column sortable, offline plugins show `—`, CSV export carries formatted metric values, no strips under rows.

## Out of scope

- App-level metrics (ApplicationDetail's `appmetrics:read` viewer) — untouched.
- Device-level `/monitoring` probe metrics (Devices page) — untouched.
- Any API/storage change unless Task 5 is authorized.
- Moving Endpoint/ID/Build/Vendors/Capabilities into the Details modal (width follow-up, D5) — only if requested.
- Charting/history views (sparkline history stays API-only per D3).