# Postgres Tier-2 Visibility Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking. Execution method: **native** — the user directed in-session implementation ("use the superpowers skill to analyse, plan and implement"); no subagent dispatch.

**Goal:** Show both Postgres pools (core config + tier-2 telemetry) on the webapp Postgres tab, explain the empty tier-2 mirror shells on core with a "Tier-2" chip, and document in code why the core schema sync is deliberately unfiltered.

**Architecture:** Webapp-only. The status API already ships `postgres.telemetry` as a full `PostgresStats` (`api/src/workers/stats.ts:292`) — no API change. The webapp gains: one type field, a Core|Tier-2 toggle that re-renders the existing Postgres tab section from the selected pool, and a chip on core tables whose data lives on tier-2, computed by a pure unit-tested helper. The only API-side change is a comment in `schemaBootstrap.ts`.

**Tech Stack:** React 19, TypeScript, Tailwind design tokens, Vitest + Testing Library, existing `DataTable`/`PageTabs`/`Stat` components.

**Spec:** `docs/superpowers/specs/2026-12-20-postgres-tier2-visibility-design.md`

## Global Constraints

- **No commit/push without explicit user authorization** (user rule). All changes stay uncommitted in the working tree; if authorized, stage files explicitly by path — never `git add -A`.
- Shared-repo discipline: touch only the files listed in tasks. Other sessions' uncommitted work (`api/src/backup.ts`, `api/src/replication.ts`, `webapp/src/components/DataTable.tsx`, …) is out of scope — do not revert, reformat, or stage it.
- No API behavior change: the `api/src/schemaBootstrap.ts` edit is comment-only.
- Single-instance mode (`postgres.telemetry` absent from the payload): rendering must be identical to today — toggle hidden, no chips.
- Gates: `cd webapp && npm run build` (tsc && vite build) and `cd webapp && npm test` (vitest run) pass; API `schemaSync` tests pass (test command per `api/package.json`; structural pins include `src/schemaSync.onlyTables.test.ts`).

## Review Focus

1. Older/single-instance API without `postgres.telemetry` → toggle hidden, rendering unchanged. Pinned by: component test, case B (Task 2).
2. Core table with 0 rows but no tier-2 counterpart, or tier-2 same-name also 0 rows (`radacct`, fresh install before ingest) → no chip. Pinned by: helper unit tests, cases 3-5 (Task 1).
3. Tier-2 view's partition expansion must read tier-2's `partitions`, not core's. Pinned by: component test case A (Task 2) or a recorded manual check.
4. Refetch drops `telemetry` while the toggle sits on 'tier2' → guard falls back to core rendering; no crash, no blank section. Pinned by: the guard expression (Task 2 step 4) + helper `undefined` case (Task 1).

---

### Task 1: Type field + `tier2MirrorNames` helper (TDD)

**Files:**
- Modify: `webapp/src/api/client.ts` — `PostgresStats` interface (lines 2429-2449)
- Create: `webapp/src/pages/workersPgTier2.ts`
- Test: `webapp/src/pages/workersPgTier2.test.ts`

**Interfaces:**
- Consumes: `PostgresTableStat` (`webapp/src/api/client.ts:2387`).
- Produces: `export function tier2MirrorNames(coreTables: PostgresTableStat[], tier2Tables: PostgresTableStat[] | undefined): Set<string>` — Task 2 imports this.

- [x] **Step 1: Add the optional field to `PostgresStats`:**

```ts
/** Second-pool (tier-2 telemetry) snapshot — absent in single-instance mode. Mirrors api/src/workers/stats.ts. */
telemetry?: PostgresStats;
```

Verify: `cd webapp && npx tsc --noEmit` clean.

- [x] **Step 2: Write the failing test** — `workersPgTier2.test.ts`, six cases with minimal `PostgresTableStat` fixtures (only `name`/`approxRows` matter):
  1. core `telemetry` 0 rows + tier-2 `telemetry` > 0 → Set contains `'telemetry'`.
  2. core row > 0 rows → excluded.
  3. tier-2 same-name 0 rows → excluded.
  4. no tier-2 counterpart → excluded.
  5. `tier2Tables === undefined` → empty Set.
  6. both arrays empty → empty Set.

- [x] **Step 3: Run to verify it fails** — `cd webapp && npx vitest run src/pages/workersPgTier2.test.ts` → module-not-found / helper undefined.

- [x] **Step 4: Implement `workersPgTier2.ts`** — build a `Map<string, number>` of tier-2 `name → approxRows` (skip when `tier2Tables` is undefined); return `new Set(coreTables.filter(t => t.approxRows === 0 && (map.get(t.name) ?? 0) > 0).map(t => t.name))`. JSDoc: one line on why the shells exist on core (load-bearing mirrors — see the `schemaBootstrap.ts` comment and `api/src/db.ts:71-78`).

- [x] **Step 5: Run to verify it passes** — same vitest command, all six cases green.

### Task 2: Postgres tab — Core|Tier-2 toggle + mirror chip

**Files:**
- Modify: `webapp/src/pages/Workers.tsx` — pg binding (line 325), `connPct` (line 326), tab state area (~line 139), name column of `tableColumns` (above line 262), Postgres tab section (lines 538-667)
- Test: `webapp/src/pages/Workers.test.tsx` — create; mirror the status-mocking pattern of `webapp/src/pages/Routes.test.tsx` / `Diagnostics.test.tsx`. Fallback clause: if mirroring the pattern proves disproportionate (> ~15 min of setup), record the decision and verify via Task 1 helper tests + build + the manual checklist in step 5 instead.

**Interfaces:**
- Consumes: `tier2MirrorNames` (Task 1); `pg.telemetry` type field (Task 1).
- Produces: nothing downstream (page-local state).

- [x] **Step 1: Read the patterns** — `Routes.test.tsx` (how the status query is mocked) and `PageTabs.tsx` (active/inactive styling tokens for a segmented control).
- [x] **Step 2: Write the failing test** — render `Workers` with a mocked status:
  - **Case A:** `postgres` = `{ tables: [{ name: 'telemetry', approxRows: 0, totalSizeBytes: 32768, totalSizePretty: '32 kB', ... }], partitions: [], version, connections…, cacheHitRatio… }`, `postgres.telemetry` = `{ tables: [{ name: 'telemetry', approxRows: 3768362, ... }], partitions: [], ... }` → assert: a Tier-2 toggle control exists; the core view shows a chip on the `telemetry` row; after clicking Tier-2, the tier-2 row count/size render.
  - **Case B:** status without `postgres.telemetry` → assert no Tier-2 toggle; core renders as before.
- [x] **Step 3: Run to verify it fails.**
- [x] **Step 4: Implement in `Workers.tsx`:**
  - `pgPool` state (`'core' | 'tier2'`, default `'core'`) beside the existing `tab` state (~line 139).
  - Right after `const pg = status?.postgres` (line 325): `const pgView = pg && pgPool === 'tier2' && pg.telemetry ? pg.telemetry : pg;` — the fallback covers Review Focus 4. Derive `connPct` (line 326) from `pgView`.
  - `const mirrorNames = useMemo(() => (pg ? tier2MirrorNames(pg.tables, pg.telemetry?.tables) : new Set<string>()), [pg?.tables, pg?.telemetry]);`
  - Section header (lines 540-546): segmented **Core | Tier-2** control, rendered only when `pg.telemetry` exists; styling follows the `PageTabs` active/inactive tokens.
  - Inside the Postgres tab section only, `pg.` → `pgView.` for: the four `Stat`/connection-usage blocks, wait events, long-running transactions, bloat, `rows={pgView.tables}`, and `childrenOf: (row) => pgView.partitions.filter((p) => p.parent === row.name)` (Review Focus 3). The tab badge (line 352) stays `pg?.tables.length` — core-only, summing would mislead.
  - Name column renderer: when `pgPool === 'core' && mirrorNames.has(row.name)`, append a chip matching the partitionCount badge style (line 267): `<span title="Empty on core — data lives on the Tier-2 instance" className="rounded bg-info px-1.5 py-0.5 text-[11px] font-medium text-info-fg">Tier-2</span>`.
- [x] **Step 5: Green + gates** — `npx vitest run src/pages/Workers.test.tsx`, then full `npm test` and `npm run build` in `webapp/`. If the fallback clause fired, run the manual checklist instead: toggle appears only with telemetry; chips only on 0-row core tables alive on tier-2; tier-2 view expands tier-2 partitions; single-instance rendering unchanged.

### Task 3: `schemaBootstrap` comment + final verification sweep

**Files:**
- Modify: `api/src/schemaBootstrap.ts` — comment block above the core sync call (~lines 176-180)

- [x] **Step 1: Add the comment (no code change)** recording: the core additive sync is deliberately unfiltered — tier-2 tables also land on core as empty mirrors; this is load-bearing because `initDbSteps` ALTERs `telemetry` on the core pool (`api/src/db.ts:244/250/396`) and the rollback path (unset `DATABASE_URL_TELEMETRY`) depends on this sync creating every table on a single instance; it mirrors the "never drift" design (`api/src/db.ts:71-78`). Do not add an exclusion filter without auditing those three points.
- [x] **Step 2: Run the API schemaSync pins** — e.g. `cd api && npx vitest run src/schemaSync src/schemaSync.onlyTables` (adjust to the API's actual test runner from `api/package.json`) → pass unchanged.
- [x] **Step 3: Sweep + report** — `git status --short` and `git diff --stat`: confirm only the intended files changed (3 modified + 2 created + 2 spec/plan docs); nothing else touched. Report the summary to the user. **Do not commit** — user rule; wait for explicit authorization.