# Postgres Tier-2 Visibility + Shell Explanation — Design

Date: 2026-12-20 · Status: approved (rescope confirmed by user same day) · Follow-up to `2026-12-20-db-tier-cutover-design.md`

## Intent & why

After the DB tier cutover, the webapp Postgres tab (`webapp/src/pages/Workers.tsx`) renders only the core pool (`const pg = status?.postgres`, line 325) — the 347 GB tier-2 side is invisible, so the page "looks weird, all tables small". The 13 empty tier-2 schema shells sitting on the fast core instance read like a reporting bug. This change makes the split visible and self-explanatory. No data-path or API changes.

## Goals

1. Postgres tab shows both pools behind a **Core | Tier-2 toggle**; every stat (version, DB size, connections, cache hit, wait events, long-tx, bloat, table list + partition expansion) renders from the selected pool.
2. Core view marks the tier-2 mirror shells: tables that are 0-rows-on-core but alive-on-tier-2 get a small **Tier-2 chip**.
3. A code comment in `api/src/schemaBootstrap.ts` records **why** the core additive sync is deliberately unfiltered — so nobody "fixes" it into a boot failure later.

## Non-goals / anti-goals

- **No API change.** The status payload already carries `postgres.telemetry` as a full `PostgresStats` (`api/src/workers/stats.ts:292`); verified present in the live prod payload.
- **Do not remove or exclude the tier-2 shells from core.** Verified load-bearing facts:
  - `initDbSteps` ALTERs `telemetry` on the **core** pool (`api/src/db.ts:244, 250, 396-398`) — excluding `telemetry` from the core sync breaks every boot.
  - Rollback (unset `DATABASE_URL_TELEMETRY`) skips the tier-2 sync entirely; only the unfiltered core sync would create those tables on a single instance.
  - `db.ts:71-78` documents the intent: identical DDL on both pools "so the two instances can never drift". The `security_events_pre_partition` shell is the partitioner's unconditional rename (`api/src/db/securityEventsPartitioning.ts:41-42`) of the sync-created regular table; the `flow_agg_*` / `flow_micro` parents come from `FLOW_TIER_DDL` running on core by design.
- No behavioral change to `schemaBootstrap.ts` / `schemaSync.ts` (comment only).

## Constraints

- Single-instance mode (no split): `postgres.telemetry` absent → toggle hidden, rendering identical to today.
- Shared-repo discipline: explicit staging only; **no commits/pushes without explicit authorization**; changes stay uncommitted in the working tree.
- Webapp typecheck/build must pass.

## Approaches considered

- **A — webapp-only (chosen):** toggle + mirror chip + doc comment. Zero API/boot risk; addresses both complaints directly.
- **B — `exceptTables` on the core sync (rejected):** breaks boot (telemetry ALTER on core), breaks the rollback path, contradicts the never-drift design; the only "gain" is ~1 MB of empty tables.
- **C — one-time DROP of the shells (rejected):** pointless — the sync, partitioner and `FLOW_TIER_DDL` recreate them on every boot.

## Decided by the user

- Cleanup-2 rescope approved 2026-12-20: *"Yes — rescope: shells stay, UI chip + doc comment."*

## Left to the builder

- Chip inference as a **pure, unit-testable helper** (e.g. `tier2MirrorNames(coreTables, tier2Tables): Set<string>`): a core row qualifies when `approxRows === 0` and a same-named tier-2 table has `approxRows > 0`. Tooltip: "Empty on core — data lives on the Tier-2 instance."
- Toggle: local state, default `core`; control rendered only when `pg.telemetry` exists; `childrenOf` reads the selected pool's `partitions`; the tab badge count stays core-only (summing would mislead).
- Reuse the codebase's existing segmented/tab styling (check `PageTabs` / pill patterns) rather than inventing new CSS.
- Tests: unit-test the helper if the webapp has a test runner (check `webapp/package.json`); otherwise typecheck + build. API: run the existing `schemaSync` tests — expected untouched (comment-only change).
