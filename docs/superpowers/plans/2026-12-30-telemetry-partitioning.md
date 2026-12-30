# Telemetry Partitioning + DROP Retention — Implementation Plan (Step 1)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the `telemetry` table (the system's fastest grower) RANGE-partitioned by UTC day on its TEXT `collectedAt` column, and switch retention from a cutoff DELETE to O(1) `DROP PARTITION` — with the batched delete kept as a fallback for the DEFAULT partition and unconverted heaps.

**Architecture:** Extend the existing daily-partition helpers in `db/partitioning.ts` with TEXT-key (ISO-8601 bounds) variants; add a `db/telemetryPartitioning.ts` module mirroring `db/securityEventsPartitioning.ts` (relkind-gated best-effort conversion → rename heap aside → empty partitioned parent → DEFAULT partition → future daily partitions → bounded-retry wrapper); rework `workers/telemetryRetention.ts` to drop whole expired days first, then run the existing batched-delete fallback. No data copy — the old heap is preserved for inspection/rollback (security_events precedent).

**Tech Stack:** TypeScript (api workspace), PostgreSQL 16 (tier-2 instance via `poolTelemetry`), jest with mock pools (house pattern), drizzle schema untouched.

**Spec:** `docs/superpowers/plans/2026-12-30-database-scaling-roadmap.md` (Step 1 — the spec is the authority; conflicts inside this plan resolve against it).

## Global Constraints

- **Mock pools only in unit tests — never a live Postgres** (house pattern; see `api/src/db.securityEventsPartitioning.test.ts` for the established mock shape).
- **Everything runs on the tier-2 pool** (`poolTelemetry`): DDL, ensure, retry, retention. The core pool is untouched.
- **Partition names** stay `${table}_${YYYYMMDD}` (UTC day) — reuse `dailyPartitionName` / `partitionNameDayStartMs` from `db/partitioning.ts`; never duplicate the name/day logic.
- **TEXT partition bounds** are exactly `new Date(ms).toISOString()` (`YYYY-MM-DDTHH:mm:ss.sssZ`). DDL bounds are internally-generated constants — never interpolate user input into DDL.
- **Retry contract identical to security_events:** 6 attempts, delays `[10_000, 30_000, 60_000, 120_000, 300_000]` ms; final failure **resolves** with a `console.warn` (never throws into boot) — the hourly sweep is the safety net.
- **Per-CREATE race tolerance:** swallow SQLSTATE `23505` / message containing `would be violated by some row` on daily-partition CREATEs (concurrent-instance races) — house pattern from `db/securityEventsPartitioning.ts`.
- **Conversion is best-effort and never blocks boot:** a failed rename (e.g. lock) → `console.warn` + the plain table stays in place + the retention fallback still works.
- **The partitioned parent has NO primary key** (Postgres requires every PK/unique on a partitioned table to include the partition key). `db/schema.ts` stays EXACTLY as-is — it describes the pre-conversion heap form (precedent comment: `db/securityEventsPartitioning.ts:62-67`).
- **No data copy / backfill.** Conversion creates an empty partitioned parent; the old heap is kept as `telemetry_pre_partition` until the operator DROPs it (runbook decision point — never automated).
- **Retention semantics unchanged:** `telemetryRetentionDays` (default 7, env `TELEMETRY_RETENTION_DAYS`), hourly sweep, leader-gated via `initWorker`/`LEADER_KEYS.telemetryRetention`, first sweep immediate. A day is dropped only when the WHOLE day is past the cutoff (`dayStart + DAY_MS <= cutoffMs`) — never a partially expired day.
- **Read paths unchanged:** the per-device history endpoint (`GET /devices/:id/telemetry`, `routes/devices.ts:1647-1679`), the firewall-state telemetry query (`routes/networks.ts:2041`), and every other query keep working without modification — partitioning is transparent (same columns, same index names).
- **Commits:** implementer subagents do NOT commit or `git add` — the controller gates commits on explicit user authorization (house rule this session).

## Review Focus

The five input classes / failure modes most likely to bite, each pinned to the task that owns the code:

1. **Anomalous `collectedAt`** (non-ISO format, future-dated rows, clock skew) must land in `telemetry_default` without crashing ensure; the retention fallback must still delete them past the cutoff. → Task 2 (ensure tolerates), Task 3 (fallback delete covers DEFAULT).
2. **Concurrent boots across API instances** — relkind probe + `CREATE ... IF NOT EXISTS` + the 23505 tolerance must make ensure idempotent; no race error may surface. → Task 2.
3. **Rename blocked by a lock during conversion** — warn + plain table stays + boot proceeds; retention fallback covers the heap. → Task 2.
4. **Retention boundary** — a partition exactly `retentionDays` old drops only when its whole day is past cutoff; `telemetry_default`, `_pre_partition`, and malformed names are never dropped. → Task 3.
5. **Restart after conversion** — relkind `'p'` skips conversion; ensure is a no-op over existing partitions; indexes survive. → Task 2 + Task 4.

---

### Task 1: TEXT-key daily partition DDL helpers

**Files:**
- Modify: `api/src/db/partitioning.ts` (append — existing exports unchanged)
- Test: `api/src/db/partitioning.test.ts` (extend)

**Interfaces:**
- Consumes: existing `dailyPartitionName`, `DAY_MS`, `utcDayStartMs`, `partitionEndMs` from the same module.
- Produces (Task 2 and Task 3 rely on these exact names):
  - `isoDayBounds(dayStartMs: number): { from: string; to: string }` — `from` = `new Date(dayStartMs).toISOString()`, `to` = `new Date(dayStartMs + DAY_MS).toISOString()`.
  - `dailyPartitionDDLText(table: string, dayStartMs: number): string` — exact: ``CREATE TABLE IF NOT EXISTS ${dailyPartitionName(table, dayStartMs)} PARTITION OF ${table} FOR VALUES FROM ('${from}') TO ('${to}')`` with the ISO bounds in single quotes.
  - `defaultPartitionDDLText(table: string): string` — exact: ``CREATE TABLE IF NOT EXISTS ${table}_default PARTITION OF ${table} DEFAULT``.

- [ ] **Step 1: Write the failing tests** in `api/src/db/partitioning.test.ts`:
  - `isoDayBounds(utcDayStartMs of 2027-01-01)` → `{ from: '2027-01-01T00:00:00.000Z', to: '2027-01-02T00:00:00.000Z' }`.
  - `dailyPartitionDDLText('telemetry', <2027-01-01 dayStart>)` → exactly `CREATE TABLE IF NOT EXISTS telemetry_20270101 PARTITION OF telemetry FOR VALUES FROM ('2027-01-01T00:00:00.000Z') TO ('2027-01-02T00:00:00.000Z')`.
  - `defaultPartitionDDLText('telemetry')` → exactly `CREATE TABLE IF NOT EXISTS telemetry_default PARTITION OF telemetry DEFAULT`.
  - A leap-day case (2028-02-29 dayStart → `to` = 2028-03-01T00:00:00.000Z) — proves no hand-rolled date math.
- [ ] **Step 2: Run** `npx jest src/db/partitioning.test.ts --maxWorkers=2` from `api/` — expect FAIL (functions not defined).
- [ ] **Step 3: Implement** the three functions in `api/src/db/partitioning.ts` — one-liners over `new Date(ms).toISOString()` and the existing name helper; add a module-comment line noting the TEXT-key variants mirror the epoch-ms ones for ISO-string partition keys.
- [ ] **Step 4: Run** the same jest command — expect PASS; then `npx tsc --noEmit` — expect clean.

---

### Task 2: `telemetryPartitioning` module — ensure, conversion, retry

**Files:**
- Create: `api/src/db/telemetryPartitioning.ts`
- Test: `api/src/db/telemetryPartitioning.test.ts`

**Interfaces:**
- Consumes: Task 1 helpers (`dailyPartitionDDLText`, `defaultPartitionDDLText`, `dailyPartitionName`, `partitionNameDayStartMs`, `DAY_MS`, `utcDayStartMs`); the house retry/tolerance/relkind-probe patterns — **read `api/src/db/securityEventsPartitioning.ts` as the reference implementation and mirror its contract** (do not import its security_events-specific internals).
- Produces:
  - `ensureTelemetryPartitions(p: Pool, opts?: { horizonDays?: number }): Promise<void>` — in order: (a) relkind probe via the pg_class+pg_namespace join (`nspname='public' AND relname='telemetry'`); (b) if `'r'`: best-effort `ALTER TABLE telemetry RENAME TO telemetry_pre_partition` in its own try/catch (`console.warn` on failure, then CONTINUE — boot must not die); (c) `CREATE TABLE IF NOT EXISTS telemetry (...) PARTITION BY RANGE ("collectedAt")` with columns EXACTLY mirroring `db/schema.ts:817-829`: `id TEXT NOT NULL, "deviceId" TEXT NOT NULL, "pluginId" TEXT, "collectedAt" TEXT NOT NULL, health TEXT NOT NULL DEFAULT 'unknown', "healthReasons" TEXT, metrics TEXT NOT NULL DEFAULT '{}', "metricDescriptors" TEXT` — **no PK**, with the partition-key comment citing the schema.ts precedent; (d) DEFAULT partition via `defaultPartitionDDLText`; (e) daily partitions for today..today+`horizonDays` (default: the same horizon constant `securityEventsPartitioning` uses — read it and match; use `utcDayStartMs` + `dailyPartitionDDLText`), each CREATE wrapped in the 23505/`would be violated by some row` tolerance; (f) `CREATE INDEX IF NOT EXISTS` for `idx_telemetry_collected_at ON telemetry ("collectedAt")` and `idx_telemetry_device_plugin_collected ON telemetry ("deviceId", "pluginId", "collectedAt")` — partitioned indexes propagate to partitions. (Implementation note, verified at Task 2 review: `idx_telemetry_collected_at` is byte-identical to `db/tier2Indexes.ts` TIER2_INDEX_DDL; `idx_telemetry_device_plugin_collected` comes from `db/schema.ts:832-833` — a drizzle index, not part of TIER2_INDEX_DDL.)
  - `ensureTelemetryPartitionsWithRetry(p: Pool): Promise<void>` — 6 attempts, delays `[10_000, 30_000, 60_000, 120_000, 300_000]` ms (injectable sleep for tests), logs each attempt; final failure `console.warn`s and RESOLVES (same contract as the security_events wrapper — read it at `db/securityEventsPartitioning.ts` for the exact log/resolve shape and mirror it).

- [ ] **Step 1: Write the failing tests** (mock pool, house shape from `db.securityEventsPartitioning.test.ts`):
  - relkind `'r'` → query sequence: probe, rename, create parent (assert the exact PARTITION BY text + absence of `PRIMARY KEY`), DEFAULT, N daily CREATEs (assert ISO bounds strings), 2 index CREATEs.
  - relkind `'p'` → no rename, no parent CREATE; dailies + indexes still ensured (idempotent re-run).
  - rename throws (lock) → `console.warn` called, sequence CONTINUES to parent CREATE (boot survives).
  - one daily CREATE throws `{ code: '23505' }` → swallowed; remaining dailies still issued.
  - non-23505 error on a daily CREATE → propagates (retry wrapper's job).
  - `ensureTelemetryPartitionsWithRetry`: succeeds on attempt 3 (injected sleep/failure counter) → resolves; all 6 attempts fail → resolves + `console.warn` (never throws).
  - `partitionNameDayStartMs('telemetry', 'telemetry_default')` → null (DEFAULT never parses as a day).
- [ ] **Step 2: Run** `npx jest src/db/telemetryPartitioning.test.ts --maxWorkers=2` from `api/` — expect FAIL (module missing).
- [ ] **Step 3: Implement** `api/src/db/telemetryPartitioning.ts` mirroring the security_events module's structure and log-message style (`[db]` / `[db-telemetry]` prefixes — pick one and be consistent).
- [ ] **Step 4: Run** the jest command — expect PASS; `npx tsc --noEmit` — clean.

---

### Task 3: retention switchover — DROP-first + batched-delete fallback

**Files:**
- Modify: `api/src/workers/telemetryRetention.ts`
- Test: `api/src/workers/telemetryRetention.test.ts` (create if absent; mirror `securityEventRetention.test.ts` mock style)

**Interfaces:**
- Consumes: `partitionNameDayStartMs`, `DAY_MS`, `utcDayStartMs` (Task 1); existing `batchedDelete` + `retentionSweepBatchRows` (hardened this session — the fallback call keeps its exact current shape); `poolTelemetry`; `getEffectiveSettingValue('telemetryRetentionDays')`.
- Produces: `sweepExpiredTelemetry` (internal) restructured as: (1) `retentionDays` from settings (default 7 — unchanged); `cutoffMs = Date.now() - retentionDays * DAY_MS`; (2) list child partitions of `telemetry` (pg_inherits join + `regexp_match` on relname — the flows pattern at `workers/flows.ts:815`; on a NOT-partitioned table this returns zero rows); (3) for each name: `day = partitionNameDayStartMs('telemetry', name)`; `null` (DEFAULT / `_pre_partition` / malformed) → skip; `day + DAY_MS <= cutoffMs` (whole day past cutoff) → `DROP TABLE IF EXISTS telemetry_YYYYMMDD` + log `[telemetry-retention] dropped expired partition <name> (<k> day(s) past retention)`; (4) fallback `batchedDelete('telemetry', '"collectedAt" < $1', [cutoffISO], batchRows, poolTelemetry)` — the EXISTING call, unchanged, now covering DEFAULT-partition rows and pre-conversion heaps (on a plain table the partition listing is empty and behavior is byte-identical to today); (5) log the swept count when > 0. Leader gating, hourly cadence, immediate first sweep, and the `BusyGuard` skip semantics all unchanged.

- [ ] **Step 1: Write the failing tests** (mock pool):
  - partitions list `[telemetry_20261201 (past cutoff whole day), telemetry_20261228 (partially expired), telemetry_default, telemetry_pre_partition, telemetry_badname]` with retention 7 → ONLY `telemetry_20261201` dropped (DROP TABLE IF EXISTS issued with the exact name); the partially expired day, DEFAULT, pre_partition, malformed all skipped.
  - boundary: a partition whose `dayEnd === cutoffMs` exactly → dropped (`<=`); one ms later → not.
  - fallback delete still called with the ISO cutoff string + `retentionSweepBatchRows()` value + `poolTelemetry`.
  - non-partitioned table (empty partition list) → zero DROPs, fallback delete runs (pre-conversion behavior preserved).
  - `BusyGuard`: second sweep while first runs → skipped (existing semantics pinned).
- [ ] **Step 2: Run** `npx jest src/workers/telemetryRetention.test.ts --maxWorkers=2` from `api/` — expect FAIL.
- [ ] **Step 3: Implement** the restructure in `workers/telemetryRetention.ts`; update the file's header comment (retention is now DROP-first with the cutoff DELETE as DEFAULT/fallback coverage).
- [ ] **Step 4: Run** the jest command — expect PASS; `npx tsc --noEmit` — clean.

---

### Task 4: boot wiring + partition visibility

**Files:**
- Modify: `api/src/db.ts` — `initDbTelemetry` (the block around lines 87-114 that already calls the security_events retry ensure and `ensureAppLogPartitioning`)
- Verify/extend: `api/src/workers/stats.ts` partition listing (the "one row per partition of every user partitioned table" block, ~line 324/387)
- Modify (comments only): `api/src/db/tier2Indexes.ts` header comment if it misdescribes retention post-change

**Interfaces:**
- Consumes: `ensureTelemetryPartitionsWithRetry` (Task 2); `poolTelemetry`; the stats partition-listing query.
- Produces: telemetry partitions ensured at boot on the tier-2 pool with the bounded retry; telemetry partitions visible in the existing stats listing.

- [ ] **Step 1: Wire** `await ensureTelemetryPartitionsWithRetry(poolTelemetry)` into `initDbTelemetry` next to the existing ensure calls (same error posture: the wrapper never throws), with a one-line comment citing the roadmap spec.
- [ ] **Step 2: Verify the stats listing** is generic over user-partitioned tables (it claims to be — confirm the query has no table-name allowlist); if generic, pin it with a test asserting a `telemetry_YYYYMMDD` child appears in the listing rows (mock the pg_inherits/pg_class shape the query uses); if NOT generic, add `telemetry` to the listing with a test. Do NOT add size/growth columns — that is roadmap Step 4, out of scope.
- [ ] **Step 3: Run** `npx jest src/db src/workers/stats.test.ts --maxWorkers=2` (or the repo's established invocation for these suites) from `api/` — expect PASS; `npx tsc --noEmit` — clean.
- [ ] **Step 4: Full api suite** `npx jest --maxWorkers=2 --silent` — expect all green (the pre-merge baseline for this branch is whatever origin/main carries; record the numbers in the report).

---

### Task 5: operator runbook

**Files:**
- Create: `docs/superpowers/plans/2026-12-30-telemetry-partitioning-runbook.md`

**Interfaces:** none (docs). Mirrors the house runbook pattern (`2026-12-30-security-events-retention-hardening-runbook.md`).

- [ ] **Step 1: Write the runbook** covering, in order:
  - **Pre-checks:** current `telemetry` size + row count on the tier-2 instance (operator runs psql on the appliance — never from the agent); confirm the conversion needs NO disk headroom (no copy) and that the rename takes a brief ACCESS EXCLUSIVE lock (low-traffic window recommended, sub-second in practice).
  - **Deploy + verify:** after deploy — `relkind='p'` for `telemetry`; `telemetry_pre_partition` exists with the old rows intact; new snapshots land in today's daily partition within one poll beat (`SELECT count(*) FROM telemetry_<today>`); `telemetry_default` row count 0 after a day under normal operation.
  - **Retention verification:** hourly `telemetryRetention` beat logs drop lines for expired days; `beatErrors` stays 0; history endpoint still serves per-device history.
  - **Heap lifecycle (USER DECISION POINT — never automated):** inspect `telemetry_pre_partition`, then the operator DROPs it when satisfied. Note the accepted tradeoff: pre-conversion rows inside the retention window stop being live-queryable via the history endpoint once converted (they were past-retention-doomed anyway); the heap preserves them until dropped.
  - **Rollback:** rename the partitioned parent aside and rename `telemetry_pre_partition` back — with the honest caveat that rows written AFTER conversion live in the partitioned parent and would leave live queries until re-imported; prefer forward-fix over rollback once new partitions have days of data.