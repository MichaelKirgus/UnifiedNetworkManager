# Security-Events Retention Hardening Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the `security_events` retention sweep self-healing and observable so a stuck batched DELETE can never again block daily-partition maintenance, and DEFAULT-partition growth is visible in status before queries start timing out.

**Architecture:** Partition maintenance (cheap, idempotent) runs first and *outside* the BusyGuard that gates the batched DELETE, inside a lock/statement-bounded transaction so DDL cannot queue behind a long lock. Each DELETE batch gets an opt-in `statement_timeout`/`lock_timeout` so a pathological batch aborts loudly instead of running for hours. Skip events and DEFAULT-partition size are surfaced in the existing worker/postgres status, and the boot-time partition ensure gains bounded retries so a not-yet-ready telemetry pool cannot silently skip conversion.

**Tech Stack:** TypeScript (Node 24, `strict: true`), Postgres 19 (RANGE-partitioned tables), jest + ts-jest (api unit tests), existing worker machinery (`BusyGuard`, `batchedDelete`, `trackBeat` in `api/src/workers/`).

**Spec:** None — incident-driven hardening. The "Incident context" section below is the spec; every task traces to a failure mode recorded there.

## Incident context (prod KIRGUSBANDE, 2026-12-29/30)

Observed live state (via `get_system_status`, `postgres` + `postgres.telemetry` sections):

- Tier-2 (telemetry pool, 300 GB DB) `security_events`: **134,599,434 rows in `security_events_default` (67 GB)**; daily partitions exist only for 2026-12-15…19. No partitions for Dec 20–29 → every row since Dec 19 landed in DEFAULT.
- The hourly retention sweep's batched DELETE (`DELETE FROM security_events WHERE id IN (SELECT id … WHERE "tsMs" < $1 LIMIT $2)`) had been running for **hours** (pid observed at 238 s+, then still active across snapshots), starving the pool (cache hit ratio 0.75, `DataFileRead` waits) and making every events query time out at 120 s.
- `BusyGuard` then **skipped every subsequent tick** — the skipped beats reported `lastBeatDurationMs: 0`, `beatErrors: 0` (looked healthy), so `maintainPartitions` never ran again and the window was never repaired.
- Core DB ("unm", 1.26 GB) held a *decoy*: an empty partitioned `security_events` (Dec 20–30 + default, all ~0 rows) plus a 32 kB `security_events_pre_partition` — artifacts of the dual-pool bootstrap, not the live table. This nearly misdirected the investigation.
- Manual remediation applied 2026-12-29/30 (user, on the tier-2 container): stuck backends terminated; daily-partition creates attempted for 20261220–20261231 — **past days (20261220–29) were rejected** with `updated partition constraint for default partition … would be violated by some row` (those days' rows sit in `security_events_default`; a partition can only be created for a range DEFAULT holds no rows for), so the workable remediation is creating *future* days individually (20261231/20270101/20270102, each in its own transaction, before rows land in those ranges); index-validity check run. **This plan prevents recurrence.**

Root-cause chain (code anchors):

1. `api/src/workers/securityEventRetention.ts:79-103` — `sweepExpiredSecurityEvents()` puts `maintainPartitions` (lines 50-77) **inside** the same `BusyGuard.tryStart()` gate as `batchedDelete`. One stuck DELETE holds the guard → all later ticks skip → ensure never runs.
2. `api/src/workers/retentionSweep.ts:63-81` — `batchedDelete` has **no** `statement_timeout`/`lock_timeout`; a single batch against an unindexed/invalid-indexed 67 GB DEFAULT can run indefinitely.
3. `CREATE TABLE … PARTITION OF` takes a strong lock on the parent — an *unbounded* ensure would still queue behind a long-running DELETE. Decoupling alone is insufficient; the ensure path must be time-bounded too.
4. `api/src/db/securityEventsPartitioning.ts:130-140` — boot ensure is warn-once (`'[db] security_events initial partition ensure failed (sweep will retry)'`) with **no retry**; if the telemetry pool is not ready at API start, conversion silently waits for the hourly sweep — the very mechanism that may be wedged. Additionally, even with the pool ready, the ensure **aborts on the first missing *past* day whose range DEFAULT still holds rows**: Postgres rejects `CREATE TABLE … PARTITION OF` with `updated partition constraint for default partition "security_events_default" would be violated by some row` whenever DEFAULT contains rows in the new partition's range. This is why tier-2 never received Dec 20+ partitions after the Dec 28 restart, and why the manual 12-statement CREATE block failed at `20261220` (all of Dec 20–29 sits in DEFAULT). Only *future* days with no DEFAULT rows in range (e.g. `20261230`/`20261231` at the time of the incident) can be created cleanly while the backlog is present.

## Global Constraints

- Test command: `cd api && npx jest <path> --maxWorkers=2` (container has an 8 GiB cgroup; default worker counts OOM-kill suites randomly).
- Type-check before every commit: `cd api && npx tsc --noEmit -p tsconfig.json`.
- Worker test-harness rules (skill `unm-worker-test-harness`): mock at module boundaries (`'../db'` from `api/src/workers/`), always mock `uuid`, inline `./stats` mock factories, `poolTelemetry` aliased to the same mock pool object, SQL assertions via recorded `mock.calls`, structural `readFileSync` pins for wiring that cannot be exercised.
- Git hygiene: stage files **explicitly by path** (never `git add -A`); conventional commit messages (`fix(workers): …`, `feat(workers): …`, `fix(db): …`).
- **No commits until the user has explicitly authorized executing this plan and each commit** (standing user rule).
- OpenAPI: if the system-status response schema is explicitly enumerated in `openapi/unified-network-manager.openapi.yaml`, add the new optional fields there (house style: `{ type: …, nullable: true }`, loose row schemas); run the parity gate (`cd api && npx jest openapi.specCompile`, plus CI's `validate-openapi.cjs`) before declaring done. If the schema is loose (`additionalProperties`), record that finding in the task report instead.
- Do not change behavior for other `batchedDelete` callers (firewall_events, notifications, dns_query_events, …) — the timeout options are opt-in; the legacy path must stay byte-identical.

## Review Focus

Failure modes the incident implies that no single task's happy-path test would catch; each is pinned by the named test:

1. **Stuck DELETE must never block partition maintenance again** — pinned by Task 2: "runs partition maintenance even when the delete guard is held".
2. **Ensure DDL must not queue behind a long lock** (`CREATE … PARTITION OF` takes a strong parent lock) — pinned by Task 2: bounded-tx helper rolls back within `lock_timeout` and the next tick retries.
3. **A DELETE beat exceeding `statement_timeout` must abort loudly, roll back, and release the guard** — pinned by Task 3: 57014 test (error propagates, client released).
4. **Concurrent ensure (manual trigger + hourly interval) must not fail the sweep on a duplicate-partition race** — pinned by Task 2: 23505 tolerance test.
5. **Boot before the telemetry pool is ready must not silently skip ensure** — pinned by Task 5: retry-until-success test + updated db.ts wiring pin.
6. **Skips and DEFAULT growth must be visible without digging into `pg_stat_activity`** — pinned by Task 4: status-field tests (skip counters + `securityEventsDefault`).
7. **Callers that pass no timeout options keep the exact legacy single-statement path** — pinned by Task 3: legacy-path SQL pin.

## File Structure

- Modify `api/src/workers/stats.ts` — worker skip counters (`recordWorkerSkip` / `resetWorkerSkips` / `getWorkerSkips`, mirroring `recordSkippedTelemetryBeat` at lines 197-200) + status wiring: `skippedOverlaps` on worker entries and `securityEventsDefault` in the `postgres.telemetry` sub-object (builder ~lines 282-471).
- Modify `api/src/workers/retentionSweep.ts` — add `applyBoundedTimeouts` + `runBoundedTx` helpers; add opt-in `{ statementTimeoutMs?, lockTimeoutMs? }` to `batchedDelete`.
- Modify `api/src/workers/securityEventRetention.ts` — run `maintainPartitions` unguarded and time-bounded *before* the delete; guard only the delete; record/reset skips; tolerate 23505 in the ensure loop; pass delete timeout options.
- Modify `api/src/db/securityEventsPartitioning.ts` — add exported `ensureSecurityEventsPartitioningWithRetry` wrapper (existing `ensureSecurityEventsPartitioning` unchanged).
- Modify `api/src/db.ts` — both call sites (`initDbSteps`, `initDbTelemetry`) use the retry wrapper.
- Create `api/src/workers/retentionSweep.boundedTx.test.ts` — helper unit tests.
- Create `api/src/workers/securityEventRetention.partitionGuard.test.ts` — decoupling/ensure tests.
- Create `api/src/workers/retentionSweep.batchTimeouts.test.ts` — batchedDelete timeout tests.
- Modify `api/src/db.securityEventsPartitioning.test.ts` — retry tests + update the existing db.ts wiring pin (~line 97, "delegates to the shared function for the core pool").
- Possibly modify `openapi/unified-network-manager.openapi.yaml` (Task 4, only if the status schema is explicit).

---

### Task 1: Worker skip counters in `stats.ts`

**Files:**
- Modify: `api/src/workers/stats.ts` (near `recordSkippedTelemetryBeat`, lines 197-200)
- Test: create `api/src/workers/stats.workerSkips.test.ts`

**Interfaces:**
- Produces (used by Tasks 2 and 4):
  - `recordWorkerSkip(name: string): void` — increments `{ total, consecutive }` for `name`.
  - `resetWorkerSkips(name: string): void` — sets `consecutive = 0` (keeps `total`).
  - `getWorkerSkips(name: string): { total: number; consecutive: number }` — returns `{ total: 0, consecutive: 0 }` for unknown names.
- Storage: module-level `Map<string, { total: number; consecutive: number }>` in `stats.ts`; exported functions only (no new types beyond the return shape).

- [ ] **Step 1: Write the failing test**

```ts
// api/src/workers/stats.workerSkips.test.ts
import { recordWorkerSkip, resetWorkerSkips, getWorkerSkips } from './stats';

describe('worker skip counters', () => {
  it('counts total and consecutive skips per worker', () => {
    recordWorkerSkip('t1-skip'); recordWorkerSkip('t1-skip');
    expect(getWorkerSkips('t1-skip')).toEqual({ total: 2, consecutive: 2 });
  });
  it('reset clears consecutive but keeps total', () => {
    recordWorkerSkip('t1-reset'); resetWorkerSkips('t1-reset');
    expect(getWorkerSkips('t1-reset')).toEqual({ total: 1, consecutive: 0 });
  });
  it('unknown worker reads as zeros', () => {
    expect(getWorkerSkips('t1-unknown')).toEqual({ total: 0, consecutive: 0 });
  });
});
```

(Unique `t1-*` names per case — module state persists across tests in a file; harness rule 8.)

- [ ] **Step 2: Run test to verify it fails**

Run: `cd api && npx jest src/workers/stats.workerSkips.test.ts --maxWorkers=2`
Expected: FAIL — `recordWorkerSkip is not a function` (or module-load type error).

- [ ] **Step 3: Implement the counters in `api/src/workers/stats.ts`**

Add the Map + three exported functions exactly per the Interfaces block. Style: mirror `recordSkippedTelemetryBeat` (lines 197-200). No changes to `trackBeat` or the status builder in this task.

- [ ] **Step 4: Run test to verify it passes**

Run: `cd api && npx jest src/workers/stats.workerSkips.test.ts --maxWorkers=2`
Expected: PASS (3 tests).

- [ ] **Step 5: Type-check and commit** (commit only with user authorization)

```bash
cd api && npx tsc --noEmit -p tsconfig.json
git add api/src/workers/stats.ts api/src/workers/stats.workerSkips.test.ts
git commit -m "feat(workers): add per-worker skip counters to stats"
```

---

### Task 2: Bounded-tx helper + decouple partition maintenance from the delete guard

The core fix. Two changes in one task because they are one safety property: *maintenance must run every tick, and must not be blockable by the delete or by locks.*

**Files:**
- Modify: `api/src/workers/retentionSweep.ts` (add helpers after `BusyGuard`, ~line 47)
- Modify: `api/src/workers/securityEventRetention.ts:50-103` (`maintainPartitions` + `sweepExpiredSecurityEvents`)
- Test: create `api/src/workers/retentionSweep.boundedTx.test.ts`
- Test: create `api/src/workers/securityEventRetention.partitionGuard.test.ts`

**Interfaces:**
- Consumes: Task 1's `recordWorkerSkip` / `resetWorkerSkips` from `./stats`.
- Produces in `retentionSweep.ts`:
  - `applyBoundedTimeouts(client: PoolClient, timeouts: { statementTimeoutMs?: number; lockTimeoutMs?: number }): Promise<void>` — issues `BEGIN`, then `SET LOCAL statement_timeout = <ms>` and/or `SET LOCAL lock_timeout = <ms>` **only for provided values** (integers interpolated into the SQL — internally generated, never user input; same convention as `dailyPartitionDDL`).
  - `runBoundedTx<T>(p: Pool, timeouts: { statementTimeoutMs?: number; lockTimeoutMs?: number }, fn: (client: PoolClient) => Promise<T>): Promise<T>` — `p.connect()`, `applyBoundedTimeouts`, run `fn(client)`, `COMMIT`; on any error: best-effort `ROLLBACK`, rethrow; `client.release()` in `finally`.
- `securityEventRetention.ts` exports unchanged (`sweepExpiredSecurityEvents(): Promise<void>`, `startSecurityEventRetentionWorker()`); new module constants: `export const SECURITY_EVENT_MAINTENANCE_STATEMENT_TIMEOUT_MS = 60_000;` and `export const SECURITY_EVENT_MAINTENANCE_LOCK_TIMEOUT_MS = 10_000;` (empty-partition DDL is milliseconds; >60 s means lock contention → abort, warn, retry next tick).
- New `sweepExpiredSecurityEvents` order: read settings → compute `cutoffMs` → `try { await maintainPartitions(cutoffMs) } catch (err) { console.warn('[security-event-retention] partition maintenance failed:', message) }` (**unguarded**) → `if (!sweepGuard.tryStart()) { recordWorkerSkip('securityEventRetention'); return; }` → `try { resetWorkerSkips('securityEventRetention'); …batchedDelete… } finally { sweepGuard.end() }`.
- `maintainPartitions(cutoffMs)` internals: all its queries run through `runBoundedTx(poolTelemetry, { statementTimeoutMs: SECURITY_EVENT_MAINTENANCE_STATEMENT_TIMEOUT_MS, lockTimeoutMs: SECURITY_EVENT_MAINTENANCE_LOCK_TIMEOUT_MS }, client => …)` — one transaction for the whole ensure+drop pass. Inside the ensure loop, wrap each `CREATE` in try/catch with **two** tolerable error classes, both of which `continue` to the next day instead of aborting the pass: (a) `err.code === '23505'` (duplicate_object — a concurrent ensure won the race); (b) the DEFAULT-constraint violation — `err.message` matches `/would be violated by some row/` (determine the SQLSTATE empirically in a test against real PG; match on message if no stable code) — log `[security-event-retention] skipped partition <name>: DEFAULT still holds rows for this range` and continue, so future days still get created while the backlog drains. Rethrow anything else (the sweep's best-effort catch still contains it). The DROP loop is unchanged in semantics (still `DROP TABLE IF EXISTS ${name}`, names from the catalog query).

- [ ] **Step 1: Write the failing helper tests** (`retentionSweep.boundedTx.test.ts`)

Mock a `Pool` whose `connect()` returns a client recording queries. Tests (name + assertions):

1. `commits and applies SET LOCAL for provided timeouts` — `runBoundedTx(pool, { statementTimeoutMs: 60000, lockTimeoutMs: 10000 }, fn)` → recorded sequence `['BEGIN', 'SET LOCAL statement_timeout = 60000', 'SET LOCAL lock_timeout = 10000', <fn queries>, 'COMMIT']`; `fn` received the client; `release` called once.
2. `omits SET LOCAL for unspecified timeouts` — `{}` → sequence `['BEGIN', <fn queries>, 'COMMIT']` (no SET LOCAL lines).
3. `rolls back and rethrows on fn error, releases client` — `fn` rejects with `new Error('boom')` → `ROLLBACK` recorded, `runBoundedTx` rejects with the same error, `release` called once.
4. `rolls back when COMMIT itself fails` — COMMIT rejects → ROLLBACK attempted (best-effort), error propagates, client released.

- [ ] **Step 2: Run them to verify they fail**

Run: `cd api && npx jest src/workers/retentionSweep.boundedTx.test.ts --maxWorkers=2`
Expected: FAIL — `runBoundedTx is not a function`.

- [ ] **Step 3: Implement `applyBoundedTimeouts` + `runBoundedTx` in `retentionSweep.ts`**

Exactly per the Interfaces block. Import `PoolClient` type from `pg`. Keep `batchedDelete` and `BusyGuard` untouched in this task.

- [ ] **Step 4: Run helper tests to verify they pass**

Run: `cd api && npx jest src/workers/retentionSweep.boundedTx.test.ts --maxWorkers=2`
Expected: PASS (4 tests).

- [ ] **Step 5: Write the failing decoupling tests** (`securityEventRetention.partitionGuard.test.ts`)

Harness (skill `unm-worker-test-harness`): `jest.mock('../db', …)` with `pool`/`poolTelemetry` aliased to one mock exposing **both** `query` (legacy path — still used by the drop loop's catalog read… actually all of `maintainPartitions` moves to the bounded tx, so the mock needs `connect()` returning a recording client) and `connect()`; `jest.mock('../systemSettings')` → `getEffectiveSettingValue` resolves `7`; `jest.mock('./retentionSweep', …)` inline factory exposing a **controllable `BusyGuard` stub class** (`tryStart`/`end` driven by a test-scoped variable) plus re-exports of the real `runBoundedTx`… — simpler: do NOT mock `./retentionSweep` for the guard; instead drive the real guard by making the mocked `batchedDelete` hang. **Chosen approach:** mock `./retentionSweep` with an inline factory providing `BusyGuard` (stub class whose `tryStart` return value the test controls via a module-scoped `mockGuardBusy` flag), `batchedDelete` (recorder: `jest.fn((_t: string, _w: string, _p: readonly unknown[], _l: number, _pool: unknown, _o?: unknown) => Promise.resolve(0))` — real parameter signature per harness pitfalls), `retentionSweepBatchRows: jest.fn(() => 5000)`, and pass through the real `runBoundedTx`/`applyBoundedTimeouts` via `jest.requireActual('./retentionSweep')` spread. `jest.mock('./stats')` inline with the Task-1 functions as recorders. `jest.mock('uuid', …)` per harness rule 3.

Tests (name + assertions):

1. `runs partition maintenance even when the delete guard is held` — set guard busy; `await sweepExpiredSecurityEvents()`; assert the `pg_inherits` catalog query was issued through the bounded-tx client; assert `batchedDelete` NOT called; assert `recordWorkerSkip` called with `'securityEventRetention'`.
2. `ensures partitions and deletes when the guard is acquired` — guard free; assert catalog + CREATE sequence issued, `batchedDelete` called once with `('security_events', '"tsMs" < $1', [cutoffMs], 5000, poolTelemetry, { statementTimeoutMs: 120000, lockTimeoutMs: 10000 })` (timeout constants land in Task 3 — until then assert without the 6th argument; Task 3 updates this assertion), `resetWorkerSkips` called, guard `end()` called.
3. `maintenance failure does not block the delete` — catalog query rejects; `sweepExpiredSecurityEvents()` resolves; `batchedDelete` still called; `console.warn` called.
4. `tolerates duplicate_object (23505) on a concurrent CREATE and continues` — one CREATE rejects with `Object.assign(new Error('duplicate'), { code: '23505' })`; remaining CREATEs still issued; no throw.
5. `a non-23505 maintenance error is contained and does not throw out of the sweep` — CREATE rejects with generic error; sweep resolves; `batchedDelete` called.
6. `skips a day whose CREATE fails because DEFAULT holds rows in range` — one CREATE rejects with `Object.assign(new Error('updated partition constraint for default partition "security_events_default" would be violated by some row'), { code: '55000' })`; that day is skipped with the warn logged, subsequent days' CREATEs still issued; no throw. (Set the mocked `code` to whatever real PG raises — verify empirically; the message match is the primary guard.)

- [ ] **Step 6: Run them to verify they fail**

Run: `cd api && npx jest src/workers/securityEventRetention.partitionGuard.test.ts --maxWorkers=2`
Expected: FAIL — current code skips maintenance when the guard is held (test 1) and has no 23505 tolerance (test 4).

- [ ] **Step 7: Implement the reorder + bounded maintenance + 23505 tolerance in `securityEventRetention.ts`**

Per the Interfaces block: move `maintainPartitions` before `tryStart`, route its queries through `runBoundedTx` with the maintenance timeout constants, add the 23505 catch in the ensure loop, add skip record/reset around the guarded delete. Keep the existing log lines (`[security-event-retention] dropped expired partition …`, `swept N row(s)`) and the best-effort warn text.

- [ ] **Step 8: Run both suites to verify they pass**

Run: `cd api && npx jest src/workers/securityEventRetention.partitionGuard.test.ts src/workers/retentionSweep.boundedTx.test.ts --maxWorkers=2`
Expected: PASS (6 + 4 tests).

- [ ] **Step 9: Type-check, regression-scan, commit** (commit only with user authorization)

```bash
cd api && npx tsc --noEmit -p tsconfig.json
# no other test imports securityEventRetention/retentionSweep guards today; verify:
grep -rl "securityEventRetention\|runBoundedTx" src --include='*.test.ts'
git add api/src/workers/retentionSweep.ts api/src/workers/securityEventRetention.ts \
        api/src/workers/retentionSweep.boundedTx.test.ts \
        api/src/workers/securityEventRetention.partitionGuard.test.ts
git commit -m "fix(workers): run security_events partition maintenance unguarded and time-bounded"
```

---

### Task 3: Opt-in timeouts for `batchedDelete` + wire them into the security-event sweep

**Files:**
- Modify: `api/src/workers/retentionSweep.ts:63-81` (`batchedDelete`)
- Modify: `api/src/workers/securityEventRetention.ts` (constants + `batchedDelete` call site)
- Modify: `api/src/workers/securityEventRetention.partitionGuard.test.ts` (assert the options argument)
- Test: create `api/src/workers/retentionSweep.batchTimeouts.test.ts`

**Interfaces:**
- Consumes: Task 2's `applyBoundedTimeouts` from `./retentionSweep`.
- Produces: `batchedDelete(table: string, whereSql: string, params: readonly unknown[], limit: number, p: Pool, options?: { statementTimeoutMs?: number; lockTimeoutMs?: number }): Promise<number>`.
  - **With `options`:** acquire ONE dedicated client for the whole loop (`p.connect()`); per batch: `BEGIN` + `applyBoundedTimeouts(client, options)` + the existing DELETE statement + `COMMIT`; loop until `rowCount === 0`. On any batch error: best-effort `ROLLBACK`, `release()`, **rethrow** (a 57014 cancellation must surface as a beat error in the logs — silent retention stop is worse than a failed beat). `release()` in `finally`.
  - **Without `options`:** byte-identical legacy path (single `p.query` per batch, no client, no transaction).
- New constants in `securityEventRetention.ts`: `export const SECURITY_EVENT_DELETE_STATEMENT_TIMEOUT_MS = 120_000;` / `export const SECURITY_EVENT_DELETE_LOCK_TIMEOUT_MS = 10_000;` — rationale comment: an indexed 5 000-row batch deletes in milliseconds; >120 s means the cutoff predicate is seq-scanning (missing/invalid index) and must fail loudly; `lock_timeout` 10 s fails fast behind a long lock instead of queueing behind it for hours. The `batchedDelete` call in `sweepExpiredSecurityEvents` passes `{ statementTimeoutMs: SECURITY_EVENT_DELETE_STATEMENT_TIMEOUT_MS, lockTimeoutMs: SECURITY_EVENT_DELETE_LOCK_TIMEOUT_MS }`.

- [ ] **Step 1: Write the failing tests** (`retentionSweep.batchTimeouts.test.ts`)

Mock `Pool` with `query` (legacy) and `connect()` → recording client. Tests:

1. `wraps each batch in a bounded transaction when options are passed` — client DELETE returns `{ rowCount: 5000 }` then `{ rowCount: 0 }`; assert recorded sequence per batch: `BEGIN`, `SET LOCAL statement_timeout = 120000`, `SET LOCAL lock_timeout = 10000`, DELETE (SQL + params identical to the legacy statement, `LIMIT` param = `limit`), `COMMIT`; `connect` called once, `release` once; return value = 5000.
2. `rethrows and rolls back on statement timeout (57014)` — DELETE rejects with `Object.assign(new Error('canceling statement due to statement timeout'), { code: '57014' })` → `ROLLBACK` recorded, `release` called, `batchedDelete` rejects with the 57014 error.
3. `keeps the legacy single-statement path when options are omitted` — `pool.query` called directly (assert `connect` NOT called); pin the exact SQL template string `DELETE FROM ${table} WHERE id IN (SELECT id FROM ${table} WHERE ${whereSql} LIMIT $${params.length + 1})` against a representative call.
4. `releases the client on the success path and the error path` — covered by assertions in 1–2; add an explicit `expect(client.release).toHaveBeenCalledTimes(1)` to both.

Also update `securityEventRetention.partitionGuard.test.ts` test 2's assertion to include the options object `{ statementTimeoutMs: 120000, lockTimeoutMs: 10000 }` as the 6th argument (RED until wiring lands).

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd api && npx jest src/workers/retentionSweep.batchTimeouts.test.ts src/workers/securityEventRetention.partitionGuard.test.ts --maxWorkers=2`
Expected: FAIL — `batchedDelete` ignores the 6th argument; partitionGuard test 2 fails on the new assertion.

- [ ] **Step 3: Implement the options parameter in `batchedDelete`**

Per the Interfaces block; reuse `applyBoundedTimeouts`. Do not touch other callers (they pass 5 arguments → legacy path).

- [ ] **Step 4: Wire the constants into `securityEventRetention.ts`**

Add both exported constants + pass the options object at the call site.

- [ ] **Step 5: Run all three suites to verify they pass**

Run: `cd api && npx jest src/workers/retentionSweep.batchTimeouts.test.ts src/workers/securityEventRetention.partitionGuard.test.ts src/workers/retentionSweep.boundedTx.test.ts --maxWorkers=2`
Expected: PASS (4 + 5 + 4 tests).

- [ ] **Step 6: Type-check and commit** (commit only with user authorization)

```bash
cd api && npx tsc --noEmit -p tsconfig.json
git add api/src/workers/retentionSweep.ts api/src/workers/securityEventRetention.ts \
        api/src/workers/retentionSweep.batchTimeouts.test.ts \
        api/src/workers/securityEventRetention.partitionGuard.test.ts
git commit -m "fix(workers): bound security_events batched deletes with statement/lock timeouts"
```

---

### Task 4: Status visibility — skip counters + DEFAULT-partition size

**Files:**
- Modify: `api/src/workers/stats.ts` (worker-entry mapping + `postgres.telemetry` builder, ~lines 282-471)
- Test: create `api/src/workers/stats.statusVisibility.test.ts` (check for an existing stats/status test file first; extend it if one exists)
- Possibly modify: `openapi/unified-network-manager.openapi.yaml` (only if the status response schema is explicit)

**Interfaces:**
- Consumes: Task 1's `getWorkerSkips`; the worker-stats registry in `stats.ts` (the structure backing the status `workers[]` array — the implementer must locate it via `initWorker` and extend the record, not duplicate it).
- Produces:
  - Status `workers[]` entries gain `skippedOverlaps?: { total: number; consecutive: number }` — present only when `getWorkerSkips(name).total > 0` (keeps existing payloads/serializations unchanged for healthy workers).
  - `postgres.telemetry` sub-object gains `securityEventsDefault?: { approxRows: number; sizeBytes: number }`.
  - Builder adds ONE query against the telemetry pool (only when the telemetry pool is configured — follow the existing pattern that produces the current `postgres.telemetry` section):
    `SELECT c.reltuples::bigint AS rows, pg_total_relation_size(c.oid) AS size FROM pg_class c WHERE c.relname = 'security_events_default'`
    Map `rows`/`size` via `Number(...)` (pg returns bigint as string). On query failure: omit the field + `console.warn` — status building must never fail because of this.
  - Warning threshold with dedupe: when `securityEventsDefault.sizeBytes > 20 * 1024 * 1024 * 1024` OR `getWorkerSkips('securityEventRetention').consecutive >= 3`, `console.warn('[status] security_events DEFAULT partition growing / retention sweeps skipping — investigate', …)` at most once per 10 minutes per condition (module-level `lastWarnedAt` Map + `jest.spyOn(Date, 'now')` in tests).

- [ ] **Step 1: Write the failing tests** (`stats.statusVisibility.test.ts`)

Mock the pools as the existing status-builder tests do (locate them first; if none, mock `pg`-facing seams per the builder's actual structure). Tests:

1. `worker entries carry skippedOverlaps when skips were recorded` — `recordWorkerSkip('securityEventRetention')` ×2, build status, assert that worker's entry equals `{ total: 2, consecutive: 2 }`; a never-skipped worker's entry has the field absent.
2. `telemetry sub-object includes securityEventsDefault from the telemetry pool` — mocked telemetry query returns `{ rows: '134599434', size: '72057594060' }` → assert `{ approxRows: 134599434, sizeBytes: 72057594060 }` (numbers, not strings).
3. `omits securityEventsDefault and warns when the query fails` — query rejects → field `undefined`, `console.warn` called, rest of the status intact.
4. `growth warning dedupes within 10 minutes` — size above threshold; build twice within 600 s → warn called once; advance `Date.now` by 601 s → warn called again.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd api && npx jest src/workers/stats.statusVisibility.test.ts --maxWorkers=2`
Expected: FAIL — fields/queries do not exist yet.

- [ ] **Step 3: Implement the status wiring in `stats.ts`**

Per the Interfaces block. Keep the warning threshold constant exported (`export const SECURITY_EVENTS_DEFAULT_WARN_BYTES = 20 * 1024 * 1024 * 1024;`) so ops can tune it later.

- [ ] **Step 4: OpenAPI parity check**

Inspect `openapi/unified-network-manager.openapi.yaml` for the status endpoint response schema. If `workers[]` / `postgres.telemetry` fields are explicitly enumerated, add the new optional fields (house style, `nullable: true` where the row may be absent) and run `cd api && npx jest openapi.specCompile --maxWorkers=2` + the repo's `validate-openapi.cjs` gate. If the schema is loose, record the finding in the task report.

- [ ] **Step 5: Run tests to verify they pass, type-check, commit** (commit only with user authorization)

Run: `cd api && npx jest src/workers/stats.statusVisibility.test.ts --maxWorkers=2`
Expected: PASS (4 tests). Then:

```bash
cd api && npx tsc --noEmit -p tsconfig.json
git add api/src/workers/stats.ts api/src/workers/stats.statusVisibility.test.ts <openapi yaml if changed>
git commit -m "feat(workers): surface retention skip streaks and security_events DEFAULT size in status"
```

---

### Task 5: Boot-time ensure with bounded retries

**Files:**
- Modify: `api/src/db/securityEventsPartitioning.ts` (append new export; existing function untouched)
- Modify: `api/src/db.ts` (both call sites: `initDbSteps` core + `initDbTelemetry` tier-2)
- Modify: `api/src/db.securityEventsPartitioning.test.ts` (add retry tests; update the db.ts wiring pin at ~line 97)

**Interfaces:**
- Produces: `ensureSecurityEventsPartitioningWithRetry(p: Pool, opts?: { attempts?: number; delaysMs?: readonly number[]; sleep?: (ms: number) => Promise<void> }): Promise<void>` —
  - calls `ensureSecurityEventsPartitioning(p)`; on success returns.
  - on throw: `console.warn('[db] security_events partition ensure attempt <n>/<attempts> failed: <msg>')`; waits `delaysMs[n-1]` (default `[10_000, 30_000, 60_000, 120_000, 300_000]`); retries.
  - `attempts` default `6` (1 initial + 5 retries ≈ covers a telemetry container starting up to ~8.5 min after the API).
  - after the final failure: `console.error('[db] security_events partition ensure gave up after <attempts> attempts (hourly sweep will retry): <msg>')` and **resolves** — boot must never die on this; with Task 2 merged, the hourly sweep's ensure is unblocked and will complete the conversion.
  - `sleep` is injectable for tests (default `(ms) => new Promise(r => setTimeout(r, ms))`).
- `db.ts`: both call sites invoke the retry wrapper instead of the bare function.
- **Boot-ensure tolerance (preflight ruling, added 2026-12-30):** the boot ensure's own loop (`securityEventsPartitioning.ts:130-140` — one `try { for (…) CREATE … } catch { warn }` around DEFAULT + today+1 + today+2) gains the same per-CREATE tolerance as Task 2's `maintainPartitions`: catch `23505` and the DEFAULT-constraint violation (`err.message` matches `/would be violated by some row/`) **per CREATE** — log `[db] security_events skipped partition <name>: <reason>` and continue to the next day; rethrow anything else (the existing outer try/catch still contains it). Why: a restart while today's rows sit in DEFAULT must still create tomorrow/day-after at boot, instead of leaving up to a 1 h gap until the hourly sweep runs. This is the same error class that blocked tier-2's Dec 20+ partitions after the Dec 28 restart.

- [ ] **Step 1: Update the wiring pin + write failing retry tests** (in `api/src/db.securityEventsPartitioning.test.ts`)

Update the existing structural pin ("delegates to the shared function for the core pool", ~line 97) to expect `ensureSecurityEventsPartitioningWithRetry` at both sites — this alone is RED. Add:

1. `retries a failing ensure and succeeds on the third attempt` — underlying fn mock rejects, rejects, resolves; injected `sleep` recorder; assert 3 attempts, sleeps `[10000, 30000]`, resolves undefined.
2. `gives up after the configured attempts and does not throw` — always rejects, `attempts: 3`; assert 3 attempts, 2 sleeps, `console.error` called with 'gave up', resolves undefined.
3. `succeeds on the first attempt without sleeping` — resolves; `sleep` never called.
4. `boot ensure skips a day whose CREATE fails on the DEFAULT constraint and still creates later days` — mock pool rejects one CREATE with `Object.assign(new Error('updated partition constraint for default partition "security_events_default" would be violated by some row'), { code: '55000' })` (code per empirical verification; message match is the primary guard) and resolves the next; assert the warn was logged, the later CREATE was still attempted, and no throw escapes.

(Mark the wrapper's inner call seam so tests can mock it: export the wrapper and have it call the module's own `ensureSecurityEventsPartitioning` via an injectable `run?: typeof ensureSecurityEventsPartitioning` option, or `jest.spyOn` the module export — pick whichever the existing file's harness supports cleanly; pin the choice in the test.)

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd api && npx jest src/db.securityEventsPartitioning.test.ts --maxWorkers=2`
Expected: FAIL — wrapper does not exist; wiring pin mismatched.

- [ ] **Step 3: Implement the wrapper + switch db.ts call sites**

Per the Interfaces block. Note for the implementer: the wrapper adds **no new DDL** (same statements as the existing ensure), so no additional real-PG verification is required beyond the existing mock-pinned suite (harness rule 12 caveat applies to the *existing* DDL, already covered by CI smoke boot).

- [ ] **Step 4: Run tests to verify they pass, type-check, commit** (commit only with user authorization)

Run: `cd api && npx jest src/db.securityEventsPartitioning.test.ts --maxWorkers=2`
Expected: PASS (existing suite + 4 new). Then:

```bash
cd api && npx tsc --noEmit -p tsconfig.json
git add api/src/db/securityEventsPartitioning.ts api/src/db.ts api/src/db.securityEventsPartitioning.test.ts
git commit -m "fix(db): retry security_events partition ensure at boot with backoff"
```

---

### Task 6: Prod verification runbook (no code)

Executed after deploy, by the operator (user) with the agent re-running read-only checks.

- [ ] **Step 1: Confirm the 2026-12-29/30 manual remediation landed on tier-2**

On the `postgres-telemetry` container: partition list via `pg_inherits` shows `security_events_20261220…20261231`; the `pg_index … NOT i.indisvalid` check returns empty (if any index is invalid: `REINDEX TABLE security_events_default;` — slow on 67 GB, blocks writes to DEFAULT while running). Record the `security_events_default` size as the drain baseline (status `postgres.telemetry.securityEventsDefault` once Task 4 ships).

- [ ] **Step 2: Deploy and watch boot**

Normal KIRGUSBANDE deploy (image rebuild + restart). Watch API boot logs for `[db] security_events` lines: no `attempt … failed` unless the telemetry pool was genuinely late; if `gave up` appears, the hourly sweep is the safety net — verify the next sweep's ensure completed (partitions present).

- [ ] **Step 3: Watch three hourly sweeps**

Worker stats: `securityEventRetention` `beatsCompleted` incrementing, beat durations > 0 (or skips visible via the new `skippedOverlaps` counter — no more silent 0 ms beats), no `57014` in logs; DEFAULT size stable or shrinking; status shows `securityEventsDefault`.

- [ ] **Step 4: MAIL04 arrival check (the original ask)**

One `get_security_events` call: deviceId `589688ae-729c-4860-8c86-375db11691a1`, window = last hour, pageSize 20, no search filter. Confirm the generic-ssh logSources tail rows arrive. **Do not retry on timeout** (each abandoned call leaves a 5-9 min server-side query — skill `unm-log-collection` pitfall); diagnose via status instead.

- [ ] **Step 5: Backlog decision**

After 24-48 h: if the index-driven batched delete is draining DEFAULT at an acceptable rate, let retention finish naturally (~7-10 days for the in-window rows to age past the cutoff). If not, schedule a manual per-day drain (`INSERT INTO security_events_20261223 SELECT … WHERE "tsMs" …; DELETE FROM security_events_default …`) during a quiet window. Decide with the user against measured drain rate.

- [ ] **Step 6: Housekeeping**

- Drop the core-DB `security_events_pre_partition` (32 kB) when convenient — it survived the 2026-12-29/30 cleanup.
- Audit the `flow_agg_*` tier (`workers/flows.ts` ensure/drop family): autovacuum lagging since 2026-12-19 with 13-17% dead tuples on `flow_agg_5m_*` — same disease family, earlier stage. File as follow-up if the user agrees.
- Webapp: consider surfacing `skippedOverlaps` / `securityEventsDefault` on the Workers page (out of scope here — status API + logs are the MVP signals).
