# Postgres-stall resilience & multi-replica analysis

Status: **implemented in v0.19.3** (code + tests). This document records the
incident, the audit of every SQL call site, the guarantees now in place, and
what it would take to run multiple API replicas instead of active/passive.

## 1. Incident background (2026-12-01)

The GeoIP backfill feature (v0.19.0) ran an unguarded full-table scan on every
30 s beat, then parallel chunked UPDATEs. On the production fleet this caused:

1. **Pool exhaustion** — all 20 pool connections pinned by long queries; every
   other API request hung waiting for a connection (pool had *no* acquire
   timeout).
2. **Deadlock (40P01)** — two overlapping `ON CONFLICT` upserts into
   `reverse_dns_cache`; the error escaped as an unhandled promise rejection.
3. **Container death** — Node ≥ 15 treats unhandled rejections as fatal by
   default, and the process had no `unhandledRejection` handler → the API
   container restarted while postgres was merely briefly overloaded.

For a security system the requirement is: **a postgres stall must degrade the
API (fast errors on affected requests), never take it down.** v0.19.1/v0.19.2
fixed the geoip storm and the deadlock; v0.19.3 closes the systemic gaps below.

## 2. Guarantees after v0.19.3 (defense in depth)

| Layer | Mechanism | Effect on a postgres stall |
|---|---|---|
| L1 Pool | `connectionTimeoutMillis: 5_000` (setting `dbPoolConnectionTimeoutMs`, env `PG_CONNECTION_TIMEOUT_MS`) in `db.ts` | A caller waiting for a pool connection fails after **5 s** with a logged error instead of hanging forever. One stalled backend can no longer drag down every request. |
| L2 Queries | Explicit `BEGIN / SET LOCAL statement_timeout / … / COMMIT` transactions on every heavy query (list below) | Any single statement is killed by postgres itself at its budget; the worker logs, rolls back and retries next beat — nothing pins a backend indefinitely. |
| L3 Process | `utils/crashGuards.ts`: `unhandledRejection` → log + keep serving; `uncaughtException` → log + clean exit(1) for docker restart | A single escaped error (any source, including future bugs) can **never** kill the API process again. |
| L4 Leadership | Postgres advisory locks (`workers/leader.ts`, `runAsLeader`) — pre-existing | Background workers run on exactly one replica regardless of how many API containers exist; failover 15 s retry / 60 s verify. |
| L5 Boot burst | Rolling start (v0.19.5): each leader worker waits a random delay within `workerStartStaggerMs` (default 30 s) before its first beat (`workers/startStagger.ts`, wired into `runAsLeader`) | The ~27 first beats at boot (and after any failover) roll out over the window — one start per second on average — instead of all hitting postgres in the same few seconds. |

### Heavy-query guard inventory (v0.19.3)

| Query | File | Guard | Timeout |
|---|---|---|---|
| GeoIP discovery `SELECT` (was the storm's origin; DISTINCT removed, JS dedup) | `workers/geoip.ts` | txn + `SET LOCAL statement_timeout` | 60 s |
| GeoIP backfill UPDATE chunks (100 IPs/chunk, ≤50k rows/beat budget) | `workers/geoip.ts` | txn + `SET LOCAL statement_timeout` | 600 s |
| Flow-security seen-set baseline: load of the persistent `flow_security_seen_dst` table (replaces the old two full-table `SELECT DISTINCT dstIp` scans that could not finish on large fleets — 2026-12 prod incident) + one historical-backfill chunk per beat (bounded window, persisted cursor) | `workers/flowSecurity.ts` | **new** — one txn + `SET LOCAL statement_timeout` | 120 s |
| Reverse-DNS history write-back UPDATE (≤5k IPs over ≤7-day window, both directions) | `workers/reverseDns.ts` worker | **new** — per-direction txn + `SET LOCAL statement_timeout`, idempotent (`IS NULL` guard) so retry-after-timeout is safe | 300 s |

All other query sites (census: **608** `(pool|client).query(` call sites in
`api/src`) are bounded by design — parameterized lookups, `LIMIT`ed scans with
index-only access paths, or short DML on small tables. The remaining known
large-batch statement is the flows 1-hour rollup (≤72 h catch-up in one INSERT,
chunked at 2,500 rows); it runs once per hour on the leader only and is
bounded by the row count of one day's aggregates — acceptable for now, and it
can no longer hang the process even if it misbehaves (L1 + L3).

### Tunable guards (v0.19.4; extended v0.19.9)

Every timeout/limit in the table above is a **system setting** — visible in
Settings UI, changeable at runtime, with env overrides for deployment-level
defaults. A default install changes nothing: each setting's default *is* the
previously hard-coded value.

| Setting | Category | Default | Range | Env override |
|---|---|---|---|---|
| `dbPoolConnectionTimeoutMs` | Database Resilience | 5 s | 1–60 s | `PG_CONNECTION_TIMEOUT_MS` |
| `workerStartStaggerMs` | Database Resilience | 30 s | 0 (off)–10 min | `UNM_WORKER_START_STAGGER_MS` |
| `geoipBackfillDiscoveryTimeoutMs` | GeoIP | 60 s | 5–300 s | `GEO_BACKFILL_DISCOVERY_TIMEOUT_MS` |
| `geoipBackfillStatementTimeoutMs` | GeoIP | 600 s | 10 s–1 h | `GEO_BACKFILL_STATEMENT_TIMEOUT_MS` |
| `geoipBackfillBatchLimit` | GeoIP | 2,000 rows/beat | 10–50,000 | — |
| `geoipBackfillChunkSize` | GeoIP | 100 IPs/chunk | 10–5,000 | — |
| `flowSecuritySeenSetTimeoutMs` | Flows | 120 s | 10 s–60 min | `UNM_FLOW_SECURITY_SEEN_SET_TIMEOUT_MS` |
| `flowSecuritySeenSetBackfillDays` | Flows | 30 days | 1–365 days | `UNM_FLOW_SECURITY_SEEN_SET_BACKFILL_DAYS` |
| `flowSecuritySeenSetBackfillChunkHours` | Flows | 48 h/chunk/beat | 1–168 h | `UNM_FLOW_SECURITY_SEEN_SET_BACKFILL_CHUNK_HOURS` |
| `rdnsBackfillWindowDays` | Flows | 7 days | 1–365 days | `UNM_RDNS_BACKFILL_WINDOW_DAYS` |
| `rdnsWriteBackTimeoutMs` | Flows | 300 s | 10 s–60 min | `UNM_RDNS_WRITE_BACK_TIMEOUT_MS` |
| `securityEventsMaxRowsPerRequest` | Security | 5,000 rows/request | 50–10,000 | `UNM_SECURITY_EVENTS_MAX_ROWS_PER_REQUEST` |

Semantics:

- **Invalid values can never disable a guard.** Workers resolve each value
  per beat and fall back to the built-in constant for missing/non-finite/
  non-positive input; the settings layer additionally clamps integers to the
  documented range. A guard is always armed — worst case it's just slow or
  fast, never absent.
- **Runtime changes take effect without a restart.** Worker settings are read
  via `getEffectiveValues()` on every beat (≤5 s cache TTL). The pool
  connection timeout is applied to the live pg-pool immediately on change
  (`applyPoolSettings` in `db.ts`, wired in `index.ts`) — pg-pool reads
  `options.connectionTimeoutMillis` at connect time.
- **The start stagger resolves at each leadership acquisition** (boot and
  failover), not per beat: it only delays the *first* beat of a worker's life,
  so steady-state pacing is untouched. Unlike the statement guards, an
  explicit `0` is a valid value here — it disables the stagger and restores
  the legacy simultaneous start; missing/invalid values still fall back to
  the built-in default (30 s).
- **The pool *size* stays env-only** (`DATABASE_POOL_MAX`, default 20). A
  setting could not work: the pool must exist before settings can be read,
  and pg-pool's size is fixed at construction — a runtime change would need
  to re-create the pool, which is worse than it sounds for a security system.

## 3. Multi-replica analysis (offloading work to N API containers)

### What is already safe under N replicas (no code change needed)

- **All background workers** are gated by `runAsLeader(LEADER_KEYS.*)` —
  advisory-lock election with a pinned pool connection, 15 s retry / 60 s
  verify. Adding replicas does not double-run any worker; the leader simply
  moves to another replica on failure (≤ ~75 s gap).
- **HTTP routes** are stateless Express — safe behind any load balancer.
- **Writes** go through postgres — no split-brain risk from concurrent
  replicas (the v0.19.x deadlock was *intra-process* concurrency, now
  serialized by `enqueueStoreResults`).

### What blocks naive horizontal scaling today

| Gap | Detail | Effort |
|---|---|---|
| **Console ticket streams** (`consoleTickets.ts`) | Long-lived bidirectional WebSocket per device console. A replica that accepts the WS must also serve its whole lifetime — needs sticky sessions (LB `ip_hash`/cookie) or a shared fan-out bus. | Medium: LB stickiness is config-only; true statelessness needs Redis pub/sub or similar. |
| **Per-process in-memory caches** | GeoIP MMDB, systemSettings cache, baselines are per-replica. Correct but duplicated (memory ×N) and briefly inconsistent right after a write until each replica refreshes. | Low: acceptable for read-mostly data; document it. |
| **`/healthz` is static** (`index.ts`) | Returns 200 without touching postgres — an LB cannot distinguish "API up but DB down" from healthy. With N replicas behind an LB this hides the exact failure mode we just fixed. | Low: make `/healthz` run a bounded `SELECT 1` (5 s) and return 503 on failure; keep a liveness-only endpoint for docker. |
| **No shared session/queue store** | No Redis today; auth tokens are stateless (JWT), so this only matters if fan-out is added. | Only if needed. |

### Recommendation

**Option A — scale HTTP, keep workers leader-elected (recommended).**
Run 2+ `api` containers behind the existing reverse proxy with *sticky*
sessions for the console-ticket WebSocket path; all workers stay advisory-lock
elected as today. This immediately halves per-replica request load and gives
you a hot spare: if one replica dies or is restarting, the other keeps serving
and takes over leadership within ~75 s. Required code: the `/healthz` DB check
(follow-up patch), no architectural change.

**Option B — full statelessness (later, only if HTTP load demands it).**
Add a shared fan-out bus (Redis pub/sub) for console streams so any replica can
serve any WS; move per-process caches behind it or accept staleness. This is
the standard path but adds an infrastructure dependency to a security system —
do it only when Option A's capacity is actually insufficient.

**What "offloading work" means in practice:** heavy *background* work (geoip
backfill, rollups, retention) does not scale by adding API replicas — it runs
once on the leader by design. To offload it you would split workers into a
separate container/service with its own pool; that is a larger refactor and is
not recommended while the L1–L4 guards above already bound every worker's
damage to a failed beat instead of a process death.

## 4. Operations

- Env overrides: `PG_CONNECTION_TIMEOUT_MS` (default 5000),
  `DATABASE_POOL_MAX` (default 20, env-only by design — see §2 "Tunable
  guards"), plus the per-guard vars in that table for deployment-level
  defaults (`GEO_BACKFILL_DISCOVERY_TIMEOUT_MS`,
  `GEO_BACKFILL_STATEMENT_TIMEOUT_MS`,
  `UNM_FLOW_SECURITY_SEEN_SET_TIMEOUT_MS`, `UNM_RDNS_WRITE_BACK_TIMEOUT_MS`,
  `UNM_WORKER_START_STAGGER_MS`, `UNM_SECURITY_EVENTS_MAX_ROWS_PER_REQUEST`).
- Kill switches unchanged: `geoipEnabled=false`, `rdnsEnabled=false` in
  `system_settings`.
- Troubleshooting: every worker row on the Workers & HA page has a
  **Run now** button (`system:write`) that fires ONE manual beat via
  `POST /system/workers/:name/trigger` — answers 202 immediately, the
  beat runs async. A 409 means this replica is not leader for the
  worker or a beat is already in flight (workers are not re-entrant).
  Manual beats surface as `manual-trigger` events in the event trail
  and land their duration/errors on the worker row like scheduled
  beats — useful to prove a specific worker survives a slow database.
  The **Last run** / **Next planned execution** columns show when each
  worker last beat and its estimated next scheduled beat, so you can
  tell at a glance whether to wait for the scheduler or fire Run now.
- Verify in prod after deploy: `GET /healthz`, worker stats endpoint, and
  `pg_stat_activity` showing no statement older than its guard budget.
