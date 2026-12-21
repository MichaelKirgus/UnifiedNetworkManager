# App Observability — Plan 3: App-Log Tier-2 + Collection

**Date:** 2026-12-21
**Status:** Draft for review
**Depends on:** Plan 2 (`feat/app-observability-workload-access` @ `6fde7ee`, 9/9 tasks complete — workload-access routes, broker, health engine, detail view)
**Spec:** `docs/superpowers/specs/2026-12-21-app-observability-design.md` (§6.2, §9, §11, §14 Plan-3 row)
**Execution:** native (in-session), per-task TDD commits — gated on user authorization. Push remains separately gated.

---

## Goal

Give applications a **log data plane**: profile-declared log sources get collected (stdout tail, rotation-aware volume-file tail, or push ingest), parsed into a normalized tier-2 table, retained by partition drops, and read back through an `applogs:read`-gated API + a webapp Logs tab.

1. **Tier-2 storage**: `app_log_micro` (+ `app_log_agg_5m`/`app_log_agg_1h` rollups) — RANGE(`tsMs`)-partitioned by UTC day, following the `security_events` precedent exactly (`api/src/db/securityEventsPartitioning.ts` + `partitioning.ts` helpers), created identically on core and tier-2 pools.
2. **Collection**: three channels per spec §11 — (a) docker stdout via the existing Engine-API logs primitive, (b) volume/host files via a rotation-aware watermark tail, (c) network push (sidecar shippers) through an internal ingest endpoint. Pull channels ride the Plan-2 workload-access routes (`/workload/logs`, `/workload/files`).
3. **Parsing**: declarative, profile-driven (`app_profiles.logSources` — column already exists, Plan 1) with a pure parser registry (nginx-access, syslog, json, plain). No vendor logic in core (D3).
4. **Read surface**: `GET /applications/:id/logs` (`applogs:read` gate) + a webapp Logs tab on the Application Detail page.

No app image is ever modified (binding constraint): everything is Engine-API/SSH/sidecar-side observation through volumes and stdout.

---

## Architecture

```
webapp Logs tab ──► GET /applications/:id/logs  (applogs:read)
                            ▲  raw SQL (isTelemetrySplit() ? poolTelemetry : pool)
                            │
                   app_log_micro  (tier-2, RANGE(tsMs) daily, BRIN+btree+trgm)
                            ▲  batched INSERT (queue drain, 5k/batch)
              ┌─────────────┴──────────────┐
              │ enqueueAppLogRows          │
              ▲                             ▲
   appLogCollect worker (9037)      POST /plugin/app-logs (internal.ts,
   pull channels → parse → enqueue    pluginAuth; sidecar shippers)
              ▲
   deviceWorkload broker ──► host plugin /workload/logs | /workload/files
   (fetchWorkloadLogs/Files)    docker: Engine API logs   (files: false — see SD4)
                                ix-truenas / generic-ssh: SSH docker logs / file tail
              ▲
   app_profiles.logSources (profile-declared): [{channel, parser, path?}]
   app_log_cursors (core table): per-source watermark {inode, offset, lastTsMs}

   appLogIngest worker (9036): queue drain + 5m/1h rollups + daily partition
   ensure/retention sweep (mirrors startFlowsWorker / ensureSecurityEventsPartitioning)
```

Network-first unchanged (D4): collection pulls come **from the API** through the broker → host plugin; the plugin never pushes unprompted. Push ingest is the opt-in sidecar channel.

---

## Scope decisions & deviations from the spec (flagged for review)

1. **Metrics collectors deferred to a Plan 3b proposal.** Scope decision 1 (approved with Plan 2) assigned "metrics collectors → Plan 3", but the spec's own §14 phases Plan 3 as *logs only*, and metrics have no storage design yet (no generic time-series table exists — `telemetry`/`plugin_metrics` don't fit per-app scrape data). Shipping logs completely first; metrics gets its own plan with a storage-mapping design pass. **Flagged for user decision.**
2. **Log collection is a new worker (`appLogCollect`, key 9037), not folded into `appObservability`.** Spec §9 words collection as part of appObservability; but log pull is a different cadence (15 s vs 60 s), volume (multi-GB/hour), and failure domain. Two leader-elected workers keep backpressure, stats, and failure isolation clean. Deviation from §9 wording noted.
3. **Push-ingest auth = the existing `pluginAuth` shared key (`x-plugin-api-key`), not a new ingest token.** Spec §12 says "ingest token"; the codebase's only log-ingest channel (`POST /plugin/logs`) already uses the plugin shared key, and sidecar shippers (vector/promtail/fluent-bit) can send the header. A dedicated per-app ingest token is a later hardening step. Deviation noted.
4. **docker plugin serves `logs: true` but keeps `files: false`.** The Engine API has no host-file read, and the docker plugin's SSH slot is OPTIONAL (most Docker hosts are socket-only). Volume-file tailing is therefore served by ix-truenas + generic-ssh (both SSH-bound). When a docker device binds its SSH slot, flipping `files` is a small follow-up. Documented in the plugin comment.
5. **SDK wire-shape extensions are additive optional fields.** The Plan-2 types (`WorkloadLogsRequestBody`/`WorkloadFilesResult`) were "typed now for a stable wire shape"; watermark tailing needs file identity (`inode`, `offset`) and stdout tailing needs a time cursor (`sinceMs`). All new fields are optional — existing wire shapes stay valid.
6. **Rollups ship but have no webapp consumer in this plan.** §14 lists the agg tables under Plan 3; dashboards/detection consume them in Plan 4. The rollup worker computes `(applicationId, level) → count/bytesSum` per 5 m/1 h window; no UI yet.
7. **Retention defaults: raw 7 d, agg-5m 30 d, agg-1h 90 d** (flows precedent; open spec decision #1 asked and unanswered). All three are system settings — operators change them without a migration.
8. **No dedupe key on `app_log_micro` in v1.** Pull channels are watermark-guarded (no duplicates); push is at-least-once (a shipper retry after a lost ack can duplicate). `security_events` dedupes via a plugin-computed `vendorEventId`; app-log shippers get that option later. Noted.
9. **syslog listener (UDP/TCP 514) is out of scope.** HTTP push is the sidecar channel; the syslog-collector plugin already exists for device syslog → `security_events`. App-log syslog is a later option.
10. **Preset `logSources`: the three web servers (nginx, apache, traefik) get `[{"channel":"docker","parser":"plain"}]`; all other presets stay `[]`.** Collection is opt-in per profile (D5) — an empty `logSources` collects nothing. Existing installs keep `[]` (same backfill precedent as Plan 2's `healthChecks`: `appAutoSeed` seeds only missing profiles; no migration).

---

## Grounding map (verified 2026-12-21 @ `6fde7ee`)

| Anchor | Fact |
|---|---|
| `api/src/db/securityEventsPartitioning.ts` | tsMs-BIGINT daily-partition precedent: `ensureSecurityEventsPartitioning(p: Pool)`, DEFAULT partition for clock skew, no PK (partition-key rule), unique index incl. `tsMs`, trgm GIN on message, `dailyPartitionDDL`/`utcDayStartMs`/`DAY_MS` from `api/src/db/partitioning.ts` |
| `api/src/db/tier2Ddl.ts` | `FLOW_TIER_DDL` shape; run by BOTH `initDbSteps()` (core) and `initDbTelemetry()` (tier-2) — `docs/TELEMETRY-DB-SPLIT.md` point 4 |
| `api/src/workers/flows.ts` | queue pattern: bounded `MAX_QUEUE_ROWS=100_000` drop-oldest, 1 s drain, single-flight, `INSERT_BATCH_SIZE=5000`/chunk 1000, requeue-front on failure + `lastError`; `ensureFlowPartitionsOnce` hourly+startup, retention DROP by date suffix, `getEffectiveSettingValue` for retention days |
| `api/src/index.ts:512` | `runAsLeader(LEADER_KEYS.flows, 'flows', () => startFlowsWorker())` — worker-start pattern |
| `api/src/workers/leader.ts` | `flows: 9011`, `appObservability: 9035` → **9036/9037 free** |
| `api/src/routes/internal.ts:500-575` | `pluginAuth` (`x-plugin-api-key` shared key); `/plugin/logs` caps: 100 entries/req, 2 KB message, 8 KB context; pluginId validated against `plugins` table |
| `api/src/routes/applications.ts:97-99` | `requireAuth, requirePermission('apps:read')` seam pattern |
| `api/src/auth/permissions.ts:79-82` | `applogs:read` **already exists** ("added in the log tier") |
| `api/src/db/schema.ts:2419-2437` | `app_profiles` has `logSources`, `metrics`, `credentialSchema` (all `text NOT NULL default '[]'`) — unused placeholders since Plan 1 |
| `packages/plugin-sdk/src/workload.ts` | `WorkloadLogsRequestBody {container, tail?}`, `WorkloadLogsResult {lines, truncated}`, `WorkloadFilesRequestBody {container, path, maxBytes?}`, `WorkloadFilesResult {content, truncated}` — typed for Plan 3, not served |
| `plugins/docker/src/client.ts:337` | `containerLogsRaw(opts, idOrName, {tail?, sinceSeconds?})` — Engine-API logs, raw multiplexed stream; `demuxDockerLogs` in `actions.ts` |
| `plugins/docker/src/index.ts:131,139` | manifest `version: '0.13.0'`; `workloadAccess: {resolve:true, logs:false, files:false, exec:true}`; SSH slot OPTIONAL (line 108) |
| `plugins/ix-truenas/src/index.ts:356,363` | `version: '0.32.0'`; workload resolve/exec over bound SSH (`docker inspect`, exec) |
| `plugins/generic-ssh/src/workload/routes.ts` | `WorkloadExecBackend`, `handleWorkloadResolve/Exec`, `registerWorkloadRoutes(app, deps)` — SSH transport, shell-quoted, tail-capped via `capOutput`; 19 jest tests (house pattern) |
| `api/src/deviceWorkload.ts` | `fetchWorkloadResolve/Exec`, `resolveWorkloadForApplication`, `DeviceWorkloadError`; status semantics 404 device / 400 no-assignment / 501 missing-capability / 404-plugin passthrough / 502 malformed |
| `api/src/workers/appObservability.ts` | worker shell pattern: `BEAT_MS`, env-overridable interval, pure cores + thin cycle, `startAppObservabilityWorker()` returns stop |
| `api/src/systemSettings.ts:678` | `flowMicroRetentionDays` descriptor — mirror for the three app-log retention settings |

---

## Pinned contracts

### `app_profiles.logSources` (JSON array; column exists, default `'[]'`)

```json
[
  { "channel": "docker", "parser": "plain" },
  { "channel": "file",   "parser": "nginx-access", "path": "/var/log/nginx/access.log" },
  { "channel": "push",   "parser": "json" }
]
```

- `channel`: `'docker'` (stdout via `/workload/logs`) | `'file'` (host path via `/workload/files`, rotation-aware) | `'push'` (parser applied at the ingest endpoint; no pull).
- `parser`: `'nginx-access' | 'syslog' | 'json' | 'plain'` (Task 2 registry).
- `path`: host-side file path — **`file` channel only**; allowlisted by the plugin (container-namespace paths, spec §8).
- `tail`: optional per-source line cap per cycle (default 500, clamp 5000).

### `app_log_micro` (tier-2; `api/src/db/appLogPartitioning.ts`)

```
tsMs            BIGINT NOT NULL          -- event time, ms epoch (parser or ingest time)
applicationId   TEXT NOT NULL            -- logical FK → applications.id
deviceId        TEXT                     -- source host (pull channels); NULL for push
pluginId        TEXT                     -- host plugin id (pull); NULL for push
level           TEXT NOT NULL DEFAULT 'info'   -- normalized: debug|info|warn|error
srcIp TEXT, user TEXT, method TEXT, path TEXT, -- access-log fields (nullable)
status INT, bytes BIGINT,
message         TEXT NOT NULL            -- cap 8 KB
extra           TEXT NOT NULL DEFAULT '{}'     -- residual parsed fields, cap 4 KB
PARTITION BY RANGE (tsMs)                -- UTC-day partitions + DEFAULT (skew safety)
```

Indexes (in-module, security_events precedent): BRIN `tsMs` (spec §6.2), btree `(applicationId, tsMs)`, btree `tsMs`, GIN trgm `message`. **No PK** (partition-key rule).

### `app_log_agg_5m` / `app_log_agg_1h`

```
bucket BIGINT NOT NULL (window-start ms) | applicationId TEXT NOT NULL | level TEXT NOT NULL
| count BIGINT NOT NULL DEFAULT 0 | bytesSum BIGINT NOT NULL DEFAULT 0
PARTITION BY RANGE (bucket)  -- daily partitions, same helper
-- unique indexes on partitioned tables must include the partition key:
CREATE UNIQUE INDEX ON app_log_agg_5m ("applicationId", "level", "bucket")   [bucket-inclusive ✓]
```

Rollup: every 60 s, for each completed window since last rollup (catch-up capped): `INSERT … SELECT applicationId, level, count(*), sum(bytes) … GROUP BY 1,2 ON CONFLICT … DO UPDATE`.

### Wire-shape extensions (Task 4, all optional/additive)

```ts
WorkloadLogsRequestBody   += { sinceMs?: number }            // stdout time cursor
WorkloadFilesRequestBody  += { offset?: number; inode?: number }  // cursor continuation
WorkloadFilesResult       += { inode?: number; size?: number; nextOffset?: number }
```

### Broker (Task 5)

`fetchWorkloadLogs(deviceId, pluginId, locator, opts?: {tail?, sinceMs?})` and
`fetchWorkloadFiles(deviceId, pluginId, locator, path, opts?: {offset?, inode?, maxBytes?})`
— same status semantics + `DeviceWorkloadError` as `fetchWorkloadExec`; timeouts `WORKLOAD_LOGS_TIMEOUT_MS = WORKLOAD_FILES_TIMEOUT_MS = 15_000`.

### Read API (Task 10)

`GET /applications/:id/logs?from&to&level&q&limit&before` → `{ rows: AppLogRow[], nextBefore: number|null, hasMore: boolean }`. `applogs:read` gate; 404 unknown app; pool = `isTelemetrySplit() ? poolTelemetry : pool`; order `tsMs DESC`, `before` = exclusive tsMs cursor; limit default 100 / cap 1000.

---

## Tasks

### Task 1 — Tier-2 DDL: `app_log_micro` + rollups + partition module

**Files:** NEW `api/src/db/appLogPartitioning.ts`; `api/src/db.ts` (wire both bootstraps).
**What:** `ensureAppLogPartitioning(p: Pool)` mirroring `ensureSecurityEventsPartitioning`: create `app_log_micro` + `app_log_agg_5m` + `app_log_agg_1h` partitioned (RANGE tsMs/bucket, UTC-day via `dailyPartitionDDL`/`utcDayStartMs`/`DAY_MS` from `./partitioning`), DEFAULT partition, all indexes (BRIN tsMs, btree, trgm message), defensive `ADD COLUMN IF NOT EXISTS`. Wire into `initDbSteps()` (core) AND `initDbTelemetry()` (tier-2) — same statements both paths (TELEMETRY-DB-SPLIT point 4).
**Tests:** `api/src/db/appLogPartitioning.test.ts` — mocked-pool DDL assertions (partitioned parents, DEFAULT partition, daily partitions for today+2, index set incl. BRIN, both-aggregates); reuse the `db.securityEventsPartitioning.test.ts` harness shape.
**Gate:** `npx jest src/db/appLogPartitioning` + `npx tsc -p . --noEmit`.
**Commit:** `feat(api): app_log tier-2 DDL — app_log_micro + agg partitions (Plan 3 Task 1)`

### Task 2 — Parsers (pure, db-free)

**Files:** NEW `api/src/appLogs/parsers.ts`; NEW `api/src/appLogs/parsers.test.ts`.
**What:** `parseLogLine(line: string, parser: string, opts: { nowMs: number }): AppLogRow | null` + `normalizeLevel(raw): 'debug'|'info'|'warn'|'error'`. Registry: `nginx-access` (combined format → srcIp/user/method/path/status/bytes/tsMs from `$time_local` offset), `syslog` (RFC5424 + RFC3164 fallback; severity→level), `json` (ts/time/timestamp/@timestamp ISO-or-epoch; level/severity/log.level; message/msg; residual → extra), `plain` (tsMs=nowMs; keyword level heuristic; message=line). Caps: message 8 KB, extra 4 KB (truncate, mark `extra.truncated`). Unknown parser → null (logged upstream).
**Tests:** fixture line per parser + malformed-line tolerance (never throws; bad line → null), level normalization table, cap truncation.
**Gate:** `npx jest src/appLogs/parsers`.
**Commit:** `feat(api): app log parsers — nginx-access, syslog, json, plain (Plan 3 Task 2)`

### Task 3 — Ingest module: queue + drain + rollups + partitions + retention

**Files:** NEW `api/src/appLogs/ingest.ts`; `api/src/systemSettings.ts` (+3 descriptors).
**What:** mirror `flows.ts` exactly: bounded queue (`MAX_QUEUE_ROWS=100_000`, drop-oldest counter), `enqueueAppLogRows(rows)`, 1 s drain (single-flight, `INSERT_BATCH_SIZE=5000`, chunk 1000, multi-row INSERT, requeue-front + `lastError` on failure), rollup pass every 60 s (completed 5 m/1 h windows, catch-up capped, `ON CONFLICT DO UPDATE`), `ensureAppLogPartitions` hourly+startup (daily ensure + retention DROP by date suffix, DEFAULT partition kept), `startAppLogIngestWorker()` → stop, stats snapshot getter. Settings: `appLogRetentionDays` (7), `appLogAgg5mRetentionDays` (30), `appLogAgg1hRetentionDays` (90) — mirror the `flowMicroRetentionDays` descriptor.
**Tests:** pure cores — row mapping/validation (level normalize, truncation), rollup window math, partition-suffix + retention-cutoff math (mocked pool, flows-style).
**Gate:** `npx jest src/appLogs/ingest` + tsc.
**Commit:** `feat(api): appLogs ingest queue + rollups + partitions (Plan 3 Task 3)`

### Task 4 — SDK wire-shape extensions

**Files:** `packages/plugin-sdk/src/workload.ts` (additive optional fields, see Pinned contracts); rebuild `dist`.
**What:** `sinceMs` on logs request; `offset`/`inode` on files request; `inode`/`size`/`nextOffset` on files result. Type-only change — no pure helpers change; extend `workload.test.ts` only if a runtime assertion is warranted (none expected).
**Gate:** `cd packages/plugin-sdk && npm run build && npx jest` (109+ green).
**Commit:** `feat(plugin-sdk): workload logs/files wire-shape extensions (Plan 3 Task 4)`

### Task 5 — Broker: `fetchWorkloadLogs` + `fetchWorkloadFiles`

**Files:** `api/src/deviceWorkload.ts`; `api/src/deviceWorkload.test.ts`.
**What:** mirror `fetchWorkloadExec` (status semantics, `DeviceWorkloadError`, settings headers, fresh creds); 15 s timeouts.
**Tests:** extend the 16-test suite — logs/files happy path + 501 missing-capability + 404 passthrough + 502 malformed.
**Gate:** `npx jest src/deviceWorkload.test.ts` + tsc.
**Commit:** `feat(api): workload logs/files broker (Plan 3 Task 5)`

### Task 6 — docker plugin: `/workload/logs`

**Files:** `plugins/docker/src/index.ts` (route + descriptor `logs: true` + version `0.13.0 → 0.14.0` + comment block).
**What:** `POST /workload/logs` → `containerLogsRaw` (client.ts:337) + `demuxDockerLogs`; clamp `tail` default 200 / cap 1000; `sinceMs` → `sinceSeconds`. `files` stays `false` (SD4 — Engine API has no host-file read; SSH slot optional). No jest in docker (ruling) — tsc + route smoke note in ledger.
**Gate:** `npx tsc -p . --noEmit` in plugins/docker.
**Commit:** `feat(docker): /workload/logs via Engine API (Plan 3 Task 6)`

### Task 7 — ix-truenas + generic-ssh: `/workload/logs` + `/workload/files`

**Files:** `plugins/ix-truenas/src/index.ts` (routes + descriptors + `0.32.0 → 0.33.0`); `plugins/generic-ssh/src/workload/routes.ts` (+ `routes.test.ts`), `plugins/generic-ssh/src/index.ts` (descriptor + `0.7.0 → 0.8.0`).
**What:** over the bound SSH slot — logs: `docker logs --tail N [--since <ts>] <locator>` (tail-capped); files: rotation-aware read — `stat` (inode+size) then `tail -c +<offset>` bounded by `maxBytes` (default 256 KB, cap 1 MB), returning `{content, truncated, inode, size, nextOffset}`; inode change ⇒ caller resets offset. Path allowlist: container-namespace paths only. generic-ssh gets jest tests for both handlers (house pattern, 193+); ix-truenas tsc-only.
**Gate:** `npx jest` in generic-ssh + tsc in both.
**Commit:** `feat(plugins): workload logs + files routes — ix-truenas, generic-ssh (Plan 3 Task 7)`

### Task 8 — `app_log_cursors` table + `appLogCollect` worker

**Files:** `api/src/db/schema.ts` (+`appLogCursors` table); NEW `api/src/appLogs/collect.ts`; `api/src/workers/leader.ts` (+`appLogIngest: 9036`, `appLogCollect: 9037`); `api/src/index.ts` (+imports, +two `runAsLeader` starts).
**What:** `app_log_cursors` (core, additive sync): `{id, applicationId, sourceKey, inode, offset, lastTsMs, updatedAt}` — durable per-source watermark (never hung on ephemeral rows). Collect cycle (15 s, env-overridable `APP_LOG_COLLECT_INTERVAL_MS`): for each non-STALE app with `sourceDeviceId` + profile `logSources` — `docker` channel → `fetchWorkloadLogs` (tail from source `tail` default 500, `sinceMs = cursor.lastTsMs`) → parse → `enqueueAppLogRows`; `file` channel → `fetchWorkloadFiles(path, offset/inode cursor)` → parse → enqueue → advance cursor (inode change ⇒ reset). Per-cycle line cap (5000/app). `push` channel: no pull (endpoint applies its parser). Pure cores (source selection, cursor advance/rotation, batch cap) + mocked broker.
**Gate:** `npx jest src/appLogs/collect` + tsc.
**Commit:** `feat(api): appLogCollect worker — pull channels + watermark cursors (Plan 3 Task 8)`

### Task 9 — Push ingest endpoint

**Files:** `api/src/routes/internal.ts`; route test (seam pattern — no `internal.test.ts` exists; create a focused one or extend an existing internal-route test if present at execution time).
**What:** `POST /plugin/app-logs` (`pluginAuth`): body `{applicationId, entries: [{tsMs?, level?, message, srcIp?, user?, method?, path?, status?, bytes?, extra?}]}` — validate `applicationId` against `applications` (400 unknown), caps 500 entries/req + message 8 KB + extra 4 KB, `tsMs` default = now, level via `normalizeLevel`, then `enqueueAppLogRows`. `deviceId`/`pluginId` NULL for push (SD8: at-least-once, no dedupe key).
**Gate:** targeted jest + tsc.
**Commit:** `feat(api): push app-log ingest endpoint (Plan 3 Task 9)`

### Task 10 — Read API: `GET /applications/:id/logs`

**Files:** `api/src/routes/applications.ts`; `api/src/routes/applications.test.ts`.
**What:** `requirePermission('applogs:read')`; raw SQL against `isTelemetrySplit() ? poolTelemetry : pool`; filters `from/to/level/q` (ILIKE message)/`before` cursor; `limit` default 100 cap 1000; `tsMs DESC`; response `{rows, nextBefore, hasMore}`. 404 unknown app.
**Tests:** seam tests — 404, filter pass-through, cap, empty, cursor.
**Gate:** `npx jest src/routes/applications.test.ts` + tsc.
**Commit:** `feat(api): GET /applications/:id/logs read surface (Plan 3 Task 10)`

### Task 11 — Webapp: Logs tab on Application Detail

**Files:** `webapp/src/api/client.ts` (+`AppLogRow`/`AppLogPage` types + `api.appLogs(id, params)`); `webapp/src/pages/ApplicationDetail.tsx` (Logs section); `webapp/src/pages/ApplicationDetail.test.tsx`.
**What:** section gated `can('applogs:read')`; range selector (15 m/1 h/6 h/24 h); rows = time + level badge (debug/info/warn/error colors) + message; load-more via `before` cursor; empty state. Mock `api.appLogs` in the page test.
**Gate:** `npx vitest run src/pages/ApplicationDetail.test.tsx` + webapp tsc + vite build.
**Commit:** `feat(webapp): application logs tab (Plan 3 Task 11)`

### Task 12 — Docs + ledger close

**Files:** `docs/TELEMETRY-DB-SPLIT.md` (+app-log tier section); `.superpowers/sdd/…/progress.md` (Plan 3 ledger).
**What:** document the three new tables, partition/retention semantics, the push channel, and the SD list. Full gates: api tsc + jest sweep, SDK jest, generic-ssh jest, webapp tsc + vitest + vite build.
**Commit:** `docs: app-log tier-2 documentation + Plan 3 ledger close (Plan 3 Task 12)`

---

## Logistics

- **Branch:** `feat/app-observability-log-tier2` — stacked on Plan 2's HEAD (`6fde7ee`, unpushed/unmerged). If Plan 2 is rebased or merged to `main` first, rebase this branch accordingly.
- **Worktree:** `/opt/data/UnifiedNetworkManager-wt/app-observability-log` (isolated — never implement on another session's checkout); hardlinked `node_modules` + SDK symlink per the Plan-2 setup.
- **SDK:** rebuild `dist` after Task 4 (all three plugins symlink the SDK).
- **Ledger:** `.superpowers/sdd/2026-12-21-app-observability-log-tier2/progress.md` — per-task DONE entries with real SHAs + deviations; intentionally uncommitted.
- **Commit cadence:** per-task, explicit paths only (never `-A`). **Push separately gated.**

## Out of scope (later plans)

- **Metrics collectors + telemetry storage mapping** → Plan 3b proposal (SD1 — flagged for user decision).
- syslog listener (UDP/TCP 514) for app logs (SD9).
- docker-plugin `/workload/files` (SSH-slot upgrade path, SD4).
- Rollup consumers / dashboards / Plan-4 `logRules` scan of `app_log_micro`.
- Push dedupe key (`vendorEventId`-style) — SD8.
- Per-app ingest tokens (hardening) — SD3.
- Backfill of `logSources` onto already-seeded profiles (same precedent as Plan 2 `healthChecks`).