# Telemetry DB split (tier-2 instance)

Status: **implemented** (branch `feat/telemetry-db-split`). This document is the
runbook: what moved, how to enable the split, how to roll it back, and the
invariants the code now enforces.

## 1. Why

On UNM-SRV01, heavy NetFlow + syslog ingress saturated the single PostgreSQL
instance: long-running queries held pool connections (max 20, 5 s acquire
timeout) while the telemetry worker ran up to 18 in-flight polls, and unrelated
SQL timed out — devices that were perfectly healthy got marked `offline` /
`degraded`. The high-volume time-series data (~278 GB of the ~287 GB total) now
lives on a second Postgres instance so control-plane queries never queue behind
telemetry ingestion again.

## 2. What moved (tier-2 tables)

Drizzle-declared (created by the filtered additive sync):

`telemetry`, `security_events`, `firewall_events`, `dns_query_events`,
`host_states`, `firewall_sessions`, `plugin_logs`, `plugin_metrics`,
`device_times`

Raw DDL (created by `db/tier2Ddl.ts` — drizzle-kit cannot express their
partitioning):

`flow_micro` (weekly RANGE), `flow_agg_5m` (weekly RANGE), `flow_agg_1h`
(weekly RANGE).

`security_events` is day-RANGE partitioned on `tsMs` on BOTH instances (the
core instance keeps a partitioned shell so rollback never loses the shape).

The 15 performance indexes on tier-2 tables are raw DDL (not declared in
`db/schema.ts`): `db.ts` keeps its inline copies for the core pool, and
`db/tier2Indexes.ts` (`TIER2_INDEX_DDL`) carries verbatim copies that
`initDbTelemetry()` runs on the tier-2 pool. `db.tier2Indexes.test.ts` pins the
two copies together (set equality on normalized SQL) — they can never drift.
`pg_trgm` is created on tier-2 explicitly (extensions are per-database; it
backs `idx_plugin_logs_message_trgm`).

## 3. What stays on core

Everything control-plane: `devices`, `networks`, `sites`, `users`, plugins,
plans/automations, secrets, settings, `ca_security_audit`, the
`flow_security_findings` / `flow_security_seen_dst` / `flow_security_seen_backfill`
baselines (low-volume, written by the flowSecurity worker), `log_rules`,
`reverse_dns_cache`, and all leader-election state.

## 4. The switch

One env var: **`DATABASE_URL_TELEMETRY`**.

- Unset / empty / whitespace → single-instance mode: `poolTelemetry IS pool`,
  `dbTelemetry IS db`. Behaviour is bit-identical to before the split, and no
  extra connections are opened. This is also the **rollback switch**: unset +
  restart and every query returns to the core instance (tier-2 data stays put
  until an operator drops it after a soak period).
- Set → tier-2 mode. The API boots a second pool (`poolTelemetry`, same
  `max`/`connectionTimeoutMillis` as core) and `initDbTelemetry()` creates the
  tier-2 schema on an EMPTY database: filtered additive sync (tier-2 tables
  only, under a dedicated advisory lock so core/tier-2 syncs never block each
  other) → flow-tier DDL → `security_events` partitioning → `pg_trgm` →
  indexes. Tier-2 bootstrap failure is FATAL (a half-created telemetry schema
  must not run silently); the tier-2 additive-sync pass itself is non-fatal
  (the raw DDL still runs afterwards).

No data migration is required — tier-2 starts empty and retention rebuilds
history naturally. Optional: carry over `flow_agg_1h` (the most expensive tier
to recompute) with a targeted `pg_dump --table=flow_agg_1h` while the worker is
paused.

## 5. Enabling (compose)

The `postgres-telemetry` service is behind the **`telemetry`** compose profile —
a default `docker compose up -d` never starts it.

```bash
# .env
DATABASE_URL_TELEMETRY=postgresql://unm:***@postgres-telemetry:5432/unm_telemetry

# start (profile activates postgres-telemetry; api picks up the env var)
docker compose --profile telemetry up -d api postgres-telemetry
```

Point the volume at an independent ZFS dataset/pool (`pgdata-telemetry`) —
independent disc arrays are the whole point. For non-compose deployments, just
set `DATABASE_URL_TELEMETRY` in the API's environment.

Verify after boot:

- API log: `[db] tier-2 DDL bootstrap complete.`
- `GET /v1/system/status` → `postgres.telemetry` nested snapshot (sizes,
  connections, partitions of the tier-2 instance). Single-instance payloads
  omit the field entirely.

## 6. Rollback

1. Unset `DATABASE_URL_TELEMETRY` (or set it empty) and restart the API.
2. Every query returns to core. The tier-2 volume keeps its data; drop it only
   after a soak period you are comfortable with.
3. Caveat: writes that landed on tier-2 while the split was active are NOT
   copied back — retention/rollups simply continue on core from that point.

## 7. Invariants the code enforces

- **No cross-instance SQL.** Zero drizzle joins exist anywhere; the two raw
  cross-table statements that used to span core+tier-2 were rewritten:
  - `devicePlugins.ts` `latestTelemetryForPairs`: the `device_plugins ⋈
    telemetry` LEFT JOIN LATERAL became pairs-from-core + `DISTINCT ON`
    latest-per-pair-from-tier-2 + in-process merge (semantics preserved: a
    pair with no snapshot gets no entry).
  - `flowSecurity.ts` seen-set backfill / window extension: distinct
    destinations are read from `flow_agg_5m/1h` (tier-2) and inserted into
    `flow_security_seen_dst` (core) via `unnest($1::inet[])`. Core-side
    atomicity (inserts + cursor in one transaction) is unchanged; a crash
    between the reads and the transaction re-scans the same chunk — the
    inserts are `ON CONFLICT DO NOTHING`, so re-runs are idempotent.
- **`batchedDelete` takes an explicit pool** (no default): every retention
  sweep targets either core (`diagnostic_runs`) or tier-2 (everything else);
  a silently wrong default would delete from the wrong database.
- **Leader election stays on core** for all workers (including the tier-2
  retention/flow workers) — exactly one beat in flight fleet-wide.
- **Structural pins**: `db.tier2Indexes.test.ts` (index DDL parity + wiring),
  `db.securityEventsPartitioning.test.ts` (shared converter, both pools),
  `db.telemetrySplit.test.ts` (env resolution), `schemaSync.onlyTables.test.ts`
  (filtered sync).

## 8. Operations notes

- **Backups**: two volumes → two backup targets. `pg_dump` each instance
  separately; the core dump is small (control plane), the tier-2 dump is the
  big one (and the most disposable — retention rebuilds it).
- **Workers page**: worker status/beats are unchanged (single status stream);
  the tier-2 instance's health is visible under `postgres.telemetry` in
  `GET /v1/system/status`.
- **MCP**: the API-facing tools are unchanged. The standalone `debug SQL` tool
  keeps its own `DATABASE_URL` pointed at the CORE instance — tier-2 data is
  not visible from there (by design); use psql on the loopback bind (5433) for
  tier-2 debugging.
- **Connection budget**: each instance gets its own `DATABASE_POOL_MAX`
  connections; size them independently (tier-2 absorbs the ingestion bursts).

## 9. App-log tier (Plan 3 — collected application logs)

The app-observability log tier collects per-application logs into three raw
DDL tables (`api/src/db/appLogPartitioning.ts`), deliberately **not** in the
Drizzle schema and **not** in the `TIER2_TABLES` allowlist — they are created
and maintained by their own partitioning code on **both** pools (core when the
split is off, tier-2 when `DATABASE_URL_TELEMETRY` is set; the ingest worker
and the read API both select the active pool exactly like the telemetry flow).

### Tables

| Table | Shape | Notes |
|---|---|---|
| `app_log_micro` | `RANGE("tsMs")` daily UTC-day partitions + DEFAULT | Raw normalized rows (14 columns). Indexes: BRIN `"tsMs"` (append-only monotonic time), btree (`"applicationId"`, `"tsMs"`) for the read API's per-app cursor queries. `id TEXT NOT NULL` (uuid) — **not** a PK: partitioned tables require any PK/unique to include the partition key. |
| `app_log_agg_5m` | 5-minute rollups | (applicationId, level) → `count`/`bytesSum` per window; upserted by the `appLogIngest` worker's 60 s `rollupWindow` pass (idempotent, max 24 h catch-up). |
| `app_log_agg_1h` | 1-hour rollups | Same shape, hourly windows. |

`app_log_cursors` (durable per-source watermarks for the collect worker:
`inode`/`offset` for file sources, `lastTsMs` for docker-stdout sources) lives
on **core** — it is small control-plane state, Drizzle-managed, keyed on the
stable application identity (`${applicationId}\u0000${sourceKey}`), never on
ephemeral inventory rows.

### Partition + retention semantics

- Partitions are whole UTC days (`dailyPartitionName`/`dailyPartitionDDL` in
  `partitioning.ts`); the DEFAULT partition catches out-of-range rows.
- Retention: whole expired UTC-day partitions are **DROPped** (the
  security_events 68 GB-backlog lesson — never row-by-row deletes for the
  bulk), with a batched delete (`"tsMs" < cutoff`) as the fallback for
  boundary-day and DEFAULT-partition rows that partition drops cannot remove.
  Raw logs 7 d, 5 m rollups 30 d, 1 h rollups 90 d — settings
  `appLogRetentionDays` / `appLogAgg5mRetentionDays` / `appLogAgg1hRetentionDays`
  (category `Retention`, 1–365 days).

### Ingest paths (three channels, spec §11.2)

1. **docker stdout** — `appLogCollect` worker (leader key **9037**, 15 s
   cadence) pulls `docker logs --tail N [--since tsMs]` through the workload
   access plane (`fetchWorkloadLogs` → plugin `/workload/logs`); cursor
   `lastTsMs` advances with the max parsed timestamp.
2. **file** — same worker pulls byte windows via `fetchWorkloadFiles`
   (SSH-slot plugins only; `docker exec … sh -c` stat+read inside the
   container namespace); cursor is (`offset`, `inode`) — an inode change
   (rotation/recreate) restarts from byte 0.
3. **push** — `POST /plugin/app-logs` (pluginAuth): apps push already-parsed
   entries; caps 500 entries/request, 8 KB message, 4 KB extra; rows carry
   NULL `deviceId`/`pluginId` (attribution by `applicationId` alone).
   **At-least-once, no dedupe key** (SD8) — a retrying sender may duplicate.

Lines are normalized by the catalog-declared parser (`logSources[].parser`:
`nginx-access` | `syslog` | `json` | `plain`) and enqueued into the bounded
in-memory queue drained by the `appLogIngest` worker (leader key **9036**),
which also runs the 60 s rollup pass and the retention sweep.

### Read path

`GET /applications/:id/logs` (permission **`applogs:read`**, distinct from
`apps:read`) — raw-SQL keyset pagination on `"tsMs" DESC` with a `before`
cursor; filters `from`/`to` (epoch ms or ISO), `level`, `q` (ILIKE, escaped);
limit default 100, cap 1000. The webapp renders it as the Logs section on the
Application Detail page (range selector 15 m/1 h/6 h/24 h + load-more).

### Scope decisions carried forward

- **SD1** — metrics collectors + telemetry storage mapping: deferred to a
  Plan 3b proposal (the profile `metrics` field is parsed but unconsumed).
- **SD3** — per-app ingest tokens for the push channel: not implemented (any
  valid plugin API key may push); hardening item.
- **SD4** — the docker plugin does not serve `/workload/files` (Engine API has
  no container-filesystem read); the SSH-slot plugins do. Upgrade path exists.
- **SD8** — no push dedupe key (`vendorEventId`-style): at-least-once only.
- **SD9** — no syslog listener (UDP/TCP 514); the push channel covers
  syslog-shaped sources via the `syslog` parser.