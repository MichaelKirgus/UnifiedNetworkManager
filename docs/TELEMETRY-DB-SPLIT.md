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