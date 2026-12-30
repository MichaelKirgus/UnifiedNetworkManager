# Database Scaling Roadmap — Big-Environment Optimization

> Program spec approved by the user 2026-12-30 ("Start with the recommended sequence").
> Each step gets its own plan under `docs/superpowers/plans/` and ships as its own PR.

## Problem

Retention currently means "keep everything online." With long retention the database
(and its indexes, WAL, vacuum load, and backup size) grows with the retention window,
while host physical memory — already shared with the ZFS ARC and ~33 app containers —
has limits. The fastest-growing table makes this acute:

- **telemetry**: one row per plugin assignment per poll beat (~10 KB with metrics +
  descriptors). The code's own estimate: 200 devices × 2 plugins at a 30s beat writes
  ~1.15M rows/day, tens of GB/month. Retention today is a cutoff **DELETE** sweep
  (`workers/telemetryRetention.ts`) — VACUUM pressure, bloat and backup size degrade
  over months. Same failure class as the 2026-12 security_events incident (DEFAULT
  partition at ~134M rows / ~68 GB, pool starvation).

## Guiding principle

**Memory need must track the HOT WINDOW, not total history.** Retention length should
become a disk/archive cost, not a RAM cost. Tiering + partition pruning + small indexes
achieve this; brute-forcing shared_buffers does not.

## Current state (verified in code, 2026-12-30, at v0.40.0)

| Data | Partitioning | Retention | Verdict |
|---|---|---|---|
| flows (micro/agg5m/agg1h) | weekly ✓ | DROP partition — O(1) ✓ (7d/30d/180d) | the model pattern |
| app_logs | tier-2 ✓ | 3-tier settings ✓ (7d/30d/agg) | good |
| security_events | daily ✓ | batchedDelete, hardened 2026-12-30 (PR #415) | works; delete-path cost ∝ rows |
| **telemetry** | **none** | cutoff DELETE (hourly) | ⚠️ this plan (Step 1) |
| plugin_logs / firewall_events / dns_query_events / host_states / plugin_metrics | none | cutoff DELETE workers | 15 B-tree indexes + 1 GIN-trigram (Step 3) |

## The sequence

1. **Telemetry partitioning + DROP retention** — this program's first plan:
   `2026-12-30-telemetry-partitioning.md`. RANGE-partition `telemetry` by UTC day on
   the TEXT `collectedAt` column; retention drops whole expired days (O(1)) with the
   batched-delete kept as fallback for the DEFAULT partition and unconverted heaps.
2. **Archive tier before the DROP** — export expired partitions (per-partition
   COPY/pg_dump, zstd), land on a NAS dataset or the file-repo plugin, record a small
   manifest (range → file, sha256), then DROP. Rare forensic queries re-ATTACH a
   partition or query dumps out-of-band (DuckDB/psql). Turns "365-day retention" from
   365 days online into e.g. 30 days online + 335 days archive; shrinks backups to the
   hot window. Applies to flows (whose 180d ceiling + permanent DROP has no recall
   path today) and every partitioned table.
3. **Index diet + BRIN** — BRIN on the `tsMs`/`collectedAt` columns of append-only
   tier-2 tables (~1000× smaller than B-tree, cache-resident, fast for time-range
   scans on time-ordered data); keep composite `(deviceId, ts)` B-trees only where
   per-device point lookups are hot; evaluate whether the `plugin_logs` GIN-trigram
   can live with a partition-pruned scan of recent data instead.
4. **Capacity visibility** — extend the shipped footprint probe + `stats.ts` partition
   listing to every partitioned table: per-table size (`pg_total_relation_size`),
   GB/day growth rate, DEFAULT-partition alert, archive lag.
5. **Host memory discipline** — budget on the 512GB TrueNAS host: ZFS ARC +
   `shared_buffers` + `work_mem`×connections + containers; honest
   `effective_cache_size`; `wal_compression=on`; fillfactor ~90 on append-only
   partitions; per-partition autovacuum scale factors. After Steps 1–3 the PG
   footprint stays near-constant regardless of retention length.
6. **Structural, only if a single PG stops sufficing** — read replica to offload
   long-window analytics; ClickHouse sink for flows/logs analytics (columnar, 10–20×
   compression, SQL over billions of rows on modest RAM); or TimescaleDB to replace
   hand-rolled partitioning with native compression/retention policies. Steps 1–5
   should buy years before these pay off.

## Step 1 key decisions (binding for the plan)

- **Partition key: TEXT `collectedAt`, RANGE by UTC day.** ISO-8601 strings compare
  lexicographically = chronologically (the retention worker already relies on exactly
  this). No schema change to the hot insert path, no backfill, no new column.
- **No-copy conversion (security_events precedent, `db/securityEventsPartitioning.ts:36-59`):**
  relkind-gated best-effort rename of the plain heap to `telemetry_pre_partition`,
  partitioned parent created EMPTY, fills from the next ingest beat. Old heap kept for
  inspection/rollback; the operator decides when to DROP it (runbook step, never
  automated). Rows written before conversion that fall inside the retention window stop
  being live-queryable via the history endpoint — accepted tradeoff, documented in the
  runbook; rows past retention were doomed by the retention setting anyway.
- **Tier-2 pool only** (`poolTelemetry`): all DDL, ensure, and retention on the tier-2
  instance; the core pool is untouched.
- **Retention semantics unchanged:** `telemetryRetentionDays` (default 7, env
  `TELEMETRY_RETENTION_DAYS`), hourly sweep, leader-gated, first sweep immediate.
  A day is dropped only when the WHOLE day is past the cutoff — never a partially
  expired day.
- **Retry contract identical to security_events:** 6 attempts, delays
  [10s, 30s, 60s, 120s, 300s]; final failure resolves (warn) — the hourly sweep is the
  safety net.

## Out of scope for Step 1

Steps 2–6 (each gets its own plan after this ships). Also out: schema changes to
`db/schema.ts` (it describes the pre-conversion heap form — house precedent), changes
to the history endpoint or any read path, the core-pool instance, and any prod action
beyond what the runbook hands to the operator.