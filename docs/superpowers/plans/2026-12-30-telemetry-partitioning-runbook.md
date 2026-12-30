# Task 5 — Operator Runbook: telemetry daily partitioning + DROP retention

**Target:** tier-2 (telemetry) Postgres instance, after the telemetry-partitioning branch (Tasks 1–4) is deployed.
**Who:** the operator (user) executes everything — every `psql` command here runs on the appliance; the agent never runs prod SQL on your behalf.
**Nature:** checklist only — no code changes. Steps 1–4 are verifications; Steps 5–6 are decision points for the user, not automated steps. Nothing destructive is ever automated.

---

## Step 1 — Scope / deployment modes (read this FIRST — it decides whether the rest applies)

Telemetry partitioning is **boot-ensured ONLY in split-mode (tier-2)**. This runbook applies to tier-2 split installs **only**.

- **What the code does.** `ensureTelemetryPartitionsWithRetry` is wired into `initDbTelemetry()` (`api/src/db.ts:99`), and `initDbTelemetry()` early-returns at `api/src/db.ts:85` (`if (!isTelemetrySplit || poolTelemetry === pool) return;`). The split switch is `resolveTelemetrySplit` in `api/src/db/telemetrySplit.ts` — a non-empty, trimmed `DATABASE_URL_TELEMETRY` enables the split; unset/empty keeps single-instance mode where `poolTelemetry === pool`. That module is the source of truth; do not invent or guess env-var names beyond what it documents.
- **Single-instance deployments get NO boot-ensured telemetry partitioning.** `telemetry` stays a plain heap, and retention runs through the original batched-DELETE cutoff fallback (`workers/telemetryRetention.ts:227-232`, shape unchanged). That path is byte-identical to pre-change behavior: **correct, just not O(1) DROP**. Do not expect `telemetry_default` or daily partitions on such an install. The hourly sweep's horizon-ensure step (added 2026-12-30) is **relkind-gated** — it probes `pg_class.relkind` for `public.telemetry` each tick and only creates partitions when the table is `'p'` (partitioned). On a single-instance install the probe returns `'r'` (or fails), the ensure is skipped entirely, and no `CREATE TABLE … PARTITION OF` is ever issued — single-instance behavior is unchanged.
- **The contrast operators must not get wrong:** `security_events` and `app_log` partitioning **ARE** boot-ensured in ALL modes — the core path `initDbSteps` runs `ensureSecurityEventsPartitioningWithRetry` (`api/src/db.ts:2088`) and `ensureAppLogPartitioning` (`api/src/db.ts:2093`), and `initDbTelemetry()` re-runs the same functions against the tier-2 pool (`api/src/db.ts:92`/`:95`). **Telemetry is the deliberate exception**, scoped tier-2-only by the plan (`docs/superpowers/plans/2026-12-30-telemetry-partitioning.md`). There is **no single-instance parity** for telemetry partitioning — do not claim or assume it.
- [ ] **1.1 — Confirm your install is a tier-2 split before proceeding.** `DATABASE_URL_TELEMETRY` is set (non-empty) on the API service, and a dedicated telemetry Postgres container exists:

  ```bash
  docker ps --format '{{.Names}}\t{{.Image}}' | grep -i postgres
  ```

  Expect `<proj>-postgres-1` (core) and `<proj>-postgres-telemetry-1` (tier-2). If only the core container exists, **stop — this runbook does not apply**; your `telemetry` table keeps its plain-heap + batched-DELETE retention behavior, which is correct.

  All SQL in this runbook runs on the **tier-2 (telemetry) Postgres container**:

  ```bash
  docker exec -it <postgres-telemetry-container> psql -U unm -d unm
  ```

  (Prod's tier-2 DB may report its name as `unm` rather than `unm_telemetry` — confirm via `psql -l`, don't assume.)

---

## Step 2 — Pre-checks (before deploy)

- [ ] **2.1 — Record the current `telemetry` size + row count** on the tier-2 instance. This is your conversion baseline:

  ```sql
  SELECT c.reltuples::bigint AS approx_rows,
         pg_size_pretty(pg_total_relation_size(c.oid)) AS size
  FROM pg_class c WHERE c.relname = 'telemetry';
  ```

  Record the values + timestamp here: rows ≈ …, size ≈ … .

- [ ] **2.2 — Understand the conversion's cost profile** (no action needed, just knowledge):
  - **NO disk headroom needed — there is no data copy.** Conversion renames the existing heap aside (`ALTER TABLE telemetry RENAME TO telemetry_pre_partition`, `api/src/db/telemetryPartitioning.ts:74`) and creates an **empty** partitioned parent. The old rows stay exactly where they are, under the new name. (Same security_events precedent.)
  - **The rename takes a brief ACCESS EXCLUSIVE lock** on `telemetry`. In practice it is sub-second (a catalog-only operation), but it must wait for in-flight queries to finish — **run the deploy in a low-traffic window** (no poll bursts, no heavy history scans) to be safe.
  - **Best-effort by design:** if the rename is blocked by an unexpected long lock, the ensure logs `[db-telemetry] telemetry partition conversion skipped: …` and the plain table stays in place — boot continues and retention keeps working via the batched-delete fallback. A skipped conversion is not a failure; it just means the conversion didn't happen this boot (it will be retried on the next boot).

---

## Step 3 — Deploy + verify

- [ ] **3.1 — Normal deploy** (image rebuild + restart). No special flags.

- [ ] **3.2 — Watch the API boot logs for `[db-telemetry]` lines** (API console lines are not queryable via MCP — read the api container's logs on the host):

  ```bash
  docker logs -f <api-container> 2>&1 | grep --line-buffered '\[db-telemetry\]'
  ```

  | Log line (verbatim) | Level | Meaning / action |
  |---|---|---|
  | `[db-telemetry] telemetry converted to a partitioned table — previous data kept in telemetry_pre_partition (inspect, then DROP TABLE when satisfied)` | log | Conversion happened. Proceed to 3.3. |
  | `[db-telemetry] freed stranded index <name> (was owned by <table>) — renamed to <name>_pre_partition; recreating on the partitioned parent` | log | The conversion freed a stranded heap index (rename-aside) so the parent's `CREATE INDEX IF NOT EXISTS` lands on the partitioned parent. Expected on converted installs; benign. |
  | `[db-telemetry] failed to free stranded index <name> — the partitioned parent may stay un-indexed: …` | warn | A free failed (probe/rename error). Boot continues, but the parent may lack that index — investigate (the next boot retries the free; the hourly sweep does NOT re-run index conversion). |
  | `[db-telemetry] telemetry partition conversion skipped: …` | warn | Rename was blocked (lock) — plain table stays; retention fallback still works. Re-run the deploy later or investigate the lock holder; not urgent. |
  | `[db-telemetry] telemetry partition ensure attempt <n>/<attempts> failed: …` | warn | A retry is in flight (6 attempts, backoff 10 s/30 s/60 s/120 s/300 s ≈ 8.5 min total). A few followed by success are acceptable (e.g. the telemetry container started after the API). |
  | `[db-telemetry] telemetry partition ensure gave up after <attempts> attempts (hourly sweep will retry): …` | warn | Boot gave up — **the hourly sweep is the recovery safety net**: since 2026-12-30 each sweep tick runs a relkind-gated, best-effort horizon-ensure that recreates missing `telemetry_default` + daily partitions today..today+2 (only when `telemetry` is partitioned). Boot never dies on this. Verify the next sweep's outcome (re-run 3.3/3.5 after the next hourly beat). |
  | `[db-telemetry] skipped partition <name>: …` | warn | Per-day tolerance (a concurrent instance won the race, or rows sit in DEFAULT). Later days are still created. Acceptable. |

- [ ] **3.3 — `telemetry` is now a partitioned table** (`relkind = 'p'`):

  ```sql
  SELECT c.relkind FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public' AND c.relname = 'telemetry';
  ```

  **Expected:** `p`. (On a single-instance install this check is out of scope — see Step 1.)

- [ ] **3.4 — `telemetry_pre_partition` exists with the old rows intact:**

  ```sql
  SELECT c.reltuples::bigint AS approx_rows,
         pg_size_pretty(pg_total_relation_size(c.oid)) AS size
  FROM pg_class c WHERE c.relname = 'telemetry_pre_partition';
  ```

  **Expected:** roughly the Step 2.1 baseline (no data was copied or moved — the rename preserved everything).

- [ ] **3.5 — Partition layout looks right.** Daily partitions are named `telemetry_YYYYMMDD` (UTC day) with ISO-8601 bounds; the ensure pre-creates **today through today+2** (horizon 2 days, `api/src/db/telemetryPartitioning.ts:34` — `DEFAULT_HORIZON_DAYS`), plus `telemetry_default` as the safety net for clock-skew/anomalous `collectedAt` values:

  ```sql
  SELECT c.relname AS partition_name
  FROM pg_inherits i
  JOIN pg_class p ON p.oid = i.inhparent
  JOIN pg_class c ON c.oid = i.inhrelid
  WHERE p.relname = 'telemetry' AND c.relkind = 'r'
  ORDER BY 1;
  ```

  **Expected:** `telemetry_default` plus `telemetry_<today>` … `telemetry_<today+2>` (plus any not-yet-expired older days). The hourly sweep's horizon-ensure now **maintains** this set: each tick it recreates any missing member of {DEFAULT, today..today+2} (relkind-gated, best-effort — see Step 4.1), so a gap here heals within the hour instead of waiting for the next restart. Days beyond today+2 only ever appear as *older, not-yet-expired* days; a missing today+1/today+2 within the hour of a beat is the anomaly to investigate.

- [ ] **3.6 — New snapshots land in today's daily partition within one poll beat.** After the next telemetry poll completes (≤ one poll interval), the count for today's partition must be > 0 (substitute today's UTC date, e.g. `20261230`):

  ```sql
  SELECT count(*) FROM telemetry_20261230;
  ```

  **Expected:** growing count within one poll beat of the deploy. Zero after several poll beats = investigate (check the poll worker's health; confirm the partition exists per 3.5).

- [ ] **3.7 — `telemetry_default` stays at 0 rows** after a day under normal operation:

  ```sql
  SELECT count(*) FROM telemetry_default;
  ```

  **Expected:** 0. A non-zero count means some device's `collectedAt` falls outside every daily range (clock skew / malformed timestamp) — those rows are still safely stored and the retention fallback deletes them past the cutoff, but a growing DEFAULT is worth investigating.

- [ ] **3.8 — Read paths unchanged.** The per-device history endpoint (`GET /devices/:id/telemetry`, `api/src/routes/devices.ts:1647-1679`) and every other query work without modification — partitioning is transparent (same columns). Index names `idx_telemetry_collected_at` / `idx_telemetry_device_plugin_collected` are preserved: because PG keeps index names across a table rename, the conversion first **frees the stranded heap indexes** (ownership probe on `pg_indexes`, then rename-aside to `<name>_pre_partition` on `telemetry_pre_partition`, `api/src/db/telemetryPartitioning.ts` step (f)) before recreating both indexes **on the partitioned parent** — so the parent actually carries them (partitioned indexes propagate to all partitions). Spot-check one device's history plot in the webapp. (Note: the firewall-states telemetry query lives in `api/src/routes/networks.ts:2041` — a different endpoint; do not confuse the two when checking citations.)

---

## Step 4 — Retention verification (beats in the first ~24–48 h; DROP lines only from ~day 8+)

Retention semantics are **unchanged**: setting `telemetryRetentionDays` (default **7**, env `TELEMETRY_RETENTION_DAYS`), hourly sweep, leader-gated, first sweep immediate. A day is dropped only when the **whole day** is past the cutoff (`dayStart + DAY_MS <= cutoffMs`) — a partially expired day is kept, and its expired rows go through the batched-DELETE fallback instead (`api/src/workers/telemetryRetention.ts:71-94`). Since 2026-12-30 each tick ALSO runs the relkind-gated, best-effort horizon-ensure (`telemetryRetention.ts:120-186`): missing `telemetry_default` + daily partitions today..today+2 are recreated (only when `telemetry` is partitioned), so the boot message "hourly sweep will retry" is now literally true.

- [ ] **4.1 — What to expect, and when.** Watch the API logs (grep `[telemetry-retention]`).
  - **First ~24–48 h: ZERO drop lines are EXPECTED — this is correct, not a failure.** With the default 7-day retention and a today..today+2 horizon, no partition can cross the cutoff inside this window: a partition for day `D` is only dropped once `now >= D + (telemetryRetentionDays + 1) days`, i.e. the earliest drop line appears ~8–9 days after the deploy that created it. In this window verify instead: (a) `beatsCompleted` incrementing hourly with `beatErrors` 0 (4.2); (b) the horizon is maintained — after each tick, the partition list from 3.5 still contains `telemetry_default` + today..today+2 (gaps heal within the hour now); (c) rare tolerated warnings `[telemetry-retention] skipped partition <name>: …` (a concurrent ensure won the race, or DEFAULT holds rows for that range) are acceptable.
  - **From ~`telemetryRetentionDays + 1` days (~day 8 with defaults) onward:** each sweep logs, once per expired day:

    ```
    [telemetry-retention] dropped expired partition telemetry_YYYYMMDD (<k> day(s) past retention)
    ```

  - Also normal at any time: `[telemetry-retention] swept N snapshot(s)` (the batched-DELETE fallback firing for boundary-day / DEFAULT rows — right after conversion the parent is empty, so expect this rarely until old days age past the cutoff), `[telemetry-retention] partition horizon ensure failed (continuing with drops + batched delete): …` and `[telemetry-retention] partition drops failed (falling back to batched delete): …` (best-effort steps failed — the fallback then enforces retention anyway; investigate if persistent), and — only on a plain-heap install or catalog trouble — `[telemetry-retention] telemetry relkind probe failed — horizon ensure skipped: …`.

  `telemetry_default`, `telemetry_pre_partition` and malformed names are **never** dropped by the sweep — by design (they parse to null in `partitionNameDayStartMs`).

- [ ] **4.2 — `beatErrors` stays 0** on the `telemetryRetention` worker entry in `get_system_status` (`workers.telemetryRetention`: `beatsCompleted` incrementing hourly, `beatErrors` not growing, `lastBeatDurationMs` > 0). A stalled `beatsCompleted` or growing `beatErrors` is the failure signature — investigate before proceeding.

- [ ] **4.3 — History endpoint still serves per-device history** (repeat the Step 3.8 spot-check a day later — now against *partitioned* data. The per-device index `idx_telemetry_device_plugin_collected` lives **on the partitioned parent** — the conversion freed the stranded heap copy and recreated it there, so the endpoint is served by the parent's partitioned index across all daily partitions, not by a seq-scan).

---

## Step 5 — Heap lifecycle (USER DECISION POINT — never automated)

The pre-conversion heap (`telemetry_pre_partition`) is preserved for inspection/rollback. Dropping it is **your decision** — nothing in this runbook or the code will drop it for you.

- **The heap's indexes were renamed aside during conversion:** PG keeps index names across a table rename, so the conversion frees the stranded names before recreating them on the partitioned parent — the heap's `idx_telemetry_collected_at` / `idx_telemetry_device_plugin_collected` now live on `telemetry_pre_partition` as **`idx_telemetry_collected_at_pre_partition` / `idx_telemetry_device_plugin_collected_pre_partition`** (rename-aside, `api/src/db/telemetryPartitioning.ts` step (f)). Those `_pre_partition` indexes stay on the heap until you DROP the table (5.2) — dropping the heap removes them with it; the parent's own indexes are unaffected.
- **Accepted tradeoff (know this before deciding):** pre-conversion rows **inside the retention window** stop being live-queryable via the history endpoint once converted — the endpoint reads the partitioned parent, which was created empty. If you need a pre-conversion row, it is still in `telemetry_pre_partition` — query it directly.
- **The heap is NOT aged by retention — correct a common misconception:** the batched-DELETE fallback targets the partitioned parent `telemetry` only; it does **not** touch the detached `telemetry_pre_partition`. Post-conversion the old heap is a **frozen snapshot**: it keeps every row it held at conversion time (including rows already past the retention cutoff) until you DROP it manually (5.2). Nothing in the sweep, the boot ensure, or the fallback will ever shrink or delete it.
- [ ] **5.1 — Inspect `telemetry_pre_partition`** (size, oldest/newest `collectedAt`) whenever you're ready:

  ```sql
  SELECT min("collectedAt") AS oldest, max("collectedAt") AS newest,
         pg_size_pretty(pg_total_relation_size('telemetry_pre_partition')) AS size
  FROM telemetry_pre_partition;
  ```

- [ ] **5.2 — When satisfied, the operator DROPs it manually** (only you decide when; run during a quiet window). **First confirm you are dropping the DETACHED heap, not the live table:**

  ```sql
  -- Must show telemetry = 'p' (partitioned, live) and telemetry_pre_partition = 'r' (heap, detached):
  SELECT relname, relkind FROM pg_class
  WHERE relname IN ('telemetry', 'telemetry_pre_partition') AND relnamespace = 'public'::regnamespace;

  DROP TABLE telemetry_pre_partition;
  ```

  ⚠️ Never drop `telemetry` itself — the command above must name `telemetry_pre_partition` exactly. Record the decision + date here: …

---

## Step 6 — Rollback (prefer forward-fix once new partitions have days of data)

If conversion must be undone:

1. Rename the partitioned parent aside:

   ```sql
   ALTER TABLE telemetry RENAME TO telemetry_partitioned;
   ```

2. Rename the heap back:

   ```sql
   ALTER TABLE telemetry_pre_partition RENAME TO telemetry;
   ```

   Boot/restart afterwards; the relkind probe then sees `'r'` again and the (best-effort) conversion may re-run on the next boot — that is expected and harmless if you intend to retry the forward path.

- **Honest caveat:** rows written **AFTER** conversion live in the partitioned parent's daily partitions — they would leave live queries until re-imported into the restored heap. The rollback restores the *old* table, not a merged view of both.
- **Prefer forward-fix over rollback** once new partitions have days of data: by then the partitioned table is the live one, retention is working via O(1) DROPs, and rolling back strands days of new snapshots. Rollback makes most sense immediately after a bad conversion (e.g. Step 2.2's blocked-rename suspicion turned out real).
- [ ] **6.1 — Record whether rollback was needed and why:** …

---

## Sign-off

| Step | Result | Notes |
|---|---|---|
| 1 — Tier-2 split confirmed (runbook applies) | | |
| 2 — Pre-checks recorded (baseline size/rows) | | |
| 3 — Deploy + partitioning verified | | |
| 4 — Retention beats clean; DROP lines from ~day 8+ (zero in first 24–48 h is expected) | | |
| 5 — Heap decision (kept / dropped) | | |
| 6 — Rollback needed? | | |
