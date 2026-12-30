# Task 6 — Prod Verification Runbook: security_events retention hardening

**Target:** KIRGUSBANDE prod, after the retention-hardening branch (Tasks 1–5) is deployed.
**Who:** the operator (user) executes everything; the agent may re-run the read-only status/SQL checks on request.
**Nature:** checklist only — no code changes. Steps 1–4 are verifications; Steps 5–6 are decision points for the user, not automated steps.

**Precondition:** the deployed image contains the uncommitted Tasks 1–5 work (worker skip counters + `skippedOverlaps`, bounded-tx retention sweep, batched-delete timeouts, status fields `postgres.telemetry.securityEventsDefault` + `workers[].skippedOverlaps`, boot-time ensure with bounded retries). If the deploy predates that work, stop and deploy it first.

Work through the steps in order. Record results next to each checkbox (✅ / ❌ + note).

---

## Step 1 — Confirm the 2026-12-29/30 manual remediation landed on tier-2

All SQL in this step runs on the **tier-2 (telemetry) Postgres container**, not the core one.

- [ ] **1.1 — Locate the containers.** Postgres is not published to the host (compose-internal networking only):

  ```bash
  docker ps --format '{{.Names}}\t{{.Image}}' | grep -i postgres
  ```

  Expect `<proj>-postgres-1` (core) and `<proj>-postgres-telemetry-1` (tier-2). Prod's tier-2 DB may report its name as `unm` rather than `unm_telemetry` — confirm via `psql -l`, don't assume. Enter the telemetry container:

  ```bash
  docker exec -it <postgres-telemetry-container> psql -U unm -d unm
  ```

- [ ] **1.2 — Partition list via `pg_inherits` shows `security_events_20261220…20261231`:**

  ```sql
  SELECT c.relname AS partition_name
  FROM pg_inherits i
  JOIN pg_class p ON p.oid = i.inhparent
  JOIN pg_class c ON c.oid = i.inhrelid
  WHERE p.relname = 'security_events' AND c.relkind = 'r'
  ORDER BY 1;
  ```

  **Expected:** `security_events_default` plus the daily partitions `security_events_20261220` through `security_events_20261231` — the end bound shifts with the execution date: the boot ensure creates partitions up to 2 days ahead (LOOKAHEAD_DAYS=2) and the hourly sweep adds new days, so at execution time expect every day from 20261220 through today+2; days past 20261231 up to today+2 are EXPECTED, not anomalies.

  **Note (expected-tolerance caveat):** any day whose range still holds rows in `security_events_default` cannot be created and will be *skipped* — you will see `[security-event-retention] skipped partition <name>: DEFAULT still holds rows for this range` in the sweep logs (and `[db] security_events skipped partition <name>: …` at boot). A missing past day while the backlog sits in DEFAULT is the designed tolerance behavior, **not** a regression; it appears in this list once its rows drain. Future days (today+1, today+2) must be present — their absence is a real failure.

- [ ] **1.3 — Index-validity check returns empty** (catalog-only, instant):

  ```sql
  SELECT c.relname AS index_name, i.indrelid::regclass AS on_table
  FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
  WHERE c.relname LIKE 'security_events%' AND NOT i.indisvalid;
  ```

  **Expected:** zero rows.

  **If any row is returned:** `REINDEX TABLE security_events_default;` — ⚠️ **slow on 67 GB, and it blocks writes to DEFAULT while running** (it rebuilds the GIN indexes too). Run it only in a quiet window, after any stuck-query cleanup, and never during ingest peaks.

- [ ] **1.4 — Record the `security_events_default` size as the drain baseline.** Preferred source is the new status field (Task 4): `get_system_status` → `postgres.telemetry.securityEventsDefault` → `{ approxRows, sizeBytes }`. Cross-check with SQL if needed:

  ```sql
  SELECT c.reltuples::bigint AS approx_rows,
         pg_size_pretty(pg_total_relation_size(c.oid)) AS size
  FROM pg_class c WHERE c.relname = 'security_events_default';
  ```

  Record the baseline value + timestamp here — Step 5 measures the drain rate against it. If `securityEventsDefault` is absent from the status payload there are two causes: the probe failed (look for a `[status]`/warn line in the API logs), or the DEFAULT partition row is missing — in the latter case the field disappears SILENTLY (no warn is emitted); confirm via the Step 1.2 `pg_inherits` list. Either way, resolve before proceeding.

---

## Step 2 — Deploy and watch boot

- [ ] **2.1 — Normal KIRGUSBANDE deploy** (image rebuild + restart). No special flags.

- [ ] **2.2 — Watch the API boot logs for `[db] security_events` lines.** API console lines are **not** queryable via MCP (`get_logs_unified` has no `source=app`) — read the api container's logs on the host:

  ```bash
  docker logs -f <api-container> 2>&1 | grep --line-buffered '\[db\] security_events'
  ```

  Grep for these exact lines and interpret:

  | Log line (verbatim) | Level | Meaning / action |
  |---|---|---|
  | `[db] security_events partition ensure attempt <n>/<attempts> failed: …` | warn | A retry is in flight (up to 6 attempts, backoff 10 s/30 s/60 s/120 s/300 s ≈ 8.5 min total). **No `attempt … failed` lines unless the telemetry pool was genuinely late** (e.g. the telemetry container started after the API). A few, followed by success, are acceptable. |
  | `[db] security_events partition ensure gave up after <attempts> attempts (hourly sweep will retry): …` | error | Boot gave up — **the hourly sweep is the safety net**. If this appears, verify the next sweep's ensure completed: partitions present (re-run the Step 1.2 query after the next hourly beat). Boot never dies on this; the API stays up. |
  | `[db] security_events skipped partition <name>: …` | warn | Per-day tolerance: this day's range still holds rows in DEFAULT (or a concurrent ensure won the race). Later days are still created. Expected while the backlog exists — see Step 1.2 note. |

- [ ] **2.3 — Confirm boot did not fail** and the API came up healthy (normal deploy smoke checks).

---

## Step 3 — Watch three hourly sweeps

Over the next ~3 hours, check `get_system_status` (parse the spilled response from cache; do not hammer a saturated instance) and the API logs.

- [ ] **3.1 — `securityEventRetention` `beatsCompleted` incrementing** — one increment per hour, like clockwork. A stalled counter is the original wedged-sweep signature.

- [ ] **3.2 — Beat durations > 0, or skips visible.** The `securityEventRetention` worker entry shows `lastBeatDurationMs` > 0. If the delete guard is held by a long batch, the skip is now **visible** as `skippedOverlaps: { total, consecutive }` on the worker entry — **no more silent 0 ms beats**. A small `total` during a long delete batch is fine; `consecutive >= 3` is the threshold that also trips the `[status] security_events DEFAULT partition growing / retention sweeps skipping — investigate` warning.

- [ ] **3.3 — No `57014` in the logs.** Grep the API logs for `57014` / `canceling statement due to statement timeout`. A 57014 means a delete batch exceeded its 120 s `statement_timeout` and aborted loudly (roll back, guard released, retry next beat) — usually a missing/invalid `tsMs` index seq-scanning DEFAULT. Re-check Step 1.3 and investigate; do not ignore.

- [ ] **3.4 — DEFAULT size stable or shrinking.** `postgres.telemetry.securityEventsDefault.sizeBytes` vs the Step 1.4 baseline: flat or decreasing = the batched delete is keeping up. Growing = note the rate for Step 5.

- [ ] **3.5 — Status shows `securityEventsDefault`.** The field is present in the `postgres.telemetry` sub-object on every status snapshot (it is omitted only if the probe query fails — then a warn is logged).

- [ ] **3.6 — Sweep log lines look healthy:** existing `[security-event-retention] swept N row(s)` / `dropped expired partition …` lines present; skip warns only as described in 3.2.

---

## Step 4 — MAIL04 arrival check (the original ask)

- [ ] **4.1 — One `get_security_events` call** with exactly:

  - `deviceId`: `589688ae-729c-4860-8c86-375db11691a1` (MAIL04)
  - window: **last hour** (omit `from`/`to`, or set `from` = now − 1 h, `to` = now)
  - page size **20** (MCP parameter `limit: 20`)
  - **no search filter** (omit `search`)

- [ ] **4.2 — Confirm the generic-ssh logSources tail rows arrive:** rows for MAIL04 with `appname`/`facility` from the generic-ssh syslog source, timestamped within the last hour.

- [ ] **4.3 — ⚠️ Do not retry on timeout** (each abandoned call leaves a 5-9 min server-side query — skill `unm-log-collection` pitfall); diagnose via status instead. If the call times out, **stop**, read `get_system_status` (`postgres.telemetry`: cacheHitRatio, waitEvents, long-running queries; `workers.securityEventRetention`), and only re-call once the status shows the tier is healthy.

---

## Step 5 — Backlog decision (user decision point, after 24–48 h)

Not an automated step — decide **with the user** against the measured drain rate.

- [ ] **5.1 — Measure the drain rate:** compare `postgres.telemetry.securityEventsDefault.sizeBytes` now against the Step 1.4 baseline (and against 24 h ago).

- [ ] **5.2 — Choose one:**
  - **Accept natural drain:** if the index-driven batched delete is draining DEFAULT at an acceptable rate, let retention finish naturally (~7–10 days for the in-window rows to age past the cutoff). No action.
  - **Manual per-day drain:** if not, schedule a manual per-day drain during a quiet window:

    ```sql
    INSERT INTO security_events_20261223 SELECT … WHERE "tsMs" …;
    DELETE FROM security_events_default …;
    ```

    (per-day, one statement per `psql -c` — a bundled multi-statement `-c` runs as one transaction and the first failure rolls back later days; see skill `unm-release-prod` → `prod-db-partition-repair`.)

- [ ] **5.3 — Record the decision and the measured rate** here: …

---

## Step 6 — Housekeeping (decision points)

- [ ] **6.1 — Drop the core-DB `security_events_pre_partition` (32 kB) when convenient** — it survived the 2026-12-29/30 cleanup. It lives on the **core** pool (the decoy copy — never touch tier-2's live table); confirm the data is not needed before dropping, and never drop `security_events` itself.

- [ ] **6.2 — Audit the `flow_agg_*` tier** (`workers/flows.ts` ensure/drop family): autovacuum lagging since 2026-12-19 with 13–17% dead tuples on `flow_agg_5m_*` — same disease family, earlier stage. **File as follow-up if the user agrees.**

- [ ] **6.3 — Webapp: consider surfacing `skippedOverlaps` / `securityEventsDefault` on the Workers page** (out of scope here — status API + logs are the MVP signals). Decision for the user; not part of this verification.

---

## Sign-off

| Step | Result | Notes |
|---|---|---|
| 1 — Remediation landed on tier-2 | | |
| 2 — Deploy + boot clean | | |
| 3 — Three healthy sweeps | | |
| 4 — MAIL04 events arriving | | |
| 5 — Backlog decision | | |
| 6 — Housekeeping decisions | | |
