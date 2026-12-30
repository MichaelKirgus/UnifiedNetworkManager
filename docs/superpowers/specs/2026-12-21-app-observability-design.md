# App Observability Layer — Design Spec

**Date:** 2026-12-21
**Status:** Draft for review
**Author:** Hermes (unm-dev) + user brainstorm
**Scope:** UNM core API, plugin-sdk, webapp, host plugins (docker, ix-truenas, generic-ssh), new vendor plugins, tier-2 telemetry DB

---

## 1. Intent & Problem

UNM models physical devices and treats the containers/VMs running on them as
**ephemeral inventory rows** — not first-class entities. Consequences today:

- To "manage" a workload you either create a full **device** entry per
  container/VM, or you have no handle on it at all.
- There is **no stable per-app identity**: the `containers` / `vms` tables are
  delete-on-absent per poll (`api/src/db/schema.ts` `containers`, PK
  `(deviceId, pluginId, name)`), so nothing durable can hang off them.
- There are **no per-app credentials** — every action re-resolves the *host's*
  credentials, never the app's own (NPM auth, a Postgres superuser, Nextcloud
  occ).
- There is **no deep observability** for exposed apps: no health validation, no
  access logs, no security insight. Nextcloud is reachable from the network but
  UNM only sees the container's rsyslog line — nothing about *who* uses it or
  whether it is healthy.
- Collecting in-app logs (e.g. nginxproxymanager's per-domain access logs)
  would otherwise require **modifying the Docker image**, which is out of scope.

**Goal:** a generic **app-observability layer** that gives applications stable
identity, auto-seeds them from a configurable catalog of common images, and
provides health + access-log + security insight — **without touching app images**
and **without putting vendor logic in core**.

---

## 2. Goals / Non-Goals

**Goals**

- Stable application identity, decoupled from ephemeral container/VM rows.
- Auto-seed from container/VM inventory matched against a **user-editable**
  catalog (image matchers → declared capabilities). Not static.
- Health validation, access logs, and security insight for workloads.
- High-volume log ingest (multi-GB/hour in big environments) with tiered
  retention.
- Reuse existing UNM machinery: tier-2 Postgres, logRules/Sigma detection,
  plan/2FA write path, capability gating, telemetry ingest, secrets.

**Non-Goals**

- **No Docker image modification.** Collection is volume / network / sidecar only.
- **No vendor-specific logic in core.** New management surfaces ship as plugins.
- Not a replacement for container/VM lifecycle (start/stop/deploy stays in host
  plugins).
- Not full APM: metrics + logs + health only. No distributed tracing, no
  profiling.
- v1 does **not** track an app across hosts (see §12 limitations).

---

## 3. Constraints (verbatim — repo + user rules)

- **Tier-2 Postgres** for high-volume time-series (`DATABASE_URL_TELEMETRY`);
  core stays control-plane. Unset env = single-instance rollback.
- **Partitioning:** RANGE on time, BRIN on the time axis, retention =
  `DROP PARTITION`, append-only ingest (no per-row uniqueness on hot paths).
  Pattern lifted from the flow tier (`api/src/db/tier2Ddl.ts`,
  `workers/flows.ts`).
- **Schema convention:** UNM Drizzle schema uses `text` columns for ids,
  ISO-8601 timestamps, JSON (`'{}'`), and arrays (`'[]'`) — 858 `text(` uses vs
  3 `jsonb(`, 2 `timestamp(`, 0 `uuid(`. New tables follow this. New tables in
  `api/src/db/schema.ts` are auto-created by the runtime additive sync
  (`schemaSync.generateSchemaDdl` → `drizzle-kit generate` → idempotent apply);
  **no migration files to commit.**
- **Layering (user rule):** new management surfaces ship as vendor-specific
  plugins; generic abstractions live in canonical intent schemas + SDK + webapp;
  shared packages are extracted only on the **second** consumer.
- **Write path:** all writes go through the canonical write path → plan → 2FA →
  `<domain>:write`. Reads may be declarative.
- **Never hang durable state on ephemeral inventory rows.**
- **Test doctrine (repo):** no supertest/HTTP layer. Pure logic pinned by jest
  unit tests; route handlers tested via exported handler seams with fake
  req/res; `tsc` for typecheck.
- **Git:** stage files explicitly by path (never `git add -A`); commit/push only
  on explicit authorization.
- **No web search/extract backend** in this environment — app-specific facts
  (NPM log paths, NPM API shape) must be confirmed against a real instance
  during implementation.

---

## 4. Converged Approach — four load-bearing decisions

**D1 — Applications are first-class entities** (new `applications` table), not
virtual devices and not extended inventory rows. Containers/VMs pages become
*views over* applications. Rejected alternatives: virtual devices pollute the
device list and muddy adoption; extending `containers` builds on an
ephemeral, delete-on-absent foundation.

**D2 — An app-profile catalog** (`app_profiles`) maps image matchers to declared
capabilities: health checks, log sources + parser, metrics, credential schema.
Shipped presets for the common official images; user-editable; auto-seed matches
inventory images against it. Deep integration stays **declarative** as long as
possible and only graduates to a dedicated plugin when real logic is needed
(OAuth, multi-step state, rich APIs).

**D3 — The read/write boundary.** Reads / metrics / logs / health → **declarative
profile collectors** run by a generic engine (no dedicated code). Writes /
mutations → **vendor-plugin actions** through plan/2FA. A profile can *never*
declare a write command. This preserves UNM's safety model (read vs
`write`/`dangerous`, 2FA-gated execution).

**D4 — Workload-access is an optional, advertised capability, network-first.**
Host plugins advertise `workloadAccess: { resolve, logs, files, exec }`.
**Network** (the app's own HTTP/DB/metrics API) is the default path and covers
most reads *and* every app-plugin write — no exec, no host-plugin involvement.
**Exec** is the narrowest, opt-in fallback for CLI-in-container cases (`occ`,
some admin tools). The requirement lands on **host plugins** (the container/VM
managers), not on every plugin, and **degrades gracefully** when a primitive is
absent. The raw exec path already exists in the host plugins — ix-truenas
already runs `docker exec -it <c> /bin/sh` over SSH for its container console
(`plugins/ix-truenas/src/index.ts:754`), docker has an SSH slot + internal
`c.exec()`, generic-ssh has full SSH — so this is *exposing existing access as a
standardized route*, not new machinery. `generic-windows` has no exec path (known
gap; WinRM later).

---

## 5. Architecture overview

```
                 ┌─────────────────────────────────────────────┐
                 │                webapp                       │
                 │  Applications · App Detail · Catalog admin  │
                 └───────────────┬─────────────────────────────┘
                                 │ REST (/applications, /app-profiles)
                 ┌───────────────▼──────────────┐
                 │           core API           │
                 │  routes/applications.ts      │
                 │  workers/appAutoSeed         │──► applications (stable)
                 │  workers/appObservability    │──► app_profiles, status
                 │  workers/logRules (+app_log) │──► findings → notifications
                 └───────┬───────────┬──────────┘
        inventory        │           │        workload-access routes
   (containers/vms)      │           │        (resolve/logs/files/exec)
                 ┌───────▼──┐   ┌────▼─────────────────────┐
                 │ telemetry│   │ host plugins             │
                 │ worker   │   │ docker · ix-truenas ·    │
                 │ (ingest) │   │ generic-ssh  (+windows?) │
                 └──────────┘   └────┬─────────────────────┘
                                     │ SSH / Engine API / middleware
                 ┌───────────────────▼───────────────────┐
                 │  workloads (containers / VMs)         │
                 │  nextcloud · postgres · npm · …       │
                 └───────────────────┬───────────────────┘
        app-level API writes         │  logs (volume/stdout/push)
                 ┌───────────────────▼───────────────────┐
                 │ vendor plugins                        │
                 │ nginxproxymanager · postgres · …      │──► tier-2 app_log_micro
                 └───────────────────────────────────────┘
```

---

## 6. Data model

### 6.1 Core DB (`api/src/db/schema.ts`, additive-synced)

**`app_profiles`** — the catalog (D2).
| column | type | notes |
|---|---|---|
| `id` | `text` PK | slug, e.g. `nextcloud`, `postgres`, `nginxproxymanager` |
| `name` | `text` notNull | display name |
| `kind` | `text` notNull default `'container'` | `container` \| `vm` \| `service` |
| `imageMatchers` | `text` default `'[]'` | JSON array of regex strings |
| `healthChecks` | `text` default `'[]'` | JSON array of `{type: http\|exec\|tcp, …}` |
| `logSources` | `text` default `'[]'` | JSON array of `{channel: docker\|file\|push, …, parser}` |
| `metrics` | `text` default `'[]'` | JSON array of metric declarations — shipped shape (Plan 3b): `{type: http\|exec, url?, command?, fields: [{name, jsonPath?, regex?, unit?}], timeoutMs?}`; malformed entries are dropped at parse time |
| `credentialSchema` | `text` default `'[]'` | JSON array of `{slot, label, secret, required}` |
| `builtin` | `boolean` default `false` | shipped presets vs user-created |
| `extra` | `text` default `'{}'` | forward-compat |
| `createdAt`/`updatedAt` | `text` | ISO-8601 |

**`applications`** — stable identity (D1).
| column | type | notes |
|---|---|---|
| `id` | `text` PK | `crypto.randomUUID()` generated in app code |
| `name` | `text` notNull | display name (user-editable) |
| `profileId` | `text` → `app_profiles.id` | nullable; v1 seeds only matched images |
| `sourceKind` | `text` notNull | `container` \| `vm` |
| `sourceDeviceId` | `text` → `devices.id` | nullable when host is lost |
| `sourcePluginId` | `text` notNull | |
| `sourceLocator` | `text` notNull | container/VM name (the v1 locator — see §12) |
| `image` | `text` | normalized image ref |
| `status` | `text` notNull default `'UNKNOWN'` | `UNKNOWN\|HEALTHY\|UNHEALTHY\|STALE` |
| `healthReasons` | `text` default `'[]'` | JSON array `{pluginId, severity, message}` |
| `lastSeenAt` | `text` | ISO-8601 of last inventory match |
| `staleSince` | `text` | set when absent from inventory; cleared on reappearance |
| `extra` | `text` default `'{}'` | containerId, ips, ports, volumeMounts |
| `createdAt`/`updatedAt` | `text` | ISO-8601 |

Unique on `(sourceDeviceId, sourcePluginId, sourceLocator)`; index on
`sourceDeviceId`, `profileId`, `status`.

**`application_plugins`** — binding (mirrors `device_plugins`).
| column | type | notes |
|---|---|---|
| `id` | `text` PK | |
| `applicationId` | `text` → `applications.id` | `onDelete: cascade` |
| `pluginId` | `text` notNull | |
| `secretId` | `text` | primary credential |
| `extraCredentials` | `text` default `'{}'` | JSON slot→secretId |
| `isPrimary` | `boolean` default `false` | |
| `order` | `integer` default `0` | |
| `createdAt` | `text` | |

Unique on `(applicationId, pluginId)`.

**Status (2026-12):** binding + read-dispatch flow shipped (per-app-plugin-bindings
plan): binding CRUD on `/applications/:id/plugins…` (`apps:read` / `apps:write`),
app-scoped read dispatch taking credentials exclusively from the binding (missing
binding → explicit error, never a device-secret fallback) and carrying an `application`
context (`ips`/`ports` from the containers join) on the `/config` body; the
nginxproxymanager pilot prefers the instance address. Plan/2FA write targeting and
app-scoped `/monitoring` polling are deferred follow-ups.

### 6.2 Tier-2 DB (high-volume logs — Plan 3)

`app_log_micro` — RANGE-partitioned on `tsMs`, BRIN on `tsMs`, append-only
(no per-row PK/unique). Columns: `tsMs, applicationId, deviceId, pluginId,
level, srcIp, user, method, path, status, bytes, message, extra`. Retention =
`DROP PARTITION` (daily/weekly). `app_log_agg_5m` / `app_log_agg_1h` rollups for
dashboards. Raw DDL lives in `tier2Ddl.ts` (drizzle-kit cannot express
partitioning); worker owns partition create/drop; ingest uses a `tsMs`
watermark. This is the flow-tier pattern verbatim (`docs/TELEMETRY-DB-SPLIT.md`).

---

## 7. SDK (`packages/plugin-sdk`)

- `WorkloadAccess` capability type: descriptors for `resolve`, `logs`, `files`,
  `exec` primitives a host plugin advertises in `/discover`.
- Shared `workloadAccess` helper — **extracted only once a second host plugin
  consumes it** (docker + ix-truenas + generic-ssh = second/third consumer, so
  justified per the layering rule).
- Canonical intent schemas for cross-vendor ops are **deferred**: e.g. a
  `route.disable` intent is only minted when a second vendor (Traefik, Caddy,
  HAProxy) needs it. v1 ships no new canonical intent.

---

## 8. Host plugins (docker, ix-truenas, generic-ssh)

- Advertise `workloadAccess` in `/discover` (which primitives they provide).
- Expose routes (API calls these like any plugin route):
  - `POST /workload/resolve` — container/VM → `{ ips, ports, volumeMounts, hostPaths }`
    (docker inspect Mounts; TrueNAS middleware; SSH `docker inspect`).
  - `POST /workload/logs` — bounded stdout tail (`docker logs` / Engine API).
  - `GET  /workload/files` — read a host path (rotation-aware tail with watermark).
  - `POST /workload/exec` — run a **read-only** command in the container/VM
    (docker `exec`; TrueNAS `docker exec`/`virsh` over SSH — already used by the
    console; generic-ssh SSH). Risk-rated; credential-gated; **never a write**.
- Reuse existing access: docker SSH slot + Engine API logs; ix-truenas SSH +
  middleware; generic-ssh SSH. `generic-windows`: no exec (WinRM later).

---

## 9. Core API workers

- **`appAutoSeed`** (Plan 1) — leader-elected `startAppAutoSeedWorker()`. Seeds
  builtin profiles, reads `containers` + `vms`, matches images → profiles,
  upserts `applications` (seen), marks absent ones `STALE`. Does **not**
  delete-on-absent (applications are durable).
- **`appObservability`** (Plan 2) — leader-elected. Runs declarative
  health/metrics collectors via workload-access → `applications.status` +
  telemetry metrics; pulls log sources → parse → batch-insert `app_log_micro`
  (watermark); receives push ingest.
- **`appLogCollect` / `appLogIngest`** (Plan 3) — leader-elected pair. Collect
  pulls docker-stdout/file log sources for every profiled application into the
  ingest queue (durable per-source watermarks in `app_log_cursors`,
  rotation-aware); ingest parses → batch-inserts `app_log_micro`, rolls up
  5m/1h aggregates in-process, sweeps retention by daily partition.
- **`appMetricCollect`** (Plan 3b) — leader-elected. Scrapes profile-declared
  metric endpoints/commands (http decls direct; exec decls behind
  `appExecHealthEnabled`) → one `app_metric_samples` row per app per cycle;
  hourly batched retention sweep (`appMetricRetentionDays`, default 30).
- **`logRules` extension** (Plan 4) — scan `app_log_micro` (recent window,
  watermark) → Sigma findings → notifications. No parallel detector.

---

## 10. Vendor plugins (examples)

- **`nginxproxymanager`** — NPM REST API client + auth. Actions
  `npm.proxyhost.list/enable/disable/create/update/delete` → plan/2FA →
  `npm:write`. Binds to the NPM **application** via `application_plugins`
  (its own NPM credential, not the host's).
- **`postgres`** — *optional, graduate only.* Simple "DB size" stays a
  declarative collector; a dedicated plugin is justified only for rich monitoring
  (per-table sizes, replication lag, bloat, slow queries) with a real PG client.
  **Graduation trigger** (app-metrics-support, 2026-12-22): the tier-2 exec
  declaration (`psql … pg_stat_database` — commit/rollback/tuples/blks stats)
  covers simple DB stats declaratively and ships as a builtin profile;
  graduate to a real PG client plugin only when per-table sizes, replication
  lag, bloat, or slow queries are actually demanded.
- **`nextcloud` deep** — *optional.* occ-based user/share management only if the
  declarative path is insufficient. **Trigger:** occ-based management only when
  demanded; no metrics ship yet — the profile's `status.php` health probe is
  also the natural declarative target if nextcloud metrics are ever requested.
- **Nginx Proxy Manager metrics** — never a catalog declaration: the NPM REST
  API requires JWT auth and http decls cannot authenticate (D3 read boundary
  unchanged). If NPM app metrics are demanded they graduate as a **read action
  on the `nginxproxymanager` plugin**; until then NPM apps ship health only
  (the plugin's API-auth health probe covers liveness).

---

## 11. Webapp

- **Applications** page (list: name, profile, device, kind, status, lastSeen) +
  **Application Detail** (health, logs, metrics, actions, credentials).
- **Catalog admin** (view/edit `app_profiles`).
- Nav entry in `webapp/src/components/navItems.ts` (single source of truth);
  route + `PAGE_PERMISSIONS` in `App.tsx`; permissions in
  `api/src/auth/permissions.ts` (`apps:read`, `apps:write`, `applogs:read`).

### Log channels (no image modification)
1. **stdout/stderr** → `docker logs` (Engine API) — docker plugin already has
   `containers.logs.read`.
2. **File on volume** → resolve via workload-access `resolve` (docker inspect
   Mounts → host path) → rotation-aware tail with watermark. *(nginxproxymanager
   per-domain logs land here.)*
3. **Network push** → syslog/HTTP ingest endpoint. For noisy file-logging apps a
   **sidecar shipper** (vector/promtail/fluent-bit) mounting the same volume is
   the target; direct volume tail is the zero-setup fallback. The app image is
   untouched either way.

---

## 12. Security model & known limitations

**Security**
- Per-app credentials stored as secrets, referenced by `application_plugins`.
- Reads gated by `apps:read` + host-plugin capability; writes by
  `apps:write`/`<domain>:write` + plan/2FA + risk rating.
- Profile-declared `exec` collectors run commands on host/container — must be
  **read-only**, credential-gated, risk-rated. Writes are never declarative.
- Access logs carry PII (srcIp, user, path) — retention-limited, gated by
  `applogs:read`. Push-ingest endpoints authenticated with an ingest token.

**Known limitations / risks (honest)**
- **v1 identity is `(device, plugin, locator=container name)`.** A container
  rename or host move creates a *new* application (the old goes `STALE`). True
  cross-host stability would need app-level labels UNM cannot enforce for
  arbitrary images. Accepted for v1; revisit if it bites.
- **`generic-windows` has no exec path** — Windows-hosted workloads need WinRM/
  PowerShell remoting later. Edge case.
- **No web-verification backend here** — NPM log paths / API shape must be
  confirmed on a real instance during Plan 3/4.
- **High-volume sizing** — a few GB/hour × 7 days raw ≈ 0.3–1.7 TB on a dedicated
  tier-2 volume; 30+ days raw in Postgres degrades → the external-store decision
  (§13) is still open.

---

## 13. Open decisions (need user input)

1. **Raw-log retention horizon** — hours-to-days (tier-2 Postgres is fine) vs
   weeks-to-months / full-text analytics (escalate to ClickHouse/Loki/ES). *Asked,
   unanswered.*
2. **Declarative collector format** as the primary home for app reads
   (recommended) vs steering more reads into plugins for tighter control.
3. **Workload-access** as an optional advertised capability (recommended) vs a
   hard contract on the three container/VM host plugins.
4. **v1 application identity** keyed on `(device, plugin, container name)` —
   acceptable, given the rename/move limitation above?

---

## 14. Phasing → separate plans

Each plan produces working, testable software on its own (writing-plans scope
check — this feature spans independent subsystems, so it splits):

| Plan | Subsystem | Ships |
|---|---|---|
| **1 — Foundation** (`2026-12-21-app-observability-foundation.md`) | Identity + catalog | `app_profiles` + presets, `applications` + `application_plugins`, image→profile matching, `appAutoSeed` worker, read API, Applications list page. Apps get stable identity + catalog match + a page. |
| **2 — Workload-access + collectors** | Capability + engine | SDK `WorkloadAccess`, host-plugin routes (resolve/logs/files/exec), `appObservability` engine, declarative health/metrics collectors, app-detail health view. |
| **3 — App-log tier-2 + collection** | Logs | `app_log_micro`/`agg` tables + partitioning/retention, file-tail/docker-logs/push-ingest collection, parsers, watermark ingest, log view. |
| **3b — App metrics** (`2026-12-21-app-observability-metrics.md`) | Metrics | `app_profiles.metrics` declarations consumed by `appMetricCollect` → `app_metric_samples` (core, SD1), `GET /applications/:id/metrics` + `appmetrics:read`, Metrics section on Application Detail. |
| **4a — App-log detection + triggers** (`2026-12-21-app-observability-detection.md`) | Insight | logRules scan of `app_log_micro` (Sigma `level` field, app-context findings), automation `LogTrigger` source `'app'` + `{{log.application}}` token. |
| **4b — App-metric triggers** | Insight | metric-driven automation triggers over `app_metric_samples` (app-scoped comparator trigger). |
| **4c — Vendor plugins** | Actions | `nginxproxymanager` plugin; postgres/nextcloud graduation deferred; canonical intents none justified (documented). |

---

## 15. Best practices applied

- **TDD** per task; pure logic pinned by unit tests; handler seams for routes
  (repo doctrine — no supertest); `tsc` typecheck.
- **Reuse over new machinery:** tier-2 partition pattern, logRules/Sigma, plan/2FA,
  capability gating, telemetry ingest, secrets, additive schema sync.
- **Layering:** vendor logic in plugins; generic in core/SDK; shared helper on the
  second consumer.
- **Declarative-first;** graduate to a plugin only when real logic is needed.
- **Network-first** workload-access; exec is opt-in and read-only.
- **Explicit file staging;** commits/push only on authorization.