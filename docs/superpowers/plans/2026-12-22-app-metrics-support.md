# App Metrics Support (Catalog Presets + Graduations) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give UNM's app-observability layer out-of-the-box metric collection for the most popular self-hosted apps — by shipping declarative metric declarations in catalog presets (zero per-app code, zero image modification), plus documented options (config one-liners, exec declarations, exporter sidecars) for the apps that need them.

**Architecture:** Everything rides the existing Plan 3b pipeline: `app_profiles.metrics` JSON declarations → `parseMetricDecls` → `appMetricCollect` worker (leader-gated, 60s cycle) → `app_metric_samples` (core pool) → generic webapp metrics section + metric triggers. This plan adds DATA (preset declarations + new profiles) and one engine prerequisite (target/placeholder resolution the metrics path lacks but the health path has). No new workers, no new storage, no vendor code.

**Tech Stack:** TypeScript (api), existing `@unm/plugin-sdk`-free declarative engine (`applications/metrics.ts`, `applications/metricCollect.ts`, `workers/appMetricCollect.ts`), Jest.

**Spec:** `docs/superpowers/specs/2026-12-21-app-observability-design.md` — §D2 (catalog), §D3 (read/metrics = declarative; writes = plugin), §10 (vendor plugin examples + graduation policy), `app_profiles.metrics` row spec (shipped shape: `{type: http|exec, url?/command?, fields: [{name, jsonPath?, regex?, unit?}], timeoutMs?}`).

## Global Constraints

- **No Docker image modification** — declarations, runtime config, and optional sidecars only (binding user constraint).
- **Exec is opt-in and read-only** — exec declarations ride the existing `appExecHealthEnabled` gate (SD3); never add a new switch; commands must be read-only (`INFO`, `SHOW`, `SELECT`, `wg show`-class).
- **Declarative-first** (spec D2/D3): reads/metrics stay declarative as long as possible; graduate to a vendor plugin only for real logic (rich APIs, auth flows). A profile can never declare a write.
- **Malformed declarations drop at parse time** — house pattern (`parseMetricDecls`); a bad declaration must never throw into the worker cycle.
- **Per-decl failures skip, never abort** — a failed declaration contributes no fields; siblings still run; zero extracted fields → no sample + one `console.warn` (existing `collectAppMetrics` behavior).
- **Storage/retention unchanged** — `app_metric_samples` core pool; `appMetricRetentionDays` default 30.
- Commit after each task, explicit paths only (`git add <files>`), never `-A`. TDD: failing test first, verify fail, green, full suite.

## Support Matrix — which apps, which tier, which mechanism

Tier 1 ships as preset declarations that work on a stock official image. Tier 1b needs one documented config line (still no image change). Tier 2 needs the `appExecHealthEnabled` opt-in (exec runs inside the container via the workload broker). Tier 3 is documented-option-only (sidecar/exporter/graduation) — no shipped declarations.

### Tier 1 — zero-config native HTTP (ship now)

| App | Profile | Metric source | Extraction | Why it's safe to ship |
|---|---|---|---|---|
| Prometheus | **new** `prometheus` | `http://{ip}:9090/metrics` (self-scrape health) | regex, Prometheus text | Native, unauthenticated, stable metric names |
| Grafana | **new** `grafana` | `http://{ip}:3000/metrics` | regex, Prometheus text | `/metrics` enabled by default, unauthenticated |

Fields (verify regexes against a live scrape before shipping; fixture tests use captured bodies):

- `prometheus`: `prometheus_tsdb_head_series` (gauge), `prometheus_tsdb_head_chunks` (gauge), `prometheus_engine_queries` (gauge) — regexes like `prometheus_tsdb_head_series\s+([0-9.e+]+)` (Prometheus text format: `name{labels} value` per line; these series have no labels on a default instance).
- `grafana`: `grafana_api_login_rate_count`-class names churn between versions — prefer runtime-stable series: `process_open_fds`, `go_goroutines`, `grafana_info`-adjacent counters only if stable; implementer pins final names from a real `/metrics` body (documented in the task).

### Tier 1b — documented config one-liner (ship declarations + docs)

| App | Profile (existing unless noted) | Metric source | Config needed (documented, runtime-only) | Extraction |
|---|---|---|---|---|
| Traefik | `traefik` | `http://{ip}:8080/metrics` | `--api.insecure=true` (or a metrics entrypoint) — homelab-standard | regex, Prometheus text (`traefik_entrypoints_requests_total` etc.) |
| nginx | `nginx` | `http://{ip}/status` with stub_status | `location /status { stub_status; }` in server block | regex, stub_status text ("Active connections: N", Reading/Writing/Waiting) |
| Apache | `apache` | `http://{ip}/server-status?auto` | `ExtendedStatus On` + allow localhost→host (default config usually allows the container network) | regex, mod_status auto text (BusyWorkers/IdleWorkers/requests per sec) |
| Caddy | **new** `caddy` | `http://{ip}:2019/metrics` | `metrics` sink enabled in Caddyfile (admin API on by default at :2019) | regex, Prometheus text |
| RabbitMQ | **new** `rabbitmq` | `http://{ip}:15692/metrics` | `rabbitmq-plugins enable rabbitmq_prometheus` (plugin ships in the official image — runtime enable, not an image change) | regex, Prometheus text (`rabbitmq_queue_messages` etc.) |
| Elasticsearch | **new** `elasticsearch` | `http://{ip}:9200/_nodes/stats/jvm,http,process` | security disabled (ES8 default-on breaks it — documented; secured clusters → Tier 3) | **regex against the JSON body** (jsonPath can't wildcard the dynamic `nodes.<id>` key): `"heap_used_percent":\s*([0-9.]+)`, `"open":\s*([0-9]+)`-class patterns pinned from a real body |

### Tier 2 — exec declarations (ship behind the existing opt-in gate)

Exec commands run inside the app's container via the workload broker (`fetchWorkloadExec`) — only when `appExecHealthEnabled` is on. All commands read-only; JSON-shaped outputs use `jsonPath`, text outputs use `regex`.

| App | Profile | Command (pattern) | Extraction | Notes |
|---|---|---|---|---|
| Redis | `redis` | `["redis-cli", "INFO"]` | regex on `key:value` text: `used_memory:([0-9]+)`, `connected_clients:([0-9]+)`, `instantaneous_ops_per_sec:([0-9]+)`, `keyspace_hits:([0-9]+)`, `keyspace_misses:([0-9]+)` | redis-cli ships in the official image; INFO needs no auth by default |
| PostgreSQL | `postgres` | `["psql", "-U", "postgres", "-Atc", "SELECT json_build_object('xact_commit', sum(xact_commit), 'xact_rollback', sum(xact_rollback), 'tuples_fetched', sum(tuples_fetched), 'blks_hit', sum(blks_hit), 'blks_read', sum(blks_read)) FROM pg_stat_database"]` | jsonPath: `xact_commit`, `xact_rollback`, `tuples_fetched`, `blks_hit`, `blks_read` | local trust for the `postgres` superuser inside the container — no password plumbing needed; JSON output keeps fields declarative |
| MySQL | `mysql` | `["sh","-c","mysql -uroot -p\"$MYSQL_ROOT_PASSWORD\" -Nse \"SELECT JSON_OBJECT('threads_connected', MAX(CASE WHEN variable_name='Threads_connected' THEN VARIABLE_VALUE END), 'threads_running', MAX(CASE WHEN variable_name='Threads_running' THEN VARIABLE_VALUE END), 'questions', MAX(CASE WHEN variable_name='Questions' THEN VARIABLE_VALUE END), 'uptime', MAX(CASE WHEN variable_name='Uptime' THEN VARIABLE_VALUE END)) FROM performance_schema.global_status\""]` | jsonPath: `threads_connected`, `threads_running`, `questions`, `uptime` | `sh -c` expands the container's own `MYSQL_ROOT_PASSWORD` env — the secret never leaves the container; MariaDB ships the same client + performance_schema |
| MariaDB | `mariadb` | same as MySQL | same | matcher `^mariadb$` |
| MongoDB | **new** `mongo` | `["mongosh","--quiet","--eval","JSON.stringify({current_connections: db.serverStatus().connections.current, resident_mb: db.serverStatus().mem.resident, opcounters_insert: db.serverStatus().opcounters.insert, opcounters_query: db.serverStatus().opcounters.query, opcounters_delete: db.serverStatus().opcounters.delete})"]` | jsonPath: `current_connections`, `resident_mb`, `opcounters_*` | mongosh ships in the official image; implementer pins final field set against a real instance |

### Bitwarden (Vaultwarden) — profile + health now; no native metrics surface

The user-facing name is Bitwarden; the self-hostable server is **Vaultwarden** (`vaultwarden/server` image). Verified against upstream `main` (2026-12-22):

- **Health: native, zero-config.** The image's own `docker/healthcheck.sh` curls `http://localhost:${ROCKET_PORT}/alive` (default port 80) — the profile ships `{ type: 'http', url: 'http://{ip}:{port}/alive', expectStatus: 200 }` (same `{ip}`/`{port}` pattern as the nextcloud preset; pin the port-resolution behavior in Task 2's tests).
- **Metrics: none, honestly.** Code search over the indexed repo: `prometheus` → 0 hits, `metrics` in `src/` → only `biometrics-*` feature-flag strings (index control queries: `health` → 11 hits, `rocket` → 45 — the index is live, so the zeros are real). The alpine image installs only `ca-certificates, curl, openssl, tzdata` — no `sqlite3`, so exec-based DB stats are impossible in-container. The admin portal API is token-gated, and http declarations can't authenticate (engine gap #1 below).
- **Documented options (Tier 3 row below):** sidecar SQL exporter sharing the `/data` volume (sqlite DSN — describe the pattern; no product name shipped unverified), vendor-plugin graduation via the Vaultwarden admin API (spec D3 — the NPM-plugin precedent) if deep support is ever demanded, and a revisit trigger if upstream ever ships a metrics endpoint.

### Tier 3 — documented options only (no shipped declarations)

| App | Why not declarative | Documented option |
|---|---|---|
| **Bitwarden (Vaultwarden)** | no native metrics surface (verified above) | sidecar SQL exporter on the shared `/data` sqlite volume; plugin graduation via the admin API if demanded; revisit if upstream adds an endpoint |
| MinIO | metrics endpoint is SigV4-signed — a plain GET can't authenticate | `minio-exporter` sidecar (documented compose snippet); or graduate if demand |
| Nextcloud | no native metrics surface; `status.php` is health-only | spec §10: keep "DB size" declarative via the postgres profile; occ-based deep integration only if the declarative path is insufficient (graduation trigger recorded below) |
| NGINX Proxy Manager | no native metrics; API needs JWT auth (multi-step) | vendor-plugin track (Plan 4c NPM plugin already owns its API client) — a future `npm` metrics action, per spec D3 |
| Keycloak / Vault | metrics endpoints token-gated | engine gap: http declarations have no auth/headers support (recorded below); revisit with an engine task if demand appears |
| Elasticsearch/OpenSearch with security enforced | auth required | exporter sidecar or documented security-off posture |

### Considered and rejected for v1

- **WireGuard** — `wg show` output is multi-peer; the one-value-per-field model can't represent per-peer transfer honestly. The fleet's WireGuard is device-level configuration (gateways), not an app workload — wrong layer.
- **Home Assistant** — has a dedicated plugin track (entity monitoring via its own API), not Prometheus-style metrics.
- **Jellyfin / Gitea / Uptime Kuma / Pi-hole / AdGuard Home / Overleaf** — no native, unauthenticated metrics surface worth scraping; revisit when one appears.

### Engine gaps this plan exposes (recorded, NOT in scope)

1. **http declarations cannot authenticate** (no `headers`/auth support in `AppMetricDecl`) — blocks Keycloak/Vault/secured-ES/MinIO. Future engine task if a shipped tier needs it.
2. **`jsonPath` has no wildcard/array support** — ES `_nodes/stats` works around it with regex; a wildcard jsonPath would be the cleaner fix.
3. **`{ip}`/`{port}` substitution** — this plan fixes it for metrics (Task 1); health already has it (`health.ts substitutePlaceholders`).

## Review Focus

The five input classes most likely to bite, each pinned to a task's tests:

1. **App with no resolvable container target but an http declaration containing `{ip}`/`{port}`** → declaration skipped, siblings still run, cycle never crashes (Task 1).
2. **Tier-1b endpoint not configured (404/HTML instead of metrics)** — the common real-world case → no sample, one `console.warn`, other declarations unaffected (Tasks 1–2).
3. **Prometheus-text body with labels/histogram lines** → regex fields extract only their declared series; no NaN samples ever emitted (Task 2 fixture tests).
4. **Exec declarations with `appExecHealthEnabled` off** → zero exec side effects; http-only behavior byte-identical (Task 4).
5. **Operator-edited profile (DB row overriding a builtin)** → the edited `metrics` win over the shipped declaration (Tasks 2–3 pin the existing override behavior).

---

### Task 1: Engine prerequisite — metric target resolution + `{ip}`/`{port}` substitution

The metrics path scrapes declaration URLs verbatim (`defaultMetricHttpGet` → `axios.get(url)`), while the health path substitutes `{ip}`/`{port}` from the workload's resolved network identity (`health.ts substitutePlaceholders`, target from `containers.extra` live join via `parseContainerExtra`). Without this, every multi-instance http declaration is unusable (a static absolute URL cannot serve per-app targets).

**Files:**
- Create: `api/src/applications/placeholders.ts` — shared substitution (health.ts's private `substitutePlaceholders` extracted here so both engines use one implementation)
- Modify: `api/src/applications/health.ts` — import the shared function, delete the private copy (behavior-identical refactor; `HealthTarget` stays in health.ts)
- Modify: `api/src/applications/metrics.ts` — add `expandMetricDecls(decls: AppMetricDecl[], target: { ips: string[]; ports: string[] } | null): AppMetricDecl[]` — substitutes `{ip}`/`{port}` in http decl urls; drops declarations whose placeholders have no target value (console.warn once per dropped decl); exec decls pass through untouched
- Modify: `api/src/workers/appMetricCollect.ts` — resolve each candidate's target via the `containers.extra` live join (same source as `appObservability.ts`: `parseContainerExtra`, imported from there — it is already exported), pass `expandMetricDecls(c.decls, target)` into `collectAppMetrics`
- Test: `api/src/applications/placeholders.test.ts` (new), `api/src/applications/metrics.test.ts` (extend), `api/src/workers/appMetricCollect.test.ts` (extend)

**Interfaces:**
- Consumes: `parseContainerExtra(raw: string): HealthTarget` (appObservability.ts:78), `AppMetricDecl`/`parseMetricDecls` (metrics.ts)
- Produces: `substitutePlaceholders(template: string, ips: string[], ports: string[]): string | null` (placeholders.ts); `expandMetricDecls(decls, target)` (metrics.ts); candidates now carry expanded decls

- [ ] **Step 1: Write the failing tests**

`placeholders.test.ts`: substitution replaces all occurrences; missing ip/port value → `null`; template without placeholders → unchanged.
`metrics.test.ts` (extend): `expandMetricDecls` — http decl `http://{ip}:{port}/metrics` with target `{ips:['10.0.0.5'],ports:['9090']}` → url `http://10.0.0.5:9090/metrics`; target `null` with a placeholder decl → decl dropped, non-placeholder sibling decl survives; exec decl untouched by expansion.
`appMetricCollect.test.ts` (extend): cycle with a containers.extra-matched app scrapes the expanded url (existing httpGet mock captures the url); app without a container match runs only its exec decls (or none).

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd api && npx jest src/applications/placeholders.test.ts src/applications/metrics.test.ts src/workers/appMetricCollect.test.ts`
Expected: FAIL — `substitutePlaceholders`/`expandMetricDecls` not defined.

- [ ] **Step 3: Implement**

Create `placeholders.ts` with the extracted `substitutePlaceholders(template, ips, ports)` (verbatim logic from health.ts:141-154, signature widened to plain arrays so metrics.ts doesn't import health types). Refactor health.ts to import it (delete the private copy; keep `HealthTarget` and call sites). Add `expandMetricDecls` to metrics.ts. Wire target resolution into the appMetricCollect worker cycle: for each candidate, look up its container-inventory row's `extra` (same query/join appObservability.ts uses), `parseContainerExtra` it, expand decls.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd api && npx jest src/applications/ src/workers/appMetricCollect.test.ts src/workers/appObservability.test.ts`
Expected: PASS (health suite must stay green through the refactor).

- [ ] **Step 5: Full api suite + tsc, then commit**

Run: `cd api && npx tsc -p . --noEmit && npx jest --maxWorkers=2`
Expected: 0 errors; all suites pass.
```bash
git add api/src/applications/placeholders.ts api/src/applications/placeholders.test.ts api/src/applications/health.ts api/src/applications/metrics.ts api/src/applications/metrics.test.ts api/src/workers/appMetricCollect.ts api/src/workers/appMetricCollect.test.ts
git commit -m "feat(apps): {ip}/{port} substitution + target resolution for metric declarations"
```

### Task 2: Tier-1 declarations — prometheus + grafana profiles; Bitwarden (Vaultwarden) profile + health

**Files:**
- Modify: `api/src/applications/presets.ts` — extend the `profile()` helper with a `metrics: unknown[] = []` parameter; add `prometheus` and `grafana` profiles with their declarations (matrix above), plus the `vaultwarden` profile: matchers `['^vaultwarden/server$', '^vaultwarden$']`, health `[{ type: 'http', url: 'http://{ip}:{port}/alive', expectStatus: 200 }]` (source: the image's own `docker/healthcheck.sh`), `metrics: []` with a comment pointing at the Tier-3 options (no native metrics surface — verified 2026-12)
- Create: `api/src/applications/presets.test.ts` — preset shape + declaration round-trip + fixture extraction

**Interfaces:**
- Consumes: `parseMetricDecls`/`extractMetrics` (metrics.ts), `BUILTIN_PROFILES` (presets.ts)
- Produces: three new builtin profile ids (`prometheus`, `grafana`, `vaultwarden`) — auto-seed picks them up via existing image matchers (`^prometheus$`, `^grafana/grafana$`/`^grafana$`, `^vaultwarden/server$`)

- [ ] **Step 1: Write the failing tests**

`presets.test.ts`:
- every builtin profile parses: `parseMetricDecls(JSON.stringify(p.metrics))` returns exactly the declared decls (no drops) for the two new metric profiles;
- fixture extraction: a captured Prometheus `/metrics` excerpt (≥3 declared series + label lines + a histogram line to prove noise tolerance) → `extractMetrics(body, prometheusFields)` equals the expected `{name: number}` map; same for a Grafana excerpt;
- matcher check: `matchProfile('prom/prometheus:latest', BUILTIN_PROFILES)?.id === 'prometheus'`, `matchProfile('grafana/grafana:11.2.0', ...) === 'grafana'`, `matchProfile('vaultwarden/server:1.32', ...) === 'vaultwarden'`;
- vaultwarden health: the profile carries exactly the `/alive` http check with `expectStatus: 200` and empty metrics (pins the "no fabricated metrics" decision).

- [ ] **Step 2: Run tests to verify they fail**

Run: `cd api && npx jest src/applications/presets.test.ts`
Expected: FAIL — profiles don't exist.

- [ ] **Step 3: Implement**

Extend `profile()` with the metrics parameter (default `[]` — existing presets untouched). Add the two profiles with declarations from the matrix; regexes pinned from real `/metrics` bodies (spin the images locally or use documented sample bodies as fixtures — the fixture in the test is the pin).

- [ ] **Step 4: Run tests to verify they pass**

Run: `cd api && npx jest src/applications/presets.test.ts`
Expected: PASS.

- [ ] **Step 5: Full api suite + tsc, then commit**

```bash
git add api/src/applications/presets.ts api/src/applications/presets.test.ts
git commit -m "feat(apps): tier-1 metric declarations (prometheus, grafana) + Bitwarden/Vaultwarden profile+health"
```

### Task 3: Tier-1b declarations — traefik, nginx, apache, caddy, rabbitmq, elasticsearch

Same pattern as Task 2, six profiles: declarations on the existing `traefik`/`nginx`/`apache` presets (the `profile()` helper now takes metrics), new `caddy`/`rabbitmq`/`elasticsearch` profiles. Extraction per the matrix (Prometheus text regexes; stub_status/mod_status text regexes; ES regex-against-JSON because jsonPath can't wildcard `nodes.<id>`).

**Files:**
- Modify: `api/src/applications/presets.ts`
- Modify: `api/src/applications/presets.test.ts` (fixture extraction per new declaration; matchers `^caddy$`, `^rabbitmq$`, `^elasticsearch$`, `^opensearchproject/opensearch$`)
- Create: `docs/APPS-METRICS.md` — per-app "what to enable" one-liners (the Tier-1b config column verbatim) + Tier-3 sidecar recipes (minio-exporter compose snippet) + the engine-gaps list

**Interfaces:**
- Consumes: Task 1 substitution (all these urls use `{ip}`/`{port}`), Task 2 `profile()` signature
- Produces: six more profiles/declaration sets; `docs/APPS-METRICS.md`

- [ ] **Step 1: Write the failing tests** (fixture extraction + matchers for all six; ES fixture is a real `_nodes/stats` JSON excerpt)
- [ ] **Step 2: Verify fail** — `npx jest src/applications/presets.test.ts`
- [ ] **Step 3: Implement** — declarations + docs (docs are part of this task's deliverable: the config one-liners are the user-facing contract of Tier 1b)
- [ ] **Step 4: Verify pass** — same command
- [ ] **Step 5: Commit**

```bash
git add api/src/applications/presets.ts api/src/applications/presets.test.ts docs/APPS-METRICS.md
git commit -m "feat(apps): tier-1b metric declarations (traefik/nginx/apache/caddy/rabbitmq/elasticsearch) + docs"
```

### Task 4: Tier-2 exec declarations — redis, postgres, mysql, mariadb, mongo

**Files:**
- Modify: `api/src/applications/presets.ts` (metrics on existing `redis`/`postgres`/`mysql`/`mariadb`; new `mongo` profile — matcher `^mongo$`)
- Modify: `api/src/applications/presets.test.ts` (parse round-trip: every Tier-2 decl parses with ≥1 field; postgres/mongo jsonPath fields + mysql/mariadb/redis regex fields; matcher `^mongo$`)
- Modify: `docs/APPS-METRICS.md` (exec-gate prerequisite + read-only command guarantee)

**Interfaces:**
- Consumes: existing exec gate wiring (`appExecHealthEnabled` → `MetricExecGate.enabled` — no code change; declarations only)
- Produces: five more declaration sets

- [ ] **Step 1: Write the failing tests** — as above; plus one worker-level test in `appMetricCollect.test.ts`: a candidate whose profile declares only exec decls is selected ONLY when the gate is enabled (existing pure-core behavior — pin it against the new preset shapes so a future gate regression can't silently ship exec commands)
- [ ] **Step 2: Verify fail**
- [ ] **Step 3: Implement** — commands verbatim from the matrix (read-only; JSON-shaped via `json_build_object`/`JSON_OBJECT`/`JSON.stringify` so fields stay declarative)
- [ ] **Step 4: Verify pass** — `npx jest src/applications/ src/workers/appMetricCollect.test.ts`
- [ ] **Step 5: Commit**

```bash
git add api/src/applications/presets.ts api/src/applications/presets.test.ts api/src/workers/appMetricCollect.test.ts docs/APPS-METRICS.md
git commit -m "feat(apps): tier-2 exec metric declarations (redis/postgres/mysql/mariadb/mongo)"
```

### Task 5: Graduation policy + spec alignment

**Files:**
- Modify: `docs/superpowers/specs/2026-12-21-app-observability-design.md` §10 — record the graduation triggers this plan's matrix implies: postgres graduates to a real-PG-client plugin only when per-table sizes/replication lag/bloat/slow queries are demanded (simple DB-size stays declarative — spec already says this; make the trigger explicit); nextcloud deep only if occ-based management is demanded; NPM metrics only as a plugin action (spec D3)
- Modify: `docs/PLUGINS.md` — pointer row to `docs/APPS-METRICS.md`

**Interfaces:** consumes nothing; pure docs.

- [ ] **Step 1: Write the spec §10 trigger text + PLUGINS.md row**
- [ ] **Step 2: Verify docs build/lint if the repo has one** (`grep` parity check against validate-openapi if touched — it isn't)
- [ ] **Step 3: Commit**

```bash
git add docs/superpowers/specs/2026-12-21-app-observability-design.md docs/PLUGINS.md
git commit -m "docs(apps): metric graduation triggers + catalog docs pointer"
```

## Self-Review Notes

- **Spec coverage:** D2 (catalog presets — Tasks 2–4), D3 (declarative reads/metrics, no writes — all tasks), §10 graduations (Task 5), metrics row shape (declarations match the shipped shape verbatim), retention/storage untouched (constraint).
- **Type consistency:** `expandMetricDecls(decls: AppMetricDecl[], target: {ips: string[]; ports: string[]} | null)` — used identically in worker wiring and tests; `substitutePlaceholders(template, ips, ports)` — health.ts refactor keeps its call sites working via the widened signature.
- **Proportion:** the matrix is data the implementer copies (declaration JSON/commands), not transcript; task bodies stay at signature+test level.
- **Known soft spots (intentional):** exact regexes for Grafana/ES/traefik/rabbitmq series names must be pinned from real bodies in Tasks 2–3 (the plan says so explicitly — the fixtures are the pin); Tier-2 command shells (`sh -c` env expansion) need a live-container sanity check in Task 4.
- **Bitwarden (Vaultwarden) verification trail (2026-12-22, upstream `main`):** `/alive` health endpoint from the image's own `docker/healthcheck.sh` (curl, `ROCKET_PORT` default 80, honors config.json base path + TLS); no metrics endpoint — code search `prometheus` = 0 hits with live-index controls (`health` = 11, `rocket` = 45); `Dockerfile.alpine` runtime packages = `ca-certificates, curl, openssl, tzdata` only (no sqlite3 → no exec DB-stats path). Profile ships health only; metrics stay Tier-3-documented — the test pins `metrics: []` so nobody "completes" it with fabricated declarations later.