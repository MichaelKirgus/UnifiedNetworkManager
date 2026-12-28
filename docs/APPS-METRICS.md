# App metrics support (catalog-declared)

Popular self-hosted apps ship **metric declarations** in their builtin catalog
profile (`api/src/applications/presets.ts`). The `appMetricCollect` worker
scrapes every declared endpoint on a 60 s beat (override:
`APP_METRIC_INTERVAL_MS`) and stores samples in `app_metric_samples`
(retention 30 d default, clamped 1–365, hourly sweep). No app image is
modified — collection is purely network-level against endpoints the apps
already expose.

Declarations may use `{ip}` / `{port}` placeholders (resolved from the
container inventory at scrape time). An http decl whose placeholders have no
matching container is dropped with a one-line warning — it never blocks
siblings. `exec`-type decls are **opt-in per device**
(`appExecHealthEnabled`) and run read-only inside the container.

## Support matrix

| App | Profile | Endpoint | Required config | Fields |
|---|---|---|---|---|
| Prometheus | `prometheus` | `http://{ip}:9090/metrics` | none (stock) | tsdb head series/chunks, engine queries |
| Grafana | `grafana` | `http://{ip}:3000/metrics` | none (`[metrics] enabled = true` is the default) | go_goroutines, process_open_fds |
| Vaultwarden (Bitwarden) | `vaultwarden` | — health only (`/alive`) | none | **no metrics — see Tier-3 below** |
| nginx | `nginx` | `http://{ip}:80/status` | `stub_status` location | all 7 stub_status numbers |
| Apache | `apache` | `http://{ip}:80/server-status?auto` | `mod_status` enabled | busy/idle workers, ReqPerSec |
| Traefik | `traefik` | `http://{ip}:8082/metrics` | `--metrics.prometheus=true` | traefik_config_reloads_total (label-free only) |
| Caddy | `caddy` | `http://{ip}:2019/metrics` | `metrics` global option + admin bind | caddy_http_requests_in_flight |
| RabbitMQ | `rabbitmq` | `http://{ip}:15692/metrics` | `rabbitmq-plugins enable rabbitmq_prometheus` | queue messages/ready/unacked |
| Elasticsearch / OpenSearch | `elasticsearch` | `http://{ip}:9200/_nodes/stats/jvm,os` | ES 8+: security disabled (see below) | heap_used_percent, mem_used_percent |

Health-only profiles (no metric declarations): Vaultwarden above; 27 more
under *Health-only profiles* below, including the 2026-12 survey batch.

## Per-app configuration

**Prometheus** — nothing. The stock image serves its own `/metrics`
unauthenticated on :9090; the profile scrapes it like any other target.

**Grafana** — nothing. `conf/defaults.ini` ships `[metrics] enabled = true`
(verified 2026-12); `/metrics` is served unauthenticated on :3000 unless you
set basic-auth credentials for the metrics endpoint.

**nginx** — expose `stub_status` (format verified against
`ngx_http_stub_status_module.c`):

```nginx
location = /status {
    stub_status;
    # optional: restrict to the UNM API host / docker network
}
```

**Apache** — enable `mod_status` and serve `?auto` (format verified against
`modules/generators/mod_status.c`):

```apache
LoadModule status_module modules/mod_status.so
<Location /server-status>
    SetHandler server-status
    Require ip 10.0.0.0/8   # restrict to the UNM API host / docker network
</Location>
```

**Traefik** — start with:

```
--entrypoints.metrics.address=:8082 --metrics.prometheus=true
```

Only `traefik_config_reloads_total` is declared: every interesting
request/connection counter carries `entrypoint/code/method/protocol(/useragent)`
labels, which the one-value-per-field sample model cannot aggregate honestly.
Per-entrypoint dashboards belong in a real Prometheus/Grafana stack, not in
UNM samples.

**Caddy** — Caddyfile global options:

```caddy
{
    admin 0.0.0.0:2019
    metrics
}
```

The admin API (which serves `/metrics`) binds `localhost:2019` by default —
the `admin` option must bind a routable address for off-container scrapes.
`caddy_http_requests_in_flight` carries a `server` label; the declared field
takes the first server series (single-server homelab = honest; multi-server
= first server in the body).

**RabbitMQ** — `rabbitmq-plugins enable rabbitmq_prometheus` (:15692 is the
plugin's default metrics port). Queue series carry `queue`/`vhost` labels;
each declared field takes the first matching series (single-queue homelab =
honest; multi-queue = first queue in the body).

**Elasticsearch / OpenSearch** — OpenSearch works auth-free out of the box.
Elasticsearch 8+ ships security **on** by default and http decls cannot
authenticate — for UNM collection either disable security
(`xpack.security.enabled: false`, single-node homelab only) or skip
collection (the decl fails gracefully; health via `http://{ip}:9200` will
also report 401 ≠ 200 in that setup).

**Vaultwarden (Bitwarden)** — health only. Verified against upstream `main`
(2026-12): no prometheus/metrics code, the alpine image ships no sqlite3, and
the admin API is token-gated (http decls cannot authenticate). The profile
deliberately ships `metrics: []` — do not "complete" it with fabricated
declarations. See Tier-3 below.

## Health-only profiles

The catalog ships 41 built-in profiles: 13 declare metrics (8 http in the
support matrix above, 5 exec in Tier-2 below) and 28 ship health checks only
(`metrics: []`). Vaultwarden is documented above (support matrix + Tier-3);
this section lists the other 27 — the 24 added by the 2026-12 prod survey
(batch-1 + batch-2 + the task-4 user-dependent profiles), plus the three
pre-existing health-only profiles (nextcloud, nginxproxymanager, minio),
listed so this table covers every catalog profile without metric
declarations. Every row is **health-only — metrics graduate later**
(graduation triggers below). Checks are the builtin conservative network
checks only (http/tcp, never exec); every http check expects 200.

| App | Profile | Image matchers | Health check | Notes |
|---|---|---|---|---|
| LiteLLM Proxy | `litellm` | `^litellm$` | `http://{ip}:{port}/health/liveness` | **health-only — metrics graduate later**; `/health/liveness` is the unauthenticated Kubernetes alias of `/health/liveliness` — 200 up, 503 shutting down; default proxy port 4000 |
| Matrix Synapse | `synapse` | `^synapse$` | `http://{ip}:{port}/health` | **health-only — metrics graduate later**; every HTTP listener serves GET `/health` — 200, unauthenticated, not logged; default listener port 8008 |
| Home Assistant | `homeassistant` | `^home-assistant$` | `http://{ip}:{port}/` | **health-only — metrics graduate later**; GET `/` has no auth gate — 200 SPA shell, or 302 → `/onboarding.html` pre-onboarding (followed → 200); container default port 8123 |
| Paperless-ngx | `paperlessngx` | `^paperless-ngx$` | `http://{ip}:{port}/` | **health-only — metrics graduate later**; the official image's HEALTHCHECK curls the root URL; ALLOWED_HOSTS defaults to `["*"]` — setting `PAPERLESS_URL` narrows allowed hosts |
| Plex Media Server | `plex` | `^plex$` | `tcp 32400` | **health-only — metrics graduate later**; the web UI on :32400 answers http with a redirect to its self-signed https endpoint, so tcp is the honest check |
| llama.cpp Server | `llamacpp` | `^llama\.cpp$` | `http://{ip}:{port}/health` | **health-only — metrics graduate later**; GET `/health` is public (no API key check) and exempt from idle reloads — 200 ready, 503 while the model loads; docker convention port 8080 (bare-metal default 9931) |
| LibreSpeed | `librespeed` | `^librespeed$` | `http://{ip}:{port}/` | **health-only — metrics graduate later**; GET `/` serves the open speedtest web UI — no auth; only the results DB is password-gated |
| SFTPGo | `sftpgo` | `^sftpgo$` | `tcp 8080` | **health-only — metrics graduate later**; the REST status API is Bearer-gated (`/api/v2/status` → 401), so tcp-only; the image also serves an unauthenticated GET `/healthz` (v2.6.4) — candidate for a future http upgrade |
| Zabbix Server | `zabbixserver` | `^zabbix-server-pgsql$`, `^zabbix-server-mysql$` | `tcp 10051` | **health-only — metrics graduate later**; no unauthenticated HTTP surface — trapper port 10051 is the documented server port |
| Zabbix Web | `zabbixweb` | `^zabbix-web-nginx-pgsql$`, `^zabbix-web-nginx-mysql$`, `^zabbix-web-apache-pgsql$` | `http://{ip}:8080/` | **health-only — metrics graduate later**; GET `/` serves the login page unauthenticated — 200 containing "Zabbix SIA"; port pinned to 8080 (image HEALTHCHECK curls `:8080/ping`, EXPOSE 8080/8081/8443; `/ping` and `/nginx-status` are localhost-only, 8443 is TLS) |
| Zabbix Proxy | `zabbixproxy` | `^zabbix-proxy-mysql$`, `^zabbix-proxy-pgsql$`, `^zabbix-proxy-sqlite3$` | `tcp 10051` | **health-only — metrics graduate later**; listens for server/agent connections on 10051 (docs + registry ExposedPorts `10051/tcp`, verified 2026-12-28); live-probed 10.26.1.2:10051 open 2026-12-27 |
| Zabbix Agent | `zabbixagent` | `^zabbix-agent2$`, `^zabbix-agent$` | `tcp 10050` | **health-only — metrics graduate later**; default ListenPort 10050 (docs + registry ExposedPorts `10050/tcp`; agent2 also exposes 31999 internal stats — not a health target); live-probed 10.26.1.3 + 10.26.1.18:10050 open 2026-12-27 |
| Mastodon | `mastodon` | `^mastodon$` | `http://{ip}:{port}/health` | **health-only — metrics graduate later**; GET `/health` is the documented health endpoint — OAuth: Public, 200 `{"status":"UP"}` when the web process is healthy |
| Open WebUI | `openwebui` | `^open-webui$` | `http://{ip}:{port}/health` | **health-only — metrics graduate later**; GET `/health` is unauthenticated — the image's own HEALTHCHECK curls it |
| Apache Guacamole | `guacamole` | `^guacamole$` | `tcp 8080` | **health-only — metrics graduate later**; the webapp deploys at the `/guacamole` context into a fresh CATALINA_BASE — GET `/` is a Tomcat 404 (no ROOT webapp), so downgraded to tcp 8080 |
| Guacamole Daemon | `guacd` | `^guacd$` | `tcp 4822` | **health-only — metrics graduate later**; binary protocol, no HTTP surface — guacd binds 4822 by default |
| Apache Tika | `tika` | `^tika$` | `http://{ip}:{port}/version` | **health-only — metrics graduate later**; GET `/version` is a default-mode introspection endpoint — 200 "Apache Tika X.X.X", no auth |
| Gotenberg | `gotenberg` | `^gotenberg$` | `http://{ip}:{port}/health` | **health-only — metrics graduate later**; GET `/health` is the documented health route — 200 up, 503 when an engine is down, intended for probes |
| Hibiscus Server | `hibiscus` | `^hibiscus-server$` | `tcp 8080` | **health-only — metrics graduate later**; the web UI is admin-gated at `https://<host>:8080/webadmin`, so GET `/` fails verification; downgraded to tcp on the documented port 8080 (image EXPOSE 8080) |
| TubeArchivist | `tubearchivist` | `^tubearchivist$` | `http://{ip}:{port}/` | **health-only — metrics graduate later**; GET `/` is the SPA catch-all — no auth; served on port 8000 (Dockerfile EXPOSE) |
| Element Web | `elementweb` | `^element-web$` | `http://{ip}:{port}/` | **health-only — metrics graduate later**; static SPA behind nginx-unprivileged — GET `/` serves index.html with no auth |
| Synapse Admin | `synapseadmin` | `^synapse-admin$` | `http://{ip}:{port}/` | **health-only — metrics graduate later**; static react-admin SPA — GET `/` is the unauthenticated login page; auth happens against the homeserver, not the static server |
| Maubot | `maubot` | `^maubot$` | `tcp 29316` | **health-only — metrics graduate later**; the normal-mode image routes only under `server.ui_base_path` (default `/_matrix/maubot`) — GET `/` is a 404, so downgraded to tcp 29316, the shipped default management port |
| EasyReservation | `easyreservation` | `easyreservation/backend`, `easyreservation/frontend` | `http://{ip}:{port}/api/health` | **health-only — metrics graduate later**; unanchored ref fragments — the registry path IS the discriminator (bare basenames backend/frontend are too generic and must not match); backend `/api/health` is the app repo's own compose healthcheck (Laravel); frontend returns 200 via the SPA try_files fallback; worker/scheduler containers (CONTAINER_ROLE=worker or scheduler, same image) serve health-check.php on 8081 and do NOT listen on 8080 → UNKNOWN today (inventory ports:[] gap), connection-refused after port exposure — documented limitation; role-split impossible via image matchers (role comes from env) |
| Hermes Agent | `hermesagent` | `^hermes-agent$` | `http://{ip}:8642/health` | **health-only — metrics graduate later**; `/health` on the gateway API server — live probe 2026-12-23 → 200 (upstream issue #8881 confirms the route); port pinned to literal 8642 — the image has NO EXPOSE/HEALTHCHECK so `{port}` is unresolvable, and 8642 is the documented fixed port ("no auto-allocation"); requires `API_SERVER_ENABLED=true` and `API_SERVER_HOST=0.0.0.0` (UNM probes the container IP — a loopback-only bind yields connection refused); `/health/detailed` is auth-gated (401) — not used |
| Bitwarden Lite (official all-in-one, ex-Bitwarden Unified) | `bitwardenlite` | `bitwarden/lite` | `http://{ip}:{port}/` | **health-only — metrics graduate later**; GHCR image config verified 2026-12-23 (amd64 manifest → config blob): ExposedPorts 8080/tcp + 8443/tcp → `{port}`=8080 (HTTP), no HEALTHCHECK; official bitwarden/self-host compose maps 80:8080 + 443:8443; static web-vault 200 (same pattern as elementweb/synapseadmin); the official server edition, NOT Vaultwarden → separate profile, vaultwarden matcher untouched; unanchored fragment — bare basename `lite` is too generic and must not match |
| Nextcloud | `nextcloud` | `^nextcloud$` | `http://{ip}:{port}/status.php` | **health-only — metrics graduate later** |
| NGINX Proxy Manager | `nginxproxymanager` | `^nginxproxymanager$`, `^jc21/nginx-proxy-manager$`, `^nginx-proxy-manager$` | `tcp 81` | **health-only — metrics graduate later** |
| MinIO | `minio` | `^minio/minio$`, `^minio$` | `tcp 9000` | **health-only — metrics graduate later**; native Prometheus endpoint unverified — see Tier-3 below |

## Tier-2: exec declarations (opt-in gate)

The five database profiles (redis, postgres, mysql, mariadb, mongo) have no
network metrics surface reachable without credentials or a client — their
declarations run commands **inside the container** through the workload-exec
seam. The `redis` and `postgres` profiles additionally match the `valkey` and
`timescaledb` images (2026-12 prod survey) — wire-compatible fork /
postgres-extension image, same engine and surface, so one profile covers each
pair via the image basename. They are gated behind `appExecHealthEnabled`
(SD3): with the gate **off**
the exec decls never run (zero samples — byte-identical to http-only
collection; pinned in `appMetricCollect.test.ts` against the real preset
shapes), with the gate **on** each command runs read-only with a 5 s default
timeout.

| App | Command (verbatim, read-only by construction) | Fields |
|---|---|---|
| redis | `redis-cli INFO` | used_memory, connected_clients, instantaneous_ops_per_sec, keyspace_hits, keyspace_misses |
| postgres | `psql -U postgres -Atc "SELECT json_build_object(...) FROM pg_stat_database"` | xact_commit, xact_rollback, tuples_fetched, blks_hit, blks_read |
| mysql / mariadb | `sh -c 'mysql -uroot -p"$MYSQL_ROOT_PASSWORD" -Nse "SELECT JSON_OBJECT(...) FROM performance_schema.global_status"'` | threads_connected, threads_running, questions, uptime |
| mongo | `mongosh --quiet --eval "JSON.stringify({db.serverStatus()...})"` | current_connections, resident_mb, opcounters_insert, opcounters_query, opcounters_delete |

Guarantees and notes:

- **Read-only by construction** — every command is a SELECT / INFO /
  serverStatus read; no write verb appears in any command (pinned verbatim in
  `presets.test.ts`).
- **Secrets never leave the container** — the mysql/mariadb commands expand
  `$MYSQL_ROOT_PASSWORD` via `sh -c` inside the container; postgres uses the
  official image's local trust authentication for the postgres superuser.
- **mongo** — `mongosh` ships with the official mongo:6+ images; older images
  (legacy `mongo` shell) fail gracefully (zero samples, worker unaffected).
- MySQL/MariaDB `JSON_OBJECT` values are strings — the engine coerces them to
  numbers before storing.
- These commands were designed against the stock official images but have not
  been exercised against live containers in this environment (no Docker
  daemon available during implementation) — first scrape on a real deployment
  is the sanity check; a failing command degrades to zero samples, never a
  worker error.

## Tier-3 options (deliberately not declared)

**Vaultwarden metrics** — two viable routes, both outside the declarative
engine:

1. *Sidecar SQL exporter*: run an exporter sidecar sharing the Vaultwarden
   `/data` volume. The right exporter depends on your backend (sqlite vs
   MySQL/Postgres) — there is no single canonical image, so no recipe is
   pinned here; choose per deployment.
2. *Plugin graduation*: a vendor plugin authenticating against the Vaultwarden
   admin API (tokens) and exposing the counts as samples. This is the
   graduation path (see the plan's graduation triggers).

**MinIO** — MinIO documents a native Prometheus endpoint
(`/minio/v2/metrics/cluster`, enabled via `MINIO_PROMETHEUS_AUTH_TYPE=***
**UNVERIFIED in this session** — verify against your MinIO version before
declaring it; a sidecar exporter on a shared volume remains the fallback.

## Known engine limitations (graduation triggers)

1. **One value per field** — no label-aware aggregation. Labelled series are
   either skipped (traefik) or first-match (caddy, rabbitmq). Apps whose
   useful metrics are all label-bearing need plugin graduation.
2. **http decls cannot authenticate** — basic auth, tokens, or mTLS endpoints
   (Vaultwarden admin API, ES 8+ secured, Prometheus behind a reverse proxy
   with auth) are out of reach for declarative collection.
3. **Extraction is dot-walk jsonPath or single-capture regex** — no wildcard
   series enumeration.
4. **exec decls are opt-in** (`appExecHealthEnabled`) and run `sh -c` inside
   the container — reserved for apps with no network metrics surface.

## Verification provenance

All metric/field names and endpoint formats were verified on 2026-12-22
against primary sources: nginx `ngx_http_stub_status_module.c`, Apache
`modules/generators/mod_status.c`, Grafana `conf/defaults.ini`, RabbitMQ
`deps/rabbitmq_prometheus/metrics.md`, Vaultwarden `docker/healthcheck.sh`,
plus official docs (doc.traefik.io, caddyserver.com/docs/metrics, Elastic
8.x nodes-stats reference). The fixtures in `presets.test.ts` pin the
extraction mechanics; a name that drifts upstream fails the scrape gracefully
(no samples + one warning), never the worker.

The health-only survey batch (24 profiles) was verified 2026-12-23 against
each app's own documentation, Dockerfiles, and source — the per-profile
citations live in the `presets.ts` comments.