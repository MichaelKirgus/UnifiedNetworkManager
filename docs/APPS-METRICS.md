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

## Tier-2: exec declarations (opt-in gate)

The five database profiles (redis, postgres, mysql, mariadb, mongo) have no
network metrics surface reachable without credentials or a client — their
declarations run commands **inside the container** through the workload-exec
seam. They are gated behind `appExecHealthEnabled` (SD3): with the gate **off**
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