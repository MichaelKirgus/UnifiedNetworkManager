import type { AppProfile } from './catalog';
import type { AppHealthCheck } from './health';

// Built-in catalog of the most common official container images. Shipped as
// data; users can edit/add profiles via the catalog admin (later plan).
// healthChecks got their concrete shape in Plan 2 Task 6 (applications/health.ts);
// the remaining capability arrays stay `unknown[]` until their plans land.
// Matchers are anchored and tested against the normalized image ref and its
// basename (see catalog.ts). Built-in health checks are deliberately
// conservative network checks only (http/tcp) — never exec (exec health is
// opt-in per device via appExecHealthEnabled).
function profile(
  id: string,
  name: string,
  imageMatchers: string[],
  healthChecks: AppHealthCheck[] = [],
  metrics: unknown[] = [],
): AppProfile {
  return {
    id,
    name,
    kind: 'container',
    imageMatchers,
    healthChecks,
    logSources: [],
    metrics,
    credentialSchema: [],
    builtin: true,
  };
}

export const BUILTIN_PROFILES: AppProfile[] = [
  profile('nextcloud', 'Nextcloud', ['^nextcloud$'], [
    { type: 'http', url: 'http://{ip}:{port}/status.php', expectStatus: 200 },
  ]),
  // timescaledb (timescale/timescaledb) is a postgres-extension image —
  // same engine, same health/metrics surface, so it maps to this profile
  // via its basename (2026-12 prod survey).
  profile('postgres', 'PostgreSQL', ['^postgres$', '^timescaledb$'], [
    { type: 'tcp', port: 5432 },
  ], [
    {
      type: 'exec',
      command: [
        'psql',
        '-U',
        'postgres',
        '-Atc',
        "SELECT json_build_object('xact_commit', sum(xact_commit), 'xact_rollback', sum(xact_rollback), 'tuples_fetched', sum(tuples_fetched), 'blks_hit', sum(blks_hit), 'blks_read', sum(blks_read)) FROM pg_stat_database",
      ],
      // psql -Atc → single-row JSON (json_build_object keeps the field shape
      // declarative). Local connections in the official image are
      // trust-authenticated for the postgres superuser — no credentials
      // leave the container. Gate: appExecHealthEnabled.
      fields: [
        { name: 'xact_commit', jsonPath: 'xact_commit' },
        { name: 'xact_rollback', jsonPath: 'xact_rollback' },
        { name: 'tuples_fetched', jsonPath: 'tuples_fetched' },
        { name: 'blks_hit', jsonPath: 'blks_hit' },
        { name: 'blks_read', jsonPath: 'blks_read' },
      ],
    },
  ]),
  profile('mysql', 'MySQL', ['^mysql$'], [
    { type: 'tcp', port: 3306 },
  ], [
    {
      type: 'exec',
      command: [
        'sh',
        '-c',
        'mysql -uroot -p"$MYSQL_ROOT_PASSWORD" -Nse "SELECT JSON_OBJECT(\'threads_connected\', MAX(CASE WHEN variable_name=\'Threads_connected\' THEN VARIABLE_VALUE END), \'threads_running\', MAX(CASE WHEN variable_name=\'Threads_running\' THEN VARIABLE_VALUE END), \'questions\', MAX(CASE WHEN variable_name=\'Questions\' THEN VARIABLE_VALUE END), \'uptime\', MAX(CASE WHEN variable_name=\'Uptime\' THEN VARIABLE_VALUE END)) FROM performance_schema.global_status"',
      ],
      // sh -c expands $MYSQL_ROOT_PASSWORD INSIDE the container — the secret
      // never leaves it. JSON_OBJECT values are strings; the engine coerces
      // them to numbers. Gate: appExecHealthEnabled.
      fields: [
        { name: 'threads_connected', jsonPath: 'threads_connected' },
        { name: 'threads_running', jsonPath: 'threads_running' },
        { name: 'questions', jsonPath: 'questions' },
        { name: 'uptime', jsonPath: 'uptime' },
      ],
    },
  ]),
  profile('mariadb', 'MariaDB', ['^mariadb$'], [
    { type: 'tcp', port: 3306 },
  ], [
    {
      type: 'exec',
      // Same command shape as mysql (performance_schema.global_status exists
      // in MariaDB too). Gate: appExecHealthEnabled.
      command: [
        'sh',
        '-c',
        'mysql -uroot -p"$MYSQL_ROOT_PASSWORD" -Nse "SELECT JSON_OBJECT(\'threads_connected\', MAX(CASE WHEN variable_name=\'Threads_connected\' THEN VARIABLE_VALUE END), \'threads_running\', MAX(CASE WHEN variable_name=\'Threads_running\' THEN VARIABLE_VALUE END), \'questions\', MAX(CASE WHEN variable_name=\'Questions\' THEN VARIABLE_VALUE END), \'uptime\', MAX(CASE WHEN variable_name=\'Uptime\' THEN VARIABLE_VALUE END)) FROM performance_schema.global_status"',
      ],
      fields: [
        { name: 'threads_connected', jsonPath: 'threads_connected' },
        { name: 'threads_running', jsonPath: 'threads_running' },
        { name: 'questions', jsonPath: 'questions' },
        { name: 'uptime', jsonPath: 'uptime' },
      ],
    },
  ]),
  // valkey (docker.io/valkey/valkey) is the redis fork — wire-compatible,
  // same INFO surface, so it maps to this profile via its basename
  // (2026-12 prod survey).
  profile('redis', 'Redis', ['^redis$', '^valkey$'], [
    { type: 'tcp', port: 6379 },
  ], [
    {
      type: 'exec',
      command: ['redis-cli', 'INFO'],
      // redis-cli INFO → key:value text (regex fields, no JSON wrapper).
      // `used_memory:` cannot leak into used_memory_rss/_peak (the literal
      // requires the colon immediately after "used_memory"). Gate:
      // appExecHealthEnabled (SD3 opt-in; read-only inside the container).
      fields: [
        { name: 'used_memory', regex: 'used_memory:([0-9]+)' },
        { name: 'connected_clients', regex: 'connected_clients:([0-9]+)' },
        { name: 'instantaneous_ops_per_sec', regex: 'instantaneous_ops_per_sec:([0-9]+)' },
        { name: 'keyspace_hits', regex: 'keyspace_hits:([0-9]+)' },
        { name: 'keyspace_misses', regex: 'keyspace_misses:([0-9]+)' },
      ],
    },
  ]),
  profile('nginx', 'nginx', ['^nginx$'], [
    { type: 'tcp', port: 80 },
  ], [
    {
      type: 'http',
      url: 'http://{ip}:80/status',
      // stub_status text format (verified against
      // ngx_http_stub_status_module.c). The accepts/handled/requests number
      // line follows the header line — \s+ spans the newline.
      fields: [
        { name: 'active_connections', regex: 'Active connections:\\s*([0-9]+)' },
        { name: 'accepts', regex: 'server accepts handled requests\\s+([0-9]+)' },
        { name: 'handled', regex: 'server accepts handled requests\\s+[0-9]+\\s+([0-9]+)' },
        { name: 'requests', regex: 'server accepts handled requests\\s+[0-9]+\\s+[0-9]+\\s+([0-9]+)' },
        { name: 'reading', regex: 'Reading:\\s*([0-9]+)' },
        { name: 'writing', regex: 'Writing:\\s*([0-9]+)' },
        { name: 'waiting', regex: 'Waiting:\\s*([0-9]+)' },
      ],
    },
  ]),
  profile('apache', 'Apache HTTP Server', ['^httpd$'], [
    { type: 'tcp', port: 80 },
  ], [
    {
      type: 'http',
      url: 'http://{ip}:80/server-status?auto',
      // mod_status auto format (verified against
      // modules/generators/mod_status.c: "BusyWorkers: %d\nGracefulWorkers:
      // %d\nIdleWorkers: %d\n" and "ReqPerSec: %g\n").
      fields: [
        { name: 'busy_workers', regex: 'BusyWorkers:\\s*([0-9]+)' },
        { name: 'idle_workers', regex: 'IdleWorkers:\\s*([0-9]+)' },
        { name: 'req_per_sec', regex: 'ReqPerSec:\\s*([0-9.]+)' },
      ],
    },
  ]),
  profile('nginxproxymanager', 'NGINX Proxy Manager', [
    '^nginxproxymanager$',
    '^jc21/nginx-proxy-manager$',
    '^nginx-proxy-manager$',
  ], [
    { type: 'tcp', port: 81 },
  ]),
  profile('traefik', 'Traefik', ['^traefik$'], [
    { type: 'tcp', port: 80 },
  ], [
    {
      type: 'http',
      url: 'http://{ip}:8082/metrics',
      // Label-free series only: request/connection counters carry
      // entrypoint/code/method/protocol(/useragent) labels, which the
      // one-value-per-field model cannot aggregate honestly (first-match
      // would be arbitrary). Config + caveat: docs/APPS-METRICS.md.
      fields: [
        { name: 'traefik_config_reloads_total', regex: 'traefik_config_reloads_total\\s+([0-9.e+]+)' },
      ],
    },
  ]),
  profile('minio', 'MinIO', ['^minio/minio$', '^minio$'], [
    { type: 'tcp', port: 9000 },
  ]),
  // ── app-metrics-support Task 2: tier-1 metric declarations ──────────────
  // Native, unauthenticated /metrics surfaces — zero-config on stock images.
  // Regexes pinned against the captured-body fixtures in presets.test.ts.
  profile('prometheus', 'Prometheus', ['^prometheus$'], [
    { type: 'http', url: 'http://{ip}:9090/-/healthy', expectStatus: 200 },
  ], [
    {
      type: 'http',
      url: 'http://{ip}:9090/metrics',
      fields: [
        { name: 'prometheus_tsdb_head_series', regex: 'prometheus_tsdb_head_series\\s+([0-9.e+]+)' },
        { name: 'prometheus_tsdb_head_chunks', regex: 'prometheus_tsdb_head_chunks\\s+([0-9.e+]+)' },
        { name: 'prometheus_engine_queries', regex: 'prometheus_engine_queries\\s+([0-9.e+]+)' },
      ],
    },
  ]),
  profile('grafana', 'Grafana', ['^grafana/grafana$', '^grafana$'], [
    { type: 'http', url: 'http://{ip}:3000/api/health', expectStatus: 200 },
  ], [
    {
      type: 'http',
      url: 'http://{ip}:3000/metrics',
      // Runtime-stable series only (grafana_api_* names churn between
      // versions — see the plan matrix; the fixture test pins these).
      fields: [
        { name: 'go_goroutines', regex: 'go_goroutines\\s+([0-9.e+]+)' },
        { name: 'process_open_fds', regex: 'process_open_fds\\s+([0-9.e+]+)' },
      ],
    },
  ]),
  profile('vaultwarden', 'Vaultwarden (Bitwarden)', ['^vaultwarden/server$', '^vaultwarden$'], [
    { type: 'http', url: 'http://{ip}:{port}/alive', expectStatus: 200 },
    // metrics intentionally EMPTY: no native metrics surface (verified
    // against upstream main 2026-12 — no prometheus/metrics code, alpine
    // image ships no sqlite3, admin API token-gated and http decls cannot
    // auth). Tier-3 options are documented in docs/APPS-METRICS.md: sidecar
    // SQL exporter on the shared /data volume, or plugin graduation via the
    // admin API. Do NOT "complete" this with fabricated declarations.
  ]),
  profile('caddy', 'Caddy', ['^caddy$'], [
    { type: 'tcp', port: 80 },
  ], [
    {
      type: 'http',
      url: 'http://{ip}:2019/metrics',
      // Requires the `metrics` global option in the Caddyfile; the admin API
      // serving /metrics binds localhost:2019 by default — bind it to a
      // routable address (docs/APPS-METRICS.md). Label: server — first match
      // = first server series (single-server homelab = honest).
      fields: [
        { name: 'caddy_http_requests_in_flight', regex: 'caddy_http_requests_in_flight\\{[^}]*\\}\\s+([0-9.e+]+)' },
      ],
    },
  ]),
  profile('rabbitmq', 'RabbitMQ', ['^rabbitmq$'], [
    { type: 'tcp', port: 5672 },
  ], [
    {
      type: 'http',
      url: 'http://{ip}:15692/metrics',
      // rabbitmq_prometheus plugin (enable: `rabbitmq-plugins enable
      // rabbitmq_prometheus`; :15692 is its default metrics port). Names
      // verified against the plugin's metrics.md. Series carry queue/vhost
      // labels — first match per series (single-queue homelab = honest;
      // per-queue caveat in docs/APPS-METRICS.md).
      fields: [
        { name: 'rabbitmq_queue_messages', regex: 'rabbitmq_queue_messages\\{[^}]*\\}\\s+([0-9.e+]+)' },
        { name: 'rabbitmq_queue_messages_ready', regex: 'rabbitmq_queue_messages_ready\\{[^}]*\\}\\s+([0-9.e+]+)' },
        { name: 'rabbitmq_queue_messages_unacked', regex: 'rabbitmq_queue_messages_unacked\\{[^}]*\\}\\s+([0-9.e+]+)' },
      ],
    },
  ]),
  profile('elasticsearch', 'Elasticsearch / OpenSearch', [
    '^elasticsearch$',
    '^opensearchproject/opensearch$',
    '^opensearch$',
  ], [
    { type: 'http', url: 'http://{ip}:9200', expectStatus: 200 },
  ], [
    {
      type: 'http',
      url: 'http://{ip}:9200/_nodes/stats/jvm,os',
      // Field names verified against the official 8.x nodes-stats reference.
      // Quote-anchored regexes: "used_percent": never matches inside
      // "heap_used_percent"/"nonheap_used_percent" (the preceding char is
      // '_', not a quote). ES 8+ ships security ON by default — http decls
      // cannot authenticate, so stats need security disabled (OpenSearch
      // works auth-free out of the box).
      fields: [
        { name: 'heap_used_percent', regex: '"heap_used_percent":\\s*([0-9.]+)' },
        { name: 'mem_used_percent', regex: '"used_percent":\\s*([0-9.]+)' },
      ],
    },
  ]),
  profile('mongo', 'MongoDB', ['^mongo$'], [
    { type: 'tcp', port: 27017 },
  ], [
    {
      type: 'exec',
      command: [
        'mongosh',
        '--quiet',
        '--eval',
        'JSON.stringify({current_connections: db.serverStatus().connections.current, resident_mb: db.serverStatus().mem.resident, opcounters_insert: db.serverStatus().opcounters.insert, opcounters_query: db.serverStatus().opcounters.query, opcounters_delete: db.serverStatus().opcounters.delete})',
      ],
      // mongosh ships with the official mongo:6+ images; older images carry
      // the legacy `mongo` shell — the command fails gracefully there
      // (zero samples, worker unaffected). Gate: appExecHealthEnabled.
      fields: [
        { name: 'current_connections', jsonPath: 'current_connections' },
        { name: 'resident_mb', jsonPath: 'resident_mb' },
        { name: 'opcounters_insert', jsonPath: 'opcounters_insert' },
        { name: 'opcounters_query', jsonPath: 'opcounters_query' },
        { name: 'opcounters_delete', jsonPath: 'opcounters_delete' },
      ],
    },
  ]),
  // LiteLLM: GET /health/liveness is the unauthenticated Kubernetes alias of
  // /health/liveliness — 200 "I'm alive!" up, 503 shutting down (litellm docs,
  // verified 2026-12-23). Default proxy port 4000.
  profile('litellm', 'LiteLLM Proxy', ['^litellm$'], [
    { type: 'http', url: 'http://{ip}:{port}/health/liveness', expectStatus: 200 },
  ]),
  // Synapse: every HTTP listener serves GET /health, which "always returns 200
  // OK (and doesn't get logged)" — no auth (synapse reverse-proxy docs,
  // verified 2026-12-23). Default listener port 8008.
  profile('synapse', 'Matrix Synapse', ['^synapse$'], [
    { type: 'http', url: 'http://{ip}:{port}/health', expectStatus: 200 },
  ]),
  // Home Assistant: GET / (IndexView, components/frontend) has no auth gate —
  // 200 with the SPA shell, or 302 → /onboarding.html pre-onboarding (axios
  // follows → 200). Container default port 8123 (HA docs + core source,
  // verified 2026-12-23).
  profile('homeassistant', 'Home Assistant', ['^home-assistant$'], [
    { type: 'http', url: 'http://{ip}:{port}/', expectStatus: 200 },
  ]),
  // Paperless-ngx: the official image's HEALTHCHECK curls the root URL
  // (http://localhost:8000) — unauthenticated 200 by construction; ALLOWED_HOSTS
  // defaults to ["*"] so IP Host headers pass (v3.6.3 Dockerfile + settings,
  // verified 2026-12-23). Caveat: setting PAPERLESS_URL narrows allowed hosts.
  profile('paperlessngx', 'Paperless-ngx', ['^paperless-ngx$'], [
    { type: 'http', url: 'http://{ip}:{port}/', expectStatus: 200 },
  ]),
  // Plex: the web UI on :32400 answers http with a redirect to its self-signed
  // https endpoint, so TCP is the honest check (Plex docs, verified 2026-12-23).
  profile('plex', 'Plex Media Server', ['^plex$'], [
    { type: 'tcp', port: 32400 },
  ]),
  // llama.cpp: GET /health is public ("no API key check") and exempt from idle
  // reloads; 200 ready, 503 while the model loads (server README, verified
  // 2026-12-23). Docker convention port 8080 (bare-metal default 9931).
  profile('llamacpp', 'llama.cpp Server', ['^llama\\.cpp$'], [
    { type: 'http', url: 'http://{ip}:{port}/health', expectStatus: 200 },
  ]),
  // LibreSpeed: GET / serves the open speedtest web UI (no auth; only the
  // results DB is password-gated) — "80:80 web gui" (linuxserver.io docs,
  // verified 2026-12-23).
  profile('librespeed', 'LibreSpeed', ['^librespeed$'], [
    { type: 'http', url: 'http://{ip}:{port}/', expectStatus: 200 },
  ]),
  // SFTPGo: the REST status API is Bearer-gated (/api/v2/status → 401), so
  // TCP-only per the brief. Finding: the image also serves an unauthenticated
  // GET /healthz on its HTTP binding (v2.6.4 server.go, verified 2026-12-23) —
  // candidate for a future http upgrade.
  profile('sftpgo', 'SFTPGo', ['^sftpgo$'], [
    { type: 'tcp', port: 8080 },
  ]),
  // Zabbix server: no unauthenticated HTTP surface — trapper port 10051 is the
  // documented server port (Zabbix docs, verified 2026-12-23).
  profile('zabbixserver', 'Zabbix Server', ['^zabbix-server-pgsql$', '^zabbix-server-mysql$'], [
    { type: 'tcp', port: 10051 },
  ]),
  // Zabbix web: GET / serves the login page unauthenticated — 200 containing
  // "Zabbix SIA" (Zabbix web-monitoring docs, verified 2026-12-23). Port pinned
  // to 8080 (brief allows pinning when ports[0] ordering is uncertain): the
  // image's HEALTHCHECK (curl localhost:8080/ping) + EXPOSE 8080/8081/8443
  // confirm the plaintext listener (zabbix-docker 7.4 Dockerfiles); /ping and
  // /nginx-status are localhost-only, 8443 is TLS.
  profile('zabbixweb', 'Zabbix Web', ['^zabbix-web-nginx-pgsql$', '^zabbix-web-nginx-mysql$', '^zabbix-web-apache-pgsql$'], [
    { type: 'http', url: 'http://{ip}:8080/', expectStatus: 200 },
  ]),
  // Zabbix proxy: listens for server/agent connections on TCP 10051 by
  // default (Zabbix proxy docs; registry config ExposedPorts 10051/tcp,
  // verified 2026-12-28). No unauthenticated HTTP surface — TCP-only
  // (same reasoning as zabbixserver). Live-verified 2026-12-27:
  // 10.26.1.2:10051 open (zabbix04-proxy01, prod fleet).
  profile('zabbixproxy', 'Zabbix Proxy',
    ['^zabbix-proxy-mysql$', '^zabbix-proxy-pgsql$', '^zabbix-proxy-sqlite3$'],
    [{ type: 'tcp', port: 10051 }]),
  // Zabbix agent / agent2: default ListenPort 10050 (Zabbix agent docs;
  // registry config ExposedPorts 10050/tcp + 31999/tcp internal stats —
  // 10050 is the health target). Live-verified 2026-12-27:
  // 10.26.1.3:10050 + 10.26.1.18:10050 open (prod).
  profile('zabbixagent', 'Zabbix Agent', ['^zabbix-agent2$', '^zabbix-agent$'],
    [{ type: 'tcp', port: 10050 }]),
  // Mastodon: GET /health is the documented health endpoint — OAuth: Public,
  // 200 {"status":"UP"} when the web process is healthy; any other status
  // means unhealthy (docs.joinmastodon.org/methods/health, verified 2026-12-23).
  profile('mastodon', 'Mastodon', ['^mastodon$'], [
    { type: 'http', url: 'http://{ip}:{port}/health', expectStatus: 200 },
  ]),
  // Open WebUI: GET /health is unauthenticated — the image's own HEALTHCHECK
  // curls it, and main.py serves it with no auth dependency (open-webui
  // Dockerfile + backend source, verified 2026-12-23).
  profile('openwebui', 'Open WebUI', ['^open-webui$'], [
    { type: 'http', url: 'http://{ip}:{port}/health', expectStatus: 200 },
  ]),
  // Apache Guacamole: the webapp deploys at the /guacamole context into a
  // fresh CATALINA_BASE — GET / is a Tomcat 404 (no ROOT webapp), so the
  // http check fails verification; downgraded to TCP 8080 (Tomcat EXPOSE
  // 8080; guacamole-client Dockerfile + entrypoint, verified 2026-12-23).
  profile('guacamole', 'Apache Guacamole', ['^guacamole$'], [
    { type: 'tcp', port: 8080 },
  ]),
  // Guacamole daemon: binary protocol, no HTTP surface — guacd binds 4822 by
  // default (guacd.conf.5.in bind_port, verified 2026-12-23).
  profile('guacd', 'Guacamole Daemon', ['^guacd$'], [
    { type: 'tcp', port: 4822 },
  ]),
  // Apache Tika: GET /version is a default-mode introspection endpoint — 200
  // "Apache Tika X.X.X", no auth (tika.apache.org docs; port 9998 throughout,
  // verified 2026-12-23).
  profile('tika', 'Apache Tika', ['^tika$'], [
    { type: 'http', url: 'http://{ip}:{port}/version', expectStatus: 200 },
  ]),
  // Gotenberg: GET /health is the documented health route — 200 up, 503 when
  // an engine is down, intended for probes (gotenberg.dev 8.x routes +
  // system/health docs, verified 2026-12-23).
  profile('gotenberg', 'Gotenberg', ['^gotenberg$'], [
    { type: 'http', url: 'http://{ip}:{port}/health', expectStatus: 200 },
  ]),
  // Hibiscus Server (Jameica-based): the web UI is admin-gated at
  // https://<host>:8080/webadmin (willuhn.de install docs), so GET / fails
  // verification; downgraded to TCP on the documented port 8080 (image
  // EXPOSE 8080; the brief's tcp-5000 fallback is confirmed by no source,
  // verified 2026-12-23).
  profile('hibiscus', 'Hibiscus Server', ['^hibiscus-server$'], [
    { type: 'tcp', port: 8080 },
  ]),
  // TubeArchivist: GET / is the SPA catch-all — frontend_index serves
  // index.html with no auth (backend config/urls.py + views_frontend.py,
  // verified 2026-12-23). Served on port 8000 (Dockerfile EXPOSE).
  profile('tubearchivist', 'TubeArchivist', ['^tubearchivist$'], [
    { type: 'http', url: 'http://{ip}:{port}/', expectStatus: 200 },
  ]),
  // Element Web: static SPA behind nginx (nginx-unprivileged) — GET / serves
  // index.html with no auth (element-hq/element-web apps/web Dockerfile:
  // /app linked as the html root; nginx template: index index.html; verified
  // 2026-12-23).
  profile('elementweb', 'Element Web', ['^element-web$'], [
    { type: 'http', url: 'http://{ip}:{port}/', expectStatus: 200 },
  ]),
  // Synapse Admin: static react-admin SPA behind nginx — GET / is the
  // unauthenticated login page; auth happens against the homeserver, not the
  // static server (Docker Hub README: docker run -p 8080:80, verified
  // 2026-12-23).
  profile('synapseadmin', 'Synapse Admin', ['^synapse-admin$'], [
    { type: 'http', url: 'http://{ip}:{port}/', expectStatus: 200 },
  ]),
  // Maubot (normal-mode image): the aiohttp server only routes under
  // server.ui_base_path (default /_matrix/maubot) — GET / matches no route
  // and is a 404, so the http check fails verification; downgraded to TCP
  // 29316, the shipped default management port (maubot/server.py +
  // example-config.yaml, verified 2026-12-23).
  profile('maubot', 'Maubot', ['^maubot$'], [
    { type: 'tcp', port: 29316 },
  ]),
  // EasyReservation (Laravel booking app): GET /api/health is the Laravel
  // health endpoint, verified via the app repo's own compose healthcheck
  // (`curl -f http://localhost:8080/api/health`, docker-compose.yaml:38, repo
  // MichaelKirgus/EasyReservation branch dev, checked 2026-12-23). Frontend
  // containers return 200 via the SPA try_files fallback (nginx-up signal, same
  // pattern as elementweb/synapseadmin). Documented limitation: worker/
  // scheduler containers (CONTAINER_ROLE=worker|scheduler, same image) serve
  // their own health-check.php on 8081 and do NOT listen on 8080 → they
  // evaluate UNKNOWN today (inventory ports:[] gap) and would evaluate
  // connection-refused after inventory port exposure; role-split is impossible
  // via image matchers (the role comes from env, the inventory has no env).
  // Matchers are unanchored ref fragments — the registry path IS the
  // discriminator; basenames backend/frontend are too generic and must not
  // match (pinned in presets.test.ts).
  profile('easyreservation', 'EasyReservation', ['easyreservation/backend', 'easyreservation/frontend'], [
    { type: 'http', url: 'http://{ip}:{port}/api/health', expectStatus: 200 },
  ]),
  // Hermes Agent: GET /health on the gateway API server — local live probe
  // 2026-12-23 returned 200 (upstream issue #8881 confirms the route in
  // gateway/platforms/api_server.py; docker docs: port 8642 is fixed, "no
  // auto-allocation"). Port PINNED to literal 8642, NOT {port}: the image has
  // NO EXPOSE/HEALTHCHECK instructions (upstream Dockerfile verified) so
  // {port} is unresolvable. The deployment needs API_SERVER_ENABLED=true and
  // API_SERVER_HOST=0.0.0.0 (or host networking) — UNM probes the container
  // IP, a loopback-only bind yields connection refused. Do NOT use
  // /health/detailed — auth-gated (returned 401).
  profile('hermesagent', 'Hermes Agent', ['^hermes-agent$'], [
    { type: 'http', url: 'http://{ip}:8642/health', expectStatus: 200 },
  ]),
  // Bitwarden Lite (official all-in-one server, ex-Bitwarden Unified — NOT
  // Vaultwarden, so this is a separate profile and the vaultwarden matcher is
  // untouched): GHCR image config verified 2026-12-23 (amd64 manifest → config
  // blob): ExposedPorts 8080/tcp + 8443/tcp → {port}=8080 (HTTP); NO
  // HEALTHCHECK in the image. The official bitwarden/self-host compose maps
  // 80:8080 + 443:8443 (image ghcr.io/bitwarden/lite:2026.11.3). No
  // app-level health path exists to verify → static web-vault 200, same
  // pattern as elementweb/synapseadmin. Matcher is an unanchored ref fragment:
  // the registry prefix breaks anchoring — basename lite alone is too generic
  // and must not match (pinned in presets.test.ts).
  profile('bitwardenlite', 'Bitwarden Lite (official all-in-one, ex-Bitwarden Unified)', ['bitwarden/lite'], [
    { type: 'http', url: 'http://{ip}:{port}/', expectStatus: 200 },
  ]),
];