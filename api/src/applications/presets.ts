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
];