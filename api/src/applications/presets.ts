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
  profile('postgres', 'PostgreSQL', ['^postgres$'], [
    { type: 'tcp', port: 5432 },
  ]),
  profile('mysql', 'MySQL', ['^mysql$'], [
    { type: 'tcp', port: 3306 },
  ]),
  profile('mariadb', 'MariaDB', ['^mariadb$'], [
    { type: 'tcp', port: 3306 },
  ]),
  profile('redis', 'Redis', ['^redis$'], [
    { type: 'tcp', port: 6379 },
  ]),
  profile('nginx', 'nginx', ['^nginx$'], [
    { type: 'tcp', port: 80 },
  ]),
  profile('apache', 'Apache HTTP Server', ['^httpd$'], [
    { type: 'tcp', port: 80 },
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
];