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
): AppProfile {
  return {
    id,
    name,
    kind: 'container',
    imageMatchers,
    healthChecks,
    logSources: [],
    metrics: [],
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
];