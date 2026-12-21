import type { AppProfile } from './catalog';

// Built-in catalog of the most common official container images. Shipped as
// data; users can edit/add profiles via the catalog admin (later plan). Capability
// arrays are empty in Plan 1 — collectors land in Plan 2. Matchers are anchored
// and tested against the normalized image ref and its basename (see catalog.ts).
function profile(
  id: string,
  name: string,
  imageMatchers: string[],
): AppProfile {
  return {
    id,
    name,
    kind: 'container',
    imageMatchers,
    healthChecks: [],
    logSources: [],
    metrics: [],
    credentialSchema: [],
    builtin: true,
  };
}

export const BUILTIN_PROFILES: AppProfile[] = [
  profile('nextcloud', 'Nextcloud', ['^nextcloud$']),
  profile('postgres', 'PostgreSQL', ['^postgres$']),
  profile('mysql', 'MySQL', ['^mysql$']),
  profile('mariadb', 'MariaDB', ['^mariadb$']),
  profile('redis', 'Redis', ['^redis$']),
  profile('nginx', 'nginx', ['^nginx$']),
  profile('apache', 'Apache HTTP Server', ['^httpd$']),
  profile('nginxproxymanager', 'NGINX Proxy Manager', [
    '^nginxproxymanager$',
    '^jc21/nginx-proxy-manager$',
    '^nginx-proxy-manager$',
  ]),
  profile('traefik', 'Traefik', ['^traefik$']),
  profile('minio', 'MinIO', ['^minio/minio$', '^minio$']),
];