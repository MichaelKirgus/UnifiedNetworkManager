/**
 * Reverse-proxy hosts route gate (design 2026-12-29, plan Task 7).
 *
 * Source-text guard — the repo has no HTTP-level test layer (cf.
 * diagnostics.permissions.test.ts), so the permission chain, the device/site
 * scoping and the exported row contract are pinned directly from the route
 * source. Pure fs reads: no module graph is loaded (no db mock needed).
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const routeSrc = readFileSync(join(__dirname, 'reverseProxy.ts'), 'utf-8');
const permsSrc = readFileSync(join(__dirname, '../auth/permissions.ts'), 'utf-8');

/** Split router source into per-route blocks (each `router.<method>(…)` declaration). */
function routeBlocks(src: string): string[] {
  return src.split(/(?=router\.(?:get|post|put|delete)\()/).filter((b) => b.startsWith('router.'));
}

function blockOf(src: string, method: string, path: string): string {
  const block = routeBlocks(src).find((b) => b.startsWith(`router.${method}('${path}'`));
  if (!block) throw new Error(`route not found: ${method.toUpperCase()} ${path}`);
  return block;
}

describe('reverse-proxy hosts route gates', () => {
  const block = blockOf(routeSrc, 'get', '/reverse-proxy-hosts');

  it('GET /reverse-proxy-hosts requires auth + reverseproxy:read', () => {
    expect(block).toContain('requireAuth');
    expect(block).toContain("requirePermission('reverseproxy:read')");
  });

  it('scopes through the shared allowedDeviceIds helper; empty scope -> 200 []', () => {
    // buildDeviceScopeFilter IS the allowedDeviceIds scoping helper
    // (utils/deviceScope.ts — its own tests pin the allowed-set semantics).
    expect(block).toContain('buildDeviceScopeFilter');
    expect(block).toContain('scope.empty');
    expect(block).toContain('res.status(200).json([])');
  });

  it('has no admin-only gate', () => {
    expect(block).not.toContain('requireAdmin');
  });

  it('stamps device + plugin display fields via decorateRows', () => {
    expect(block).toContain('decorateRows');
  });

  it('exports the ReverseProxyHostRow contract type (Tasks 8/9 import it)', () => {
    expect(routeSrc).toContain('export type ReverseProxyHostRow');
  });
});

describe('reverseproxy:read permission', () => {
  it('is in the catalog with the plan description', () => {
    expect(permsSrc).toContain(
      "'reverseproxy:read': 'View the Reverse Proxy page (reverse-proxy host entries across devices)'"
    );
  });
});
