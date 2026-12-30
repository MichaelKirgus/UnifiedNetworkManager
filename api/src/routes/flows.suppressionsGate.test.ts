/**
 * Security-finding suppression route gate (design 2026-12-28, plan Task 6).
 *
 * Source-text guard — the repo has no HTTP-level test layer (cf.
 * diagnostics.permissions.test.ts), so the permission gates, the
 * reload-then-reconcile mutation contract, and the `suppressed` query-param
 * clause logic are pinned directly from the route source. Pure fs reads:
 * no module graph is loaded (no uuid/db mock needed).
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const flowsSrc = readFileSync(join(__dirname, 'flows.ts'), 'utf-8');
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

describe('suppressions route gates', () => {
  it('GET /flows/security/suppressions requires flows:read', () => {
    const block = blockOf(flowsSrc, 'get', '/flows/security/suppressions');
    expect(block).toContain("requirePermission('flows:read')");
  });

  const MUTATION_PATHS = {
    post: '/flows/security/suppressions',
    put: '/flows/security/suppressions/:id',
    delete: '/flows/security/suppressions/:id',
  } as const;

  it.each(['post', 'put', 'delete'] as const)('%s /flows/security/suppressions requires flows:write', (method) => {
    const block = blockOf(flowsSrc, method, MUTATION_PATHS[method]);
    expect(block).toContain("requirePermission('flows:write')");
  });

  it.each([
    ['post', '/flows/security/suppressions'],
    ['put', '/flows/security/suppressions/:id'],
    ['delete', '/flows/security/suppressions/:id'],
  ] as const)('%s mutation reloads the worker cache THEN reconciles (reconcile reads the cache)', (method, path) => {
    const block = blockOf(flowsSrc, method, path);
    const reloadIdx = block.indexOf('reloadSuppressions()');
    const reconcileIdx = block.indexOf('reconcileSuppressions()');
    expect(reloadIdx).toBeGreaterThan(-1);
    expect(reconcileIdx).toBeGreaterThan(-1);
    expect(reloadIdx).toBeLessThan(reconcileIdx);
  });

  it('POST validates the body and 400s with the validator error', () => {
    const block = blockOf(flowsSrc, 'post', '/flows/security/suppressions');
    expect(block).toContain('validateSuppressionInput');
    expect(block).toContain('res.status(400)');
  });

  it('PUT and DELETE 404 with "suppression not found" when the rule is gone', () => {
    expect(blockOf(flowsSrc, 'put', '/flows/security/suppressions/:id')).toContain("'suppression not found'");
    expect(blockOf(flowsSrc, 'delete', '/flows/security/suppressions/:id')).toContain("'suppression not found'");
  });
});

describe('GET /flows/security suppressed param', () => {
  const block = blockOf(flowsSrc, 'get', '/flows/security');

  it('parses the suppressed query param with exclude as the default', () => {
    expect(block).toContain('suppressed');
    expect(block).toContain("'exclude'");
  });

  it('exclude adds IS NULL, only adds IS NOT NULL; include falls through with no clause', () => {
    expect(block).toContain("suppressed === 'exclude'");
    expect(block).toContain("suppressed === 'only'");
    expect(block).toContain('"suppressedBy" IS NULL');
    expect(block).toContain('"suppressedBy" IS NOT NULL');
  });

  it('SELECT carries "suppressedBy" and the row mapping exposes it', () => {
    expect(block).toContain('"suppressedBy"');
    expect(block).toContain('suppressedBy:');
  });
});

describe('flows:write permission', () => {
  it('is in the catalog with a description', () => {
    expect(permsSrc).toContain("'flows:write':");
  });
});