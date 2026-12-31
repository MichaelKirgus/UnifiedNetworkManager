/**
 * Device-health override route gate (device-health-catalog design §4, plan
 * Task 5).
 *
 * Source-text guard — the repo has no HTTP-level test layer (cf.
 * flows.suppressionsGate.test.ts), so the permission gates, the NULL-safe
 * upsert contract and the 404 shapes are pinned directly from the route
 * source. Pure fs reads: no module graph is loaded (no uuid/db mock needed).
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const deviceHealthSrc = readFileSync(join(__dirname, 'deviceHealth.ts'), 'utf-8');

/** Split router source into per-route blocks (each `router.<method>(…)` declaration). */
function routeBlocks(src: string): string[] {
  return src.split(/(?=router\.(?:get|post|put|delete)\()/).filter((b) => b.startsWith('router.'));
}

function blockOf(src: string, method: string, path: string): string {
  const block = routeBlocks(src).find((b) => b.startsWith(`router.${method}('${path}'`));
  if (!block) throw new Error(`route not found: ${method.toUpperCase()} ${path}`);
  return block;
}

describe('device health route gates', () => {
  it('GET /devices/:id/health requires devices:read AND requireDeviceAccess', () => {
    const block = blockOf(deviceHealthSrc, 'get', '/devices/:id/health');
    expect(block).toContain("requirePermission('devices:read')");
    expect(block).toContain('requireDeviceAccess');
  });

  it('PUT /devices/:id/health/overrides requires devices:write AND requireDeviceAccess', () => {
    const block = blockOf(deviceHealthSrc, 'put', '/devices/:id/health/overrides');
    expect(block).toContain("requirePermission('devices:write')");
    expect(block).toContain('requireDeviceAccess');
  });

  it('DELETE /devices/:id/health/overrides/:overrideId requires devices:write AND requireDeviceAccess', () => {
    const block = blockOf(deviceHealthSrc, 'delete', '/devices/:id/health/overrides/:overrideId');
    expect(block).toContain("requirePermission('devices:write')");
    expect(block).toContain('requireDeviceAccess');
  });

  it('PUT validates via validateOverrideInput and 400s with the validator error', () => {
    const block = blockOf(deviceHealthSrc, 'put', '/devices/:id/health/overrides');
    expect(block).toContain('validateOverrideInput');
    expect(block).toContain('res.status(400)');
  });

  it('PUT upserts NULL-safely (IS NOT DISTINCT FROM) before UPDATE/INSERT', () => {
    const block = blockOf(deviceHealthSrc, 'put', '/devices/:id/health/overrides');
    expect(block).toContain('IS NOT DISTINCT FROM');
    const selectIdx = block.indexOf('SELECT id FROM device_health_overrides');
    const updateIdx = block.indexOf('UPDATE device_health_overrides');
    const insertIdx = block.indexOf('INSERT INTO device_health_overrides');
    expect(selectIdx).toBeGreaterThan(-1);
    expect(updateIdx).toBeGreaterThan(selectIdx);
    expect(insertIdx).toBeGreaterThan(selectIdx);
  });

  it('DELETE 404s with "override not found" when the rule is gone', () => {
    const block = blockOf(deviceHealthSrc, 'delete', '/devices/:id/health/overrides/:overrideId');
    expect(block).toContain("'override not found'");
    expect(block).toContain('res.status(404)');
  });
});