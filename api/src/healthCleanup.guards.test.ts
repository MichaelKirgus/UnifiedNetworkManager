/**
 * Source-text guards for the three EXPLICIT cleanup hooks (device-health-
 * catalog §5). Verified upstream: no assignment-keyed sweep exists to reuse,
 * so each hook is a hand-placed delete — these guards pin their PRESENCE and
 * ORDERING in the source (the sqlAliasQuoting.test.ts pattern: pure fs, no
 * module imports, no DB, no mocks).
 *
 *  1. removeAssignment (devicePlugins.ts) purges device_health_overrides +
 *     device_health_check_state keyed (device_id, plugin_id) — after the
 *     devicePlugins row delete, before re-densification.
 *  2. The device-delete cascade (routes/devices.ts) purges both tables keyed
 *     device_id — after the devicePlugins delete, before the devices delete
 *     (children-first). Pinned for BOTH the single-device route and
 *     bulk-delete, which carries the same cascade list by its own comment.
 *  3. sweepStaleInventory (workers/telemetry.ts) reaps check_state on the
 *     SHARED cutoff ("observedAt" < $1) with the SAME disabled-device
 *     exemption as the drizzle deletes (device_id <> ALL($2::text[])).
 */
import fs from 'node:fs';
import path from 'node:path';

const SRC = __dirname;

function readSrc(rel: string): string {
  return fs.readFileSync(path.join(SRC, rel), 'utf8');
}

/** The slice of `src` between two markers (start inclusive, end exclusive). */
function section(src: string, startMarker: string, endMarker: string): string {
  const start = src.indexOf(startMarker);
  if (start === -1) throw new Error(`start marker not found: ${startMarker}`);
  const end = src.indexOf(endMarker, start + startMarker.length);
  return end === -1 ? src.slice(start) : src.slice(start, end);
}

describe('§5 hook 1 — assignment removal', () => {
  it('removeAssignment purges overrides + check_state for (device, plugin)', () => {
    const body = section(
      readSrc('devicePlugins.ts'),
      'export async function removeAssignment',
      'export async function setPrimary',
    );
    const rowDelete = body.indexOf('db.delete(schema.devicePlugins)');
    const overridesDelete = body.indexOf('DELETE FROM device_health_overrides');
    const stateDelete = body.indexOf('DELETE FROM device_health_check_state');
    const redensify = body.indexOf('orderedSiblings');
    expect(rowDelete).toBeGreaterThan(-1);
    expect(redensify).toBeGreaterThan(-1);
    // Both purges sit AFTER the assignment row delete, BEFORE re-densification.
    expect(overridesDelete).toBeGreaterThan(rowDelete);
    expect(stateDelete).toBeGreaterThan(rowDelete);
    expect(overridesDelete).toBeLessThan(redensify);
    expect(stateDelete).toBeLessThan(redensify);
    // Keyed (device_id, plugin_id) — one assignment's rules/state die with it.
    expect(body).toMatch(/DELETE FROM device_health_overrides WHERE device_id = \$1 AND plugin_id = \$2/);
    expect(body).toMatch(/DELETE FROM device_health_check_state WHERE device_id = \$1 AND plugin_id = \$2/);
  });
});

describe('§5 hook 2 — device delete cascade', () => {
  it('device delete cascade purges both tables before the devices delete', () => {
    const src = readSrc('routes/devices.ts');

    // Single-device DELETE /devices/:id — children-first: the two health
    // tables purge after the devicePlugins delete, before the devices delete.
    const single = section(
      src,
      "router.delete('/devices/:id'",
      "router.post('/devices/bulk-delete'",
    );
    const rowDelete = single.indexOf('db.delete(schema.devicePlugins)');
    const overridesDelete = single.indexOf('DELETE FROM device_health_overrides');
    const stateDelete = single.indexOf('DELETE FROM device_health_check_state');
    const devicesDelete = single.indexOf('db.delete(schema.devices)');
    expect(rowDelete).toBeGreaterThan(-1);
    expect(devicesDelete).toBeGreaterThan(-1);
    expect(overridesDelete).toBeGreaterThan(rowDelete);
    expect(stateDelete).toBeGreaterThan(rowDelete);
    expect(devicesDelete).toBeGreaterThan(overridesDelete);
    expect(devicesDelete).toBeGreaterThan(stateDelete);
    // Keyed device_id only — a deleted device takes ALL its rules/state.
    expect(single).toMatch(/DELETE FROM device_health_overrides WHERE device_id = \$1/);
    expect(single).toMatch(/DELETE FROM device_health_check_state WHERE device_id = \$1/);

    // bulk-delete carries the SAME cascade list (its own comment pins them
    // identical) — a bulk-deleted device must not orphan the two tables either.
    const bulk = section(
      src,
      "router.post('/devices/bulk-delete'",
      "router.post('/devices/bulk-set-enabled'",
    );
    const bRow = bulk.indexOf('db.delete(schema.devicePlugins)');
    const bOverrides = bulk.indexOf('DELETE FROM device_health_overrides');
    const bState = bulk.indexOf('DELETE FROM device_health_check_state');
    const bDevices = bulk.indexOf('db.delete(schema.devices)');
    expect(bRow).toBeGreaterThan(-1);
    expect(bOverrides).toBeGreaterThan(bRow);
    expect(bState).toBeGreaterThan(bRow);
    expect(bDevices).toBeGreaterThan(bOverrides);
    expect(bDevices).toBeGreaterThan(bState);
  });
});

describe('§5 hook 3 — time-based safety net', () => {
  it('sweepStaleInventory reaps check_state on the shared cutoff with the disabled-device exemption', () => {
    const body = section(
      readSrc('workers/telemetry.ts'),
      'async function sweepStaleInventory',
      'function deriveDeviceStatus',
    );
    // The shared cutoff variable is reused (no fresh Date() inside the hook).
    expect(body).toContain('const cutoff =');
    const deletes = body.match(/DELETE FROM device_health_check_state[^`]*/g) ?? [];
    // One statement per branch: the disabled-device exemption + the plain sweep.
    expect(deletes).toHaveLength(2);
    expect(deletes.some((d) => d.includes('device_id <> ALL($2::text[])'))).toBe(true);
    expect(deletes.some((d) => !d.includes('device_id <> ALL'))).toBe(true);
    for (const d of deletes) {
      expect(d).toContain('"observedAt" < $1');
    }
    // The params bind the SAME cutoff (and disabledIds where exempt).
    expect(body).toContain('[cutoff, disabledIds]');
    expect(body).toContain('[cutoff]');
  });
});