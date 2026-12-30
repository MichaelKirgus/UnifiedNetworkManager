/**
 * deviceGroups.invalidate.test.ts — wiring pin for device-access cache
 * invalidation on group membership changes (2026-12-29 device-group-scope
 * plan, Task 2).
 *
 * PUT /device-groups/:id/members reassigns devices.groupId, which changes
 * every group-scoped caller's allowed set — but the route never called
 * invalidateDeviceAccessCache(), so membership changes only propagated after
 * the 5 s TTLs elapsed (the devices router invalidates on every mutation;
 * this route was the gap).
 *
 * Source-level pin per the devices.cacheBust.test.ts precedent — there are no
 * route-level HTTP tests in this repo.
 */
import fs from 'node:fs';
import path from 'node:path';

const src = fs.readFileSync(path.join(__dirname, 'deviceGroups.ts'), 'utf8');

it('imports invalidateDeviceAccessCache from ../deviceAccess', () => {
  expect(src).toMatch(/import\s*\{[^}]*invalidateDeviceAccessCache[^}]*\}\s*from\s*'\.\.\/deviceAccess'/);
});

it('PUT members invalidates the device-access cache after membership writes', () => {
  expect(src).toMatch(
    /router\.put\('\/device-groups\/:id\/members'[\s\S]*?invalidateDeviceAccessCache\(\)/,
  );
});