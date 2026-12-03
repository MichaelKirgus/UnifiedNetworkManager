/**
 * Structural guard for the flow collector-sources device-attribution query.
 *
 * The query builds a UNION ALL over two sources — device primary IPs
 * (devices.managementAddress) and secondary IPs (device_ips.deviceId) — and
 * the outer JOIN references the subquery's columns by name. UNION ALL derives
 * column names from the FIRST branch, so the first branch must alias its id
 * as "deviceId" or the outer `all_ips."deviceId"` reference is invalid and
 * the route 500s on any window with flow rows (the empty dev DB masked it).
 *
 * Route-level tests don't exist in this repo; this pins the SQL contract the
 * live-verified fix relies on — it fails if either branch is renamed or the
 * alias is dropped.
 */
import fs from 'node:fs';
import path from 'node:path';

describe('flows collector-sources device-attribution SQL', () => {
  const src = fs.readFileSync(path.join(__dirname, 'flows.ts'), 'utf8');
  const queryMatch = src.match(/const dRes = await pool\.query\(\s*`([\s\S]*?)`\s*,/);
  const query = queryMatch?.[1] ?? '';

  it('extracts the attribution query from the route source', () => {
    expect(query).not.toBe('');
  });

  it('aliases the devices primary-address branch id as "deviceId"', () => {
    // The first UNION ALL branch defines the column names — it must alias id.
    expect(query).toMatch(/id AS "deviceId" FROM devices/);
  });

  it('keeps the device_ips branch quoted (camelCase column)', () => {
    expect(query).toMatch(/"deviceId" AS "deviceId" FROM device_ips/);
  });

  it('joins on the collapsed subquery column, not a per-branch one', () => {
    expect(query).toMatch(/JOIN devices d ON d\.id = all_ips\."deviceId"/);
  });
});
