/**
 * Structural contract test for the device/group address payload parity fix.
 *
 * No HTTP test layer exists — these are source-text guards (sanctioned
 * pattern, cf. ca.rebootstrapDn.test.ts / flowsSourcesSql.test.ts) pinning
 * three invariants:
 *
 * 1. GET /devices builds its ips view through buildDeviceAddressViews. The
 *    batched enrichment used to hand-roll the mapping WITHOUT the secondary
 *    row `id`s; the webapp edit form diffs secondary IPs against those ids
 *    (`originalSecondaryIps`), so an id-less payload made every existing
 *    secondary look "new" on save and re-POST it — rejected with 409 "This
 *    address is already registered for the device" for ANY device with
 *    secondaries (prod: GWST01, GWBN01, GWST03, GWST04, OPNSENSE01).
 *
 * 2. PATCH /devices/:id rejects a managementAddress change that lands on an
 *    existing secondary (findAddressClash guard BEFORE the db.update).
 *    Without it the primary can move onto a registered secondary, creating
 *    a duplicate the address broker then rejects and the syslog attribution
 *    index mis-attributes (how GWST01's 10.1.1.50 duplicate got in).
 *
 * 3. GET /device-groups attaches `members` to every listed group. The webapp
 *    manage-members panel seeds its selection from the LIST payload's
 *    `members`; without them the panel shows nothing checked, and saving
 *    from there PUTs an empty deviceIds set — ungrouping every member.
 */
import { readFileSync } from 'fs';
import { join } from 'path';

const devicesSrc = readFileSync(join(__dirname, 'devices.ts'), 'utf8');
const groupsSrc = readFileSync(join(__dirname, 'deviceGroups.ts'), 'utf8');

describe('GET /devices address payload parity', () => {
  it('builds the list ips view through the shared builder (secondary ids must survive)', () => {
    expect(devicesSrc).toContain('buildDeviceAddressViews(device.managementAddress, ipsByDevice.get(device.id) ?? [])');
    // The old hand-rolled mapping that dropped the row ids must be gone.
    expect(devicesSrc).not.toMatch(/\{ address: ip\.address, isPrimary: false \}/);
  });
});

describe('PATCH /devices/:id re-address guard', () => {
  const patchSrc = devicesSrc.slice(devicesSrc.indexOf("router.patch('/devices/:id'"));
  const guardAt = patchSrc.indexOf('findAddressClash(secondaries, updates.managementAddress)');
  const updateAt = patchSrc.indexOf('db.update(schema.devices).set(updates)');

  it('checks the new managementAddress against existing secondaries', () => {
    expect(guardAt).toBeGreaterThan(-1);
  });

  it('runs the guard BEFORE the devices update and answers 409 on a clash', () => {
    expect(updateAt).toBeGreaterThan(-1);
    expect(guardAt).toBeLessThan(updateAt);
    expect(patchSrc).toContain('res.status(409)');
  });
});

describe('GET /device-groups member list', () => {
  const listSrc = groupsSrc.slice(
    groupsSrc.indexOf("router.get('/device-groups'"),
    groupsSrc.indexOf("router.post('/device-groups'"),
  );

  it("passes each group's members into the serializer", () => {
    expect(listSrc).toMatch(/serializeGroup\(g,\s*\{[^}]*\bmembers\b/);
  });

  it('serializeGroup emits member rows when members are provided', () => {
    expect(groupsSrc).toMatch(/opts\.members \? \{ members: opts\.members\.map/);
  });
});