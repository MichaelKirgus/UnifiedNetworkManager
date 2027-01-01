/**
 * Unit tests for the lancom-lx health-check catalog (health-catalog wave-2
 * task 2).
 *
 * The catalog module is PURE (no server, no network) — those tests only need
 * the module import. This plugin has no smoke harness, so the emission-site
 * pins are SOURCE-STRUCTURE GUARDS over src/index.ts (the wave-1 precedent:
 * api/src/healthCleanup.guards.test.ts — pure fs, no module imports of the
 * plugin, no mocks). They pin:
 *   - the :451 no-MIB-data site keeps its `unknown` verdict and emits the
 *     MIB_DATA descriptor with `status: 'unknown'` (never coerced),
 *   - the main-path warning block maps each fired warning to its descriptor
 *     (`status: 'warning'`) and rides the existing `health: 'warning'`
 *     response without altering the verdict logic,
 *   - fail() carries optional checks additively (only non-empty arrays),
 *   - /discover advertises the catalog.
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  LANCOM_LX_ADDRESS_CONFIGURED,
  LANCOM_LX_COLLECTION,
  LANCOM_LX_HEALTH_CHECK_CATALOG,
  LANCOM_LX_INVENTORY,
  LANCOM_LX_MIB_DATA,
  LANCOM_LX_RADIO_PORT_DATA,
  LANCOM_LX_SNMP_CREDENTIALS,
  LANCOM_LX_SYSTEM_SCALARS,
} from '../src/healthChecks';

const INDEX_SRC = fs.readFileSync(path.join(__dirname, '..', 'src', 'index.ts'), 'utf8');

/** The slice of `src` between two markers (start inclusive, end exclusive). */
function section(src: string, startMarker: string, endMarker: string): string {
  const start = src.indexOf(startMarker);
  if (start === -1) throw new Error(`start marker not found: ${startMarker}`);
  const end = src.indexOf(endMarker, start + startMarker.length);
  return end === -1 ? src.slice(start) : src.slice(start, end);
}

describe('LANCOM_LX_HEALTH_CHECK_CATALOG', () => {
  it('catalog declares the pinned checks', () => {
    // Pinned contract (plan task 2): exact ids, labels, default severities,
    // in this order. Ids are stable forever — per-device overrides bind to them.
    expect(
      LANCOM_LX_HEALTH_CHECK_CATALOG.map((c) => ({ id: c.id, label: c.label, defaultSeverity: c.defaultSeverity }))
    ).toEqual([
      { id: 'lancom-lx-address-configured', label: 'Management address configured', defaultSeverity: 'critical' },
      { id: 'lancom-lx-snmp-credentials', label: 'SNMP credentials', defaultSeverity: 'critical' },
      { id: 'lancom-lx-mib-data', label: 'LCOS MIB data', defaultSeverity: 'warning' },
      { id: 'lancom-lx-collection', label: 'Monitoring collection', defaultSeverity: 'critical' },
      { id: 'lancom-lx-system-scalars', label: 'System scalars', defaultSeverity: 'warning' },
      { id: 'lancom-lx-radio-port-data', label: 'Radio and port data', defaultSeverity: 'warning' },
      { id: 'lancom-lx-inventory', label: 'Inventory fetch', defaultSeverity: 'warning' },
    ]);
  });

  it('descriptors are shared with emission sites', () => {
    // The named descriptors must BE the catalog entries (not copies) so
    // index.ts can reference them at the emission sites and the catalog can
    // never drift from what is emitted.
    expect(LANCOM_LX_HEALTH_CHECK_CATALOG).toContain(LANCOM_LX_ADDRESS_CONFIGURED);
    expect(LANCOM_LX_HEALTH_CHECK_CATALOG).toContain(LANCOM_LX_SNMP_CREDENTIALS);
    expect(LANCOM_LX_HEALTH_CHECK_CATALOG).toContain(LANCOM_LX_MIB_DATA);
    expect(LANCOM_LX_HEALTH_CHECK_CATALOG).toContain(LANCOM_LX_COLLECTION);
    expect(LANCOM_LX_HEALTH_CHECK_CATALOG).toContain(LANCOM_LX_SYSTEM_SCALARS);
    expect(LANCOM_LX_HEALTH_CHECK_CATALOG).toContain(LANCOM_LX_RADIO_PORT_DATA);
    expect(LANCOM_LX_HEALTH_CHECK_CATALOG).toContain(LANCOM_LX_INVENTORY);
    expect(LANCOM_LX_ADDRESS_CONFIGURED.id).toBe('lancom-lx-address-configured');
    expect(LANCOM_LX_SNMP_CREDENTIALS.id).toBe('lancom-lx-snmp-credentials');
    expect(LANCOM_LX_MIB_DATA.id).toBe('lancom-lx-mib-data');
    expect(LANCOM_LX_COLLECTION.id).toBe('lancom-lx-collection');
    expect(LANCOM_LX_SYSTEM_SCALARS.id).toBe('lancom-lx-system-scalars');
    expect(LANCOM_LX_RADIO_PORT_DATA.id).toBe('lancom-lx-radio-port-data');
    expect(LANCOM_LX_INVENTORY.id).toBe('lancom-lx-inventory');
  });

  it('gives every descriptor a non-empty label', () => {
    for (const c of LANCOM_LX_HEALTH_CHECK_CATALOG) {
      expect(typeof c.label).toBe('string');
      expect(c.label.length).toBeGreaterThan(0);
    }
  });

  it('declares no duplicate ids', () => {
    const ids = LANCOM_LX_HEALTH_CHECK_CATALOG.map((c) => c.id);
    expect(new Set(ids).size).toBe(ids.length);
  });
});

describe('emission-site source guards (src/index.ts)', () => {
  it('fail() carries optional checks additively (only non-empty arrays ride)', () => {
    expect(INDEX_SRC).toContain('const fail = (health: Health, error: string, checks?: HealthCheckResult[]) => {');
    expect(INDEX_SRC).toContain('...(checks && checks.length > 0 ? { checks } : {})');
  });

  it('no-address site fires the address-configured check as critical', () => {
    const body = section(INDEX_SRC, 'if (!host) {', 'const { creds, error } = resolveCredentials(body);');
    expect(body).toContain("fail('critical'");
    expect(body).toContain('LANCOM_LX_ADDRESS_CONFIGURED.id');
    expect(body).toContain("status: 'critical'");
    // The existing error text is preserved byte-identically.
    expect(body).toContain('No target address — set the device management address.');
  });

  it('credentials site fires the snmp-credentials check as critical', () => {
    const body = section(INDEX_SRC, 'const { creds, error } = resolveCredentials(body);', 'try {');
    expect(body).toContain("fail('critical'");
    expect(body).toContain('LANCOM_LX_SNMP_CREDENTIALS.id');
    expect(body).toContain("status: 'critical'");
    expect(body).toContain('Missing SNMP credentials.');
  });

  it('unknown site keeps unknown verdict', () => {
    // The no-MIB-data site ('unknown' rather than 'critical': the plugin may
    // simply be assigned to the wrong device type) must KEEP its unknown
    // verdict and emit the MIB_DATA descriptor with status 'unknown' —
    // coercing it to critical/warning would silently escalate
    // wrong-assigned devices (plan Review Focus #3).
    const body = section(INDEX_SRC, 'if (!snapshot) {', 'if (inventory.error) {');
    expect(body).toContain("fail('unknown'");
    expect(body).toContain('LANCOM_LX_MIB_DATA.id');
    expect(body).toContain("status: 'unknown'");
    // No verdict coercion at this site.
    expect(body).not.toContain("fail('critical'");
    expect(body).not.toContain("fail('warning'");
    // The existing error text is preserved byte-identically.
    expect(body).toContain('No LCOS-LX MIB data on this device.');
  });

  it('warning block emits without flipping verdict', () => {
    const body = section(INDEX_SRC, '// --- Health', 'const descriptors: MetricDescriptor[]');
    // The three pinned warning conditions and their exact warning texts survive.
    expect(body).toContain('!sys.name && !sys.swVersion');
    expect(body).toContain("'system scalars unavailable'");
    expect(body).toContain('snapshot.radios.length === 0 && snapshot.ports.length === 0');
    expect(body).toContain("'no radios or LAN ports reported'");
    expect(body).toContain('inventory.error');
    // Each fired warning maps to its catalog descriptor, status 'warning'.
    expect(body).toContain('LANCOM_LX_SYSTEM_SCALARS.id');
    expect(body).toContain('LANCOM_LX_RADIO_PORT_DATA.id');
    expect(body).toContain('LANCOM_LX_INVENTORY.id');
    expect(body).toContain("status: 'warning'");
    // The verdict logic is untouched — warnings still drive health and the
    // system.error metric exactly as before.
    expect(body).toContain("health = 'warning';");
    expect(body).toContain("metrics['system.error'] = warnings.join('; ');");
    // The checks ride the success response ONLY when non-empty — a clean poll
    // (no warnings) omits the checks key entirely.
    const response = section(INDEX_SRC, 'const descriptors: MetricDescriptor[]', '} catch (err) {');
    expect(response).toContain('...(firedChecks.length > 0 ? { checks: firedChecks } : {})');
  });

  it('exception site fires the collection check as critical', () => {
    const body = section(INDEX_SRC, '} catch (err) {', '/** Resolves the bound `web` credential slot');
    expect(body).toContain("fail('critical'");
    expect(body).toContain('LANCOM_LX_COLLECTION.id');
    expect(body).toContain("status: 'critical'");
  });

  it('/discover advertises the health-check catalog', () => {
    const body = section(INDEX_SRC, 'discovery: {', 'const app = server.app;');
    expect(body).toContain('healthChecks: LANCOM_LX_HEALTH_CHECK_CATALOG');
  });
});