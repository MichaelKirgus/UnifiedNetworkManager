/**
 * Unit tests for the lancom-sx health-check catalog (health-catalog wave-3
 * task 2).
 *
 * The catalog module is PURE (no server, no network) — those tests only need
 * the module import. index.ts starts the plugin server at module load, so the
 * wire-level emission sites are not importable here; the emission-site pins
 * are SOURCE-STRUCTURE GUARDS over src/index.ts (the wave-1/2 precedent —
 * pure fs, no module imports of the plugin, no mocks). They pin:
 *   - the no-LCOS-SX-tree site keeps its `unknown` verdict and emits the
 *     device-identification descriptor with `status: 'unknown'` (never
 *     coerced),
 *   - the main-path warning block maps each fired warning to its descriptor
 *     (`status: 'warning'`) and rides the existing `health: 'warning'`
 *     response without altering the verdict logic,
 *   - fail() carries optional checks additively (only non-empty arrays),
 *   - /discover advertises the catalog.
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  LANCOM_SX_ADDRESS_CONFIGURED,
  LANCOM_SX_COLLECTION,
  LANCOM_SX_DEVICE_IDENTIFICATION,
  LANCOM_SX_HEALTH_CHECK_CATALOG,
  LANCOM_SX_INVENTORY,
  LANCOM_SX_PORT_DATA,
  LANCOM_SX_SNMP_CREDENTIALS,
  LANCOM_SX_SYSTEM_SCALARS,
} from './healthChecks';

const INDEX_SRC = fs.readFileSync(path.join(__dirname, 'index.ts'), 'utf8');

/** The slice of `src` between two markers (start inclusive, end exclusive). */
function section(src: string, startMarker: string, endMarker: string): string {
  const start = src.indexOf(startMarker);
  if (start === -1) throw new Error(`start marker not found: ${startMarker}`);
  const end = src.indexOf(endMarker, start + startMarker.length);
  return end === -1 ? src.slice(start) : src.slice(start, end);
}

describe('LANCOM_SX_HEALTH_CHECK_CATALOG', () => {
  it('catalog declares the pinned checks', () => {
    // Pinned contract (plan task 2): exact ids, labels, default severities,
    // in this order. Ids are stable forever — per-device overrides bind to them.
    expect(
      LANCOM_SX_HEALTH_CHECK_CATALOG.map((c) => ({ id: c.id, label: c.label, defaultSeverity: c.defaultSeverity }))
    ).toEqual([
      { id: 'lancom-sx-address-configured', label: 'Address configured', defaultSeverity: 'critical' },
      { id: 'lancom-sx-snmp-credentials', label: 'SNMP credentials', defaultSeverity: 'critical' },
      { id: 'lancom-sx-collection', label: 'Monitoring collection', defaultSeverity: 'critical' },
      { id: 'lancom-sx-device-identification', label: 'Device identification', defaultSeverity: 'warning' },
      { id: 'lancom-sx-system-scalars', label: 'System scalars', defaultSeverity: 'warning' },
      { id: 'lancom-sx-port-data', label: 'Port data', defaultSeverity: 'warning' },
      { id: 'lancom-sx-inventory', label: 'Inventory', defaultSeverity: 'warning' },
    ]);
  });

  it('descriptors are shared with emission sites', () => {
    // The named descriptors must BE the catalog entries (not copies) so
    // index.ts can reference them at the emission sites and the catalog can
    // never drift from what is emitted.
    expect(LANCOM_SX_HEALTH_CHECK_CATALOG).toContain(LANCOM_SX_ADDRESS_CONFIGURED);
    expect(LANCOM_SX_HEALTH_CHECK_CATALOG).toContain(LANCOM_SX_SNMP_CREDENTIALS);
    expect(LANCOM_SX_HEALTH_CHECK_CATALOG).toContain(LANCOM_SX_COLLECTION);
    expect(LANCOM_SX_HEALTH_CHECK_CATALOG).toContain(LANCOM_SX_DEVICE_IDENTIFICATION);
    expect(LANCOM_SX_HEALTH_CHECK_CATALOG).toContain(LANCOM_SX_SYSTEM_SCALARS);
    expect(LANCOM_SX_HEALTH_CHECK_CATALOG).toContain(LANCOM_SX_PORT_DATA);
    expect(LANCOM_SX_HEALTH_CHECK_CATALOG).toContain(LANCOM_SX_INVENTORY);
    expect(LANCOM_SX_ADDRESS_CONFIGURED.id).toBe('lancom-sx-address-configured');
    expect(LANCOM_SX_SNMP_CREDENTIALS.id).toBe('lancom-sx-snmp-credentials');
    expect(LANCOM_SX_COLLECTION.id).toBe('lancom-sx-collection');
    expect(LANCOM_SX_DEVICE_IDENTIFICATION.id).toBe('lancom-sx-device-identification');
    expect(LANCOM_SX_SYSTEM_SCALARS.id).toBe('lancom-sx-system-scalars');
    expect(LANCOM_SX_PORT_DATA.id).toBe('lancom-sx-port-data');
    expect(LANCOM_SX_INVENTORY.id).toBe('lancom-sx-inventory');
  });

  it('gives every descriptor a non-empty label', () => {
    for (const c of LANCOM_SX_HEALTH_CHECK_CATALOG) {
      expect(typeof c.label).toBe('string');
      expect(c.label.length).toBeGreaterThan(0);
    }
  });

  it('declares no duplicate ids', () => {
    const ids = LANCOM_SX_HEALTH_CHECK_CATALOG.map((c) => c.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it('uses kebab-case, plugin-prefixed ids', () => {
    for (const c of LANCOM_SX_HEALTH_CHECK_CATALOG) {
      expect(c.id).toMatch(/^lancom-sx-[a-z0-9-]+$/);
    }
  });
});

describe('emission-site source guards (src/index.ts)', () => {
  it('fail() carries optional checks additively (only non-empty arrays ride)', () => {
    expect(INDEX_SRC).toContain('const fail = (health: Health, error: string, checks?: HealthCheckResult[]) => {');
    expect(INDEX_SRC).toContain('...(checks && checks.length > 0 ? { checks } : {})');
  });

  it('no-address site fires the address-configured check as critical', () => {
    const body = section(INDEX_SRC, 'if (!host) {', 'const { creds, error } = resolveCredentials((body.credentials ?? {}) as Record<string, unknown>);');
    expect(body).toContain("fail('critical'");
    expect(body).toContain('LANCOM_SX_ADDRESS_CONFIGURED.id');
    expect(body).toContain("status: 'critical'");
    // The existing error text is preserved byte-identically.
    expect(body).toContain('No target address — set the device management address.');
  });

  it('credentials site fires the snmp-credentials check as critical', () => {
    const body = section(INDEX_SRC, 'const { creds, error } = resolveCredentials((body.credentials ?? {}) as Record<string, unknown>);', 'try {');
    expect(body).toContain("fail('critical'");
    expect(body).toContain('LANCOM_SX_SNMP_CREDENTIALS.id');
    expect(body).toContain("status: 'critical'");
    expect(body).toContain('Missing SNMP credentials.');
  });

  it('unknown site keeps unknown verdict', () => {
    // The no-LCOS-SX-tree site ('unknown' rather than 'critical': the plugin
    // may simply be assigned to the wrong device type) must KEEP its unknown
    // verdict and emit the device-identification descriptor with status
    // 'unknown' — coercing it to critical/warning would silently escalate
    // wrong-assigned devices.
    const body = section(INDEX_SRC, 'if (!snapshot) {', 'if (inventory.error) {');
    expect(body).toContain("fail('unknown'");
    expect(body).toContain('LANCOM_SX_DEVICE_IDENTIFICATION.id');
    expect(body).toContain("status: 'unknown'");
    // No verdict coercion at this site.
    expect(body).not.toContain("fail('critical'");
    expect(body).not.toContain("fail('warning'");
    // The existing error text is preserved byte-identically.
    expect(body).toContain('No LCOS-SX MIB data on this device.');
  });

  it('warning block emits without flipping verdict', () => {
    const body = section(INDEX_SRC, '// --- Health', 'const descriptors: MetricDescriptor[]');
    // The three pinned warning conditions and their exact warning texts survive.
    expect(body).toContain('!sys.name && !sys.firmwareVersion');
    expect(body).toContain("'system scalars unavailable'");
    expect(body).toContain('snapshot.ports.length === 0');
    expect(body).toContain("'no ports reported'");
    expect(body).toContain('inventory.error');
    // Each fired warning maps to its catalog descriptor, status 'warning'.
    expect(body).toContain('LANCOM_SX_SYSTEM_SCALARS.id');
    expect(body).toContain('LANCOM_SX_PORT_DATA.id');
    expect(body).toContain('LANCOM_SX_INVENTORY.id');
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
    const body = section(INDEX_SRC, '} catch (err) {', '/** Builds the ActionContext for a /config call. */');
    expect(body).toContain("fail('critical'");
    expect(body).toContain('LANCOM_SX_COLLECTION.id');
    expect(body).toContain("status: 'critical'");
  });

  it('/discover advertises the health-check catalog', () => {
    const body = section(INDEX_SRC, 'discovery: {', 'const app = server.app;');
    expect(body).toContain('healthChecks: LANCOM_SX_HEALTH_CHECK_CATALOG');
  });
});