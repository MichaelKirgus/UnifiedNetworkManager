/**
 * Health-check catalog tests (device-health-catalog wave 3, generic-ipmi).
 *
 * The catalog module is pure, so its pins are behavioral (direct import).
 * index.ts starts the plugin server at module load, so its wiring is pinned
 * with source-structure guards (fs + section matching) — the same pattern
 * plugins/lancom-sx uses. monitoring.ts must stay byte-identical to the
 * pre-catalog code (additive-only constraint), so its verdict gates are
 * pinned verbatim and the file is guarded against any catalog plumbing.
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  GENERIC_IPMI_ADDRESS_CONFIGURED,
  GENERIC_IPMI_CREDENTIALS,
  GENERIC_IPMI_COLLECTION,
  GENERIC_IPMI_PARTIAL_DATA,
  GENERIC_IPMI_POWER_STATE,
  GENERIC_IPMI_SENSORS,
  GENERIC_IPMI_HEALTH_CHECK_CATALOG,
} from './healthChecks';

const SRC = __dirname;
const indexSrc = fs.readFileSync(path.join(SRC, 'index.ts'), 'utf8');
const monitoringSrc = fs.readFileSync(path.join(SRC, 'monitoring.ts'), 'utf8');

/** The slice of `src` between two markers (start inclusive, end exclusive). */
function section(src: string, startMarker: string, endMarker: string): string {
  const start = src.indexOf(startMarker);
  if (start === -1) throw new Error(`start marker not found: ${startMarker}`);
  const end = src.indexOf(endMarker, start + startMarker.length);
  if (end === -1) throw new Error(`end marker not found after "${startMarker}": ${endMarker}`);
  return src.slice(start, end);
}

// --- Catalog pins (behavioral) -------------------------------------------------

describe('GENERIC_IPMI_HEALTH_CHECK_CATALOG', () => {
  it('pins the exact 6 checks — ids, labels, severities and order', () => {
    // Pinned contract (plan task 6): never rename a shipped id — operator
    // overrides bind to (deviceId, pluginId, checkId).
    expect(
      GENERIC_IPMI_HEALTH_CHECK_CATALOG.map((c) => ({ id: c.id, label: c.label, defaultSeverity: c.defaultSeverity })),
    ).toEqual([
      { id: 'generic-ipmi-address-configured', label: 'Address configured', defaultSeverity: 'critical' },
      { id: 'generic-ipmi-credentials', label: 'Credentials', defaultSeverity: 'critical' },
      { id: 'generic-ipmi-collection', label: 'Monitoring collection', defaultSeverity: 'critical' },
      { id: 'generic-ipmi-power-state', label: 'Power state', defaultSeverity: 'warning' },
      { id: 'generic-ipmi-sensors', label: 'Sensors', defaultSeverity: 'warning' },
      { id: 'generic-ipmi-partial-data', label: 'Partial data', defaultSeverity: 'warning' },
    ]);
  });

  it('exposes every descriptor as a named constant', () => {
    expect(GENERIC_IPMI_HEALTH_CHECK_CATALOG).toEqual([
      GENERIC_IPMI_ADDRESS_CONFIGURED,
      GENERIC_IPMI_CREDENTIALS,
      GENERIC_IPMI_COLLECTION,
      GENERIC_IPMI_POWER_STATE,
      GENERIC_IPMI_SENSORS,
      GENERIC_IPMI_PARTIAL_DATA,
    ]);
  });

  it('ids are kebab-case, plugin-prefixed, and unique', () => {
    const ids = GENERIC_IPMI_HEALTH_CHECK_CATALOG.map((c) => c.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const id of ids) {
      expect(id).toMatch(/^generic-ipmi-[a-z0-9]+(-[a-z0-9]+)*$/);
    }
  });

  it('every descriptor carries an operator-facing description', () => {
    for (const c of GENERIC_IPMI_HEALTH_CHECK_CATALOG) {
      expect(typeof c.description).toBe('string');
      expect((c.description as string).trim().length).toBeGreaterThan(20);
    }
  });
});

// --- index.ts wiring (source-structure guards) -----------------------------------

describe('index.ts wiring', () => {
  it('/discover advertises the catalog', () => {
    const discovery = section(indexSrc, 'discovery: {', 'const app = server.app;');
    expect(discovery).toContain('healthChecks: GENERIC_IPMI_HEALTH_CHECK_CATALOG');
  });

  it('fail() carries optional checks and omits the key when none fired', () => {
    const failFn = section(indexSrc, 'const fail = (health: Health', 'let client: IpmiClient;');
    expect(failFn).toContain('checks?: HealthCheckResult[]');
    expect(failFn).toContain('...(checks && checks.length > 0 ? { checks } : {})');
  });

  it('no-address site keeps its critical verdict and fires the address check', () => {
    const site = section(indexSrc, 'if (!ep.host) {', 'const { username, password');
    expect(site).toContain("health: 'critical'");
    expect(site).toContain('GENERIC_IPMI_ADDRESS_CONFIGURED.id');
    expect(site).toContain("status: 'critical'");
  });

  it('no-credentials site keeps its critical verdict and fires the credentials check', () => {
    const site = section(indexSrc, 'if (!username || !password) {', 'const fail = (health: Health');
    expect(site).toContain("health: 'critical'");
    expect(site).toContain('GENERIC_IPMI_CREDENTIALS.id');
    expect(site).toContain("status: 'critical'");
  });

  it('connect-failure site fires the shared collection check, verdict unchanged', () => {
    const site = section(indexSrc, 'BMC connect failed for', '// collectInventory absent');
    expect(site).toContain("fail('critical',");
    expect(site).toContain('GENERIC_IPMI_COLLECTION.id');
    expect(site).toContain("status: 'critical'");
  });

  it('crash safety net fires the shared collection check', () => {
    const site = section(indexSrc, 'Monitoring poll crashed', 'async function handleMonitoring');
    expect(site).toContain("health: 'critical'");
    expect(site).toContain('GENERIC_IPMI_COLLECTION.id');
    expect(site).toContain("status: 'critical'");
  });

  it('the three collection sites share ONE id, distinguished by message', () => {
    expect(indexSrc.split('GENERIC_IPMI_COLLECTION.id').length - 1).toBe(3);
    expect(indexSrc).toContain('Monitoring poll crashed:');
    expect(indexSrc).toContain('BMC connect failed:');
    expect(indexSrc).toContain('BMC unreachable or command failure:');
  });

  it('success render derives checks route-side and omits the key when clean', () => {
    const site = section(indexSrc, 'const firedChecks: HealthCheckResult[] = [];', '} finally {');
    expect(site).toContain('...(firedChecks.length > 0 ? { checks: firedChecks } : {})');
    // Structured-field derivation only — never display-string parsing.
    expect(site).toContain("'ipmi.chassis' in result.metrics");
    expect(site).toContain('chassisRow.poweredOn === false');
    expect(site).toContain("s.state === 'critical'");
    expect(site).toContain("s.state === 'warning'");
  });

  it('sensors check is DYNAMIC and mutually exclusive per poll', () => {
    const site = section(indexSrc, 'const firedChecks: HealthCheckResult[] = [];', '} finally {');
    expect(site).toContain('if (criticalSensors > 0) {');
    expect(site).toContain('} else if (warningSensors > 0) {');
    // Exactly one emission per branch — the if/else-if IS the exclusivity.
    expect(site.split('GENERIC_IPMI_SENSORS.id').length - 1).toBe(2);
    expect(site).toContain("GENERIC_IPMI_SENSORS.id, status: 'critical'");
    expect(site).toContain("GENERIC_IPMI_SENSORS.id, status: 'warning'");
  });

  it('partial-data check mirrors the verdict gate — warning, never critical', () => {
    const site = section(indexSrc, 'const firedChecks: HealthCheckResult[] = [];', '} finally {');
    expect(site).toContain("GENERIC_IPMI_PARTIAL_DATA.id, status: 'warning'");
    expect(site).toContain('!chassisReadFailed && !poweredOff && criticalSensors === 0 && warningSensors === 0');
  });

  it('verdict fields ride unchanged alongside the checks', () => {
    expect(indexSrc).toContain('health: result.health');
    expect(indexSrc).toContain("health: 'critical'");
  });

  it('never stamps checkId onto legacy health reasons', () => {
    expect(indexSrc).not.toContain('checkId');
  });
});

// --- monitoring.ts byte-identity (additive-only constraint) ------------------------

describe('monitoring.ts verdict byte-identity', () => {
  it('contains no catalog plumbing at all', () => {
    expect(monitoringSrc).not.toContain('healthChecks');
    expect(monitoringSrc).not.toContain('HealthCheckResult');
    expect(monitoringSrc).not.toContain('checkId');
    expect(monitoringSrc).not.toContain('GENERIC_IPMI');
  });

  it('pins the verdict gates verbatim', () => {
    expect(monitoringSrc).toContain("if (errors.length > 0 && !('ipmi.chassis' in metrics)) {");
    expect(monitoringSrc).toContain('} else if (poweredOn === false) {');
    expect(monitoringSrc).toContain('if (criticalSensors > 0) {');
    expect(monitoringSrc).toContain("} else if (warningSensors > 0 && health !== 'critical') {");
    expect(monitoringSrc).toContain("if (errors.length > 0 && health === 'ok') {");
    expect(monitoringSrc).toContain('return { health, metrics, errors };');
  });
});
