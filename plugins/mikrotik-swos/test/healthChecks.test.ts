/**
 * Unit tests for the MikroTik SwOS health-check catalog (health-catalog
 * wave-2 task 4).
 *
 * The catalog module is PURE (no server, no network) — those tests only need
 * the module import. The emission-site pins are SOURCE-STRUCTURE GUARDS over
 * src/index.ts (the wave-1/wave-2 precedent: lancom-lx/lcos healthChecks
 * tests — pure fs, no module imports of the plugin, no mocks), because
 * src/index.ts starts the plugin server at module load. Wire-level pins
 * (healthChecks on /discover + checks[] on /monitoring failures) live in
 * smoke-test.ts, which boots the real plugin against mock switches.
 *
 * This plugin had NO jest harness before wave-2 task 4 (no test script, no
 * jest devDependency, no jest.config.js) — jest.config.js + jest/ts-jest-ts6.js
 * were added mirroring plugins/icmp; see the task-4 report for the run command.
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  MIKROTIK_SWOS_ADDRESS_CONFIGURED,
  MIKROTIK_SWOS_AUTHENTICATION,
  MIKROTIK_SWOS_COLLECTION,
  MIKROTIK_SWOS_CREDENTIALS,
  MIKROTIK_SWOS_DEVICE_IDENTIFICATION,
  MIKROTIK_SWOS_HEALTH_CHECK_CATALOG,
} from '../src/healthChecks';

const INDEX_SRC = fs.readFileSync(path.join(__dirname, '..', 'src', 'index.ts'), 'utf8');

/** The slice of `src` between two markers (start inclusive, end exclusive). */
function section(src: string, startMarker: string, endMarker: string): string {
  const start = src.indexOf(startMarker);
  if (start === -1) throw new Error(`start marker not found: ${startMarker}`);
  const end = src.indexOf(endMarker, start + startMarker.length);
  return end === -1 ? src.slice(start) : src.slice(start, end);
}

describe('MIKROTIK_SWOS_HEALTH_CHECK_CATALOG', () => {
  it('catalog declares the pinned checks', () => {
    // Pinned contract (plan task 4): exact ids, labels, default severities,
    // in this order. Ids are stable forever — per-device overrides bind to them.
    expect(
      MIKROTIK_SWOS_HEALTH_CHECK_CATALOG.map((c) => ({ id: c.id, label: c.label, defaultSeverity: c.defaultSeverity }))
    ).toEqual([
      { id: 'mikrotik-swos-address-configured', label: 'Management address configured', defaultSeverity: 'critical' },
      { id: 'mikrotik-swos-credentials', label: 'API credentials', defaultSeverity: 'critical' },
      { id: 'mikrotik-swos-authentication', label: 'SwOS authentication', defaultSeverity: 'critical' },
      { id: 'mikrotik-swos-device-identification', label: 'Device identification', defaultSeverity: 'warning' },
      { id: 'mikrotik-swos-collection', label: 'Monitoring collection', defaultSeverity: 'critical' },
    ]);
  });

  it('descriptors are shared with emission sites', () => {
    // The named descriptors must BE the catalog entries (not copies) so
    // index.ts can reference them at the emission sites and the catalog can
    // never drift from what is emitted.
    expect(MIKROTIK_SWOS_HEALTH_CHECK_CATALOG).toContain(MIKROTIK_SWOS_ADDRESS_CONFIGURED);
    expect(MIKROTIK_SWOS_HEALTH_CHECK_CATALOG).toContain(MIKROTIK_SWOS_CREDENTIALS);
    expect(MIKROTIK_SWOS_HEALTH_CHECK_CATALOG).toContain(MIKROTIK_SWOS_AUTHENTICATION);
    expect(MIKROTIK_SWOS_HEALTH_CHECK_CATALOG).toContain(MIKROTIK_SWOS_DEVICE_IDENTIFICATION);
    expect(MIKROTIK_SWOS_HEALTH_CHECK_CATALOG).toContain(MIKROTIK_SWOS_COLLECTION);
    expect(MIKROTIK_SWOS_ADDRESS_CONFIGURED.id).toBe('mikrotik-swos-address-configured');
    expect(MIKROTIK_SWOS_CREDENTIALS.id).toBe('mikrotik-swos-credentials');
    expect(MIKROTIK_SWOS_AUTHENTICATION.id).toBe('mikrotik-swos-authentication');
    expect(MIKROTIK_SWOS_DEVICE_IDENTIFICATION.id).toBe('mikrotik-swos-device-identification');
    expect(MIKROTIK_SWOS_COLLECTION.id).toBe('mikrotik-swos-collection');
  });

  it('gives every descriptor a non-empty label', () => {
    for (const c of MIKROTIK_SWOS_HEALTH_CHECK_CATALOG) {
      expect(typeof c.label).toBe('string');
      expect(c.label.length).toBeGreaterThan(0);
    }
  });

  it('declares no duplicate ids', () => {
    const ids = MIKROTIK_SWOS_HEALTH_CHECK_CATALOG.map((c) => c.id);
    expect(new Set(ids).size).toBe(ids.length);
  });
});

describe('emission-site source guards (src/index.ts)', () => {
  it('fail() carries optional checks additively (only non-empty arrays ride)', () => {
    expect(INDEX_SRC).toContain('const fail = (health: Health, error: string, checks?: HealthCheckResult[]) => {');
    expect(INDEX_SRC).toContain('...(checks && checks.length > 0 ? { checks } : {})');
  });

  it('no-address site fires the address-configured check as critical', () => {
    const body = section(INDEX_SRC, 'if (!managementAddress.trim()) {', 'const { creds, error } = resolveCredentials(body);');
    expect(body).toContain("fail('critical'");
    expect(body).toContain('MIKROTIK_SWOS_ADDRESS_CONFIGURED.id');
    expect(body).toContain("status: 'critical'");
    // The existing error text is preserved byte-identically.
    expect(body).toContain('No target address — set the device management address.');
  });

  it('credentials site fires the credentials check as critical', () => {
    const body = section(INDEX_SRC, 'const { creds, error } = resolveCredentials(body);', 'try {');
    expect(body).toContain("fail('critical'");
    expect(body).toContain('MIKROTIK_SWOS_CREDENTIALS.id');
    expect(body).toContain("status: 'critical'");
    expect(body).toContain('Missing credentials.');
  });

  it('authentication site fires the authentication check as critical', () => {
    const body = section(INDEX_SRC, '} catch (err) {', 'if (/not a recognized swos/i.test(message)) {');
    expect(body).toContain('SwosAuthError');
    expect(body).toContain("fail('critical'");
    expect(body).toContain('MIKROTIK_SWOS_AUTHENTICATION.id');
    expect(body).toContain("status: 'critical'");
  });

  it('unknown site keeps unknown verdict', () => {
    // The "not a recognized SwOS device" site ('unknown' rather than
    // 'critical': the plugin may simply be assigned to the wrong device type)
    // must KEEP its unknown verdict and emit the DEVICE_IDENTIFICATION
    // descriptor with status 'unknown' — coercing it to critical/warning
    // would silently escalate wrong-assigned devices (plan Review Focus #3).
    const body = section(INDEX_SRC, 'if (/not a recognized swos/i.test(message)) {', 'logger.error(`SwOS monitoring failed');
    expect(body).toContain("fail('unknown'");
    expect(body).toContain('MIKROTIK_SWOS_DEVICE_IDENTIFICATION.id');
    expect(body).toContain("status: 'unknown'");
    // No verdict coercion at this site.
    expect(body).not.toContain("fail('critical'");
    expect(body).not.toContain("fail('warning'");
  });

  it('monitoring-failure site fires the collection check as critical', () => {
    // Start at the error-text const (the logger.error line itself ends with
    // '});' and would truncate the section); end at the handler's closing.
    const body = section(INDEX_SRC, 'const error = `SwOS monitoring failed', '\n});');
    expect(body).toContain("fail('critical'");
    expect(body).toContain('MIKROTIK_SWOS_COLLECTION.id');
    expect(body).toContain("status: 'critical'");
    // The existing error text is preserved byte-identically.
    expect(body).toContain('SwOS monitoring failed: ${message}');
  });

  it('/discover advertises the health-check catalog', () => {
    const body = section(INDEX_SRC, 'discovery: {', 'const app = server.app;');
    expect(body).toContain('healthChecks: MIKROTIK_SWOS_HEALTH_CHECK_CATALOG');
  });
});
