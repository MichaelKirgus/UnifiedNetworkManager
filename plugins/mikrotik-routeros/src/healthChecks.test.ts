/**
 * Unit tests for the MikroTik RouterOS health-check catalog (health-catalog
 * wave 3, task 8).
 *
 * The catalog module is PURE (no server, no network) — those tests only need
 * the module import. The emission-site pins are SOURCE-STRUCTURE GUARDS over
 * src/index.ts (the wave-1/2/3 precedent: mikrotik-swos/fbox healthChecks
 * tests — pure fs, no module imports of the plugin, no mocks), because
 * src/index.ts starts the plugin server at module load.
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  MIKROTIK_ROUTEROS_ADDRESS_CONFIGURED,
  MIKROTIK_ROUTEROS_AUTHENTICATION,
  MIKROTIK_ROUTEROS_COLLECTION,
  MIKROTIK_ROUTEROS_CREDENTIALS,
  MIKROTIK_ROUTEROS_DATA,
  MIKROTIK_ROUTEROS_DEVICE_IDENTIFICATION,
  MIKROTIK_ROUTEROS_HEALTH_CHECK_CATALOG,
} from './healthChecks';

const INDEX_SRC = fs.readFileSync(path.join(__dirname, 'index.ts'), 'utf8');

/** The slice of `src` between two markers (start inclusive, end exclusive). */
function section(src: string, startMarker: string, endMarker: string): string {
  const start = src.indexOf(startMarker);
  if (start === -1) throw new Error(`start marker not found: ${startMarker}`);
  const end = src.indexOf(endMarker, start + startMarker.length);
  if (end === -1) throw new Error(`end marker not found: ${endMarker}`);
  return src.slice(start, end);
}

describe('MIKROTIK_ROUTEROS_HEALTH_CHECK_CATALOG', () => {
  it('catalog declares the pinned checks', () => {
    // Pinned contract (plan task 8): exact ids, labels, default severities,
    // in this order. Ids are stable forever — per-device overrides bind to them.
    expect(
      MIKROTIK_ROUTEROS_HEALTH_CHECK_CATALOG.map((c) => ({ id: c.id, label: c.label, defaultSeverity: c.defaultSeverity }))
    ).toEqual([
      { id: 'mikrotik-routeros-address-configured', label: 'Address configured', defaultSeverity: 'critical' },
      { id: 'mikrotik-routeros-credentials', label: 'Credentials', defaultSeverity: 'critical' },
      { id: 'mikrotik-routeros-authentication', label: 'Authentication', defaultSeverity: 'critical' },
      { id: 'mikrotik-routeros-device-identification', label: 'Device identification', defaultSeverity: 'warning' },
      { id: 'mikrotik-routeros-collection', label: 'Monitoring collection', defaultSeverity: 'critical' },
      { id: 'mikrotik-routeros-data', label: 'Data', defaultSeverity: 'warning' },
    ]);
  });

  it('descriptors are shared with emission sites', () => {
    // The named descriptors must BE the catalog entries (not copies) so
    // index.ts can reference them at the emission sites and the catalog can
    // never drift from what is emitted.
    expect(MIKROTIK_ROUTEROS_HEALTH_CHECK_CATALOG).toContain(MIKROTIK_ROUTEROS_ADDRESS_CONFIGURED);
    expect(MIKROTIK_ROUTEROS_HEALTH_CHECK_CATALOG).toContain(MIKROTIK_ROUTEROS_CREDENTIALS);
    expect(MIKROTIK_ROUTEROS_HEALTH_CHECK_CATALOG).toContain(MIKROTIK_ROUTEROS_AUTHENTICATION);
    expect(MIKROTIK_ROUTEROS_HEALTH_CHECK_CATALOG).toContain(MIKROTIK_ROUTEROS_DEVICE_IDENTIFICATION);
    expect(MIKROTIK_ROUTEROS_HEALTH_CHECK_CATALOG).toContain(MIKROTIK_ROUTEROS_COLLECTION);
    expect(MIKROTIK_ROUTEROS_HEALTH_CHECK_CATALOG).toContain(MIKROTIK_ROUTEROS_DATA);
    expect(MIKROTIK_ROUTEROS_ADDRESS_CONFIGURED.id).toBe('mikrotik-routeros-address-configured');
    expect(MIKROTIK_ROUTEROS_CREDENTIALS.id).toBe('mikrotik-routeros-credentials');
    expect(MIKROTIK_ROUTEROS_AUTHENTICATION.id).toBe('mikrotik-routeros-authentication');
    expect(MIKROTIK_ROUTEROS_DEVICE_IDENTIFICATION.id).toBe('mikrotik-routeros-device-identification');
    expect(MIKROTIK_ROUTEROS_COLLECTION.id).toBe('mikrotik-routeros-collection');
    expect(MIKROTIK_ROUTEROS_DATA.id).toBe('mikrotik-routeros-data');
  });

  it('gives every descriptor a non-empty label', () => {
    for (const c of MIKROTIK_ROUTEROS_HEALTH_CHECK_CATALOG) {
      expect(typeof c.label).toBe('string');
      expect(c.label.length).toBeGreaterThan(0);
    }
  });

  it('declares no duplicate ids', () => {
    const ids = MIKROTIK_ROUTEROS_HEALTH_CHECK_CATALOG.map((c) => c.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it('is a pure module (only the SDK type import, no side effects)', () => {
    const src = fs.readFileSync(path.join(__dirname, 'healthChecks.ts'), 'utf8');
    // No imports of the plugin's client/config/logger and nothing beyond the
    // SDK type import — the catalog must never drag the server in.
    const imports = src.match(/^import .*$/gm) ?? [];
    expect(imports).toEqual([`import type { HealthCheckDescriptor } from '@unm/plugin-sdk';`]);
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
    expect(body).toContain('MIKROTIK_ROUTEROS_ADDRESS_CONFIGURED.id');
    expect(body).toContain("status: 'critical'");
    // The existing error text is preserved byte-identically.
    expect(body).toContain('No target address — set the device management address.');
  });

  it('credentials site fires the credentials check as critical', () => {
    const body = section(INDEX_SRC, 'const { creds, error } = resolveCredentials(body);', 'try {');
    expect(body).toContain("fail('critical'");
    expect(body).toContain('MIKROTIK_ROUTEROS_CREDENTIALS.id');
    expect(body).toContain("status: 'critical'");
    expect(body).toContain('Missing credentials.');
  });

  it('warning block fires the data check as warning and rides the success response', () => {
    const body = section(INDEX_SRC, 'let health: Health = \'ok\';', 'const metrics = buildMetrics(');
    expect(body).toContain('const firedChecks: HealthCheckResult[] = [];');
    expect(body).toContain('MIKROTIK_ROUTEROS_DATA.id');
    expect(body).toContain("status: 'warning'");
    // The verdict logic is untouched — same warning conditions, same order.
    expect(body).toContain("if (result.stale) warnings.push(result.error ?? 'stale snapshot');");
    expect(body).toContain("if (s.interfaces.length === 0 && !s.identity) warnings.push('no interfaces or identity reported');");
    expect(body).toContain("health = 'warning';");
    // Success response: fired-only emission, clean polls omit the key.
    expect(INDEX_SRC).toContain('...(firedChecks.length > 0 ? { checks: firedChecks } : {})');
  });

  it('authentication site fires the authentication check as critical', () => {
    const body = section(INDEX_SRC, '} catch (err) {', 'if (/not a recognized routeros/i.test(message)) {');
    expect(body).toContain('RouterOsAuthError');
    expect(body).toContain("fail('critical'");
    expect(body).toContain('MIKROTIK_ROUTEROS_AUTHENTICATION.id');
    expect(body).toContain("status: 'critical'");
  });

  it('unknown site keeps unknown verdict', () => {
    // The "not a recognized RouterOS device" site ('unknown' rather than
    // 'critical': the plugin may simply be assigned to the wrong device type)
    // must KEEP its unknown verdict and emit the DEVICE_IDENTIFICATION
    // descriptor with status 'unknown' — coercing it to critical/warning
    // would silently escalate wrong-assigned devices.
    const body = section(INDEX_SRC, 'if (/not a recognized routeros/i.test(message)) {', 'logger.error(`RouterOS monitoring failed');
    expect(body).toContain("fail('unknown'");
    expect(body).toContain('MIKROTIK_ROUTEROS_DEVICE_IDENTIFICATION.id');
    expect(body).toContain("status: 'unknown'");
    // No verdict coercion at this site.
    expect(body).not.toContain("fail('critical'");
    expect(body).not.toContain("fail('warning'");
  });

  it('monitoring-failure site fires the collection check as critical', () => {
    const body = section(INDEX_SRC, 'const error = `RouterOS monitoring failed', '\n});');
    expect(body).toContain("fail('critical'");
    expect(body).toContain('MIKROTIK_ROUTEROS_COLLECTION.id');
    expect(body).toContain("status: 'critical'");
    // The existing error text is preserved byte-identically.
    expect(body).toContain('RouterOS monitoring failed: ${message}');
  });

  it('/discover advertises the health-check catalog', () => {
    const body = section(INDEX_SRC, 'discovery: {', 'const app = server.app;');
    expect(body).toContain('healthChecks: MIKROTIK_ROUTEROS_HEALTH_CHECK_CATALOG');
  });
});