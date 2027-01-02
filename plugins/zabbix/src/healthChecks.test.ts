/**
 * Unit tests for the zabbix health-check catalog (health-catalog wave 3,
 * task 9).
 *
 * The catalog module is PURE (no server, no network) — those tests only need
 * the module import. The emission-site pins are SOURCE-STRUCTURE GUARDS over
 * src/index.ts (the wave-1/2/3 precedent: fbox/mikrotik-routeros healthChecks
 * tests — pure fs, no module imports of the plugin, no mocks), because
 * src/index.ts starts the plugin server at module load.
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  ZABBIX_ADDRESS_CONFIGURED,
  ZABBIX_AUTHENTICATION,
  ZABBIX_CREDENTIALS,
  ZABBIX_HEALTH_CHECK_CATALOG,
  ZABBIX_HOSTS,
  ZABBIX_PROBLEMS,
  ZABBIX_REACHABLE,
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

describe('ZABBIX_HEALTH_CHECK_CATALOG', () => {
  it('catalog declares the pinned checks', () => {
    // Pinned contract (plan task 9): exact ids, labels, default severities,
    // in this order. Ids are stable forever — per-device overrides bind to them.
    expect(
      ZABBIX_HEALTH_CHECK_CATALOG.map((c) => ({ id: c.id, label: c.label, defaultSeverity: c.defaultSeverity }))
    ).toEqual([
      { id: 'zabbix-address-configured', label: 'Address configured', defaultSeverity: 'critical' },
      { id: 'zabbix-credentials', label: 'Credentials', defaultSeverity: 'critical' },
      { id: 'zabbix-authentication', label: 'Authentication', defaultSeverity: 'critical' },
      { id: 'zabbix-reachable', label: 'API reachable', defaultSeverity: 'critical' },
      { id: 'zabbix-hosts', label: 'Host list', defaultSeverity: 'warning' },
      { id: 'zabbix-problems', label: 'Problem list', defaultSeverity: 'warning' },
    ]);
  });

  it('descriptors are shared with emission sites', () => {
    // The named descriptors must BE the catalog entries (not copies) so
    // index.ts can reference them at the emission sites and the catalog can
    // never drift from what is emitted.
    expect(ZABBIX_HEALTH_CHECK_CATALOG).toContain(ZABBIX_ADDRESS_CONFIGURED);
    expect(ZABBIX_HEALTH_CHECK_CATALOG).toContain(ZABBIX_CREDENTIALS);
    expect(ZABBIX_HEALTH_CHECK_CATALOG).toContain(ZABBIX_AUTHENTICATION);
    expect(ZABBIX_HEALTH_CHECK_CATALOG).toContain(ZABBIX_REACHABLE);
    expect(ZABBIX_HEALTH_CHECK_CATALOG).toContain(ZABBIX_HOSTS);
    expect(ZABBIX_HEALTH_CHECK_CATALOG).toContain(ZABBIX_PROBLEMS);
    expect(ZABBIX_ADDRESS_CONFIGURED.id).toBe('zabbix-address-configured');
    expect(ZABBIX_CREDENTIALS.id).toBe('zabbix-credentials');
    expect(ZABBIX_AUTHENTICATION.id).toBe('zabbix-authentication');
    expect(ZABBIX_REACHABLE.id).toBe('zabbix-reachable');
    expect(ZABBIX_HOSTS.id).toBe('zabbix-hosts');
    expect(ZABBIX_PROBLEMS.id).toBe('zabbix-problems');
  });

  it('gives every descriptor a non-empty label', () => {
    for (const c of ZABBIX_HEALTH_CHECK_CATALOG) {
      expect(typeof c.label).toBe('string');
      expect(c.label.length).toBeGreaterThan(0);
    }
  });

  it('declares no duplicate ids', () => {
    const ids = ZABBIX_HEALTH_CHECK_CATALOG.map((c) => c.id);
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
    expect(INDEX_SRC).toContain('const fail = (health: Health, error: string, checks?: HealthCheckResult[]): void => {');
    expect(INDEX_SRC).toContain('...(checks && checks.length > 0 ? { checks } : {})');
  });

  it('no-address site fires the address-configured check as critical', () => {
    const body = section(INDEX_SRC, 'if (!host) {', 'const { creds, error: credError } = resolveCredentials');
    expect(body).toContain("health: 'critical'");
    expect(body).toContain('ZABBIX_ADDRESS_CONFIGURED.id');
    expect(body).toContain("status: 'critical'");
    // The existing error text is preserved byte-identically.
    expect(body).toContain("'Missing managementAddress'");
  });

  it('credentials site fires the credentials check as critical', () => {
    const body = section(INDEX_SRC, 'const { creds, error: credError } = resolveCredentials', 'const client = buildClient');
    expect(body).toContain("health: 'critical'");
    expect(body).toContain('ZABBIX_CREDENTIALS.id');
    expect(body).toContain("status: 'critical'");
    expect(body).toContain("credError ?? 'Missing credentials'");
  });

  it('version() probe fires authentication/reachable as critical, verdicts untouched', () => {
    const body = section(INDEX_SRC, 'version = await client.version();', 'const metrics: Record<string, unknown> = {};');
    // Auth error → zabbix-authentication critical (existing message preserved).
    expect(body).toContain('if (isAuthError(err)) {');
    expect(body).toContain('ZABBIX_AUTHENTICATION.id');
    expect(body).toContain("status: 'critical'");
    expect(body).toContain('Invalid Zabbix credentials (API token rejected or user.login failed).');
    // Unreachable → zabbix-reachable critical (existing message preserved).
    expect(body).toContain('ZABBIX_REACHABLE.id');
    expect(body).toContain('Zabbix API unreachable: ${errMsg(err)}');
    // Both sites still fail critical — no verdict laundering.
    expect(body).toContain("fail('critical', message, [{ id: ZABBIX_AUTHENTICATION.id");
    expect(body).toContain("fail('critical', message, [{ id: ZABBIX_REACHABLE.id");
  });

  it('hosts/problems checks emit ONLY under the !isAuthError guard, health logic byte-identical', () => {
    const body = section(INDEX_SRC, "let health: Health = 'ok';", '// Notification-center mirroring (gated by');
    expect(body).toContain('const firedChecks: HealthCheckResult[] = [];');
    // The health assignments keep their EXACT original guards and text.
    expect(body).toContain("if (!isAuthError(hostsRes.reason)) health = 'warning';");
    expect(body).toContain("if (!isAuthError(problemsRes.reason)) health = 'warning';");
    // The checks mirror the same guard — an auth error on these reads fires
    // neither check (the version() probe already covers auth).
    expect(body).toContain('if (!isAuthError(hostsRes.reason)) firedChecks.push({ id: ZABBIX_HOSTS.id');
    expect(body).toContain("status: 'warning', message: `host list failed:");
    expect(body).toContain('if (!isAuthError(problemsRes.reason)) firedChecks.push({ id: ZABBIX_PROBLEMS.id');
    expect(body).toContain("status: 'warning', message: `problem list failed:");
    // Success response: fired-only emission, clean polls omit the key.
    expect(INDEX_SRC).toContain('...(firedChecks.length > 0 ? { checks: firedChecks } : {})');
  });

  it('/discover advertises the health-check catalog', () => {
    const body = section(INDEX_SRC, 'discovery: {', 'const app = server.app;');
    expect(body).toContain('healthChecks: ZABBIX_HEALTH_CHECK_CATALOG');
  });
});