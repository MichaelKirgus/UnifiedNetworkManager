/**
 * Unit tests for the generic-http health-check catalog (health-catalog wave-4
 * task 4 — greenfield: catalog + harness created together).
 *
 * The catalog module is PURE (no server, no network) — those tests only need
 * the module import. index.ts starts the plugin server at module load, so the
 * wire-level emission sites are not importable here; the emission-site pins
 * are SOURCE-STRUCTURE GUARDS over src/index.ts (the wave-1/2/3 precedent —
 * pure fs, no module imports of the plugin, no mocks). They pin:
 *   - the four wave-4 emission sites (no/unparseable address, all-endpoints
 *     dead, 4xx/5xx answer, outermost throw) each carry the pinned check id
 *     with the pinned severity,
 *   - the fail helper's additive-optional checks argument and its
 *     conditional-spread idiom (2-arg calls emit no `checks` key),
 *   - the success response's checks spread keeps the fired-only guard and
 *     never declares an empty checks local on the clean path,
 *   - /discover advertises the catalog via GENERIC_HTTP_HEALTH_CHECK_CATALOG.
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  GENERIC_HTTP_ADDRESS_CONFIGURED,
  GENERIC_HTTP_COLLECTION,
  GENERIC_HTTP_ERROR_STATUS,
  GENERIC_HTTP_HEALTH_CHECK_CATALOG,
  GENERIC_HTTP_REACHABILITY,
} from '../src/healthChecks';

const INDEX_SRC = fs.readFileSync(path.join(__dirname, '..', 'src', 'index.ts'), 'utf8');

/** The slice of `src` between two markers (start inclusive, end exclusive). */
function section(src: string, startMarker: string, endMarker: string): string {
  const start = src.indexOf(startMarker);
  if (start === -1) throw new Error(`start marker not found: ${startMarker}`);
  const end = src.indexOf(endMarker, start + startMarker.length);
  return end === -1 ? src.slice(start) : src.slice(start, end);
}

describe('GENERIC_HTTP_HEALTH_CHECK_CATALOG', () => {
  it('catalog declares the pinned checks', () => {
    // Pinned contract (wave-4 plan): exact ids, labels, default severities,
    // in this order. Greenfield ids are plugin-prefixed kebab-case — ids are
    // stable forever, per-device overrides bind to them.
    expect(
      GENERIC_HTTP_HEALTH_CHECK_CATALOG.map((c) => ({ id: c.id, label: c.label, defaultSeverity: c.defaultSeverity }))
    ).toEqual([
      { id: 'generic-http-address-configured', label: 'Address configured', defaultSeverity: 'critical' },
      { id: 'generic-http-reachability', label: 'Endpoint reachability', defaultSeverity: 'critical' },
      { id: 'generic-http-error-status', label: 'HTTP error status', defaultSeverity: 'warning' },
      { id: 'generic-http-collection', label: 'Monitoring collection', defaultSeverity: 'critical' },
    ]);
  });

  it('descriptors are shared with the catalog (not copies)', () => {
    expect(GENERIC_HTTP_HEALTH_CHECK_CATALOG).toContain(GENERIC_HTTP_ADDRESS_CONFIGURED);
    expect(GENERIC_HTTP_HEALTH_CHECK_CATALOG).toContain(GENERIC_HTTP_REACHABILITY);
    expect(GENERIC_HTTP_HEALTH_CHECK_CATALOG).toContain(GENERIC_HTTP_ERROR_STATUS);
    expect(GENERIC_HTTP_HEALTH_CHECK_CATALOG).toContain(GENERIC_HTTP_COLLECTION);
  });

  it('gives every descriptor a non-empty label and description', () => {
    for (const c of GENERIC_HTTP_HEALTH_CHECK_CATALOG) {
      expect(typeof c.label).toBe('string');
      expect(c.label.length).toBeGreaterThan(0);
      expect(typeof c.description).toBe('string');
      expect((c.description ?? '').length).toBeGreaterThan(0);
    }
  });

  it('declares no duplicate ids', () => {
    const ids = GENERIC_HTTP_HEALTH_CHECK_CATALOG.map((c) => c.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it('is a pure module — SDK type import only, no side-effect imports', () => {
    const CATALOG_SRC = fs.readFileSync(path.join(__dirname, '..', 'src', 'healthChecks.ts'), 'utf8');
    expect(CATALOG_SRC).toContain("import type { HealthCheckDescriptor } from '@unm/plugin-sdk';");
    // No client/config/logger imports and no runtime statements beyond the
    // exports — the module must be safe for jest to import alongside index.ts.
    expect(CATALOG_SRC).not.toMatch(/^import(?! type)/m);
    expect(CATALOG_SRC).not.toContain('createPluginServer');
    expect(CATALOG_SRC).not.toContain('require(');
  });
});

describe('fail helper (additive-optional checks, Ruling W3-1)', () => {
  it('fail takes an optional checks array and spreads it only when non-empty', () => {
    expect(INDEX_SRC).toContain('const fail = (health: Health, error: string, checks?: HealthCheckResult[]) => {');
    expect(INDEX_SRC).toContain('...(checks && checks.length > 0 ? { checks } : {}),');
  });
});

describe('emission-site source guards (src/index.ts)', () => {
  it('no-address site fires generic-http-address-configured (critical)', () => {
    const body = section(INDEX_SRC, 'if (!managementAddress.trim())', 'const endpoints = resolveEndpoints(managementAddress');
    expect(body).toContain("return fail('critical', 'No target address — set the device management address.', [");
    expect(body).toContain("{ id: 'generic-http-address-configured', status: 'critical', message: 'No device management address configured.' },");
  });

  it('unparseable-target site fires generic-http-address-configured (critical), verdict untouched', () => {
    const body = section(INDEX_SRC, 'const endpoints = resolveEndpoints(managementAddress', 'try {');
    // The verdict stays fail('critical', ...) — byte-identical message source.
    expect(body).toContain('return fail(\'critical\', `Cannot parse a probe target from "${managementAddress}".`, [');
    expect(body).toContain("{ id: 'generic-http-address-configured', status: 'critical', message: `Cannot parse a probe target from \"${managementAddress}\".`.slice(0, 300) },");
  });

  it('all-endpoints-dead site fires generic-http-reachability (critical), verdict untouched', () => {
    const body = section(INDEX_SRC, 'if (!answered || !answered.result) {', 'const status = answered.result.status;');
    expect(body).toContain('return fail(\'critical\', `Web service not responding — no HTTP response from ${targets}.`, [');
    expect(body).toContain("{ id: 'generic-http-reachability', status: 'critical', message: `Web service not responding — no HTTP response from ${targets}.`.slice(0, 300) },");
  });

  it('error-status site fires generic-http-error-status (warning) on the 4xx/5xx path only', () => {
    const body = section(INDEX_SRC, 'const checks: HealthCheckResult[] | undefined = healthyStatus', '} catch (err) {');
    // The verdict mapping is unchanged — checks ride alongside.
    expect(body).toContain("health: healthyStatus ? 'ok' : 'warning', // up but erroring (4xx/5xx) → warning");
    expect(body).toContain('...(checks && checks.length > 0 ? { checks } : {}),');
    expect(body).toContain("{ id: 'generic-http-error-status', status: 'warning',");
    // Clean-ok path: checks is undefined, never an empty local (wave-4 review pointer).
    expect(body).toContain('? undefined');
    expect(body).not.toContain('const checks: HealthCheckResult[] = [];');
  });

  it('outermost throw site fires generic-http-collection (critical)', () => {
    const body = section(INDEX_SRC, '} catch (err) {', '// listen() binds the conventional plugin port');
    expect(body).toContain('return fail(\'critical\', `Monitoring failed: ${(err as Error).message}`, [');
    expect(body).toContain("{ id: 'generic-http-collection', status: 'critical', message: `Monitoring failed: ${(err as Error).message}`.slice(0, 300) },");
  });

  it('/discover advertises the health-check catalog', () => {
    const body = section(INDEX_SRC, 'discovery: {', 'const app = server.app;');
    expect(body).toContain('healthChecks: GENERIC_HTTP_HEALTH_CHECK_CATALOG');
  });

  it('imports the catalog module', () => {
    expect(INDEX_SRC).toContain("import { GENERIC_HTTP_HEALTH_CHECK_CATALOG } from './healthChecks';");
  });
});