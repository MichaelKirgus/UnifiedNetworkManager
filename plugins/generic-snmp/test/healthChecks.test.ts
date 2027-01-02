/**
 * Unit tests for the generic-snmp health-check catalog (health-catalog wave-4
 * task 3 — greenfield: catalog + harness created together).
 *
 * The catalog module is PURE (no server, no network) — those tests only need
 * the module import. index.ts starts the plugin server at module load, so the
 * wire-level emission sites are not importable here; the emission-site pins
 * are SOURCE-STRUCTURE GUARDS over src/index.ts (the wave-1/2/3 precedent —
 * pure fs, no module imports of the plugin, no mocks). They pin:
 *   - the five wave-4 emission sites (no host, bad/missing credentials,
 *     full walk failure, partial data, outermost throw) each carry the
 *     pinned check id with the pinned severity,
 *   - the fail helper's additive-optional checks argument and its
 *     conditional-spread idiom (2-arg calls emit no `checks` key),
 *   - the success response's checks spread keeps the fired-only guard,
 *   - /discover advertises the catalog via GENERIC_SNMP_HEALTH_CHECK_CATALOG.
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  GENERIC_SNMP_ADDRESS_CONFIGURED,
  GENERIC_SNMP_COLLECTION,
  GENERIC_SNMP_CREDENTIALS,
  GENERIC_SNMP_DATA_QUALITY,
  GENERIC_SNMP_HEALTH_CHECK_CATALOG,
  GENERIC_SNMP_WALK,
} from '../src/healthChecks';

const INDEX_SRC = fs.readFileSync(path.join(__dirname, '..', 'src', 'index.ts'), 'utf8');

/** The slice of `src` between two markers (start inclusive, end exclusive). */
function section(src: string, startMarker: string, endMarker: string): string {
  const start = src.indexOf(startMarker);
  if (start === -1) throw new Error(`start marker not found: ${startMarker}`);
  const end = src.indexOf(endMarker, start + startMarker.length);
  return end === -1 ? src.slice(start) : src.slice(start, end);
}

describe('GENERIC_SNMP_HEALTH_CHECK_CATALOG', () => {
  it('catalog declares the pinned checks', () => {
    // Pinned contract (wave-4 plan): exact ids, labels, default severities,
    // in this order. Greenfield ids are plugin-prefixed kebab-case — ids are
    // stable forever, per-device overrides bind to them.
    expect(
      GENERIC_SNMP_HEALTH_CHECK_CATALOG.map((c) => ({ id: c.id, label: c.label, defaultSeverity: c.defaultSeverity }))
    ).toEqual([
      { id: 'generic-snmp-address-configured', label: 'SNMP host configured', defaultSeverity: 'critical' },
      { id: 'generic-snmp-credentials', label: 'SNMP credentials', defaultSeverity: 'critical' },
      { id: 'generic-snmp-walk', label: 'SNMP walk', defaultSeverity: 'critical' },
      { id: 'generic-snmp-data-quality', label: 'SNMP data quality', defaultSeverity: 'warning' },
      { id: 'generic-snmp-collection', label: 'Monitoring collection', defaultSeverity: 'critical' },
    ]);
  });

  it('descriptors are shared with the catalog (not copies)', () => {
    expect(GENERIC_SNMP_HEALTH_CHECK_CATALOG).toContain(GENERIC_SNMP_ADDRESS_CONFIGURED);
    expect(GENERIC_SNMP_HEALTH_CHECK_CATALOG).toContain(GENERIC_SNMP_CREDENTIALS);
    expect(GENERIC_SNMP_HEALTH_CHECK_CATALOG).toContain(GENERIC_SNMP_WALK);
    expect(GENERIC_SNMP_HEALTH_CHECK_CATALOG).toContain(GENERIC_SNMP_DATA_QUALITY);
    expect(GENERIC_SNMP_HEALTH_CHECK_CATALOG).toContain(GENERIC_SNMP_COLLECTION);
  });

  it('gives every descriptor a non-empty label and description', () => {
    for (const c of GENERIC_SNMP_HEALTH_CHECK_CATALOG) {
      expect(typeof c.label).toBe('string');
      expect(c.label.length).toBeGreaterThan(0);
      expect(typeof c.description).toBe('string');
      expect((c.description ?? '').length).toBeGreaterThan(0);
    }
  });

  it('declares no duplicate ids', () => {
    const ids = GENERIC_SNMP_HEALTH_CHECK_CATALOG.map((c) => c.id);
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
  it('no-host site fires generic-snmp-address-configured (critical)', () => {
    const body = section(INDEX_SRC, 'if (!host) {', 'const { creds, error } = resolveCredentials(body);');
    expect(body).toContain("return fail('critical', 'No target address — set the device management address.', [");
    expect(body).toContain("{ id: 'generic-snmp-address-configured', status: 'critical',");
  });

  it('bad/missing-credentials site fires generic-snmp-credentials (critical)', () => {
    const body = section(INDEX_SRC, 'const { creds, error } = resolveCredentials(body);', 'try {');
    expect(body).toContain("return fail('critical', error ?? 'Missing SNMP credentials.', [");
    expect(body).toContain("{ id: 'generic-snmp-credentials', status: 'critical',");
  });

  it('full-walk-failure site fires generic-snmp-walk (critical), verdict untouched', () => {
    const body = section(INDEX_SRC, 'if (!snapshot) {', 'if (inventory.error) {');
    // The verdict stays fail('critical', ...) — byte-identical message source.
    expect(body).toContain("return fail('critical', walkError, [");
    expect(body).toContain("{ id: 'generic-snmp-walk', status: 'critical', message: walkError.slice(0, 300) },");
  });

  it('partial-data site fires generic-snmp-data-quality (warning) inside the existing warnings branch', () => {
    const body = section(INDEX_SRC, "let health: Health = 'ok';", 'const hasWifi =');
    // The verdict mapping is unchanged — checks ride alongside.
    expect(body).toContain("if (warnings.length > 0) {");
    expect(body).toContain("health = 'warning';");
    expect(body).toContain("metrics['system.error'] = warnings.join('; ');");
    expect(body).toContain("checks.push({ id: 'generic-snmp-data-quality', status: 'warning', message: warnings.join('; ').slice(0, 300) });");
  });

  it('success response spreads checks fired-only', () => {
    expect(INDEX_SRC).toContain('...(checks.length > 0 ? { checks } : {}),');
  });

  it('outermost throw site fires generic-snmp-collection (critical)', () => {
    const body = section(INDEX_SRC, '} catch (err) {', '/** Shared inventory response shape');
    expect(body).toContain("return fail('critical', (err as Error).message, [");
    expect(body).toContain("{ id: 'generic-snmp-collection', status: 'critical', message: (err as Error).message.slice(0, 300) },");
  });

  it('/discover advertises the health-check catalog', () => {
    const body = section(INDEX_SRC, 'discovery: {', 'const app = server.app;');
    expect(body).toContain('healthChecks: GENERIC_SNMP_HEALTH_CHECK_CATALOG');
  });

  it('imports the catalog module', () => {
    expect(INDEX_SRC).toContain("import { GENERIC_SNMP_HEALTH_CHECK_CATALOG } from './healthChecks';");
  });
});