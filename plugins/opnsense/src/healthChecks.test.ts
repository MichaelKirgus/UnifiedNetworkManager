/**
 * Unit tests for the opnsense health-check catalog (health-catalog wave-4
 * task 1).
 *
 * The catalog module is PURE (no server, no network) — those tests only need
 * the module import. index.ts starts the plugin server at module load, so the
 * wire-level emission sites are not importable here; the emission-site pins
 * are SOURCE-STRUCTURE GUARDS over src/index.ts (the wave-1/2/3 precedent —
 * pure fs, no module imports of the plugin, no mocks). They pin:
 *   - the appliance-status check fires inside the metadata.system.status
 *     verdict branch (warning for 1, critical for 0) with the verdict mapping
 *     byte-identical,
 *   - the frr-session and api-reachability emission sites are unchanged,
 *   - the success spread keeps the `checks.length > 0 || health !== 'ok'`
 *     guard byte-identical,
 *   - healthReasons stays FRR-only,
 *   - /discover advertises the catalog via OPNSENSE_HEALTH_CHECK_CATALOG.
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  OPNSENSE_API_REACHABILITY,
  OPNSENSE_APPLIANCE_STATUS,
  OPNSENSE_FRR_SESSION,
  OPNSENSE_HEALTH_CHECK_CATALOG,
} from './healthChecks';

const INDEX_SRC = fs.readFileSync(path.join(__dirname, 'index.ts'), 'utf8');

/** The slice of `src` between two markers (start inclusive, end exclusive). */
function section(src: string, startMarker: string, endMarker: string): string {
  const start = src.indexOf(startMarker);
  if (start === -1) throw new Error(`start marker not found: ${startMarker}`);
  const end = src.indexOf(endMarker, start + startMarker.length);
  return end === -1 ? src.slice(start) : src.slice(start, end);
}

describe('OPNSENSE_HEALTH_CHECK_CATALOG', () => {
  it('catalog declares the pinned checks', () => {
    // Pinned contract (wave-4 plan): exact ids, labels, default severities,
    // in this order. The two shipped ids are verbatim from the wave-1 pilot —
    // ids are stable forever, per-device overrides bind to them.
    expect(
      OPNSENSE_HEALTH_CHECK_CATALOG.map((c) => ({ id: c.id, label: c.label, defaultSeverity: c.defaultSeverity }))
    ).toEqual([
      { id: 'api-reachability', label: 'OPNsense API reachability', defaultSeverity: 'critical' },
      { id: 'frr-session', label: 'FRR routing session', defaultSeverity: 'warning' },
      { id: 'appliance-status', label: 'Appliance self-status', defaultSeverity: 'critical' },
    ]);
  });

  it('descriptors are shared with the catalog (not copies)', () => {
    expect(OPNSENSE_HEALTH_CHECK_CATALOG).toContain(OPNSENSE_API_REACHABILITY);
    expect(OPNSENSE_HEALTH_CHECK_CATALOG).toContain(OPNSENSE_FRR_SESSION);
    expect(OPNSENSE_HEALTH_CHECK_CATALOG).toContain(OPNSENSE_APPLIANCE_STATUS);
  });

  it('gives every descriptor a non-empty label and description', () => {
    for (const c of OPNSENSE_HEALTH_CHECK_CATALOG) {
      expect(typeof c.label).toBe('string');
      expect(c.label.length).toBeGreaterThan(0);
      expect(typeof c.description).toBe('string');
      expect((c.description ?? '').length).toBeGreaterThan(0);
    }
  });

  it('declares no duplicate ids', () => {
    const ids = OPNSENSE_HEALTH_CHECK_CATALOG.map((c) => c.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it('is a pure module — SDK type import only, no side-effect imports', () => {
    const CATALOG_SRC = fs.readFileSync(path.join(__dirname, 'healthChecks.ts'), 'utf8');
    expect(CATALOG_SRC).toContain("import type { HealthCheckDescriptor } from '@unm/plugin-sdk';");
    // No client/config/logger imports and no runtime statements beyond the
    // exports — the module must be safe for jest to import alongside index.ts.
    expect(CATALOG_SRC).not.toMatch(/^import(?! type)/m);
    expect(CATALOG_SRC).not.toContain('createPluginServer');
    expect(CATALOG_SRC).not.toContain('require(');
  });
});

describe('emission-site source guards (src/index.ts)', () => {
  it('appliance-status fires inside the sysStatus verdict branch, verdict untouched', () => {
    const body = section(INDEX_SRC, "const sysStatus = metrics['metadata.system.status'];", '// FRR/OSPF conditions escalate device health');
    // The verdict mapping is byte-identical to the wave-1 pilot.
    expect(body).toContain("health = sysStatus === 2 ? 'ok' : sysStatus === 1 ? 'warning' : 'critical';");
    // The check fires only for the non-ok self-status codes...
    expect(body).toContain('if (sysStatus === 0 || sysStatus === 1) {');
    expect(body).toContain("checks.push({ id: 'appliance-status', status: sysStatus === 1 ? 'warning' : 'critical',");
    // ...and its message carries the condition value, capped at 300 chars.
    expect(body).toContain('.slice(0, 300) });');
    // The two fallback branches stay verdict-identical with NO check binding.
    expect(body).toContain("} else if (Object.keys(metrics).length > 0) {\n      health = 'ok';");
    expect(body).toContain("} else {\n      health = 'critical';");
    // Exactly one check push in the whole verdict block — the appliance-status
    // site; the fallback branches bind nothing.
    expect(body.match(/checks\.push/g)).toHaveLength(1);
  });

  it('frr-session emission site is unchanged', () => {
    expect(INDEX_SRC).toContain("checks.push({ id: 'frr-session', status: worst.severity, message: worst.message.slice(0, 160) });");
  });

  it('api-reachability catch emission site is unchanged', () => {
    expect(INDEX_SRC).toContain("checks.push({ id: 'api-reachability', status: 'critical', message: `OPNsense API poll failed — ${msg}`.slice(0, 160) });");
  });

  it('success spread keeps the wired guard byte-identical', () => {
    expect(INDEX_SRC).toContain('...(checks.length > 0 || health !== \'ok\' ? { checks } : {}),');
  });

  it('healthReasons stays FRR-only', () => {
    const body = section(INDEX_SRC, 'res.status(200).json({', 'metricDescriptors: descriptorsFromMetrics(metrics),');
    expect(body).toContain("...(health !== 'ok' && frrConditions.length > 0 ? { healthReasons: frrConditions.map((c) => ({ severity: c.severity, message: c.message, checkId: 'frr-session' })) } : {}),");
    expect(body).not.toContain("checkId: 'appliance-status'");
  });

  it('/discover advertises the health-check catalog', () => {
    const body = section(INDEX_SRC, 'discovery: {', 'const app = server.app;');
    expect(body).toContain('healthChecks: OPNSENSE_HEALTH_CHECK_CATALOG');
  });

  it('the old inline catalog const is gone', () => {
    expect(INDEX_SRC).not.toContain('const HEALTH_CHECK_CATALOG');
    expect(INDEX_SRC).toContain("import { OPNSENSE_HEALTH_CHECK_CATALOG } from './healthChecks';");
  });
});