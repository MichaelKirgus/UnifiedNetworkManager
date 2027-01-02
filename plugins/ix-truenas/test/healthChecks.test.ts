/**
 * Unit tests for the ix-truenas health-check catalog (health-catalog wave-4
 * task 2).
 *
 * The catalog module is PURE (no server, no network) — those tests only need
 * the module import. index.ts starts the plugin server at module load, so the
 * wire-level emission sites are not importable here; the emission-site pins
 * are SOURCE-STRUCTURE GUARDS over src/index.ts (the wave-1/2/3 precedent —
 * pure fs, no module imports of the plugin, no mocks). They pin:
 *   - the crash-net and missing-credentials responses now carry a fixed
 *     api-reachability checks entry (the two wave-4 gap sites),
 *   - the main response's checks spread keeps the `checks.length > 0 ||
 *     health !== 'ok'` guard byte-identical,
 *   - the 6 existing checks.push sites are unchanged (byte-identical pins),
 *   - /discover advertises the catalog via IX_TRUENAS_HEALTH_CHECK_CATALOG.
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  IX_TRUENAS_API_REACHABILITY,
  IX_TRUENAS_APPLIANCE_ALERTS,
  IX_TRUENAS_DATASET_INVENTORY,
  IX_TRUENAS_HEALTH_CHECK_CATALOG,
  IX_TRUENAS_MONITORING_PARTIAL,
  IX_TRUENAS_POOL_OFFLINE,
  IX_TRUENAS_POOL_STATE,
} from '../src/healthChecks';

const INDEX_SRC = fs.readFileSync(path.join(__dirname, '..', 'src', 'index.ts'), 'utf8');

/** The slice of `src` between two markers (start inclusive, end exclusive). */
function section(src: string, startMarker: string, endMarker: string): string {
  const start = src.indexOf(startMarker);
  if (start === -1) throw new Error(`start marker not found: ${startMarker}`);
  const end = src.indexOf(endMarker, start + startMarker.length);
  return end === -1 ? src.slice(start) : src.slice(start, end);
}

describe('IX_TRUENAS_HEALTH_CHECK_CATALOG', () => {
  it('catalog declares the pinned checks', () => {
    // Pinned contract (wave-4 plan): exact ids, labels, default severities,
    // in this order. The six shipped ids are verbatim from the wave-1 inline
    // pilot — ids are stable forever, per-device overrides bind to them.
    expect(
      IX_TRUENAS_HEALTH_CHECK_CATALOG.map((c) => ({ id: c.id, label: c.label, defaultSeverity: c.defaultSeverity }))
    ).toEqual([
      { id: 'api-reachability', label: 'TrueNAS API reachability', defaultSeverity: 'critical' },
      { id: 'pool-offline', label: 'Pool offline', defaultSeverity: 'critical' },
      { id: 'pool-state', label: 'Pool state', defaultSeverity: 'warning' },
      { id: 'appliance-alerts', label: 'Appliance alerts', defaultSeverity: 'critical' },
      { id: 'monitoring-partial', label: 'Monitoring partial', defaultSeverity: 'warning' },
      { id: 'dataset-inventory', label: 'Dataset inventory', defaultSeverity: 'warning' },
    ]);
  });

  it('descriptors are shared with the catalog (not copies)', () => {
    expect(IX_TRUENAS_HEALTH_CHECK_CATALOG).toContain(IX_TRUENAS_API_REACHABILITY);
    expect(IX_TRUENAS_HEALTH_CHECK_CATALOG).toContain(IX_TRUENAS_POOL_OFFLINE);
    expect(IX_TRUENAS_HEALTH_CHECK_CATALOG).toContain(IX_TRUENAS_POOL_STATE);
    expect(IX_TRUENAS_HEALTH_CHECK_CATALOG).toContain(IX_TRUENAS_APPLIANCE_ALERTS);
    expect(IX_TRUENAS_HEALTH_CHECK_CATALOG).toContain(IX_TRUENAS_MONITORING_PARTIAL);
    expect(IX_TRUENAS_HEALTH_CHECK_CATALOG).toContain(IX_TRUENAS_DATASET_INVENTORY);
  });

  it('gives every descriptor a non-empty label and description', () => {
    for (const c of IX_TRUENAS_HEALTH_CHECK_CATALOG) {
      expect(typeof c.label).toBe('string');
      expect(c.label.length).toBeGreaterThan(0);
      expect(typeof c.description).toBe('string');
      expect((c.description ?? '').length).toBeGreaterThan(0);
    }
  });

  it('declares no duplicate ids', () => {
    const ids = IX_TRUENAS_HEALTH_CHECK_CATALOG.map((c) => c.id);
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

describe('emission-site source guards (src/index.ts)', () => {
  it('crash-net response carries the fixed api-reachability checks entry', () => {
    const body = section(INDEX_SRC, 'Monitoring poll crashed:', '} finally {');
    // The site ALWAYS fires critical (the poll crashed — no clean path), so
    // the checks array is fixed, not conditionally spread.
    expect(body).toContain("health: 'critical',");
    expect(body).toContain("checks: [{ id: 'api-reachability', status: 'critical', message: errMsg(err).slice(0, 300) }],");
  });

  it('missing-credentials response carries the fixed api-reachability checks entry', () => {
    const body = section(INDEX_SRC, 'if (!creds || !host) {', '// Rotation-aware plain log tailing');
    expect(body).toContain("health: 'critical',");
    expect(body).toContain("checks: [{ id: 'api-reachability', status: 'critical', message: (credError ?? 'Missing managementAddress').slice(0, 300) }],");
  });

  it('main response checks spread keeps the wired guard byte-identical', () => {
    expect(INDEX_SRC).toContain('...(checks.length > 0 || health !== \'ok\' ? { checks } : {}),');
  });

  it('the 6 existing checks.push sites are unchanged', () => {
    // Byte-identical pins (wave-4 rule: existing verdicts stay untouched).
    expect(INDEX_SRC).toContain("checks.push({ id: 'dataset-inventory', status: 'warning', message: dsMsg });");
    expect(INDEX_SRC).toContain("if (worstAlert) checks.push({ id: 'appliance-alerts', status: worstAlert.severity, message: worstAlert.message });");
    expect(INDEX_SRC).toContain("checks.push({ id: 'api-reachability', status: 'critical', message: reachMsg });");
    expect(INDEX_SRC).toContain("checks.push({ id: 'pool-offline', status: 'critical', message: poolMsg });");
    expect(INDEX_SRC).toContain("checks.push({ id: 'pool-state', status: 'warning', message: poolMsg });");
    expect(INDEX_SRC).toContain("checks.push({ id: 'monitoring-partial', status: 'warning', message: partialMsg });");
    // Exactly six push sites in the file — the two gap sites use fixed
    // arrays, not pushes, and nothing else may accumulate checks.
    expect(INDEX_SRC.match(/checks\.push/g)).toHaveLength(6);
  });

  it('uncategorized fallback and internal-flag stripping are unchanged', () => {
    // The fallback reason deliberately has NO checkId — reason-only.
    expect(INDEX_SRC).toContain("if (health === 'warning') healthReasons.push({ severity: 'warning', message: 'Core monitoring calls did not all succeed' });");
    expect(INDEX_SRC).toContain("delete metrics['health.alertCritical'];");
    expect(INDEX_SRC).toContain("delete metrics['health.alertWarning'];");
  });

  it('/discover advertises the health-check catalog', () => {
    const body = section(INDEX_SRC, 'discovery: {', 'const app = server.app;');
    expect(body).toContain('healthChecks: IX_TRUENAS_HEALTH_CHECK_CATALOG');
  });

  it('the old inline catalog const is gone', () => {
    expect(INDEX_SRC).not.toContain('const HEALTH_CHECK_CATALOG');
    expect(INDEX_SRC).toContain("import { IX_TRUENAS_HEALTH_CHECK_CATALOG } from './healthChecks';");
  });
});