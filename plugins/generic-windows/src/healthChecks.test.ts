/**
 * Unit tests for the generic-windows health-check catalog (health-catalog
 * wave-4 task 5 — greenfield: no catalog existed before this task).
 *
 * The catalog module is PURE (no server, no network) — those tests only need
 * the module import. index.ts starts the plugin server at module load, so the
 * wire-level emission sites are not importable here; the emission-site pins
 * are SOURCE-STRUCTURE GUARDS over src/index.ts (the wave-1..4 precedent —
 * pure fs, no module imports of the plugin, no mocks). They pin:
 *   - the five pinned checks (ids, labels, default severities, order),
 *   - the no-WinRM-credential early return fires generic-windows-credentials,
 *   - the success path discriminates the two data-quality branches on the
 *     buildWindowsMetrics verdict health value ('critical' → metrics,
 *     'warning' → core-metrics) and spreads checks fired-only,
 *   - the shared /monitoring catch discriminates address-configured vs
 *     collection via the addressResolved sentinel (flipped once the address
 *     parses — the two address throws are its only predecessors),
 *   - /discover advertises the catalog via GENERIC_WINDOWS_HEALTH_CHECK_CATALOG,
 *   - monitoring.ts's verdict rule is byte-identical and carries no checks
 *     (buildWindowsMetrics is pure and untouched — plan rule 7).
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  GENERIC_WINDOWS_ADDRESS_CONFIGURED,
  GENERIC_WINDOWS_COLLECTION,
  GENERIC_WINDOWS_CORE_METRICS,
  GENERIC_WINDOWS_CREDENTIALS,
  GENERIC_WINDOWS_HEALTH_CHECK_CATALOG,
  GENERIC_WINDOWS_METRICS,
} from './healthChecks';

const INDEX_SRC = fs.readFileSync(path.join(__dirname, 'index.ts'), 'utf8');
const MONITORING_SRC = fs.readFileSync(path.join(__dirname, 'monitoring.ts'), 'utf8');

/** The slice of `src` between two markers (start inclusive, end exclusive). */
function section(src: string, startMarker: string, endMarker: string): string {
  const start = src.indexOf(startMarker);
  if (start === -1) throw new Error(`start marker not found: ${startMarker}`);
  const end = src.indexOf(endMarker, start + startMarker.length);
  return end === -1 ? src.slice(start) : src.slice(start, end);
}

describe('GENERIC_WINDOWS_HEALTH_CHECK_CATALOG', () => {
  it('catalog declares the pinned checks', () => {
    // Pinned contract (wave-4 plan): exact ids, labels, default severities,
    // in this order. Greenfield ids are plugin-prefixed kebab-case and mirror
    // the shipped generic-ssh family — ids are stable forever; per-device
    // overrides bind to them.
    expect(
      GENERIC_WINDOWS_HEALTH_CHECK_CATALOG.map((c) => ({ id: c.id, label: c.label, defaultSeverity: c.defaultSeverity }))
    ).toEqual([
      { id: 'generic-windows-address-configured', label: 'Address configured', defaultSeverity: 'critical' },
      { id: 'generic-windows-credentials', label: 'WinRM credential', defaultSeverity: 'critical' },
      { id: 'generic-windows-collection', label: 'Monitoring collection', defaultSeverity: 'critical' },
      { id: 'generic-windows-metrics', label: 'Metrics collected', defaultSeverity: 'critical' },
      { id: 'generic-windows-core-metrics', label: 'Core system metrics', defaultSeverity: 'warning' },
    ]);
  });

  it('descriptors are shared with the catalog (not copies)', () => {
    expect(GENERIC_WINDOWS_HEALTH_CHECK_CATALOG).toContain(GENERIC_WINDOWS_ADDRESS_CONFIGURED);
    expect(GENERIC_WINDOWS_HEALTH_CHECK_CATALOG).toContain(GENERIC_WINDOWS_CREDENTIALS);
    expect(GENERIC_WINDOWS_HEALTH_CHECK_CATALOG).toContain(GENERIC_WINDOWS_COLLECTION);
    expect(GENERIC_WINDOWS_HEALTH_CHECK_CATALOG).toContain(GENERIC_WINDOWS_METRICS);
    expect(GENERIC_WINDOWS_HEALTH_CHECK_CATALOG).toContain(GENERIC_WINDOWS_CORE_METRICS);
  });

  it('gives every descriptor a non-empty label and description', () => {
    for (const c of GENERIC_WINDOWS_HEALTH_CHECK_CATALOG) {
      expect(typeof c.label).toBe('string');
      expect(c.label.length).toBeGreaterThan(0);
      expect(typeof c.description).toBe('string');
      expect((c.description ?? '').length).toBeGreaterThan(0);
    }
  });

  it('declares no duplicate ids', () => {
    const ids = GENERIC_WINDOWS_HEALTH_CHECK_CATALOG.map((c) => c.id);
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
  it('imports the catalog module and the HealthCheckResult type', () => {
    expect(INDEX_SRC).toContain(
      "import type { DeviceStateResponse, HealthCheckResult, PluginOptionDescriptor, StateRequestBody } from '@unm/plugin-sdk';"
    );
    expect(INDEX_SRC).toContain("} from './healthChecks';");
    for (const name of [
      'GENERIC_WINDOWS_ADDRESS_CONFIGURED',
      'GENERIC_WINDOWS_CREDENTIALS',
      'GENERIC_WINDOWS_COLLECTION',
      'GENERIC_WINDOWS_METRICS',
      'GENERIC_WINDOWS_CORE_METRICS',
      'GENERIC_WINDOWS_HEALTH_CHECK_CATALOG',
    ]) {
      expect(INDEX_SRC).toContain(name);
    }
  });

  it('/discover advertises the health-check catalog', () => {
    const body = section(INDEX_SRC, 'discovery: {', 'const app = server.app;');
    expect(body).toContain('healthChecks: GENERIC_WINDOWS_HEALTH_CHECK_CATALOG');
  });

  it('no-WinRM-credential site fires generic-windows-credentials (critical), verdict untouched', () => {
    const body = section(INDEX_SRC, 'if (!resolved) {', 'const client = resolved.client;');
    // The critical verdict and the error string stay byte-identical; the
    // check rides alongside (additive-only).
    expect(body).toContain("health: 'critical',");
    expect(body).toContain('error,');
    expect(body).toContain(
      "checks: [{ id: GENERIC_WINDOWS_CREDENTIALS.id, status: 'critical', message: error.trim().slice(0, 300) }],"
    );
  });

  it('success path discriminates the data-quality branches on the verdict health value', () => {
    const body = section(INDEX_SRC, 'const { metrics, health } = buildWindowsMetrics(', 'res.status(200).json({');
    // The checks local is typed `| undefined` — never an empty array (the
    // task-4 carry-forward: clean success must omit `checks` entirely).
    expect(body).toContain('const checks: HealthCheckResult[] | undefined =');
    expect(body).not.toContain('const checks: HealthCheckResult[] = [];');
    // 'critical' (zero metrics) fires generic-windows-metrics at the verdict's
    // own severity — the discrimination mirrors monitoring.ts's rule exactly.
    expect(body).toContain("health === 'critical'");
    expect(body).toContain("{ id: GENERIC_WINDOWS_METRICS.id, status: 'critical',");
    expect(body).toContain("'No metrics collected — the WinRM session produced no readable data.'");
    // 'warning' (cpu+memory both missing) fires generic-windows-core-metrics.
    expect(body).toContain("health === 'warning'");
    expect(body).toContain("{ id: GENERIC_WINDOWS_CORE_METRICS.id, status: 'warning',");
    expect(body).toContain("'Core system metrics unavailable — neither cpu.percent nor memory.total was reported.'");
  });

  it('success response spreads checks fired-only (clean polls omit the key)', () => {
    expect(INDEX_SRC).toContain('...(checks && checks.length > 0 ? { checks } : {}),');
  });

  it('success response keeps the verdict keys intact (health, metrics, descriptors)', () => {
    // Verdict byte-identity guard: the response still emits the health value
    // and metrics untouched, in order — checks ride between descriptors and
    // activeSettings via the conditional spread, never restructured in.
    expect(INDEX_SRC).toMatch(/health,\n\s+metrics,\n\s+metricDescriptors: buildWindowsDescriptors\(metrics\),/);
  });

  it('shared catch discriminates address-configured vs collection via the addressResolved sentinel', () => {
    // Sentinel declared before the try; the two address throws (missing /
    // unparseable) are its only predecessors — so a throw before the flip is
    // address-shaped and a throw after it (monitor-script exit, WinRM
    // transport) is collection-shaped.
    const preFlip = section(INDEX_SRC, 'let addressResolved = false;', 'addressResolved = true;');
    expect(preFlip).toContain("throw new Error('Missing managementAddress');");
    expect(preFlip).toContain('Unparseable management address');
    // Nothing between the flip and clientFor may throw — a throw there would
    // be misfiled as a collection failure (revisit the sentinel placement).
    const midSection = section(INDEX_SRC, 'addressResolved = true;', 'const resolved = clientFor(');
    expect(midSection).not.toContain('throw');
    // The catch picks the check by sentinel state; the critical verdict and
    // error string stay byte-identical.
    const catchBody = section(INDEX_SRC, 'Monitoring poll failed for', '// POST /config');
    expect(catchBody).toContain("health: 'critical',");
    expect(catchBody).toContain(
      'const firedCheckId = addressResolved ? GENERIC_WINDOWS_COLLECTION.id : GENERIC_WINDOWS_ADDRESS_CONFIGURED.id;'
    );
    expect(catchBody).toContain("checks: [{ id: firedCheckId, status: 'critical', message: errorMessage.trim().slice(0, 300) }],");
  });
});

describe('monitoring.ts verdict rule untouched (plan rule 7)', () => {
  it('keeps the byte-identical verdict rule and carries no checks', () => {
    // The discrimination in index.ts keys on this exact rule; if it drifts,
    // the emission sites must be revisited — this guard makes that loud.
    expect(MONITORING_SRC).toContain(
      "const health: BuildWindowsMetricsResult['health'] =\n" +
        "    Object.keys(metrics).length === 0\n" +
        "      ? 'critical'\n" +
        "      : metrics['cpu.percent'] === undefined && metrics['memory.total'] === undefined\n" +
        "        ? 'warning'\n" +
        "        : 'ok';"
    );
    expect(MONITORING_SRC).toContain('return { metrics, health };');
    // No catalog coupling: the pure function knows nothing about checks.
    expect(MONITORING_SRC).not.toContain('checks');
    expect(MONITORING_SRC).not.toContain('GENERIC_WINDOWS');
    expect(MONITORING_SRC).not.toContain('healthChecks');
  });
});