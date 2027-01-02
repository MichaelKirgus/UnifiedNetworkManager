/**
 * Unit tests for the openwrt health-check catalog (health-catalog wave 3,
 * task 11).
 *
 * The catalog module is PURE (no server, no network) — those tests only need
 * the module import. The emission-site pins are SOURCE-STRUCTURE GUARDS over
 * src/index.ts and src/monitoring.ts (the wave-1/2/3 precedent: zabbix/
 * mikrotik-routeros/mailcow healthChecks tests — pure fs, no module imports
 * of the plugin, no mocks), because src/index.ts starts the plugin server at
 * module load.
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  OPENWRT_COLLECTION,
  OPENWRT_HEALTH_CHECK_CATALOG,
  OPENWRT_METRICS,
} from './healthChecks';

const INDEX_SRC = fs.readFileSync(path.join(__dirname, 'index.ts'), 'utf8');
const MONITORING_SRC = fs.readFileSync(path.join(__dirname, 'monitoring.ts'), 'utf8');

/** The slice of `src` between two markers (start inclusive, end exclusive). */
function section(src: string, startMarker: string, endMarker: string): string {
  const start = src.indexOf(startMarker);
  if (start === -1) throw new Error(`start marker not found: ${startMarker}`);
  const end = src.indexOf(endMarker, start + startMarker.length);
  if (end === -1) throw new Error(`end marker not found: ${endMarker}`);
  return src.slice(start, end);
}

describe('OPENWRT_HEALTH_CHECK_CATALOG', () => {
  it('catalog declares the pinned checks', () => {
    // Pinned contract (plan task 11): exact ids, labels, default severities,
    // in this order — deliberately minimal (ONE verdict tier, no warning
    // tier). Ids are stable forever — per-device overrides bind to them.
    expect(
      OPENWRT_HEALTH_CHECK_CATALOG.map((c) => ({ id: c.id, label: c.label, defaultSeverity: c.defaultSeverity }))
    ).toEqual([
      { id: 'openwrt-collection', label: 'Monitoring collection', defaultSeverity: 'critical' },
      { id: 'openwrt-metrics', label: 'Collected metrics', defaultSeverity: 'critical' },
    ]);
  });

  it('descriptors are shared with emission sites', () => {
    // The named descriptors must BE the catalog entries (not copies) so
    // index.ts/monitoring.ts can reference them at the emission sites and the
    // catalog can never drift from what is emitted.
    expect(OPENWRT_HEALTH_CHECK_CATALOG).toContain(OPENWRT_COLLECTION);
    expect(OPENWRT_HEALTH_CHECK_CATALOG).toContain(OPENWRT_METRICS);
    expect(OPENWRT_COLLECTION.id).toBe('openwrt-collection');
    expect(OPENWRT_METRICS.id).toBe('openwrt-metrics');
  });

  it('gives every descriptor a non-empty label', () => {
    for (const c of OPENWRT_HEALTH_CHECK_CATALOG) {
      expect(typeof c.label).toBe('string');
      expect(c.label.length).toBeGreaterThan(0);
    }
  });

  it('declares no duplicate ids', () => {
    const ids = OPENWRT_HEALTH_CHECK_CATALOG.map((c) => c.id);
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
  it('/discover advertises the health-check catalog', () => {
    const body = section(INDEX_SRC, 'discovery: {', 'const app = server.app;');
    expect(body).toContain('healthChecks: OPENWRT_HEALTH_CHECK_CATALOG');
  });

  it('the single route catch fires the collection check as critical (catch-all: transport/poll/cert/auth/address-missing)', () => {
    const body = section(INDEX_SRC, '} catch (err) {\n    logger.error(`Monitoring poll failed', '// ---------------------------------------------------------------------------\n// POST /config');
    // The critical verdict is unchanged and the catch-all check rides it.
    expect(body).toContain("health: 'critical'");
    expect(body).toContain('OPENWRT_COLLECTION.id');
    expect(body).toContain("status: 'critical'");
    // The error message is preserved (byte-identical field, hoisted to a const).
    expect(body).toContain('error: errorMessage');
    expect(body).toContain('const errorMessage = (err as Error).message;');
    // Address-missing is NOT split out via message matching — one id covers
    // every failure that rides this catch.
    expect(body).not.toContain('Missing managementAddress');
  });

  it('the success response carries fired-only checks (clean polls omit the key)', () => {
    const body = section(INDEX_SRC, 'res.status(200).json({\n      deviceId,\n      collectedAt: new Date().toISOString(),\n      health: result.health,', 'activeSettings: {');
    expect(body).toContain('...(result.checks && result.checks.length > 0 ? { checks: result.checks } : {})');
  });
});

describe('emission-site source guards (src/monitoring.ts)', () => {
  it('the empty-metrics branch fires the metrics check off the SAME computation the verdict uses', () => {
    const body = section(MONITORING_SRC, 'let health: MonitoringResult[\'health\'];', 'return { health, metrics,');
    // The `health =` assignments are byte-identical to the pre-catalog shape.
    expect(body).toContain("if (Object.keys(metrics).length === 0) {\n    health = 'critical';");
    expect(body).toContain("} else {\n    health = 'ok';\n  }");
    // The check fires INSIDE that exact branch — no re-derivation.
    expect(body).toContain('OPENWRT_METRICS.id');
    expect(body).toContain("status: 'critical'");
  });

  it('collectMonitoring returns checks fired-only', () => {
    expect(MONITORING_SRC).toContain('...(checks && checks.length > 0 ? { checks } : {})');
  });

  it('MonitoringResult declares checks as an additive optional field', () => {
    const body = section(MONITORING_SRC, 'export interface MonitoringResult {', '/** Assembles the complete monitoring response');
    expect(body).toContain('checks?: HealthCheckResult[];');
  });
});