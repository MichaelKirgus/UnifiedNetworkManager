/**
 * Unit tests for the gigaset-dect health-check catalog (health-catalog wave-3
 * task 4).
 *
 * The catalog module is PURE (no server, no network) — those tests only need
 * the module import. index.ts starts the plugin server at module load, so the
 * wire-level emission sites are not importable here; the emission-site pins
 * are SOURCE-STRUCTURE GUARDS over src/index.ts (the wave-1/2/3 precedent —
 * pure fs, no module imports of the plugin, no mocks). They pin:
 *   - the no-host / missing-credentials sites keep their `critical` verdict
 *     and fire their descriptor with `status: 'critical'`,
 *   - the wrong-family gate fires device-identification as `critical` (this
 *     plugin's site escalates — unlike the unknown-family plugins),
 *   - the success path derives checks from the SAME inputs evaluateDect saw
 *     (rows empty → base-stations; verdict warning → counters) — never by
 *     parsing the legacy reason strings — and rides the success response only
 *     when non-empty,
 *   - the catch block fires the collection check as `critical` (every
 *     snmpFailureVerdict branch is critical),
 *   - fail() carries optional checks additively (only non-empty arrays),
 *   - the legacy string[] healthReasons flow is untouched,
 *   - /discover advertises the catalog.
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  GIGASET_DECT_ADDRESS_CONFIGURED,
  GIGASET_DECT_BASE_STATIONS,
  GIGASET_DECT_COLLECTION,
  GIGASET_DECT_COUNTERS,
  GIGASET_DECT_DEVICE_IDENTIFICATION,
  GIGASET_DECT_HEALTH_CHECK_CATALOG,
  GIGASET_DECT_SNMP_CREDENTIALS,
} from './healthChecks';

const INDEX_SRC = fs.readFileSync(path.join(__dirname, 'index.ts'), 'utf8');
const HEALTH_SRC = fs.readFileSync(path.join(__dirname, 'health.ts'), 'utf8');

/** The slice of `src` between two markers (start inclusive, end exclusive). */
function section(src: string, startMarker: string, endMarker: string): string {
  const start = src.indexOf(startMarker);
  if (start === -1) throw new Error(`start marker not found: ${startMarker}`);
  const end = src.indexOf(endMarker, start + startMarker.length);
  return end === -1 ? src.slice(start) : src.slice(start, end);
}

describe('GIGASET_DECT_HEALTH_CHECK_CATALOG', () => {
  it('catalog declares the pinned checks', () => {
    // Pinned contract (plan task 4): exact ids, labels, default severities,
    // in this order. Ids are stable forever — per-device overrides bind to them.
    expect(
      GIGASET_DECT_HEALTH_CHECK_CATALOG.map((c) => ({ id: c.id, label: c.label, defaultSeverity: c.defaultSeverity }))
    ).toEqual([
      { id: 'gigaset-dect-address-configured', label: 'Address configured', defaultSeverity: 'critical' },
      { id: 'gigaset-dect-snmp-credentials', label: 'SNMP credentials', defaultSeverity: 'critical' },
      { id: 'gigaset-dect-device-identification', label: 'Device identification', defaultSeverity: 'critical' },
      { id: 'gigaset-dect-collection', label: 'Monitoring collection', defaultSeverity: 'critical' },
      { id: 'gigaset-dect-base-stations', label: 'Base station statistics', defaultSeverity: 'critical' },
      { id: 'gigaset-dect-counters', label: 'DECT counters', defaultSeverity: 'warning' },
    ]);
  });

  it('descriptors are shared with emission sites', () => {
    // The named descriptors must BE the catalog entries (not copies) so
    // index.ts can reference them at the emission sites and the catalog can
    // never drift from what is emitted.
    expect(GIGASET_DECT_HEALTH_CHECK_CATALOG).toContain(GIGASET_DECT_ADDRESS_CONFIGURED);
    expect(GIGASET_DECT_HEALTH_CHECK_CATALOG).toContain(GIGASET_DECT_SNMP_CREDENTIALS);
    expect(GIGASET_DECT_HEALTH_CHECK_CATALOG).toContain(GIGASET_DECT_DEVICE_IDENTIFICATION);
    expect(GIGASET_DECT_HEALTH_CHECK_CATALOG).toContain(GIGASET_DECT_COLLECTION);
    expect(GIGASET_DECT_HEALTH_CHECK_CATALOG).toContain(GIGASET_DECT_BASE_STATIONS);
    expect(GIGASET_DECT_HEALTH_CHECK_CATALOG).toContain(GIGASET_DECT_COUNTERS);
  });

  it('gives every descriptor a non-empty label', () => {
    for (const c of GIGASET_DECT_HEALTH_CHECK_CATALOG) {
      expect(typeof c.label).toBe('string');
      expect(c.label.length).toBeGreaterThan(0);
    }
  });

  it('declares no duplicate ids', () => {
    const ids = GIGASET_DECT_HEALTH_CHECK_CATALOG.map((c) => c.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it('uses kebab-case, plugin-prefixed ids', () => {
    for (const c of GIGASET_DECT_HEALTH_CHECK_CATALOG) {
      expect(c.id).toMatch(/^gigaset-dect-[a-z0-9-]+$/);
    }
  });
});

describe('emission-site source guards (src/index.ts)', () => {
  it('fail() carries optional checks additively (only non-empty arrays ride)', () => {
    expect(INDEX_SRC).toContain('const fail = (health: Health, error: string, checks?: HealthCheckResult[]) => {');
    expect(INDEX_SRC).toContain('...(checks && checks.length > 0 ? { checks } : {})');
  });

  it('no-host site fires the address-configured check as critical', () => {
    const body = section(INDEX_SRC, 'if (!host) {', 'const { creds, error } = resolveCredentials(body);');
    expect(body).toContain("fail('critical'");
    expect(body).toContain('GIGASET_DECT_ADDRESS_CONFIGURED.id');
    expect(body).toContain("status: 'critical'");
    // The existing error text is preserved byte-identically.
    expect(body).toContain('No target address — set the device management address.');
  });

  it('credentials site fires the snmp-credentials check as critical', () => {
    const body = section(INDEX_SRC, 'if (error || !creds) {', 'try {');
    expect(body).toContain("fail('critical'");
    expect(body).toContain('GIGASET_DECT_SNMP_CREDENTIALS.id');
    expect(body).toContain("status: 'critical'");
    expect(body).toContain('Missing SNMP credentials.');
  });

  it('wrong-family gate fires device-identification as critical (kept critical)', () => {
    const body = section(INDEX_SRC, 'if (rows.length === 0 && sys.objectId !== null && !isGigasetObjectId(sys.objectId)) {', 'const deltas = computeBsDeltas(host, rows);');
    expect(body).toContain("fail('critical'");
    expect(body).toContain('GIGASET_DECT_DEVICE_IDENTIFICATION.id');
    expect(body).toContain("status: 'critical'");
    // Never laundered to 'unknown' — this site keeps its critical verdict.
    expect(body).not.toContain("status: 'unknown'");
    expect(body).toContain('not a Gigaset DECT device (sysObjectID ${sys.objectId}${agent})');
  });

  it('success path derives checks from the evaluateDect inputs, never reason strings', () => {
    const body = section(INDEX_SRC, 'const verdict = evaluateDect(rows, deltas);', 'const metrics: Record<string, unknown> = {};');
    // The verdict call itself is untouched...
    expect(body).toContain('const verdict = evaluateDect(rows, deltas);');
    // ...and the checks mirror its INPUTS: rows-empty → base-stations
    // (critical); warning verdict → counters (warning). No string matching
    // against the legacy reason text.
    expect(body).toContain('if (rows.length === 0) {');
    expect(body).toContain('GIGASET_DECT_BASE_STATIONS.id');
    expect(body).toContain("status: 'critical'");
    expect(body).toContain("} else if (verdict.health === 'warning') {");
    expect(body).toContain('GIGASET_DECT_COUNTERS.id');
    expect(body).toContain("status: 'warning'");
    expect(body).not.toMatch(/healthReasons\.(some|filter|find|map|includes|match)/);
    expect(body).not.toContain('no base-station statistics');
  });

  it('checks ride the success response ONLY when non-empty', () => {
    const response = section(INDEX_SRC, 'const response: Record<string, unknown> = {', 'if (verdict.healthReasons.length > 0) response.healthReasons');
    expect(response).toContain('...(firedChecks.length > 0 ? { checks: firedChecks } : {})');
    // The legacy string[] healthReasons flow stays byte-identical.
    expect(response).toContain('health: verdict.health,');
  });

  it('catch block fires the collection check as critical on every branch', () => {
    const body = section(INDEX_SRC, 'const verdict = snmpFailureVerdict(err);', '// listen() binds the conventional plugin port');
    expect(body).toContain('snmpFailureVerdict(err)');
    expect(body).toContain('GIGASET_DECT_COLLECTION.id');
    expect(body).toContain("status: 'critical'");
    // snmpFailureVerdict()'s branches are ALL critical — nothing here
    // downgrades the check status.
    expect(body).not.toContain("status: 'warning'");
    expect(body).not.toContain("status: 'unknown'");
  });

  it('/discover advertises the health-check catalog', () => {
    const body = section(INDEX_SRC, 'discovery: {', 'const app = server.app;');
    expect(body).toContain('healthChecks: GIGASET_DECT_HEALTH_CHECK_CATALOG');
  });
});

describe('legacy verdict module (src/health.ts) stays untouched', () => {
  it('evaluateDect still returns the legacy string[] reasons shape', () => {
    expect(HEALTH_SRC).toContain('healthReasons: string[];');
    expect(HEALTH_SRC).toContain("no base-station statistics reported — check the device's SNMP manager configuration");
  });

  it('health.ts knows nothing about the check catalog', () => {
    expect(HEALTH_SRC).not.toContain('healthChecks');
    expect(HEALTH_SRC).not.toContain('checkId');
    expect(HEALTH_SRC).not.toContain('HealthCheck');
  });
});