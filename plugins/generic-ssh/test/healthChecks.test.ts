/**
 * Unit tests for the generic-ssh health-check catalog (health-catalog
 * wave-2 task 5).
 *
 * The catalog module is PURE (no server, no network) — those tests only need
 * the module import. The emission sites live in TWO files and cannot be
 * imported into a test (src/index.ts starts the plugin server at module
 * load; src/monitoring.ts drags in the SSH client stack), so the emission
 * pins are SOURCE-STRUCTURE GUARDS (the wave-1/wave-2 precedent:
 * api/src/healthCleanup.guards.test.ts, lancom-lx/lcos + mikrotik-swos
 * healthChecks tests — pure fs, no module imports of the plugin, no mocks).
 * They pin:
 *   - the zero-metrics verdict branch attaches exactly `generic-ssh-metrics`
 *     (status critical) and the partial-metrics branch exactly
 *     `generic-ssh-core-metrics` (status warning), with the existing verdict
 *     assignments unchanged and the ok branch attaching nothing,
 *   - the no-credential and poll-exception /monitoring responses carry their
 *     descriptors with the existing error texts byte-identical,
 *   - the /monitoring success response spreads `result.checks` only when
 *     non-empty (clean success emits NO checks key),
 *   - /discover advertises the catalog.
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  GENERIC_SSH_COLLECTION,
  GENERIC_SSH_CORE_METRICS,
  GENERIC_SSH_CREDENTIALS,
  GENERIC_SSH_HEALTH_CHECK_CATALOG,
  GENERIC_SSH_METRICS,
} from '../src/healthChecks';

const INDEX_SRC = fs.readFileSync(path.join(__dirname, '..', 'src', 'index.ts'), 'utf8');
const MONITORING_SRC = fs.readFileSync(path.join(__dirname, '..', 'src', 'monitoring.ts'), 'utf8');

/** The slice of `src` between two markers (start inclusive, end exclusive). */
function section(src: string, startMarker: string, endMarker: string): string {
  const start = src.indexOf(startMarker);
  if (start === -1) throw new Error(`start marker not found: ${startMarker}`);
  const end = src.indexOf(endMarker, start + startMarker.length);
  return end === -1 ? src.slice(start) : src.slice(start, end);
}

describe('GENERIC_SSH_HEALTH_CHECK_CATALOG', () => {
  it('catalog declares the pinned checks', () => {
    // Pinned contract (plan task 5): exact ids, labels, default severities,
    // in this order. Ids are stable forever — per-device overrides bind to them.
    expect(
      GENERIC_SSH_HEALTH_CHECK_CATALOG.map((c) => ({ id: c.id, label: c.label, defaultSeverity: c.defaultSeverity }))
    ).toEqual([
      { id: 'generic-ssh-credentials', label: 'SSH credential', defaultSeverity: 'critical' },
      { id: 'generic-ssh-collection', label: 'Monitoring collection', defaultSeverity: 'critical' },
      { id: 'generic-ssh-metrics', label: 'Metrics collected', defaultSeverity: 'critical' },
      { id: 'generic-ssh-core-metrics', label: 'Core system metrics', defaultSeverity: 'warning' },
    ]);
  });

  it('descriptors are shared with emission sites', () => {
    // The named descriptors must BE the catalog entries (not copies) so the
    // emission sites can reference them and the catalog can never drift from
    // what is emitted.
    expect(GENERIC_SSH_HEALTH_CHECK_CATALOG).toContain(GENERIC_SSH_CREDENTIALS);
    expect(GENERIC_SSH_HEALTH_CHECK_CATALOG).toContain(GENERIC_SSH_COLLECTION);
    expect(GENERIC_SSH_HEALTH_CHECK_CATALOG).toContain(GENERIC_SSH_METRICS);
    expect(GENERIC_SSH_HEALTH_CHECK_CATALOG).toContain(GENERIC_SSH_CORE_METRICS);
    expect(GENERIC_SSH_CREDENTIALS.id).toBe('generic-ssh-credentials');
    expect(GENERIC_SSH_COLLECTION.id).toBe('generic-ssh-collection');
    expect(GENERIC_SSH_METRICS.id).toBe('generic-ssh-metrics');
    expect(GENERIC_SSH_CORE_METRICS.id).toBe('generic-ssh-core-metrics');
  });

  it('gives every descriptor a non-empty label', () => {
    for (const c of GENERIC_SSH_HEALTH_CHECK_CATALOG) {
      expect(typeof c.label).toBe('string');
      expect(c.label.length).toBeGreaterThan(0);
    }
  });

  it('declares no duplicate ids', () => {
    const ids = GENERIC_SSH_HEALTH_CHECK_CATALOG.map((c) => c.id);
    expect(new Set(ids).size).toBe(ids.length);
  });
});

describe('verdict-branch source guards (src/monitoring.ts)', () => {
  it('MonitoringResult carries optional checks; the return spreads them only when non-empty', () => {
    expect(MONITORING_SRC).toContain('checks?: HealthCheckResult[];');
    expect(MONITORING_SRC).toContain('...(checks && checks.length > 0 ? { checks } : {})');
  });

  it('zero-metrics branch attaches generic-ssh-metrics as critical, verdict unchanged', () => {
    const body = section(MONITORING_SRC, 'if (Object.keys(metrics).length === 0) {', '} else if');
    expect(body).toContain("health = 'critical';");
    expect(body).toContain('GENERIC_SSH_METRICS.id');
    expect(body).toContain("status: 'critical'");
  });

  it('partial-metrics branch attaches generic-ssh-core-metrics as warning, verdict unchanged', () => {
    const body = section(
      MONITORING_SRC,
      "} else if (typeof metrics['cpu.percent'] !== 'number' && typeof metrics['memory.total'] !== 'number') {",
      '} else {',
    );
    expect(body).toContain("health = 'warning';");
    expect(body).toContain('GENERIC_SSH_CORE_METRICS.id');
    expect(body).toContain("status: 'warning'");
  });

  it('the two verdict branches are mutually exclusive — exactly one check each, none on ok', () => {
    const block = section(MONITORING_SRC, 'let health: MonitoringResult[', 'return { health,');
    // Verdict assignments survive byte-identically.
    expect(block).toContain("health = 'critical';");
    expect(block).toContain("health = 'warning';");
    expect(block).toContain("health = 'ok';");
    // Exactly two check-attachment sites (one per non-ok branch)...
    expect(block.match(/checks = \[\{/g) ?? []).toHaveLength(2);
    // ...and the ok branch (from its `} else {` to the return) attaches none.
    const okBranch = section(block, '} else {', 'return');
    expect(okBranch).toContain("health = 'ok';");
    expect(okBranch).not.toContain('GENERIC_SSH_');
  });
});

describe('response-shape source guards (src/index.ts)', () => {
  it('no-credential response fires the credentials check as critical', () => {
    const body = section(INDEX_SRC, '// No SSH credential bound — nothing to collect', '// Per-host load tuning');
    expect(body).toContain("health: 'critical',");
    expect(body).toContain('GENERIC_SSH_CREDENTIALS.id');
    expect(body).toContain("status: 'critical'");
    // The existing error text is preserved byte-identically.
    expect(body).toContain('No SSH credential bound — assign a usernamePassword or sshKeyPair secret to this device.');
  });

  it('poll-exception response fires the collection check as critical', () => {
    const body = section(INDEX_SRC, 'logger.error(`Monitoring poll failed for', '\n});');
    expect(body).toContain("health: 'critical',");
    expect(body).toContain('GENERIC_SSH_COLLECTION.id');
    expect(body).toContain("status: 'critical'");
  });

  it('success response spreads result.checks only when non-empty', () => {
    const body = section(INDEX_SRC, 'res.status(200).json({\n      deviceId,\n      collectedAt: new Date().toISOString(),\n      health: result.health,', 'activeSettings: {');
    expect(body).toContain('...(result.checks && result.checks.length > 0 ? { checks: result.checks } : {})');
  });

  it('/discover advertises the health-check catalog', () => {
    const body = section(INDEX_SRC, 'discovery: {', 'const app = server.app;');
    expect(body).toContain('healthChecks: GENERIC_SSH_HEALTH_CHECK_CATALOG');
  });
});
