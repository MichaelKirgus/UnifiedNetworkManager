/**
 * Unit tests for the nut health-check catalog (health-catalog wave 3,
 * task 12).
 *
 * The catalog module is PURE (no server, no network) — those tests only need
 * the module import. The emission-site pins are SOURCE-STRUCTURE GUARDS over
 * src/index.ts (the wave-1/2/3 precedent: openwrt/zabbix/mailcow
 * healthChecks tests — pure fs, no module imports of the plugin, no mocks),
 * because src/index.ts starts the plugin server at module load.
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  NUT_ADDRESS_CONFIGURED,
  NUT_AUTHENTICATION,
  NUT_COLLECTION,
  NUT_HEALTH_CHECK_CATALOG,
  NUT_UPS_NAME_CONFIGURED,
  NUT_UPS_STATUS,
  NUT_UPSD_UNREACHABLE,
} from './healthChecks';

const INDEX_SRC = fs.readFileSync(path.join(__dirname, 'index.ts'), 'utf8');
const HEALTH_SRC = fs.readFileSync(path.join(__dirname, 'health.ts'), 'utf8');

/** The slice of `src` between two markers (start inclusive, end exclusive). */
function section(src: string, startMarker: string, endMarker: string): string {
  const start = src.indexOf(startMarker);
  if (start === -1) throw new Error(`start marker not found: ${startMarker}`);
  const end = src.indexOf(endMarker, start + startMarker.length);
  if (end === -1) throw new Error(`end marker not found: ${endMarker}`);
  return src.slice(start, end);
}

describe('NUT_HEALTH_CHECK_CATALOG', () => {
  it('catalog declares the pinned checks', () => {
    // Pinned contract (plan task 12): exact ids, labels, default severities,
    // in this order. Ids are stable forever — per-device overrides bind to
    // them. nut-ups-status is DYNAMIC (defaultSeverity warning is the common
    // case; the emitted status mirrors the evaluateUps flag verdict).
    expect(
      NUT_HEALTH_CHECK_CATALOG.map((c) => ({ id: c.id, label: c.label, defaultSeverity: c.defaultSeverity }))
    ).toEqual([
      { id: 'nut-ups-name-configured', label: 'UPS name configured', defaultSeverity: 'critical' },
      { id: 'nut-address-configured', label: 'Address configured', defaultSeverity: 'critical' },
      { id: 'nut-authentication', label: 'Authentication', defaultSeverity: 'critical' },
      { id: 'nut-upsd-unreachable', label: 'upsd unreachable', defaultSeverity: 'critical' },
      { id: 'nut-collection', label: 'Monitoring collection', defaultSeverity: 'critical' },
      { id: 'nut-ups-status', label: 'UPS status', defaultSeverity: 'warning' },
    ]);
  });

  it('descriptors are shared with emission sites', () => {
    // The named descriptors must BE the catalog entries (not copies) so
    // index.ts can reference them at the fail sites and the catalog can never
    // drift from what is emitted.
    expect(NUT_HEALTH_CHECK_CATALOG).toContain(NUT_UPS_NAME_CONFIGURED);
    expect(NUT_HEALTH_CHECK_CATALOG).toContain(NUT_ADDRESS_CONFIGURED);
    expect(NUT_HEALTH_CHECK_CATALOG).toContain(NUT_AUTHENTICATION);
    expect(NUT_HEALTH_CHECK_CATALOG).toContain(NUT_UPSD_UNREACHABLE);
    expect(NUT_HEALTH_CHECK_CATALOG).toContain(NUT_COLLECTION);
    expect(NUT_HEALTH_CHECK_CATALOG).toContain(NUT_UPS_STATUS);
    expect(NUT_UPS_NAME_CONFIGURED.id).toBe('nut-ups-name-configured');
    expect(NUT_ADDRESS_CONFIGURED.id).toBe('nut-address-configured');
    expect(NUT_AUTHENTICATION.id).toBe('nut-authentication');
    expect(NUT_UPSD_UNREACHABLE.id).toBe('nut-upsd-unreachable');
    expect(NUT_COLLECTION.id).toBe('nut-collection');
    expect(NUT_UPS_STATUS.id).toBe('nut-ups-status');
  });

  it('gives every descriptor a non-empty label', () => {
    for (const c of NUT_HEALTH_CHECK_CATALOG) {
      expect(typeof c.label).toBe('string');
      expect(c.label.length).toBeGreaterThan(0);
    }
  });

  it('declares no duplicate ids', () => {
    const ids = NUT_HEALTH_CHECK_CATALOG.map((c) => c.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it('uses kebab-case, plugin-prefixed ids', () => {
    for (const c of NUT_HEALTH_CHECK_CATALOG) {
      expect(c.id).toMatch(/^nut-[a-z0-9-]+$/);
    }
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
    expect(body).toContain('healthChecks: NUT_HEALTH_CHECK_CATALOG');
  });

  it('fail() keeps its narrow health type and carries fired-only checks', () => {
    const body = section(
      INDEX_SRC,
      "const fail = (health: 'critical' | 'warning', message: string, checks?: HealthCheckResult[]) => {",
      'try {',
    );
    // The narrow 'critical' | 'warning' type is NOT widened to Health.
    expect(body).toContain("health: 'critical' | 'warning'");
    // Conditional spread — an empty/absent checks array never reaches the wire.
    expect(body).toContain('...(checks && checks.length > 0 ? { checks } : {})');
    // The legacy healthReasons object form stays byte-identical (no checkId).
    expect(body).toContain("healthReasons: [{ severity: health === 'critical' ? 'critical' : 'warning', message }]");
    expect(body).not.toContain('checkId');
  });

  it('the upsName site fires nut-ups-name-configured as critical', () => {
    const body = section(INDEX_SRC, 'if (!upsName) {', 'const target = resolveUpsdTarget');
    expect(body).toContain("return fail('critical', message, [");
    expect(body).toContain('NUT_UPS_NAME_CONFIGURED.id');
    expect(body).toContain("status: 'critical'");
  });

  it('the target-parse site fires nut-address-configured as critical', () => {
    const body = section(INDEX_SRC, 'if (!target) {', '// Optional upsd.users login');
    expect(body).toContain("return fail('critical', message, [");
    expect(body).toContain('NUT_ADDRESS_CONFIGURED.id');
    expect(body).toContain("status: 'critical'");
  });

  it('the UpsdError path routes checks by the typed err.code discriminator', () => {
    const body = section(INDEX_SRC, 'if (err instanceof UpsdError) {', 'throw err;');
    // Routing consumes the structured code field — never message text.
    expect(body).toContain("err.code === 'auth'");
    expect(body).toContain("err.code === 'connect' || err.code === 'timeout'");
    expect(body).toContain('NUT_AUTHENTICATION.id');
    expect(body).toContain('NUT_UPSD_UNREACHABLE.id');
    expect(body).toContain('NUT_COLLECTION.id');
    // The verdict/reasons from clientErrorEvaluation ride unchanged.
    expect(body).toContain('health: ev.health');
    expect(body).toContain('healthReasons: ev.reasons');
    // Fired-only conditional spread on this render path.
    expect(body).toContain('...(checks && checks.length > 0 ? { checks } : {})');
    // No message-text matching anywhere in the routing.
    expect(body).not.toContain('.message ===');
    expect(body).not.toContain('.message.includes');
    expect(body).not.toContain('.message.match');
  });

  it('the verdict path derives nut-ups-status from the SAME flag evaluation (dynamic, never re-parsed)', () => {
    const body = section(
      INDEX_SRC,
      'const { health, reasons, metrics } = evaluateUps(vars);',
      'activeSettings: {',
    );
    // DYNAMIC: critical when evaluateUps produced any critical reason
    // (CRITICAL_FLAGS present), warning otherwise (WARNING_FLAGS or missing
    // ups.status) — derived from the structured reasons, not their strings.
    expect(body).toContain("reasons.some((r) => r.severity === 'critical')");
    expect(body).toContain('NUT_UPS_STATUS.id');
    expect(body).toContain("status: 'critical'");
    expect(body).toContain("status: 'warning'");
    // Mutually exclusive per poll: the warning branch is an else-if.
    expect(body).toContain('} else if (reasons.length > 0) {');
    // Fired-only conditional spread on this render path.
    expect(body).toContain('...(firedChecks.length > 0 ? { checks: firedChecks } : {})');
    // The verdict expressions are unchanged.
    expect(body).toContain('health,');
    expect(body).toContain('healthReasons: reasons,');
  });

  it('the generic catch fires nut-collection as critical', () => {
    const body = section(INDEX_SRC, '// Never throw out of the route handler', '// listen() binds');
    expect(body).toContain("return fail('critical', message, [");
    expect(body).toContain('NUT_COLLECTION.id');
    expect(body).toContain("status: 'critical'");
  });
});

describe('verdict-helper byte-identity (src/health.ts)', () => {
  it('health.ts knows nothing about the catalog', () => {
    // evaluateUps / clientErrorEvaluation stay byte-identical: no catalog
    // import, no checks field, no checkId stamping on the legacy reasons.
    expect(HEALTH_SRC).not.toContain('healthChecks');
    expect(HEALTH_SRC).not.toContain('HealthCheck');
    expect(HEALTH_SRC).not.toContain('checks');
    expect(HEALTH_SRC).not.toContain('checkId');
  });
});