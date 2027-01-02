/**
 * Unit tests for the homeassistant health-check catalog (health-catalog wave-4
 * task 6 — greenfield: catalog + harness pins created together).
 *
 * The catalog module is PURE (no server, no network) — those tests only need
 * the module import. index.ts starts the plugin server at module load, so the
 * wire-level emission sites are not importable here; the emission-site pins
 * are SOURCE-STRUCTURE GUARDS over src/index.ts and src/monitoring.ts (the
 * wave-1/2/3 precedent — pure fs, no module imports of the plugin, no mocks;
 * Ruling W4-4 section() helper reused as-is). They pin:
 *   - the six wave-4 checks with their pinned ids, labels and default
 *     severities, in catalog order,
 *   - the entity-bound check is the series' ONLY unknown-status check: the
 *     descriptor defaultSeverity is 'warning' (the SDK/API union allows only
 *     'warning' | 'critical' there) while the EMITTED result carries
 *     status 'unknown' — the no-entity verdict is preserved, never laundered
 *     (wave-4 rule 4; lancom-sx/fbox device-identification precedent),
 *   - the fail helper's additive-optional checks argument and its
 *     conditional-spread idiom (a 2-arg call emits no `checks` key),
 *   - the four index.ts failure sites (no deviceId, no token, bad URL,
 *     internal error) each carry their pinned check with the pinned status,
 *   - the /monitoring success payload spreads result.checks only when
 *     non-empty (a clean ok poll emits NO checks key),
 *   - the legacy healthReasons object form stays byte-identical with NO
 *     checkId stamping (rule 6),
 *   - /discover advertises the catalog via HOMEASSISTANT_HEALTH_CHECK_CATALOG.
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  HOMEASSISTANT_ADDRESS_CONFIGURED,
  HOMEASSISTANT_AUTHENTICATION,
  HOMEASSISTANT_COLLECTION,
  HOMEASSISTANT_CREDENTIALS,
  HOMEASSISTANT_ENTITY_BOUND,
  HOMEASSISTANT_ENTITY_STATE,
  HOMEASSISTANT_HEALTH_CHECK_CATALOG,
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

describe('HOMEASSISTANT_HEALTH_CHECK_CATALOG', () => {
  it('catalog declares the pinned checks', () => {
    // Pinned contract (wave-4 task 6 brief): exact ids, labels, default
    // severities, in this order. Greenfield ids are plugin-prefixed kebab-case
    // — ids are stable forever, per-device overrides bind to them.
    expect(
      HOMEASSISTANT_HEALTH_CHECK_CATALOG.map((c) => ({ id: c.id, label: c.label, defaultSeverity: c.defaultSeverity }))
    ).toEqual([
      { id: 'homeassistant-address-configured', label: 'Address configured', defaultSeverity: 'critical' },
      { id: 'homeassistant-credentials', label: 'Home Assistant token', defaultSeverity: 'critical' },
      { id: 'homeassistant-authentication', label: 'Authentication', defaultSeverity: 'critical' },
      { id: 'homeassistant-collection', label: 'Monitoring collection', defaultSeverity: 'critical' },
      { id: 'homeassistant-entity-bound', label: 'Entity bound', defaultSeverity: 'warning' },
      { id: 'homeassistant-entity-state', label: 'Entity state', defaultSeverity: 'warning' },
    ]);
  });

  it('descriptors are shared with the catalog (not copies)', () => {
    expect(HOMEASSISTANT_HEALTH_CHECK_CATALOG).toContain(HOMEASSISTANT_ADDRESS_CONFIGURED);
    expect(HOMEASSISTANT_HEALTH_CHECK_CATALOG).toContain(HOMEASSISTANT_CREDENTIALS);
    expect(HOMEASSISTANT_HEALTH_CHECK_CATALOG).toContain(HOMEASSISTANT_AUTHENTICATION);
    expect(HOMEASSISTANT_HEALTH_CHECK_CATALOG).toContain(HOMEASSISTANT_COLLECTION);
    expect(HOMEASSISTANT_HEALTH_CHECK_CATALOG).toContain(HOMEASSISTANT_ENTITY_BOUND);
    expect(HOMEASSISTANT_HEALTH_CHECK_CATALOG).toContain(HOMEASSISTANT_ENTITY_STATE);
  });

  it('gives every descriptor a non-empty label and description', () => {
    for (const c of HOMEASSISTANT_HEALTH_CHECK_CATALOG) {
      expect(typeof c.label).toBe('string');
      expect(c.label.length).toBeGreaterThan(0);
      expect(typeof c.description).toBe('string');
      expect((c.description ?? '').length).toBeGreaterThan(0);
    }
  });

  it('declares no duplicate ids', () => {
    const ids = HOMEASSISTANT_HEALTH_CHECK_CATALOG.map((c) => c.id);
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

describe('the series\' only unknown-status check (homeassistant-entity-bound)', () => {
  it('descriptor defaultSeverity is warning — the unknown lives on the emitted status', () => {
    // The SDK HealthCheckDescriptor union is 'warning' | 'critical' and the
    // API silently drops any other defaultSeverity, so the descriptor cannot
    // carry 'unknown'. The unknown is preserved on the EMITTED HealthCheckResult
    // status (pinned below) — the lancom-sx/fbox device-identification pattern.
    expect(HOMEASSISTANT_ENTITY_BOUND.defaultSeverity).toBe('warning');
    expect(HOMEASSISTANT_ENTITY_BOUND.id).toBe('homeassistant-entity-bound');
  });

  it('the no-entity verdict branch emits status unknown and keeps health unknown — never laundered', () => {
    const body = section(MONITORING_SRC, 'if (!binding.controlEntityId) {', 'const control = snapshot.find');
    // The verdict stays 'unknown' (wave-4 rule 4: never launder to warning/critical).
    expect(body).toContain("health: 'unknown',");
    expect(body).toContain('HOMEASSISTANT_ENTITY_BOUND.id');
    expect(body).toContain("status: 'unknown',");
    // No laundering at this site.
    expect(body).not.toContain("status: 'warning'");
    expect(body).not.toContain("status: 'critical'");
    // The plan-L98 placeholder ha.* metrics survive byte-identically.
    expect(body).toContain("'ha.state': '—',");
    expect(body).toContain("'ha.friendlyName': '—',");
    expect(body).toContain("'ha.lastChanged': '—',");
  });
});

describe('fail helper (additive-optional checks, Ruling W3-1)', () => {
  it('fail takes an optional checks array and spreads it only when non-empty', () => {
    expect(INDEX_SRC).toContain('const fail = (health: Health, error: string, checks?: HealthCheckResult[]): void => {');
    expect(INDEX_SRC).toContain('...(checks && checks.length > 0 ? { checks } : {}),');
  });
});

describe('emission-site source guards (src/index.ts)', () => {
  it('no-deviceId site fires homeassistant-address-configured (critical)', () => {
    const body = section(INDEX_SRC, 'if (!deviceId) {', '// Credentials: the API injects');
    expect(body).toContain("return fail('critical', 'Monitoring request without deviceId.', [");
    expect(body).toContain("{ id: HOMEASSISTANT_ADDRESS_CONFIGURED.id, status: 'critical',");
  });

  it('no-token site fires homeassistant-credentials (critical)', () => {
    const body = section(INDEX_SRC, 'if (!token) {', 'let baseUrl: string;');
    expect(body).toContain("{ id: HOMEASSISTANT_CREDENTIALS.id, status: 'critical',");
    // The existing error text is preserved byte-identically.
    expect(body).toContain('No Home Assistant API token — bind an apiKeyNoSecret secret (field `apiKey`).');
  });

  it('bad-URL site fires homeassistant-address-configured (critical)', () => {
    const body = section(INDEX_SRC, 'baseUrl = resolveBaseUrl(settings, managementAddress);', '// Shared-client pool');
    expect(body).toContain("{ id: HOMEASSISTANT_ADDRESS_CONFIGURED.id, status: 'critical',");
  });

  it('internal-error site fires homeassistant-collection (critical)', () => {
    const body = section(INDEX_SRC, '// Unexpected internal error', '// --- POST /config');
    expect(body).toContain("{ id: HOMEASSISTANT_COLLECTION.id, status: 'critical',");
  });

  it('success payload spreads result.checks fired-only', () => {
    const body = section(INDEX_SRC, 'const payload: Record<string, unknown> = {', 'res.status(200).json(payload);');
    expect(body).toContain('...(result.checks && result.checks.length > 0 ? { checks: result.checks } : {}),');
  });

  it('legacy healthReasons stays byte-identical — no checkId stamping (rule 6)', () => {
    expect(INDEX_SRC).toContain('payload.healthReasons = [{ severity: result.health, message: result.message }];');
    expect(INDEX_SRC).not.toContain('checkId');
  });

  it('/discover advertises the health-check catalog', () => {
    const body = section(INDEX_SRC, 'discovery: {', 'const app = server.app;');
    expect(body).toContain('healthChecks: HOMEASSISTANT_HEALTH_CHECK_CATALOG');
  });

  it('imports the catalog module', () => {
    expect(INDEX_SRC).toContain("import { HOMEASSISTANT_ADDRESS_CONFIGURED, HOMEASSISTANT_COLLECTION, HOMEASSISTANT_CREDENTIALS, HOMEASSISTANT_HEALTH_CHECK_CATALOG } from './healthChecks';");
  });
});

describe('verdict-branch source guards (src/monitoring.ts)', () => {
  it('MonitoringResult carries an optional additive checks field', () => {
    expect(MONITORING_SRC).toContain('checks?: HealthCheckResult[];');
    expect(MONITORING_SRC).toContain("import { HOMEASSISTANT_AUTHENTICATION, HOMEASSISTANT_COLLECTION, HOMEASSISTANT_ENTITY_BOUND, HOMEASSISTANT_ENTITY_STATE } from './healthChecks';");
  });

  it('AuthError branch fires homeassistant-authentication (critical), verdict unchanged', () => {
    const body = section(MONITORING_SRC, 'if (err instanceof AuthError) {', 'const detail = err instanceof Error ? err.message : String(err);');
    expect(body).toContain("health: 'critical',");
    expect(body).toContain('HOMEASSISTANT_AUTHENTICATION.id');
    expect(body).toContain("status: 'critical',");
  });

  it('unreachable branch fires homeassistant-collection (critical), verdict unchanged', () => {
    const body = section(MONITORING_SRC, 'const detail = err instanceof Error ? err.message : String(err);', '// Binding: {} when unbound');
    expect(body).toContain("health: 'critical',");
    expect(body).toContain('HOMEASSISTANT_COLLECTION.id');
    expect(body).toContain("status: 'critical',");
  });

  it('not-registered branch fires homeassistant-entity-state (warning), verdict unchanged', () => {
    const body = section(MONITORING_SRC, 'if (!control) {', "if (control.state === 'unavailable'");
    expect(body).toContain("health: 'warning',");
    expect(body).toContain('HOMEASSISTANT_ENTITY_STATE.id');
    expect(body).toContain("status: 'warning',");
  });

  it('state-unavailable/unknown branch fires homeassistant-entity-state (warning), verdict unchanged', () => {
    const body = section(MONITORING_SRC, "if (control.state === 'unavailable' || control.state === 'unknown') {", "return {\n    health: 'ok',");
    expect(body).toContain("health: 'warning',");
    expect(body).toContain('HOMEASSISTANT_ENTITY_STATE.id');
    expect(body).toContain("status: 'warning',");
  });

  it('each non-ok verdict branch attaches exactly one check (five sites)', () => {
    expect(MONITORING_SRC.match(/checks: \[\{/g) ?? []).toHaveLength(5);
  });

  it('the clean ok path attaches no checks', () => {
    const okBranch = MONITORING_SRC.slice(MONITORING_SRC.indexOf("health: 'ok',"));
    expect(okBranch).not.toContain('HOMEASSISTANT_');
    expect(okBranch).not.toContain('checks');
  });
});