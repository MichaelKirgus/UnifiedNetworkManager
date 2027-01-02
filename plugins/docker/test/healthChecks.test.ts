/**
 * Unit tests for the docker health-check catalog (health-catalog wave-4
 * task 8 — greenfield: docker had NO catalog before).
 *
 * The catalog module is PURE (no server, no network) — those tests only need
 * the module import. index.ts starts the plugin server at module load
 * (server.listen() at the bottom), so the wire-level emission sites are not
 * importable here; the emission-site pins are SOURCE-STRUCTURE GUARDS over
 * src/index.ts (the wave-1/2/3 precedent — pure fs, no module imports of the
 * plugin, no mocks). They pin:
 *   - the four wave-4 emission sites (no address on non-socket transport,
 *     engine unreachable, /containers/json failure on a full poll, outermost
 *     throw) each carry the pinned check id with the pinned severity — the
 *     plugin's verdict is binary ok/critical, there are NO warning checks,
 *   - the fail helper's additive-optional checks argument and its
 *     conditional-spread idiom (2-arg calls emit no `checks` key),
 *   - fired-only emission: the ok paths (including the deliberately-parked
 *     metrics-only 0/0 degradation) carry no checks, and the success response
 *     omits `checks` entirely,
 *   - /discover advertises the catalog via DOCKER_HEALTH_CHECK_CATALOG.
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  DOCKER_ADDRESS_CONFIGURED,
  DOCKER_COLLECTION,
  DOCKER_CONTAINER_LIST,
  DOCKER_ENGINE_REACHABLE,
  DOCKER_HEALTH_CHECK_CATALOG,
} from '../src/healthChecks';

const INDEX_SRC = fs.readFileSync(path.join(__dirname, '..', 'src', 'index.ts'), 'utf8');

/** The slice of `src` between two markers (start inclusive, end exclusive). */
function section(src: string, startMarker: string, endMarker: string): string {
  const start = src.indexOf(startMarker);
  if (start === -1) throw new Error(`start marker not found: ${startMarker}`);
  const end = src.indexOf(endMarker, start + startMarker.length);
  return end === -1 ? src.slice(start) : src.slice(start, end);
}

describe('DOCKER_HEALTH_CHECK_CATALOG', () => {
  it('catalog declares the pinned checks', () => {
    // Pinned contract (wave-4 plan): exact ids, labels, default severities,
    // in this order. Greenfield ids are plugin-prefixed kebab-case — ids are
    // stable forever, per-device overrides bind to them. All four are
    // critical: docker's health verdict is binary ok/critical.
    expect(
      DOCKER_HEALTH_CHECK_CATALOG.map((c) => ({ id: c.id, label: c.label, defaultSeverity: c.defaultSeverity }))
    ).toEqual([
      { id: 'docker-address-configured', label: 'Address configured', defaultSeverity: 'critical' },
      { id: 'docker-engine-reachable', label: 'Engine reachable', defaultSeverity: 'critical' },
      { id: 'docker-container-list', label: 'Container list', defaultSeverity: 'critical' },
      { id: 'docker-collection', label: 'Monitoring collection', defaultSeverity: 'critical' },
    ]);
  });

  it('descriptors are shared with the catalog (not copies)', () => {
    expect(DOCKER_HEALTH_CHECK_CATALOG).toContain(DOCKER_ADDRESS_CONFIGURED);
    expect(DOCKER_HEALTH_CHECK_CATALOG).toContain(DOCKER_ENGINE_REACHABLE);
    expect(DOCKER_HEALTH_CHECK_CATALOG).toContain(DOCKER_CONTAINER_LIST);
    expect(DOCKER_HEALTH_CHECK_CATALOG).toContain(DOCKER_COLLECTION);
  });

  it('gives every descriptor a non-empty label and description', () => {
    for (const c of DOCKER_HEALTH_CHECK_CATALOG) {
      expect(typeof c.label).toBe('string');
      expect(c.label.length).toBeGreaterThan(0);
      expect(typeof c.description).toBe('string');
      expect((c.description ?? '').length).toBeGreaterThan(0);
    }
  });

  it('declares no duplicate ids', () => {
    const ids = DOCKER_HEALTH_CHECK_CATALOG.map((c) => c.id);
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
  it('no-address site fires docker-address-configured (critical)', () => {
    const body = section(INDEX_SRC, "if (!managementAddress.trim() && transport !== 'socket') {", '// Window-based scheduling');
    expect(body).toContain("return fail('critical', 'No target address — set the device management address (or use transport=socket for a local daemon).', [");
    expect(body).toContain("{ id: 'docker-address-configured', status: 'critical',");
  });

  it('engine-unreachable site fires docker-engine-reachable (critical), verdict untouched', () => {
    const body = section(INDEX_SRC, 'const version = await engineVersion(opts);', '// Version + container list in parallel');
    // The verdict stays fail-critical with the same error text — the message
    // is only hoisted into a local so the check can carry it.
    expect(body).toContain('health: \'critical\', error: engineError,');
    expect(body).toContain('Docker Engine unreachable via ${version.transportUsed ?? opts.transport}: ${version.error || `HTTP ${version.status}`}');
    expect(body).toContain("{ id: 'docker-engine-reachable', status: 'critical', message: engineError.slice(0, 300) }");
  });

  it('/containers/json failure site fires docker-container-list (critical) on full polls only', () => {
    const body = section(INDEX_SRC, 'if (!list.ok) {', 'const raw = Array.isArray(list.data)');
    expect(body).toContain("{ id: 'docker-container-list', status: 'critical', message: listError.slice(0, 300) }");
    // The metrics-only 0/0 degradation is DELIBERATELY parked (wave-4 plan):
    // the !full path still answers ok and carries NO checks.
    const parked = section(body, 'if (!full) {', 'const listError');
    expect(parked).toContain("health: 'ok'");
    expect(parked).not.toContain('checks');
  });

  it('collect() checks ride alongside the verdict through fail()', () => {
    expect(INDEX_SRC).toContain('return fail(result.health, result.error, result.checks);');
  });

  it('outermost throw site fires docker-collection (critical)', () => {
    const body = section(INDEX_SRC, '} catch (err) {', '// POST /config');
    expect(body).toContain('return fail(\'critical\', `Monitoring failed: ${(err as Error).message}`, [');
    expect(body).toContain("{ id: 'docker-collection', status: 'critical', message: (err as Error).message.slice(0, 300) },");
  });

  it('fired-only emission: the success response omits checks entirely', () => {
    const success = section(INDEX_SRC, 'health: result.health,', '} catch (err) {');
    expect(success).not.toContain('checks');
  });

  it('/discover advertises the health-check catalog', () => {
    const body = section(INDEX_SRC, 'discovery: {', 'const app = server.app;');
    expect(body).toContain('healthChecks: DOCKER_HEALTH_CHECK_CATALOG');
  });

  it('imports the catalog module', () => {
    expect(INDEX_SRC).toContain("import { DOCKER_HEALTH_CHECK_CATALOG } from './healthChecks';");
  });
});