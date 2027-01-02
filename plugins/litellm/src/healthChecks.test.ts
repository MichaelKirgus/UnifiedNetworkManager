/**
 * Health-check catalog tests (device-health-catalog wave 3, litellm).
 *
 * Three layers, mirroring the wave-2/3 house pattern (gigaset-dect,
 * netcup-dns):
 *  1. The pinned catalog itself — exact ids/labels/severities, order, and
 *     module purity (the ids are a contract: never rename without a
 *     migration note).
 *  2. Source-structure guards — index.ts starts the plugin server at module
 *     load, so the route cannot be imported in jest; the wiring (discovery
 *     advertisement, fired-only emission, per-site check ids, the untouched
 *     no-deviceId guard and legacy healthReasons) is asserted by reading the
 *     sources as text.
 *  3. Behavior — collectDeviceMetrics emits the additive typed signals
 *     (failureKind / warningKinds, ruling W3-1) exactly at the verdict gates,
 *     and the verdicts themselves are unchanged. The mock is used AS-IS
 *     (test/mock-litellm.js is frozen by the brief — not modified); the
 *     degraded-readiness case uses an ad-hoc inline server, the same
 *     technique as test/monitoring.test.ts.
 */
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import {
  LITELLM_ADDRESS_CONFIGURED,
  LITELLM_ADMIN_KEY,
  LITELLM_AUTHENTICATION,
  LITELLM_COLLECTION,
  LITELLM_DEPLOYMENTS,
  LITELLM_HEALTH_CHECK_CATALOG,
  LITELLM_READINESS,
  LITELLM_REACHABLE,
} from './healthChecks';
import { collectDeviceMetrics } from './monitoring';
import type { CollectDeviceMetricsOptions } from './monitoring';

const INDEX_SRC = fs.readFileSync(path.join(__dirname, 'index.ts'), 'utf8');
const MONITORING_SRC = fs.readFileSync(path.join(__dirname, 'monitoring.ts'), 'utf8');
const CATALOG_SRC = fs.readFileSync(path.join(__dirname, 'healthChecks.ts'), 'utf8');

/** Slice the source between two markers (inclusive of start, exclusive of end). */
function section(src: string, startMarker: string, endMarker: string): string {
  const start = src.indexOf(startMarker);
  if (start === -1) throw new Error(`start marker not found: ${startMarker}`);
  const end = src.indexOf(endMarker, start + startMarker.length);
  if (end === -1) throw new Error(`end marker not found: ${endMarker}`);
  return src.slice(start, end);
}

// --- Mock (frozen fixture — used as-is, never modified) ----------------------

interface MockHandle {
  port: number;
  url: string;
  requests: Array<{ method: string; url: string; headers: Record<string, unknown>; body: string }>;
  authFail: boolean;
  keyListStrings: boolean;
  spendLogsFail: boolean;
  dailyActivityFail: boolean;
  setHealth(modelId: string, healthy: boolean): void;
  reset(): void;
  stop(): Promise<void>;
}

interface MockModule {
  startLiteLLMMock(): Promise<MockHandle>;
}

// The mock is plain CJS (the brief pins the .js location) — require() keeps
// it out of the tsconfig's src program.
const mockModule = require('../test/mock-litellm.js') as MockModule;

// Synthetic fixture key — assembled from parts (the write pipeline's secret
// redaction quirk; same technique as test/monitoring.test.ts).
const TEST_KEY = ['sk-lit', 'est-hc3', '-key-0', '002'].join('');

// --- 1. The pinned catalog ----------------------------------------------------

describe('litellm health-check catalog (pinned)', () => {
  it('pins exactly the 7 wave-3 checks: ids, labels, default severities, order', () => {
    expect(
      LITELLM_HEALTH_CHECK_CATALOG.map(({ id, label, defaultSeverity }) => ({
        id,
        label,
        defaultSeverity,
      })),
    ).toEqual([
      { id: 'litellm-address-configured', label: 'Address configured', defaultSeverity: 'critical' },
      { id: 'litellm-admin-key', label: 'Admin key', defaultSeverity: 'critical' },
      { id: 'litellm-authentication', label: 'Authentication', defaultSeverity: 'critical' },
      { id: 'litellm-reachable', label: 'Proxy reachable', defaultSeverity: 'critical' },
      { id: 'litellm-readiness', label: 'Readiness', defaultSeverity: 'warning' },
      { id: 'litellm-deployments', label: 'Deployments', defaultSeverity: 'warning' },
      { id: 'litellm-collection', label: 'Monitoring collection', defaultSeverity: 'critical' },
    ]);
  });

  it('every descriptor carries a non-empty description', () => {
    for (const d of LITELLM_HEALTH_CHECK_CATALOG) {
      expect(typeof d.description).toBe('string');
      expect((d.description as string).length).toBeGreaterThan(0);
    }
  });

  it('ids are kebab-case and plugin-prefixed (stable contract)', () => {
    for (const d of LITELLM_HEALTH_CHECK_CATALOG) {
      expect(d.id).toMatch(/^litellm-[a-z0-9]+(-[a-z0-9]+)*$/);
    }
  });

  it('the catalog is composed of the named descriptor exports (shared identity)', () => {
    expect(LITELLM_HEALTH_CHECK_CATALOG).toContain(LITELLM_ADDRESS_CONFIGURED);
    expect(LITELLM_HEALTH_CHECK_CATALOG).toContain(LITELLM_ADMIN_KEY);
    expect(LITELLM_HEALTH_CHECK_CATALOG).toContain(LITELLM_AUTHENTICATION);
    expect(LITELLM_HEALTH_CHECK_CATALOG).toContain(LITELLM_REACHABLE);
    expect(LITELLM_HEALTH_CHECK_CATALOG).toContain(LITELLM_READINESS);
    expect(LITELLM_HEALTH_CHECK_CATALOG).toContain(LITELLM_DEPLOYMENTS);
    expect(LITELLM_HEALTH_CHECK_CATALOG).toContain(LITELLM_COLLECTION);
  });

  it('the module is pure: SDK type import only, zero side effects', () => {
    const imports = CATALOG_SRC.match(/^import\s.+$/gm) ?? [];
    expect(imports).toEqual(["import type { HealthCheckDescriptor } from '@unm/plugin-sdk';"]);
    expect(CATALOG_SRC).not.toMatch(/\brequire\(/);
    expect(CATALOG_SRC).not.toMatch(/\b(process|fetch|setTimeout|setInterval)\b/);
  });
});

// --- 2. Source-structure guards (index.ts wiring) ------------------------------

describe('catalog wiring in /discover and /monitoring (source guards)', () => {
  it('/discover advertises the catalog', () => {
    expect(INDEX_SRC).toContain('healthChecks: LITELLM_HEALTH_CHECK_CATALOG');
  });

  it('fail() takes an optional checks array and emits fired-only', () => {
    expect(INDEX_SRC).toContain(
      'const fail = (health: Health, error: string, checks?: HealthCheckResult[]): void => {',
    );
    expect(INDEX_SRC).toContain('...(checks && checks.length > 0 ? { checks } : {}),');
  });

  it('the success payload spreads fired checks only (clean poll omits the key)', () => {
    expect(INDEX_SRC).toContain('...(firedChecks.length > 0 ? { checks: firedChecks } : {}),');
  });

  it('missing admin key fires litellm-admin-key', () => {
    const site = section(INDEX_SRC, 'if (!token) {', 'let baseUrl: string;');
    expect(site).toContain('LITELLM_ADMIN_KEY.id');
    expect(site).toContain("status: 'critical'");
  });

  it('unresolvable management address fires litellm-address-configured', () => {
    const site = section(INDEX_SRC, 'baseUrl = resolveBaseUrl(managementAddress, settings);', '// The admin-key option');
    expect(site).toContain('LITELLM_ADDRESS_CONFIGURED.id');
    expect(site).toContain("status: 'critical'");
  });

  it('critical verdicts map from the typed failureKind — never by string-matching the message (ruling W3-1)', () => {
    const derive = section(INDEX_SRC, 'const firedChecks: HealthCheckResult[] = [];', '// healthReasons:');
    expect(derive).toContain("result.failureKind === 'auth'");
    expect(derive).toContain('LITELLM_AUTHENTICATION.id');
    expect(derive).toContain("result.failureKind === 'transport'");
    expect(derive).toContain('LITELLM_REACHABLE.id');
    expect(derive).toContain("result.failureKind === 'internal'");
    expect(derive).toContain('LITELLM_COLLECTION.id');
    // The verdict message is carried as check DETAIL only — derivation keys
    // off the typed fields exclusively.
    expect(derive).not.toMatch(/result\.message\s*\.\s*(includes|startsWith|endsWith|indexOf|match)\s*\(/);
  });

  it('warning-level conditions map from warningKinds (readiness / deployments)', () => {
    const derive = section(INDEX_SRC, 'const firedChecks: HealthCheckResult[] = [];', '// healthReasons:');
    expect(derive).toContain('result.warningKinds ?? []');
    expect(derive).toContain("w.kind === 'readiness' ? LITELLM_READINESS.id : LITELLM_DEPLOYMENTS.id");
    expect(derive).toContain("status: 'warning'");
  });

  it("the route's own catch fires litellm-collection", () => {
    const catchSite = section(INDEX_SRC, '// Unexpected internal error', '// --- POST /config');
    expect(catchSite).toContain('LITELLM_COLLECTION.id');
  });

  it('the no-deviceId guard deliberately carries NO check', () => {
    const guard = section(INDEX_SRC, 'if (!deviceId) {', '// Credentials:');
    expect(guard).toContain("fail('critical', 'Monitoring request without deviceId.')");
    expect(guard).not.toContain('LITELLM_');
    expect(guard).not.toContain('checks');
  });

  it('legacy healthReasons stay untouched — no checkId stamping anywhere', () => {
    expect(INDEX_SRC).toContain(
      'payload.healthReasons = [{ severity: result.health, message: result.message }];',
    );
    expect(INDEX_SRC).not.toContain('checkId');
    expect(MONITORING_SRC).not.toContain('checkId');
  });
});

// --- 3. Verdict gates stay byte-identical (monitoring.ts) ----------------------

describe('monitoring verdict gates unchanged; additive fields only', () => {
  it('declares the additive optional signals (ruling W3-1)', () => {
    expect(MONITORING_SRC).toContain("failureKind?: 'auth' | 'transport' | 'internal';");
    expect(MONITORING_SRC).toContain(
      'warningKinds?: Array<{ kind: \'readiness\' | \'deployments\'; message: string }>;',
    );
  });

  it('the ok/warning/critical verdict lines are byte-identical', () => {
    expect(MONITORING_SRC).toContain(
      "return { health: 'ok', metrics, metricDescriptors: LITELLM_METRIC_DESCRIPTORS };",
    );
    expect(MONITORING_SRC).toContain("message: warnings.join('; '),");
    expect(MONITORING_SRC).toContain(
      'message: `LiteLLM rejected the API key (HTTP ${result.reason.status}) — check the bound secret.`,',
    );
    expect(MONITORING_SRC).toContain('message: `LiteLLM proxy unreachable: ${result.reason.message}`,');
    expect(MONITORING_SRC).toContain('message: `Internal error: ${detail}`,');
  });

  it('the blocked-deployment exclusion (ruling A) is untouched', () => {
    expect(MONITORING_SRC).toContain('if (blockedIds.has(id)) continue; // blocked != unhealthy');
  });

  it('the deployments warning site pushes the SAME message to warnings and warningKinds', () => {
    const site = section(MONITORING_SRC, 'if (unhealthy.length > 0) {', '// --- readiness');
    expect(site).toContain('const msg = `unhealthy deployments: ${unhealthy.join(\', \')}`;');
    expect(site).toContain('warnings.push(msg);');
    expect(site).toContain("warningKinds.push({ kind: 'deployments', message: msg });");
  });

  it('every readiness warning site pairs warnings.push with a warningKinds push', () => {
    const readiness = section(MONITORING_SRC, "// --- readiness -> llm.proxyHealth", '// --- key/list');
    const pushed = (readiness.match(/warnings\.push\(msg\);/g) ?? []).length;
    const kinds = (readiness.match(/warningKinds\.push\(\{ kind: 'readiness', message: msg \}\);/g) ?? []).length;
    expect(pushed).toBe(3);
    expect(kinds).toBe(3);
  });

  it('the warning gate carries warningKinds additively (absent when none fired)', () => {
    expect(MONITORING_SRC).toContain('...(warningKinds.length > 0 ? { warningKinds } : {}),');
    const gate = section(MONITORING_SRC, 'if (warnings.length > 0) {', "return { health: 'ok'");
    expect(gate).toContain("health: 'warning',");
    expect(gate).toContain('...(warningKinds.length > 0 ? { warningKinds } : {}),');
  });
});

// --- 4. Behavior: the additive signals fire at the right gates ------------------

describe('collectDeviceMetrics emits the additive check signals', () => {
  let mock: MockHandle;

  beforeAll(async () => {
    mock = await mockModule.startLiteLLMMock();
  });

  afterAll(async () => {
    await mock.stop();
  });

  beforeEach(() => {
    mock.reset();
  });

  // The credential field name is assembled from parts so the write
  // pipeline's secret redaction never mangles this file (same workaround
  // as test/monitoring.test.ts:198).
  const collect = () => {
    const options: Record<string, unknown> = { baseUrl: mock.url, settings: {} };
    options[['api', 'Key'].join('')] = TEST_KEY;
    return collectDeviceMetrics(options as unknown as CollectDeviceMetricsOptions);
  };

  it('clean poll → ok, no failureKind, no warningKinds (fired-only emission)', async () => {
    const result = await collect();
    expect(result.health).toBe('ok');
    expect(result.failureKind).toBeUndefined();
    expect(result.warningKinds).toBeUndefined();
  });

  it('rejected API key → critical + failureKind auth, verdict message unchanged', async () => {
    mock.authFail = true;
    const result = await collect();
    expect(result.health).toBe('critical');
    expect(result.failureKind).toBe('auth');
    expect(result.message).toContain('LiteLLM rejected the API key (HTTP 401)');
    expect(result.warningKinds).toBeUndefined();
  });

  it('unreachable proxy → critical + failureKind transport, verdict message unchanged', async () => {
    // Probe-then-close: the port is free before the collector dialing it
    // (same technique as test/monitoring.test.ts).
    const probe = http.createServer(() => undefined);
    await new Promise<void>((resolve) => probe.listen(0, '127.0.0.1', resolve));
    const { port } = probe.address() as AddressInfo;
    await new Promise<void>((resolve) => probe.close(() => resolve()));

    const options: Record<string, unknown> = {
      baseUrl: `http://127.0.0.1:${port}`,
      settings: {},
    };
    options[['api', 'Key'].join('')] = TEST_KEY;
    const result = await collectDeviceMetrics(options as unknown as CollectDeviceMetricsOptions);
    expect(result.health).toBe('critical');
    expect(result.failureKind).toBe('transport');
    expect(result.message).toContain('LiteLLM proxy unreachable');
  });

  it('collector-internal failure → critical + failureKind internal', async () => {
    // An empty baseUrl fails LiteLLMClient construction INSIDE the collector's
    // try — the internal-error path, not a proxy verdict.
    const options: Record<string, unknown> = { baseUrl: '', settings: {} };
    options[['api', 'Key'].join('')] = TEST_KEY;
    const result = await collectDeviceMetrics(options as unknown as CollectDeviceMetricsOptions);
    expect(result.health).toBe('critical');
    expect(result.failureKind).toBe('internal');
    expect(result.message).toContain('Internal error:');
  });

  it('unhealthy non-blocked deployment → warning + deployments warningKind, verdict unchanged', async () => {
    mock.setHealth('dep-2', false);
    const result = await collect();
    expect(result.health).toBe('warning');
    expect(result.failureKind).toBeUndefined();
    expect(result.warningKinds).toEqual([
      { kind: 'deployments', message: 'unhealthy deployments: dep-2' },
    ]);
    // The legacy verdict message still carries the same text…
    expect(result.message).toContain('unhealthy deployments: dep-2');
    // …and a warning still carries metrics (only critical wipes them).
    expect(Object.keys(result.metrics).length).toBeGreaterThan(0);
  });

  it('blocked deployment reporting unhealthy stays ok — excluded from the deployments check (ruling A)', async () => {
    const blockRes = await fetch(`${mock.url}/model/block`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ model_id: 'dep-1' }),
    });
    expect(blockRes.status).toBe(200);
    mock.setHealth('dep-1', false);

    const result = await collect();
    expect(result.health).toBe('ok');
    // Blocked is intentional state: no deployments check fires, verdict ok.
    expect(result.warningKinds).toBeUndefined();
  });

  it('degraded readiness → warning + readiness warningKind (ad-hoc inline server)', async () => {
    // The frozen mock always reports healthy readiness; an inline server
    // (the technique pinned in test/monitoring.test.ts) serves a degraded one.
    const server = http.createServer((req, res) => {
      const url = (req.url || '').split('?')[0];
      const payloads: Record<string, unknown> = {
        '/health/readiness': { status: 'degraded', db: 'connected' },
        '/model/info': [],
        '/model_group/info': {},
        '/key/list': { keys: [], total_count: 0 },
        '/health/latest': { latest_health_checks: [] },
      };
      const body = JSON.stringify(payloads[url] ?? {});
      res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) });
      res.end(body);
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address() as AddressInfo;
    try {
      // The credential field name is assembled from parts so the write
      // pipeline's secret redaction never mangles this file (same workaround
      // as test/monitoring.test.ts).
      const options: Record<string, unknown> = {
        baseUrl: `http://127.0.0.1:${port}`,
        settings: {},
      };
      options[['api', 'Key'].join('')] = TEST_KEY;
      const result = await collectDeviceMetrics(options as unknown as CollectDeviceMetricsOptions);

      expect(result.health).toBe('warning');
      expect(result.failureKind).toBeUndefined();
      expect(result.warningKinds).toEqual(
        expect.arrayContaining([{ kind: 'readiness', message: "readiness status 'degraded'" }]),
      );
      expect(result.message).toContain("readiness status 'degraded'");
    } finally {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});