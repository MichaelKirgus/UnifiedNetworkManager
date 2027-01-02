/**
 * Unit tests for the nginxproxymanager health-check catalog (health-catalog
 * wave-4 task 7 — greenfield: catalog + emission pins created together).
 *
 * The catalog module is PURE (no server, no network) — those tests only need
 * the module import. Unlike most wave-4 plugins, THIS index.ts gates
 * server.listen() on require.main and exports `app` (index.test.ts precedent),
 * so the emission sites are pinned at the WIRE level: the real express app is
 * driven over HTTP against a node:http mock NPM. They pin:
 *   - the five wave-4 checks with their pinned ids, labels and default
 *     severities, in catalog order — ALL critical (this plugin's health model
 *     is binary ok/critical; there is NO warning tier),
 *   - each critical /monitoring site (missing address, no credentials, 2FA,
 *     invalid credentials, unreachable) emits its pinned check with status
 *     'critical' ALONGSIDE a byte-identical verdict (health + system.error),
 *   - a clean ok poll emits NO `checks` key (fired-only contract),
 *   - the certificate-list best-effort path carries NO check (deliberate per
 *     the brief — a cert failure never fails the poll),
 *   - the crash-path safety net and the criticalPoll helper's additive-
 *     optional checks argument (Ruling W3-1 conditional-spread idiom) via
 *     source guards (the crash path is not reachable over the wire),
 *   - /discover advertises the catalog via NGINX_PROXY_MANAGER_HEALTH_CHECK_CATALOG.
 */
import fs from 'node:fs';
import path from 'node:path';
import { createServer, type Server } from 'node:http';
import { AddressInfo } from 'node:net';
import type { Express } from 'express';
import {
  NGINX_PROXY_MANAGER_ADDRESS_CONFIGURED,
  NGINX_PROXY_MANAGER_AUTHENTICATION,
  NGINX_PROXY_MANAGER_COLLECTION,
  NGINX_PROXY_MANAGER_CREDENTIALS,
  NGINX_PROXY_MANAGER_HEALTH_CHECK_CATALOG,
  NGINX_PROXY_MANAGER_TWO_FACTOR,
} from './healthChecks';
import { app } from './index';

const INDEX_SRC = fs.readFileSync(path.join(__dirname, 'index.ts'), 'utf8');

/** The slice of `src` between two markers (start inclusive, end exclusive). */
function section(src: string, startMarker: string, endMarker: string): string {
  const start = src.indexOf(startMarker);
  if (start === -1) throw new Error(`start marker not found: ${startMarker}`);
  const end = src.indexOf(endMarker, start + startMarker.length);
  return end === -1 ? src.slice(start) : src.slice(start, end);
}

interface HealthCheckResultLike {
  id: string;
  status: string;
  message?: string;
}

describe('NGINX_PROXY_MANAGER_HEALTH_CHECK_CATALOG', () => {
  it('catalog declares the pinned checks', () => {
    // Pinned contract (wave-4 task 7 brief): exact ids, labels, default
    // severities, in this order. Greenfield ids are plugin-prefixed kebab-case
    // — ids are stable forever, per-device overrides bind to them.
    expect(
      NGINX_PROXY_MANAGER_HEALTH_CHECK_CATALOG.map((c) => ({ id: c.id, label: c.label, defaultSeverity: c.defaultSeverity }))
    ).toEqual([
      { id: 'nginxproxymanager-address-configured', label: 'Address configured', defaultSeverity: 'critical' },
      { id: 'nginxproxymanager-credentials', label: 'API credentials', defaultSeverity: 'critical' },
      { id: 'nginxproxymanager-two-factor', label: '2FA account', defaultSeverity: 'critical' },
      { id: 'nginxproxymanager-authentication', label: 'Authentication', defaultSeverity: 'critical' },
      { id: 'nginxproxymanager-collection', label: 'Monitoring collection', defaultSeverity: 'critical' },
    ]);
  });

  it('has NO warning tier — every check is defaultSeverity critical', () => {
    // This plugin's health model is binary ok/critical via the criticalPoll
    // helper; inventing a warning check would be out of contract.
    for (const c of NGINX_PROXY_MANAGER_HEALTH_CHECK_CATALOG) {
      expect(c.defaultSeverity).toBe('critical');
    }
  });

  it('descriptors are shared with the catalog (not copies)', () => {
    expect(NGINX_PROXY_MANAGER_HEALTH_CHECK_CATALOG).toContain(NGINX_PROXY_MANAGER_ADDRESS_CONFIGURED);
    expect(NGINX_PROXY_MANAGER_HEALTH_CHECK_CATALOG).toContain(NGINX_PROXY_MANAGER_CREDENTIALS);
    expect(NGINX_PROXY_MANAGER_HEALTH_CHECK_CATALOG).toContain(NGINX_PROXY_MANAGER_TWO_FACTOR);
    expect(NGINX_PROXY_MANAGER_HEALTH_CHECK_CATALOG).toContain(NGINX_PROXY_MANAGER_AUTHENTICATION);
    expect(NGINX_PROXY_MANAGER_HEALTH_CHECK_CATALOG).toContain(NGINX_PROXY_MANAGER_COLLECTION);
  });

  it('gives every descriptor a non-empty label and description', () => {
    for (const c of NGINX_PROXY_MANAGER_HEALTH_CHECK_CATALOG) {
      expect(typeof c.label).toBe('string');
      expect(c.label.length).toBeGreaterThan(0);
      expect(typeof c.description).toBe('string');
      expect((c.description ?? '').length).toBeGreaterThan(0);
    }
  });

  it('declares no duplicate ids', () => {
    const ids = NGINX_PROXY_MANAGER_HEALTH_CHECK_CATALOG.map((c) => c.id);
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

// ---------------------------------------------------------------------------
// Wire-level emission tests — the REAL express app driven over HTTP against a
// mock NPM (index.test.ts precedent; listen is gated on require.main).
// ---------------------------------------------------------------------------

type RouteHandler = (req: { method: string; url: string }) => { status: number; body?: unknown };

async function startMockNpm(
  handler: RouteHandler,
): Promise<{ baseUrl: string; close: () => Promise<void> }> {
  const server: Server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c) => chunks.push(c as Buffer));
    req.on('end', () => {
      const out = handler({ method: req.method ?? '', url: req.url ?? '' });
      res.writeHead(out.status, { 'Content-Type': 'application/json' });
      res.end(out.body === undefined ? '' : JSON.stringify(out.body));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as AddressInfo).port;
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    close: () => new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

let httpServer: ReturnType<Express['listen']>;
let baseUrl: string;

beforeAll(async () => {
  await new Promise<void>((resolve) => {
    httpServer = app.listen(0, '127.0.0.1', () => resolve());
  });
  baseUrl = `http://127.0.0.1:${(httpServer.address() as AddressInfo).port}`;
});

afterAll(async () => {
  await new Promise<void>((resolve, reject) => httpServer.close((err) => (err ? reject(err) : resolve())));
});

async function postJson(p: string, body: unknown, settings?: Record<string, unknown>): Promise<Record<string, unknown>> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (settings) headers['x-unm-settings'] = JSON.stringify(settings);
  const res = await fetch(`${baseUrl}${p}`, { method: 'POST', headers, body: JSON.stringify(body) });
  expect(res.status).toBe(200); // health lives in the body — always 200
  return (await res.json()) as Record<string, unknown>;
}

async function getJson(p: string): Promise<Record<string, unknown>> {
  const res = await fetch(`${baseUrl}${p}`);
  expect(res.status).toBe(200);
  return (await res.json()) as Record<string, unknown>;
}

/** Healthy mock NPM: token + empty proxy-host list + empty cert list. */
const npmOk: RouteHandler = (req) => {
  if (req.url === '/api/tokens' && req.method === 'POST') return { status: 200, body: { token: 'jwt-test', expires: 3600 } };
  if (req.url === '/api/nginx/proxy-hosts' && req.method === 'GET') return { status: 200, body: [] };
  if (req.url === '/api/nginx/certificates' && req.method === 'GET') return { status: 200, body: [] };
  return { status: 404, body: {} };
};

const CREDS = { username: 'admin@example.com', password: 'pw' };

function checksOf(json: Record<string, unknown>): HealthCheckResultLike[] {
  return json['checks'] as HealthCheckResultLike[];
}

describe('POST /monitoring emission sites (real app + mock NPM)', () => {
  let mock: Awaited<ReturnType<typeof startMockNpm>> | undefined;
  afterEach(async () => {
    const m = mock;
    mock = undefined; // never close the same server twice
    if (m) await m.close();
  });

  it('clean ok poll emits NO checks key (fired-only contract)', async () => {
    mock = await startMockNpm(npmOk);
    const json = await postJson(
      '/monitoring',
      { deviceId: 'dev-1', managementAddress: mock.baseUrl.replace('http://', ''), credentials: CREDS },
      { transport: 'http' },
    );
    expect(json['health']).toBe('ok');
    expect('checks' in json).toBe(false);
  });

  it('missing managementAddress → address-configured check beside an unchanged critical verdict', async () => {
    const json = await postJson('/monitoring', { deviceId: 'dev-1', credentials: CREDS });
    expect(json['health']).toBe('critical');
    expect((json['metrics'] as Record<string, unknown>)['system.error']).toBe('Missing managementAddress');
    const checks = checksOf(json);
    expect(checks).toHaveLength(1);
    expect(checks[0]!.id).toBe('nginxproxymanager-address-configured');
    expect(checks[0]!.status).toBe('critical');
  });

  it('missing credentials → credentials check beside an unchanged critical verdict', async () => {
    mock = await startMockNpm(npmOk);
    const json = await postJson(
      '/monitoring',
      { deviceId: 'dev-1', managementAddress: mock.baseUrl.replace('http://', '') },
      { transport: 'http' },
    );
    expect(json['health']).toBe('critical');
    expect((json['metrics'] as Record<string, unknown>)['system.error']).toMatch(/credentials/i);
    const checks = checksOf(json);
    expect(checks).toHaveLength(1);
    expect(checks[0]!.id).toBe('nginxproxymanager-credentials');
    expect(checks[0]!.status).toBe('critical');
  });

  it('2FA challenge → two-factor check with the ruling-C4 guidance, verdict unchanged', async () => {
    mock = await startMockNpm((req) => {
      if (req.url === '/api/tokens' && req.method === 'POST') {
        return { status: 200, body: { requires_2fa: true, challenge_token: 'ct' } };
      }
      return { status: 404, body: {} };
    });
    const json = await postJson(
      '/monitoring',
      { deviceId: 'dev-1', managementAddress: mock.baseUrl.replace('http://', ''), credentials: CREDS },
      { transport: 'http' },
    );
    expect(json['health']).toBe('critical');
    expect((json['metrics'] as Record<string, unknown>)['system.error']).toMatch(/2fa|two-factor/i);
    const checks = checksOf(json);
    expect(checks).toHaveLength(1);
    expect(checks[0]!.id).toBe('nginxproxymanager-two-factor');
    expect(checks[0]!.status).toBe('critical');
    // The check message carries the C4 guidance (dedicated non-2FA account).
    expect(checks[0]!.message).toMatch(/non-2FA API account/i);
  });

  it('invalid credentials (401) → authentication check beside an unchanged critical verdict', async () => {
    mock = await startMockNpm((req) => {
      if (req.url === '/api/tokens' && req.method === 'POST') return { status: 401, body: { error: 'invalid' } };
      return { status: 404, body: {} };
    });
    const json = await postJson(
      '/monitoring',
      { deviceId: 'dev-1', managementAddress: mock.baseUrl.replace('http://', ''), credentials: CREDS },
      { transport: 'http' },
    );
    expect(json['health']).toBe('critical');
    expect((json['metrics'] as Record<string, unknown>)['system.error']).toMatch(/credential|401/i);
    const checks = checksOf(json);
    expect(checks).toHaveLength(1);
    expect(checks[0]!.id).toBe('nginxproxymanager-authentication');
    expect(checks[0]!.status).toBe('critical');
  });

  it('every candidate dead → collection check beside an unchanged critical verdict', async () => {
    // Port 1 refuses connections on both schemes.
    const json = await postJson(
      '/monitoring',
      { deviceId: 'dev-1', managementAddress: '127.0.0.1:1', credentials: CREDS },
      { transport: 'auto' },
    );
    expect(json['health']).toBe('critical');
    expect((json['metrics'] as Record<string, unknown>)['system.error']).toBeTruthy();
    const checks = checksOf(json);
    expect(checks).toHaveLength(1);
    expect(checks[0]!.id).toBe('nginxproxymanager-collection');
    expect(checks[0]!.status).toBe('critical');
  });

  it('certificate-list failure stays best-effort — ok verdict, NO check emitted', async () => {
    mock = await startMockNpm((req) => {
      if (req.url === '/api/tokens' && req.method === 'POST') return { status: 200, body: { token: 'jwt-test', expires: 3600 } };
      if (req.url === '/api/nginx/proxy-hosts' && req.method === 'GET') return { status: 200, body: [] };
      if (req.url === '/api/nginx/certificates' && req.method === 'GET') return { status: 500, body: {} };
      return { status: 404, body: {} };
    });
    const json = await postJson(
      '/monitoring',
      { deviceId: 'dev-1', managementAddress: mock.baseUrl.replace('http://', ''), credentials: CREDS },
      { transport: 'http' },
    );
    expect(json['health']).toBe('ok'); // a cert failure never fails the poll
    expect('checks' in json).toBe(false); // ...and never fires a check
    expect('certificates' in (json['metrics'] as Record<string, unknown>)).toBe(false);
  });
});

describe('/discover catalog advertisement', () => {
  it('advertises the five pinned checks', async () => {
    const json = await getJson('/discover');
    const discovery = (json['discovery'] ?? json) as Record<string, unknown>;
    const healthChecks = discovery['healthChecks'] as { id: string }[] | undefined;
    expect(healthChecks?.map((c) => c.id)).toEqual([
      'nginxproxymanager-address-configured',
      'nginxproxymanager-credentials',
      'nginxproxymanager-two-factor',
      'nginxproxymanager-authentication',
      'nginxproxymanager-collection',
    ]);
  });
});

describe('source guards (src/index.ts)', () => {
  it('criticalPoll takes an additive-optional checks array (Ruling W3-1)', () => {
    expect(INDEX_SRC).toContain('  checks?: HealthCheckResult[],');
    expect(INDEX_SRC).toContain('...(checks && checks.length > 0 ? { checks } : {}),');
  });

  it('imports the catalog module', () => {
    expect(INDEX_SRC).toContain("} from './healthChecks';");
    expect(INDEX_SRC).toContain('NGINX_PROXY_MANAGER_HEALTH_CHECK_CATALOG');
  });

  it('/discover discovery extras carry the catalog', () => {
    const body = section(INDEX_SRC, 'discovery: {', '// Exported for the route tests');
    expect(body).toContain('healthChecks: NGINX_PROXY_MANAGER_HEALTH_CHECK_CATALOG');
  });

  it('crash-path safety net fires the collection check (not wire-reachable)', () => {
    const body = section(INDEX_SRC, '// Safety net: Express does NOT catch rejections', 'async function handleMonitoring(');
    expect(body).toContain('NGINX_PROXY_MANAGER_COLLECTION.id');
    expect(body).toContain("status: 'critical'");
  });

  it('the certificate-list best-effort path carries NO check (deliberate per the brief)', () => {
    const body = section(INDEX_SRC, '} catch (certErr) {', '// reverseProxyHosts inventory:');
    expect(body).not.toContain('NGINX_PROXY_MANAGER_');
    expect(body).not.toContain('checks');
  });

  it('the clean ok response carries no checks local — checks never appear on the happy path', () => {
    const body = section(INDEX_SRC, "const metrics: Record<string, unknown> = { 'npm.proxyHostCount': hosts.length }", '} catch (err) {');
    expect(body).not.toContain('NGINX_PROXY_MANAGER_');
    expect(body).not.toContain('checks');
  });
});