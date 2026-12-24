/**
 * Route wiring tests (Plan 4c Task 5) — RED first.
 *
 * Exercises the express app (exported from index.ts) over real HTTP with a
 * node:http mock NPM: /discover catalog, /monitoring health (ok / auth fail /
 * 2FA / missing address / missing creds / all-candidates-dead), /config
 * (dispatch + validation) and /plan (fan-out + PlanningError).
 */
import { createServer, type Server } from 'node:http';
import { AddressInfo } from 'node:net';
import type { Express } from 'express';
import { app } from './index';

interface CapturedRequest {
  method: string;
  url: string;
  body: unknown;
}

type RouteHandler = (req: CapturedRequest) => { status: number; body?: unknown };

async function startMockNpm(handler: RouteHandler): Promise<{ baseUrl: string; requests: CapturedRequest[]; close: () => Promise<void> }> {
  const requests: CapturedRequest[] = [];
  const server: Server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (c) => chunks.push(c as Buffer));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      let body: unknown = undefined;
      if (raw.length > 0) {
        try {
          body = JSON.parse(raw);
        } catch {
          body = raw;
        }
      }
      const captured: CapturedRequest = { method: req.method ?? '', url: req.url ?? '', body };
      requests.push(captured);
      const out = handler(captured);
      res.writeHead(out.status, { 'Content-Type': 'application/json' });
      res.end(out.body === undefined ? '' : JSON.stringify(out.body));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as AddressInfo).port;
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    requests,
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

async function postJson(path: string, body: unknown, settings?: Record<string, unknown>): Promise<{ status: number; json: Record<string, unknown> }> {
  const headers: Record<string, string> = { 'Content-Type': 'application/json' };
  if (settings) headers['x-unm-settings'] = JSON.stringify(settings);
  const res = await fetch(`${baseUrl}${path}`, { method: 'POST', headers, body: JSON.stringify(body) });
  return { status: res.status, json: (await res.json()) as Record<string, unknown> };
}

async function getJson(path: string): Promise<{ status: number; json: Record<string, unknown> }> {
  const res = await fetch(`${baseUrl}${path}`);
  return { status: res.status, json: (await res.json()) as Record<string, unknown> };
}

/** Mock NPM that authenticates and answers proxy-host routes. */
function npmOkHandler(hosts: { id: number; domain_names: string[]; enabled?: boolean }[]): RouteHandler {
  return (req) => {
    if (req.url === '/api/tokens' && req.method === 'POST') {
      return { status: 200, body: { token: 'jwt-test', expires: 3600 } };
    }
    if (req.url === '/api/nginx/proxy-hosts' && req.method === 'GET') {
      return { status: 200, body: hosts };
    }
    const m = /^\/api\/nginx\/proxy-hosts\/(\d+)(\/(enable|disable))?$/.exec(req.url);
    if (m) {
      const hostId = Number(m[1]);
      const action = m[3];
      if (action && req.method === 'POST') {
        const h = hosts.find((x) => x.id === hostId);
        if (!h) return { status: 404, body: { error: 'not found' } };
        h.enabled = action === 'enable';
        return { status: 200, body: true };
      }
      if (req.method === 'GET') {
        const h = hosts.find((x) => x.id === hostId);
        return h ? { status: 200, body: h } : { status: 404, body: { error: 'not found' } };
      }
    }
    return { status: 404, body: { error: 'not found' } };
  };
}

describe('GET /discover (Plan 4c Task 5)', () => {
  test('serves the six proxy-host actions + the Proxy Hosts module', async () => {
    const { status, json } = await getJson('/discover');
    expect(status).toBe(200);
    const discovery = json['discovery'] as Record<string, unknown> | undefined;
    const root = (discovery ?? json) as Record<string, unknown>;
    const actions = root['actions'] as { id: string }[] | undefined;
    expect(actions?.map((a) => a.id).sort()).toEqual([
      'npm.proxyhost.create',
      'npm.proxyhost.delete',
      'npm.proxyhost.disable',
      'npm.proxyhost.enable',
      'npm.proxyhost.list',
      'npm.proxyhost.update',
    ]);
    expect(root['modules']).toEqual(['Proxy Hosts']);
  });
});

describe('POST /monitoring (Plan 4c Task 5)', () => {
  let mock: Awaited<ReturnType<typeof startMockNpm>> | undefined;
  afterEach(async () => {
    const m = mock;
    mock = undefined; // never close the same server twice (ERR_SERVER_NOT_RUNNING)
    if (m) await m.close();
  });

  test('healthy: auth + list succeed → health ok + proxyHostCount metric', async () => {
    mock = await startMockNpm(npmOkHandler([
      { id: 1, domain_names: ['a.example.com'] },
      { id: 2, domain_names: ['b.example.com'] },
    ]));
    const { status, json } = await postJson(
      '/monitoring',
      { deviceId: 'dev-1', managementAddress: mock.baseUrl.replace('http://', ''), credentials: { username: 'admin@example.com', password: 'pw' } },
      { transport: 'http' },
    );
    expect(status).toBe(200);
    expect(json['health']).toBe('ok');
    const metrics = json['metrics'] as Record<string, unknown>;
    expect(metrics['npm.proxyHostCount']).toBe(2);
    const descriptors = json['metricDescriptors'] as { key: string }[];
    expect(descriptors.some((d) => d.key === 'npm.proxyHostCount')).toBe(true);
  });

  test('missing managementAddress → critical with a clear reason', async () => {
    const { json } = await postJson('/monitoring', { deviceId: 'dev-1', credentials: { username: 'a', password: 'b' } });
    expect(json['health']).toBe('critical');
    expect((json['metrics'] as Record<string, unknown>)['system.error']).toMatch(/managementAddress/i);
  });

  test('missing credentials → critical', async () => {
    mock = await startMockNpm(npmOkHandler([]));
    const { json } = await postJson('/monitoring', { deviceId: 'dev-1', managementAddress: '127.0.0.1:9' }, { transport: 'http' });
    expect(json['health']).toBe('critical');
    expect((json['metrics'] as Record<string, unknown>)['system.error']).toMatch(/credentials/i);
  });

  test('auth failure (401) → critical with a credential message', async () => {
    mock = await startMockNpm((req) => {
      if (req.url === '/api/tokens' && req.method === 'POST') return { status: 401, body: { error: 'invalid' } };
      return { status: 404, body: {} };
    });
    const { json } = await postJson(
      '/monitoring',
      { deviceId: 'dev-1', managementAddress: mock.baseUrl.replace('http://', ''), credentials: { username: 'admin@example.com', password: 'wrong' } },
      { transport: 'http' },
    );
    expect(json['health']).toBe('critical');
    expect((json['metrics'] as Record<string, unknown>)['system.error']).toMatch(/credential|401/i);
  });

  test('2FA challenge → critical with the ruling-C4 guidance', async () => {
    mock = await startMockNpm((req) => {
      if (req.url === '/api/tokens' && req.method === 'POST') {
        return { status: 200, body: { requires_2fa: true, challenge_token: 'ct' } };
      }
      return { status: 404, body: {} };
    });
    const { json } = await postJson(
      '/monitoring',
      { deviceId: 'dev-1', managementAddress: mock.baseUrl.replace('http://', ''), credentials: { username: 'admin@example.com', password: 'pw' } },
      { transport: 'http' },
    );
    expect(json['health']).toBe('critical');
    expect((json['metrics'] as Record<string, unknown>)['system.error']).toMatch(/2fa|two-factor/i);
  });

  test('every candidate dead → critical (no hang, clear error)', async () => {
    // Port 1 refuses connections on both schemes.
    const { json } = await postJson(
      '/monitoring',
      { deviceId: 'dev-1', managementAddress: '127.0.0.1:1', credentials: { username: 'a', password: 'b' } },
      { transport: 'auto' },
    );
    expect(json['health']).toBe('critical');
    expect((json['metrics'] as Record<string, unknown>)['system.error']).toBeTruthy();
  });

  // --- per-app bindings (Task 5): application instance address preferred ----

  test('application instance address preferred over the managementAddress', async () => {
    mock = await startMockNpm(npmOkHandler([{ id: 1, domain_names: ['a.example.com'] }]));
    const port = Number(new URL(mock.baseUrl).port);
    const { status, json } = await postJson(
      '/monitoring',
      {
        deviceId: 'dev-1',
        // Dead host-level address — if the route ignored body.application this
        // poll would come back critical (connection refused on port 1).
        managementAddress: '127.0.0.1:1',
        application: { id: 'app-1', name: 'npm-instance', ips: ['127.0.0.1'], ports: [] },
        credentials: { username: 'admin@example.com', password: 'pw' },
      },
      { transport: 'http', httpPort: port },
    );
    expect(status).toBe(200);
    expect(json['health']).toBe('ok');
    expect((json['metrics'] as Record<string, unknown>)['npm.proxyHostCount']).toBe(1);
  });

  test('application with empty ips falls back to the managementAddress (no inventory row)', async () => {
    mock = await startMockNpm(npmOkHandler([]));
    const { json } = await postJson(
      '/monitoring',
      {
        deviceId: 'dev-1',
        managementAddress: mock.baseUrl.replace('http://', ''),
        application: { id: 'app-1', ips: [], ports: [] },
        credentials: { username: 'admin@example.com', password: 'pw' },
      },
      { transport: 'http' },
    );
    expect(json['health']).toBe('ok');
  });

  test('application present but managementAddress missing → still the missing-address error', async () => {
    const { json } = await postJson('/monitoring', {
      deviceId: 'dev-1',
      application: { id: 'app-1', ips: ['127.0.0.1'] },
      credentials: { username: 'a', password: 'b' },
    });
    expect(json['health']).toBe('critical');
    expect((json['metrics'] as Record<string, unknown>)['system.error']).toMatch(/managementAddress/i);
  });
});

describe('POST /config (Plan 4c Task 5)', () => {
  let mock: Awaited<ReturnType<typeof startMockNpm>> | undefined;
  afterEach(async () => {
    const m = mock;
    mock = undefined;
    if (m) await m.close();
  });

  const npmCreds = { username: 'admin@example.com', password: 'pw' };

  test('missing actionId → 400', async () => {
    const { status, json } = await postJson('/config', { deviceId: 'dev-1', managementAddress: '127.0.0.1:9' });
    expect(status).toBe(400);
    expect(json['success']).toBe(false);
  });

  test('unknown action → 400 Unknown action', async () => {
    const { status, json } = await postJson('/config', {
      deviceId: 'dev-1',
      managementAddress: '127.0.0.1:9',
      actionId: 'npm.proxyhost.nope',
      input: {},
      credentials: npmCreds,
    });
    expect(status).toBe(400);
    expect(JSON.stringify(json)).toMatch(/Unknown action/);
  });

  test('invalid input (missing hostId) → 200 success:false Invalid input', async () => {
    mock = await startMockNpm(npmOkHandler([]));
    const { status, json } = await postJson(
      '/config',
      {
        deviceId: 'dev-1',
        managementAddress: mock.baseUrl.replace('http://', ''),
        actionId: 'npm.proxyhost.enable',
        input: {},
        credentials: npmCreds,
      },
      { transport: 'http' },
    );
    expect(status).toBe(200);
    expect(json['success']).toBe(false);
    expect(JSON.stringify(json)).toMatch(/Invalid input/);
  });

  test('happy path: enable dispatches to the action and reports the result', async () => {
    const hosts = [{ id: 7, domain_names: ['app.example.com'], enabled: false }];
    mock = await startMockNpm(npmOkHandler(hosts));
    const { status, json } = await postJson(
      '/config',
      {
        deviceId: 'dev-1',
        managementAddress: mock.baseUrl.replace('http://', ''),
        actionId: 'npm.proxyhost.enable',
        input: { hostId: 7 },
        credentials: npmCreds,
      },
      { transport: 'http' },
    );
    expect(status).toBe(200);
    expect(json['success']).toBe(true);
    const result = json['result'] as Record<string, unknown>;
    expect(result['success']).toBe(true);
    expect(result['applied']).toBe(true);
    expect(result['verified']).toBe(true);
    expect(hosts[0].enabled).toBe(true);
  });

  // --- per-app bindings (Task 5): application instance address preferred ----

  test('application instance address preferred over the managementAddress', async () => {
    const hosts = [{ id: 7, domain_names: ['app.example.com'], enabled: false }];
    mock = await startMockNpm(npmOkHandler(hosts));
    const port = Number(new URL(mock.baseUrl).port);
    const { status, json } = await postJson(
      '/config',
      {
        deviceId: 'dev-1',
        // Dead host-level address — success proves the app instance address won.
        managementAddress: '127.0.0.1:1',
        application: { id: 'app-1', name: 'npm-instance', ips: ['127.0.0.1'], ports: [] },
        actionId: 'npm.proxyhost.enable',
        input: { hostId: 7 },
        credentials: npmCreds,
      },
      { transport: 'http', httpPort: port },
    );
    expect(status).toBe(200);
    expect(json['success']).toBe(true);
    expect(hosts[0].enabled).toBe(true);
  });

  test('application with empty ips falls back to the managementAddress (no inventory row)', async () => {
    const hosts = [{ id: 8, domain_names: ['b.example.com'], enabled: false }];
    mock = await startMockNpm(npmOkHandler(hosts));
    const { status, json } = await postJson(
      '/config',
      {
        deviceId: 'dev-1',
        managementAddress: mock.baseUrl.replace('http://', ''),
        application: { id: 'app-1', ips: [], ports: [] },
        actionId: 'npm.proxyhost.enable',
        input: { hostId: 8 },
        credentials: npmCreds,
      },
      { transport: 'http' },
    );
    expect(status).toBe(200);
    expect(json['success']).toBe(true);
    expect(hosts[0].enabled).toBe(true);
  });
});

describe('POST /plan (Plan 4c Task 5)', () => {
  test('fans the intent out to one step per device', async () => {
    const { status, json } = await postJson('/plan', {
      intent: { actionId: 'npm.proxyhost.enable', inputs: { hostId: 5 } },
      devices: [{ deviceId: 'dev-1' }, { deviceId: 'dev-2' }],
    });
    expect(status).toBe(200);
    const plan = json['plan'] as Record<string, unknown>;
    expect(plan['intentActionId']).toBe('npm.proxyhost.enable');
    expect((plan['steps'] as unknown[]).length).toBe(2);
  });

  test('unknown action → 400 with the PlanningError message', async () => {
    const { status, json } = await postJson('/plan', {
      intent: { actionId: 'npm.proxyhost.nope', inputs: {} },
      devices: [{ deviceId: 'dev-1' }],
    });
    expect(status).toBe(400);
    expect(String(json['error'])).toMatch(/Unknown action/);
  });
});