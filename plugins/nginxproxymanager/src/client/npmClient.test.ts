/**
 * NPM REST API client tests (Plan 4c Task 2) — RED first.
 *
 * Wire contract pinned from the vendor swagger (NginxProxyManager/nginx-proxy-manager,
 * backend/schema/, develop branch; copies in ~/profiles/unm-dev/cache/scratch/npm-swagger/):
 *   POST /api/tokens {identity, secret} -> {token, expires} | {requires_2fa, challenge_token}
 *   GET  /api/nginx/proxy-hosts            -> array (Bearer scope proxy_hosts.view)
 *   POST /api/nginx/proxy-hosts            -> create (scope proxy_hosts.manage)
 *   GET|PUT|DELETE /api/nginx/proxy-hosts/{hostID}
 *   POST /api/nginx/proxy-hosts/{hostID}/enable | /disable -> 200 true
 *
 * House pattern: a node:http mock server on an ephemeral port records every
 * request (method/url/headers/body) so the tests pin the exact wire shapes.
 */
import { createServer, type Server } from 'node:http';
import { AddressInfo } from 'node:net';
import {
  NpmAuthError,
  NpmClientError,
  NpmNotFoundError,
  NpmTwoFactorError,
  createNpmClient,
} from './npmClient';

interface CapturedRequest {
  method: string;
  url: string;
  headers: Record<string, string | undefined>;
  body: unknown;
}

type RouteHandler = (req: CapturedRequest) => { status: number; body?: unknown };

interface MockNpm {
  baseUrl: string;
  requests: CapturedRequest[];
  close: () => Promise<void>;
}

/** Start a mock NPM API server; `handler` decides each response. */
async function startMockNpm(handler: RouteHandler): Promise<MockNpm> {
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
      const captured: CapturedRequest = {
        method: req.method ?? '',
        url: req.url ?? '',
        headers: req.headers as Record<string, string | undefined>,
        body,
      };
      requests.push(captured);
      const out = handler(captured);
      const payload = out.body === undefined ? '' : JSON.stringify(out.body);
      res.writeHead(out.status, { 'Content-Type': 'application/json' });
      res.end(payload);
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

const creds = { identity: 'admin@example.com', secret: 'npm-password' };

describe('NPM client — auth (Plan 4c Task 2)', () => {
  let mock: MockNpm;
  afterEach(async () => {
    await mock?.close();
  });

  test('authenticate() posts identity+secret and returns the token; later calls send Bearer', async () => {
    mock = await startMockNpm((req) => {
      if (req.url === '/api/tokens' && req.method === 'POST') {
        return { status: 200, body: { token: 'jwt123', expires: 3600 } };
      }
      if (req.url === '/api/nginx/proxy-hosts' && req.method === 'GET') {
        return { status: 200, body: [] };
      }
      return { status: 404, body: { error: 'not found' } };
    });
    const client = createNpmClient({ baseUrl: mock.baseUrl, ...creds });

    const token = await client.authenticate();
    expect(token).toBe('jwt123');

    await client.listProxyHosts();

    const tokenReq = mock.requests.find((r) => r.url === '/api/tokens');
    expect(tokenReq?.method).toBe('POST');
    expect(tokenReq?.body).toEqual({ identity: creds.identity, secret: creds.secret });

    const listReq = mock.requests.find((r) => r.url === '/api/nginx/proxy-hosts' && r.method === 'GET');
    expect(listReq?.headers['authorization']).toBe('Bearer jwt123');
    // Token requested exactly once across both calls.
    expect(mock.requests.filter((r) => r.url === '/api/tokens')).toHaveLength(1);
  });

  test('requires_2fa challenge raises NpmTwoFactorError (ruling C4)', async () => {
    mock = await startMockNpm(() => ({
      status: 200,
      body: { requires_2fa: true, challenge_token: 'ct-abc' },
    }));
    const client = createNpmClient({ baseUrl: mock.baseUrl, ...creds });
    await expect(client.authenticate()).rejects.toThrow(NpmTwoFactorError);
    await expect(client.authenticate()).rejects.toThrow(/2fa|two-factor/i);
  });

  test('401 on the token request raises NpmAuthError', async () => {
    mock = await startMockNpm(() => ({ status: 401, body: { error: 'invalid credentials' } }));
    const client = createNpmClient({ baseUrl: mock.baseUrl, ...creds });
    await expect(client.authenticate()).rejects.toThrow(NpmAuthError);
  });
});

describe('NPM client — proxy-host operations (Plan 4c Task 2)', () => {
  let mock: MockNpm;
  const routeProxyHosts = (req: CapturedRequest): { status: number; body?: unknown } => {
    if (req.url === '/api/nginx/proxy-hosts' && req.method === 'GET') {
      return { status: 200, body: [{ id: 1 }, { id: 2 }] };
    }
    if (req.url === '/api/nginx/proxy-hosts' && req.method === 'POST') {
      return { status: 200, body: { id: 3, ...(req.body as object) } };
    }
    const m = /^\/api\/nginx\/proxy-hosts\/(\d+)(\/(enable|disable))?$/.exec(req.url);
    if (m) {
      const hostId = Number(m[1]);
      const action = m[3];
      if (action === 'enable' && req.method === 'POST') return { status: 200, body: true };
      if (action === 'disable' && req.method === 'POST') return { status: 200, body: true };
      if (req.method === 'GET') {
        return hostId === 999 ? { status: 404, body: { error: 'not found' } } : { status: 200, body: { id: hostId } };
      }
      if (req.method === 'PUT') return { status: 200, body: { id: hostId, ...(req.body as object) } };
      if (req.method === 'DELETE') return { status: 200, body: undefined };
    }
    return { status: 404, body: { error: 'not found' } };
  };
  const tokenHandler = (req: CapturedRequest): { status: number; body?: unknown } => {
    if (req.url === '/api/tokens' && req.method === 'POST') {
      return { status: 200, body: { token: 'jwt123', expires: 3600 } };
    }
    return routeProxyHosts(req);
  };

  afterEach(async () => {
    await mock?.close();
  });

  test('listProxyHosts GETs the collection and returns the array', async () => {
    mock = await startMockNpm(tokenHandler);
    const client = createNpmClient({ baseUrl: mock.baseUrl, ...creds });
    const hosts = await client.listProxyHosts();
    expect(hosts).toHaveLength(2);
    const listReq = mock.requests.find((r) => r.method === 'GET' && r.url === '/api/nginx/proxy-hosts');
    expect(listReq).toBeDefined();
  });

  test('getProxyHost returns the object; 404 raises NpmNotFoundError', async () => {
    mock = await startMockNpm(tokenHandler);
    const client = createNpmClient({ baseUrl: mock.baseUrl, ...creds });
    const host = await client.getProxyHost(1);
    expect(host.id).toBe(1);
    await expect(client.getProxyHost(999)).rejects.toThrow(NpmNotFoundError);
  });

  test('createProxyHost POSTs the create body', async () => {
    mock = await startMockNpm(tokenHandler);
    const client = createNpmClient({ baseUrl: mock.baseUrl, ...creds });
    const input = {
      domain_names: ['app.example.com'],
      forward_scheme: 'http' as const,
      forward_host: '10.0.0.5',
      forward_port: 8080,
    };
    const created = await client.createProxyHost(input);
    expect(created.id).toBe(3);
    const postReq = mock.requests.find((r) => r.method === 'POST' && r.url === '/api/nginx/proxy-hosts');
    expect(postReq?.body).toEqual(input);
  });

  test('updateProxyHost PUTs the partial body to /{hostID}', async () => {
    mock = await startMockNpm(tokenHandler);
    const client = createNpmClient({ baseUrl: mock.baseUrl, ...creds });
    const updated = await client.updateProxyHost(5, { forward_port: 9090 });
    expect(updated.id).toBe(5);
    const putReq = mock.requests.find((r) => r.method === 'PUT' && r.url === '/api/nginx/proxy-hosts/5');
    expect(putReq?.body).toEqual({ forward_port: 9090 });
  });

  test('deleteProxyHost DELETEs /{hostID}', async () => {
    mock = await startMockNpm(tokenHandler);
    const client = createNpmClient({ baseUrl: mock.baseUrl, ...creds });
    await client.deleteProxyHost(5);
    const delReq = mock.requests.find((r) => r.method === 'DELETE' && r.url === '/api/nginx/proxy-hosts/5');
    expect(delReq).toBeDefined();
  });

  test('enable/disable POST the action endpoints and return the boolean', async () => {
    mock = await startMockNpm(tokenHandler);
    const client = createNpmClient({ baseUrl: mock.baseUrl, ...creds });
    await expect(client.enableProxyHost(7)).resolves.toBe(true);
    await expect(client.disableProxyHost(7)).resolves.toBe(true); // NPM returns true for both endpoints
    const enableReq = mock.requests.find((r) => r.method === 'POST' && r.url === '/api/nginx/proxy-hosts/7/enable');
    const disableReq = mock.requests.find((r) => r.method === 'POST' && r.url === '/api/nginx/proxy-hosts/7/disable');
    expect(enableReq).toBeDefined();
    expect(disableReq).toBeDefined();
  });
});

describe('NPM client — certificate listing (Task 5)', () => {
  let mock: MockNpm;
  afterEach(async () => {
    await mock?.close();
  });

  const tokenHandler = (route: RouteHandler): RouteHandler => (req) => {
    if (req.url === '/api/tokens' && req.method === 'POST') {
      return { status: 200, body: { token: 'jwt123', expires: 3600 } };
    }
    return route(req);
  };

  test('listCertificates GETs /api/nginx/certificates with Bearer auth and returns the array', async () => {
    mock = await startMockNpm(
      tokenHandler((req) => {
        if (req.url === '/api/nginx/certificates' && req.method === 'GET') {
          return { status: 200, body: [{ id: 1, provider: 'letsencrypt' }, { id: 2, provider: 'custom' }] };
        }
        return { status: 404, body: { error: 'not found' } };
      }),
    );
    const client = createNpmClient({ baseUrl: mock.baseUrl, ...creds });
    const certs = await client.listCertificates();
    expect(certs).toHaveLength(2);
    expect(certs[0].id).toBe(1);
    const listReq = mock.requests.find((r) => r.method === 'GET' && r.url === '/api/nginx/certificates');
    expect(listReq?.headers['authorization']).toBe('Bearer jwt123');
  });

  test('a 200 with a non-array body throws NpmClientError — never masquerades as 0 certs', async () => {
    mock = await startMockNpm(
      tokenHandler((req) => {
        if (req.url === '/api/nginx/certificates' && req.method === 'GET') {
          return { status: 200, body: { error: 'unexpected shape' } };
        }
        return { status: 404, body: { error: 'not found' } };
      }),
    );
    const client = createNpmClient({ baseUrl: mock.baseUrl, ...creds });
    await expect(client.listCertificates()).rejects.toThrow(NpmClientError);
    await expect(client.listCertificates()).rejects.toThrow(/unexpected certificate list response shape/);
  });

  test('401 on listCertificates refreshes the token once and retries once (mirrors listProxyHosts)', async () => {
    let firstGetDone = false;
    mock = await startMockNpm((req) => {
      if (req.url === '/api/tokens' && req.method === 'POST') {
        return { status: 200, body: { token: `jwt-${mock.requests.filter((r) => r.url === '/api/tokens').length}`, expires: 3600 } };
      }
      if (req.url === '/api/nginx/certificates' && req.method === 'GET') {
        if (!firstGetDone) {
          firstGetDone = true;
          return { status: 401, body: { error: 'token expired' } };
        }
        return { status: 200, body: [] };
      }
      return { status: 404, body: { error: 'not found' } };
    });
    const client = createNpmClient({ baseUrl: mock.baseUrl, ...creds });
    const certs = await client.listCertificates();
    expect(certs).toEqual([]);
    expect(mock.requests.filter((r) => r.url === '/api/tokens')).toHaveLength(2);
    expect(mock.requests.filter((r) => r.method === 'GET' && r.url === '/api/nginx/certificates')).toHaveLength(2);
  });
});

describe('NPM client — resilience + normalization (Plan 4c Task 2)', () => {
  let mock: MockNpm;
  afterEach(async () => {
    await mock?.close();
  });

  test('401 on an API call refreshes the token once, retries once, succeeds', async () => {
    let firstGetDone = false;
    mock = await startMockNpm((req) => {
      if (req.url === '/api/tokens' && req.method === 'POST') {
        return { status: 200, body: { token: `jwt-${mock.requests.filter((r) => r.url === '/api/tokens').length}`, expires: 3600 } };
      }
      if (req.url === '/api/nginx/proxy-hosts' && req.method === 'GET') {
        if (!firstGetDone) {
          firstGetDone = true;
          return { status: 401, body: { error: 'token expired' } };
        }
        return { status: 200, body: [{ id: 1 }] };
      }
      return { status: 404, body: { error: 'not found' } };
    });
    const client = createNpmClient({ baseUrl: mock.baseUrl, ...creds });
    const hosts = await client.listProxyHosts();
    expect(hosts).toHaveLength(1);
    expect(mock.requests.filter((r) => r.url === '/api/tokens')).toHaveLength(2);
    expect(mock.requests.filter((r) => r.method === 'GET' && r.url === '/api/nginx/proxy-hosts')).toHaveLength(2);
  });

  test('second 401 after refresh raises NpmAuthError — no retry storm', async () => {
    mock = await startMockNpm((req) => {
      if (req.url === '/api/tokens' && req.method === 'POST') {
        return { status: 200, body: { token: 'jwt-x', expires: 3600 } };
      }
      if (req.url === '/api/nginx/proxy-hosts' && req.method === 'GET') {
        return { status: 401, body: { error: 'token expired' } };
      }
      return { status: 404, body: { error: 'not found' } };
    });
    const client = createNpmClient({ baseUrl: mock.baseUrl, ...creds });
    await expect(client.listProxyHosts()).rejects.toThrow(NpmAuthError);
    // Exactly one refresh + one retry — the call is attempted twice total, never more.
    expect(mock.requests.filter((r) => r.method === 'GET' && r.url === '/api/nginx/proxy-hosts')).toHaveLength(2);
  });

  test('base URL trailing slash is normalized (no double slash in the path)', async () => {
    mock = await startMockNpm((req) => {
      if (req.url === '/api/tokens' && req.method === 'POST') {
        return { status: 200, body: { token: 'jwt123', expires: 3600 } };
      }
      if (req.url === '/api/nginx/proxy-hosts' && req.method === 'GET') {
        return { status: 200, body: [] };
      }
      return { status: 404, body: { error: 'not found' } };
    });
    const client = createNpmClient({ baseUrl: `${mock.baseUrl}/`, ...creds });
    await client.listProxyHosts();
    expect(mock.requests.some((r) => r.url.startsWith('//'))).toBe(false);
  });

  test('non-401 HTTP errors surface as NpmClientError with the status', async () => {
    mock = await startMockNpm((req) => {
      if (req.url === '/api/tokens' && req.method === 'POST') {
        return { status: 200, body: { token: 'jwt123', expires: 3600 } };
      }
      return { status: 500, body: { error: 'boom' } };
    });
    const client = createNpmClient({ baseUrl: mock.baseUrl, ...creds });
    const err = await client.listProxyHosts().catch((e: unknown) => e);
    expect(err).toBeInstanceOf(NpmClientError);
    expect((err as NpmClientError).status).toBe(500);
    expect(err).not.toBeInstanceOf(NpmAuthError);
    expect(err).not.toBeInstanceOf(NpmNotFoundError);
  });
});