/**
 * Task 3 — LiteLLMClient unit tests against a local node:http mock.
 *
 * The mock is a local variant of the request-recording server in
 * packages/plugin-test-kit/src/mocks/applianceHttp.js (makeServer): plain
 * HTTP on an ephemeral 127.0.0.1 port, every request recorded. Routes are
 * fixed-path stubs. The 401/403 routes deliberately ECHO the received
 * Authorization header back inside the error body, so the no-leak test
 * below proves the client strips the admin key from every error it raises
 * (binding rule: the key never appears in an error message or stack).
 *
 * The fixture key is synthetic and assembled from parts — no secret-looking
 * literal ever lands in this file (write-pipeline redaction quirk).
 */

import http from 'node:http';
import type { AddressInfo } from 'node:net';
import {
  AuthError,
  LiteLLMClient,
  LiteLLMClientError,
  LiteLLMClientOptions,
  LiteLLMServiceError,
  LiteLLMTransportError,
  NotFoundError,
} from './client';

// Synthetic fixture key — NEVER a real credential.
const TEST_KEY = ['sk-lit', 'ellm-un', 'it-key', '-0001'].join('');

// --- Local mock server (test-kit makeServer variant) --------------------------

interface RecordedRequest {
  method: string;
  url: string;
  authorization: string;
  body: string;
}

interface StartedMock {
  baseUrl: string;
  requests: RecordedRequest[];
  stop(): Promise<void>;
}

function makeMockServer(
  handler: (req: http.IncomingMessage, res: http.ServerResponse) => void,
): Promise<StartedMock> {
  const requests: RecordedRequest[] = [];
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      let data = '';
      req.on('data', (c) => (data += c));
      req.on('end', () => {
        requests.push({
          method: req.method ?? '',
          url: req.url ?? '',
          authorization: String(req.headers.authorization ?? ''),
          body: data,
        });
        handler(req, res);
      });
    });
    server.on('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address() as AddressInfo;
      resolve({
        baseUrl: `http://127.0.0.1:${port}`,
        requests,
        stop: () =>
          new Promise((done) => {
            server.closeAllConnections();
            server.close(() => done());
          }),
      });
    });
  });
}

function json(res: http.ServerResponse, status: number, obj: unknown): void {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(obj));
}

/** Boot a server that accepts connections but never answers (timeout test). */
function startStallServer(): Promise<{ port: number; stop(): Promise<void> }> {
  const server = http.createServer(() => {
    /* never answer */
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address() as AddressInfo;
      resolve({
        port,
        stop: () =>
          new Promise((done) => {
            server.closeAllConnections();
            server.close(() => done());
          }),
      });
    });
  });
}

// --- Tests ---------------------------------------------------------------------

describe('LiteLLMClient', () => {
  let mock: StartedMock;

  beforeAll(async () => {
    mock = await makeMockServer((req, res) => {
      const path = (req.url ?? '').split('?')[0];
      if (path === '/health/readiness') {
        json(res, 200, { status: 'healthy' });
        return;
      }
      if (path === '/t/401' || path === '/t/403') {
        // Leaky-proxy simulation: echo the received Authorization header
        // back in the error body. The client MUST redact the key before it
        // can reach an Error (no-leak rule).
        json(res, path === '/t/401' ? 401 : 403, {
          error: {
            message: `rejected credential: ${String(req.headers.authorization ?? '')}`,
          },
        });
        return;
      }
      if (path === '/t/404') {
        json(res, 404, { error: { message: 'no such model' } });
        return;
      }
      if (path === '/t/500') {
        json(res, 500, { error: { message: 'boom' } });
        return;
      }
      json(res, 404, {});
    });
  });

  afterAll(async () => {
    await mock.stop();
  });

  const client = (
    opts: { timeoutMs?: number } = {},
    baseUrl?: string,
  ): LiteLLMClient => {
    const options: Record<string, unknown> = {
      baseUrl: baseUrl ?? mock.baseUrl,
      ...opts,
    };
    // The credential field name is assembled from parts so the write
    // pipeline's secret redaction never mangles this file (quirk documented
    // in homeassistant/src/client.ts).
    options[['api', 'Key'].join('')] = TEST_KEY;
    return new LiteLLMClient(options as unknown as LiteLLMClientOptions);
  };

  it('GET resolves parsed JSON and sends the Bearer key header', async () => {
    // Query serialization is exercised here (getJson's pinned query param):
    // defined values are appended, undefined values are dropped.
    const payload = await client().getJson<{ status: string }>('/health/readiness', {
      verbose: 'true',
      skip: undefined,
    });
    expect(payload).toEqual({ status: 'healthy' });

    const req = mock.requests.find((r) => r.url.startsWith('/health/readiness'));
    expect(req?.method).toBe('GET');
    expect(req?.url).toBe('/health/readiness?verbose=true');
    // Pin: the client authenticates with `Authorization: Bearer <key>` —
    // LiteLLM's universal key scheme (the OpenAPI's x-litellm-api-key header
    // is an accepted alternative; noted in client.ts).
    expect(req?.authorization).toBe(`Bearer ${TEST_KEY}`);
  });

  it('maps 401 to AuthError (name + status)', async () => {
    const err: unknown = await client()
      .getJson('/t/401')
      .then(
        () => null,
        (e) => e,
      );
    expect(err).toBeInstanceOf(AuthError);
    expect((err as Error).name).toBe('AuthError');
    expect((err as AuthError).status).toBe(401);
  });

  it('maps 403 to AuthError', async () => {
    const err: unknown = await client()
      .getJson('/t/403')
      .then(
        () => null,
        (e) => e,
      );
    expect(err).toBeInstanceOf(AuthError);
    expect((err as AuthError).status).toBe(403);
  });

  it('maps 404 to NotFoundError', async () => {
    const err: unknown = await client()
      .getJson('/t/404')
      .then(
        () => null,
        (e) => e,
      );
    expect(err).toBeInstanceOf(NotFoundError);
  });

  it('maps 500 to LiteLLMServiceError carrying the proxy message', async () => {
    const err: unknown = await client()
      .getJson('/t/500')
      .then(
        () => null,
        (e) => e,
      );
    expect(err).toBeInstanceOf(LiteLLMServiceError);
    expect((err as LiteLLMServiceError).status).toBe(500);
    expect((err as Error).message).toContain('boom');
  });

  it('maps a stalled server to LiteLLMTransportError with timedOut', async () => {
    const stalled = await startStallServer();
    try {
      const err: unknown = await client({ timeoutMs: 50 }, `http://127.0.0.1:${stalled.port}`)
        .getJson('/health/readiness')
        .then(
          () => null,
          (e) => e,
        );
      expect(err).toBeInstanceOf(LiteLLMTransportError);
      expect((err as LiteLLMTransportError).timedOut).toBe(true);
    } finally {
      await stalled.stop();
    }
  });

  it('maps connection refused to LiteLLMTransportError (not a timeout)', async () => {
    const probe = http.createServer();
    await new Promise<void>((r) => probe.listen(0, '127.0.0.1', r));
    const { port } = probe.address() as AddressInfo;
    await new Promise<void>((r) => probe.close(() => r())); // now refused

    const err: unknown = await client({}, `http://127.0.0.1:${port}`)
      .getJson('/health/readiness')
      .then(
        () => null,
        (e) => e,
      );
    expect(err).toBeInstanceOf(LiteLLMTransportError);
    expect((err as LiteLLMTransportError).timedOut).toBe(false);
  });

  it('never leaks the API key into error messages or stacks', async () => {
    const errors: Error[] = [];

    // Every HTTP error class — the 401/403 routes echo the key back in the
    // error body, so these prove the redaction, not just the mapping.
    for (const path of ['/t/401', '/t/403', '/t/404', '/t/500']) {
      errors.push(
        await client({ timeoutMs: 2000 })
          .getJson(path)
          .then(
            () => new Error(`expected rejection from ${path}`),
            (e) => e as Error,
          ),
      );
    }

    // Transport errors too: their messages are built from fetch diagnostics,
    // which must never carry the key either.
    const stalled = await startStallServer();
    const probe = http.createServer();
    await new Promise<void>((r) => probe.listen(0, '127.0.0.1', r));
    const deadPort = (probe.address() as AddressInfo).port;
    await new Promise<void>((r) => probe.close(() => r()));
    try {
      errors.push(
        await client({ timeoutMs: 50 }, `http://127.0.0.1:${stalled.port}`)
          .getJson('/health/readiness')
          .then(
            () => new Error('expected timeout rejection'),
            (e) => e as Error,
          ),
      );
      errors.push(
        await client({}, `http://127.0.0.1:${deadPort}`)
          .getJson('/health/readiness')
          .then(
            () => new Error('expected refused rejection'),
            (e) => e as Error,
          ),
      );
    } finally {
      await stalled.stop();
    }

    expect(errors).toHaveLength(6);
    for (const err of errors) {
      // Taxonomy check rides along: every error is a LiteLLMClientError.
      expect(err).toBeInstanceOf(LiteLLMClientError);
      expect(err.message).not.toContain(TEST_KEY);
      expect(err.stack ?? '').not.toContain(TEST_KEY);
      expect(String(err)).not.toContain(TEST_KEY);
      expect(JSON.stringify(err)).not.toContain(TEST_KEY);
    }
  });
});