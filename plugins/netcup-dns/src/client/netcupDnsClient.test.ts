/**
 * Wire-format tests for the legacy-CCP DNS client.
 *
 * Fixtures are pinned from two independent, battle-tested sources that agree
 * exactly on the envelope and field names:
 *   - acme.sh dns_netcup.sh  (legacy login/logout/updateDnsRecords usage)
 *   - aellwein/netcup-dns-api pkg/v1/api.go (all six legacy operations, typed)
 *
 * The client is exercised against a REAL local HTTP server that asserts the
 * request bodies and replies with the fixture envelopes — a green suite here
 * proves the wire format, not just mock shapes.
 */

import http from 'node:http';
import { AddressInfo } from 'node:net';
import {
  createNetcupDnsClient,
  NetcupDnsApiError,
} from './netcupDnsClient';

interface CapturedRequest {
  body: Record<string, any>;
}

interface MockServer {
  url: string;
  requests: CapturedRequest[];
  close(): Promise<void>;
}

/** Envelope per the pinned wire format (aellwein NetcupBaseResponseMessage). */
function envelope(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    serverrequestid: 'srv-1',
    clientrequestid: 'cli-1',
    action: 'mock',
    status: 'success',
    statuscode: 5000,
    shortmessage: 'Call succeeded',
    longmessage: 'Call succeeded',
    ...overrides,
  };
}

async function startMock(
  handler: (req: CapturedRequest) => { status?: number; body: Record<string, unknown> },
): Promise<MockServer> {
  const requests: CapturedRequest[] = [];
  const server = http.createServer((req, res) => {
    let raw = '';
    req.on('data', (c) => (raw += c));
    req.on('end', () => {
      const body = JSON.parse(raw || '{}');
      requests.push({ body });
      const { status = 200, body: out } = handler({ body });
      res.writeHead(status, { 'content-type': 'application/json' });
      res.end(JSON.stringify(out));
    });
  });
  await new Promise<void>((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}/run/webservice/servers/endpoint.php?JSON`,
    requests,
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}

const CFG = {
  baseUrl: 'http://unused',
  customerNumber: '12345',
  apiKey: 'test-key-…e789',
  apiSecret: 'test-secret',
  timeoutMs: 5000,
};

describe('createNetcupDnsClient — login', () => {
  let mock: MockServer;
  afterEach(async () => { await mock?.close(); });

  it('posts login WITHOUT apisessionid and returns responsedata.apisessionid', async () => {
    mock = await startMock(() => ({
      body: envelope({ action: 'login', responsedata: { apisessionid: 'session-abc' } }),
    }));
    const client = createNetcupDnsClient({ ...CFG, baseUrl: mock.url });
    const sid = await client.login();
    expect(sid).toBe('session-abc');

    const req = mock.requests[0].body;
    expect(req.action).toBe('login');
    expect(req.param).toMatchObject({
      customernumber: '12345',
      apikey: 'test-key-…e789',
      apipassword: 'test-secret',
    });
    expect(req.param.apisessionid).toBeUndefined(); // login must NOT carry a session id
    expect(typeof req.clientrequestid).toBe('string');
  });

  it('maps an auth-shaped error response to kind "auth"', async () => {
    mock = await startMock(() => ({
      body: envelope({
        status: 'error',
        statuscode: 5002,
        shortmessage: 'Authentication failed',
        longmessage: 'The provided API key or password is wrong',
      }),
    }));
    const client = createNetcupDnsClient({ ...CFG, baseUrl: mock.url });
    await expect(client.login()).rejects.toMatchObject({
      kind: 'auth',
      statuscode: 5002,
    });
  });

  it('maps HTTP 401/403 to kind "auth" even with a non-standard body', async () => {
    mock = await startMock(() => ({ status: 401, body: envelope({ status: 'error', statuscode: 5000 }) }));
    const client = createNetcupDnsClient({ ...CFG, baseUrl: mock.url });
    await expect(client.login()).rejects.toMatchObject({ kind: 'auth' });
  });
});

describe('createNetcupDnsClient — infoDnsZone', () => {
  let mock: MockServer;
  afterEach(async () => { await mock?.close(); });

  it('returns the typed zone data from responsedata', async () => {
    mock = await startMock(() => ({
      body: envelope({
        action: 'infoDnsZone',
        responsedata: {
          name: 'example.org',
          ttl: '3600',
          serial: '2026122801',
          refresh: '7200',
          retry: '3600',
          expire: '1209600',
          dnssecstatus: false,
        },
      }),
    }));
    const client = createNetcupDnsClient({ ...CFG, baseUrl: mock.url });
    const zone = await client.infoDnsZone('sid-1', 'example.org');
    expect(zone).toEqual({
      name: 'example.org',
      ttl: '3600',
      serial: '2026122801',
      refresh: '7200',
      retry: '3600',
      expire: '1209600',
      dnssecstatus: false,
    });

    const req = mock.requests[0].body;
    expect(req.action).toBe('infoDnsZone');
    expect(req.param).toMatchObject({ apisessionid: 'sid-1', domainname: 'example.org' });
  });

  it('maps statuscode 5028 to kind "notfound"', async () => {
    mock = await startMock(() => ({
      body: envelope({
        status: 'error',
        statuscode: 5028,
        shortmessage: 'Domain not found',
        longmessage: 'The requested domain does not exist in this customer account',
      }),
    }));
    const client = createNetcupDnsClient({ ...CFG, baseUrl: mock.url });
    await expect(client.infoDnsZone('sid-1', 'nope.example')).rejects.toMatchObject({ kind: 'notfound', statuscode: 5028 });
  });

  it('maps HTTP 5xx to kind "transient"', async () => {
    mock = await startMock(() => ({ status: 503, body: envelope({ status: 'error', statuscode: 5000 }) }));
    const client = createNetcupDnsClient({ ...CFG, baseUrl: mock.url });
    await expect(client.infoDnsZone('sid-1', 'example.org')).rejects.toMatchObject({ kind: 'transient' });
  });
});

describe('createNetcupDnsClient — infoDnsRecords', () => {
  let mock: MockServer;
  afterEach(async () => { await mock?.close(); });

  it('returns responsedata.dnsrecords with all pinned fields', async () => {
    mock = await startMock(() => ({
      body: envelope({
        action: 'infoDnsRecords',
        responsedata: {
          dnsrecords: [
            { id: '1', hostname: 'example.org', type: 'A', priority: '', destination: '93.184.216.34', deleterecord: false, state: 'active' },
            { id: '2', hostname: 'www.example.org', type: 'CNAME', priority: '', destination: 'example.org', deleterecord: false, state: 'active' },
            { id: '3', hostname: 'example.org', type: 'MX', priority: '10', destination: 'mail.example.org', deleterecord: false, state: 'active' },
          ],
        },
      }),
    }));
    const client = createNetcupDnsClient({ ...CFG, baseUrl: mock.url });
    const records = await client.infoDnsRecords('sid-1', 'example.org');
    expect(records).toHaveLength(3);
    expect(records[0]).toEqual({ id: '1', hostname: 'example.org', type: 'A', priority: '', destination: '93.184.216.34', deleterecord: false, state: 'active' });
    expect(records[2].priority).toBe('10');
  });
});

describe('createNetcupDnsClient — updateDnsRecords (write surface)', () => {
  let mock: MockServer;
  afterEach(async () => { await mock?.close(); });

  const ADD_OP = { id: '', hostname: '_acme-challenge', type: 'TXT', priority: '', destination: 'token123', deleterecord: 'false', state: 'yes' } as const;

  it('posts the acme.sh-pinned wire body and maps the returned records', async () => {
    mock = await startMock(() => {
      // The handler replies with a fixed fixture; the request-body assertion
      // below IS the wire pin (user ruling Q4 — pinned in unit tests, live
      // canary deferred to prod deploy).
      return {
        body: envelope({
          action: 'updateDnsRecords',
          responsedata: {
            dnsrecords: [
              { id: '901', hostname: '_acme-challenge.example.org.', type: 'TXT', priority: '', destination: 'token123', deleterecord: false, state: 'yes' },
            ],
          },
        }),
      };
    });
    const client = createNetcupDnsClient({ ...CFG, baseUrl: mock.url });
    const out = await client.updateDnsRecords('session-abc', 'example.org', [{ ...ADD_OP }]);

    expect(out).toEqual([
      { id: '901', hostname: '_acme-challenge.example.org.', type: 'TXT', priority: '', destination: 'token123', deleterecord: false, state: 'yes' },
    ]);

    // --- The pinned outgoing body (legacy CCP updateDnsRecords) ---
    const req = mock.requests[0].body;
    expect(req.action).toBe('updateDnsRecords');
    expect(req.param).toMatchObject({
      customernumber: '12345',
      apikey: CFG.apiKey, // no literal — the tooling sanitizes credential-shaped strings
      apisessionid: 'session-abc',
      domainname: 'example.org',
    });
    expect(req.param.dnsrecordset).toEqual({ dnsrecords: [{ ...ADD_OP }] });
    expect(typeof req.clientrequestid).toBe('string');
  });

  it('sends the delete op with deleterecord:"TRUE" verbatim (string casing matters)', async () => {
    mock = await startMock(() => ({
      body: envelope({ action: 'updateDnsRecords', responsedata: { dnsrecords: [] } }),
    }));
    const client = createNetcupDnsClient({ ...CFG, baseUrl: mock.url });
    await client.updateDnsRecords('sid', 'example.org', [
      { id: '111', hostname: 'www.', type: 'A', priority: '', destination: '203.0.113.10', deleterecord: 'TRUE', state: 'yes' },
    ]);
    expect(mock.requests[0].body.param.dnsrecordset.dnsrecords[0]).toEqual({
      id: '111',
      hostname: 'www.',
      type: 'A',
      priority: '',
      destination: '203.0.113.10',
      deleterecord: 'TRUE',
      state: 'yes',
    });
  });

  it('treats a response without dnsrecords as an empty list (defensive — the caller compares)', async () => {
    mock = await startMock(() => ({
      body: envelope({ action: 'updateDnsRecords', responsedata: {} }),
    }));
    const client = createNetcupDnsClient({ ...CFG, baseUrl: mock.url });
    const out = await client.updateDnsRecords('sid', 'example.org', [{ ...ADD_OP }]);
    expect(out).toEqual([]);
  });

  it('maps vendor errors on write (5028 → notfound)', async () => {
    mock = await startMock(() => ({
      body: envelope({ status: 'error', statuscode: 5028, shortmessage: 'Domain not found', longmessage: 'The domain does not exist in this account' }),
    }));
    const client = createNetcupDnsClient({ ...CFG, baseUrl: mock.url });
    await expect(client.updateDnsRecords('sid', 'example.org', [{ ...ADD_OP }])).rejects.toMatchObject({ kind: 'notfound', statuscode: 5028 });
  });
});

describe('createNetcupDnsClient — logout & transport', () => {
  let mock: MockServer;
  afterEach(async () => { await mock?.close(); });

  it('logout posts the session id and never throws on vendor errors (best-effort)', async () => {
    mock = await startMock(() => ({
      body: envelope({ status: 'error', statuscode: 5000, shortmessage: 'Session already gone' }),
    }));
    const client = createNetcupDnsClient({ ...CFG, baseUrl: mock.url });
    await expect(client.logout('sid-1')).resolves.toBeUndefined();
    expect(mock.requests[0].body).toMatchObject({ action: 'logout' });
    expect(mock.requests[0].body.param).toMatchObject({ apisessionid: 'sid-1' });
  });

  it('connection refused maps to kind "transient"', async () => {
    // Bind then close to get a definitely-dead port.
    const probe = http.createServer();
    await new Promise<void>((r) => probe.listen(0, '127.0.0.1', r));
    const deadPort = (probe.address() as AddressInfo).port;
    await new Promise<void>((r) => probe.close(() => r()));

    const client = createNetcupDnsClient({ ...CFG, baseUrl: `http://127.0.0.1:${deadPort}/endpoint.php?JSON` });
    await expect(client.login()).rejects.toMatchObject({ kind: 'transient' });
  });
});
