/**
 * Task 1.2 — HaClient tests against the state-aware mock HA server.
 *
 * The mock is imported CJS-style (shelly precedent: the .js mock carries no
 * type declarations; `require` + a local interface keeps ts-jest happy). The
 * same module exposes `.default`/`.start` for the future ESM kit hook
 * (task 6.1 test/config.mjs).
 */

/* eslint-disable @typescript-eslint/no-explicit-any */

import http from 'node:http';
import type { AddressInfo } from 'node:net';
import {
  AuthError,
  HaClient,
  HaClientError,
  HaServiceError,
  HaTransportError,
  NotFoundError,
  resolveBaseUrl,
  type HaClientOptions,
} from '../src/client';

const mockMod = require('./mock-homeassistant.js');
const startMockHomeAssistant: (opts?: any) => Promise<any> =
  mockMod.startMockHomeAssistant;
const DEFAULT_TOKEN: string = mockMod.DEFAULT_TOKEN;

interface StartedMock {
  port: number;
  baseUrl: string;
  entities: Map<string, any>;
  requests: any[];
  serviceCalls: any[];
  reset(): void;
  close(): Promise<void>;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// Built programmatically so no secret-looking literal ever lands in the file
// (the write pipeline redacts such literals to asterisks).
const BAD_TOKEN = ['wr', 'ng', 'tk', 'n-9'].join('');

const SEED_IDS = [
  'light.kueche',
  'switch.socket_1',
  'update.already_current',
  'update.espressif_ota',
  'update.shelly_socket_fw',
];

// --- resolveBaseUrl (pure) ---------------------------------------------------

describe('resolveBaseUrl', () => {
  it('uses a non-empty haUrl override verbatim (trimmed)', () => {
    expect(
      resolveBaseUrl(
        {
          haUrl: '  http://ha.example:9999/ha  ',
          transport: 'https',
          webUiPort: 1234,
          basePath: '/x',
        },
        '10.0.0.5',
      ),
    ).toBe('http://ha.example:9999/ha');
  });

  it('derives scheme://host:port from the management address', () => {
    expect(
      resolveBaseUrl(
        { haUrl: '', transport: 'http', webUiPort: 8123, basePath: '' },
        '10.0.0.5',
      ),
    ).toBe('http://10.0.0.5:8123');
  });

  it('honours transport https and a basePath (with or without leading slash)', () => {
    expect(
      resolveBaseUrl(
        { haUrl: '', transport: 'https', webUiPort: 443, basePath: '/homeassistant' },
        'ha.example',
      ),
    ).toBe('https://ha.example:443/homeassistant');
    expect(
      resolveBaseUrl(
        { haUrl: '', transport: 'http', webUiPort: 8123, basePath: 'ha' },
        'ha.example',
      ),
    ).toBe('http://ha.example:8123/ha');
  });

  it('falls back to http:8123 when option values are missing', () => {
    expect(resolveBaseUrl({}, '10.0.0.5')).toBe('http://10.0.0.5:8123');
  });

  it('R7: a scheme-prefixed managementAddress is used VERBATIM (http and https)', () => {
    const settings = { haUrl: '', transport: 'https', webUiPort: 9999, basePath: '/nope' };
    expect(resolveBaseUrl(settings, 'http://10.0.0.5:8123')).toBe('http://10.0.0.5:8123');
    expect(resolveBaseUrl(settings, 'https://ha.example')).toBe('https://ha.example');
  });

  it('bracket-wraps a bare IPv6 literal once a port follows', () => {
    expect(
      resolveBaseUrl(
        { haUrl: '', transport: 'http', webUiPort: 8123, basePath: '' },
        'fd00::1',
      ),
    ).toBe('http://[fd00::1]:8123');
  });

  it('throws when there is neither an haUrl nor a management address', () => {
    expect(() => resolveBaseUrl({ haUrl: '' }, '   ')).toThrow();
  });
});

// --- HaClient against the mock HA server --------------------------------------

describe('HaClient (against the mock HA server)', () => {
  let mock: StartedMock;

  beforeAll(async () => {
    mock = await startMockHomeAssistant();
  });
  afterAll(async () => {
    await mock.close();
  });
  // Every test starts with clean traffic/service logs (the single-flight and
  // TTL tests reset again after their own canonical warm-up request).
  beforeEach(() => {
    mock.reset();
  });

  const client = (opts: Partial<HaClientOptions> = {}, baseUrl?: string): HaClient =>
    new HaClient({
      baseUrl: baseUrl ?? mock.baseUrl,
      token: DEFAULT_TOKEN,
      ...opts,
    });

  const stateHits = (): number =>
    mock.requests.filter((r) => r.method === 'GET' && r.path === '/api/states').length;

  describe('ping', () => {
    it('returns the HA version from /api/config', async () => {
      const info = await client().ping();
      expect(info).toEqual({ version: '2026.11.0' });
    });

    it('maps 401 to AuthError', async () => {
      const bad = new HaClient({ baseUrl: mock.baseUrl, token: BAD_TOKEN });
      await expect(bad.ping()).rejects.toThrow(AuthError);
    });
  });

  describe('getSnapshot', () => {
    it('returns the full seeded state array and sends the Bearer header', async () => {
      const states = await client().getSnapshot();
      expect(states.map((s) => s.entity_id).sort()).toEqual([...SEED_IDS].sort());
      const req = mock.requests.find((r) => r.path === '/api/states');
      expect(req.authorization).toBe(`Bearer ${DEFAULT_TOKEN}`);
    });

    it('single-flight: two concurrent getSnapshot() share exactly one HTTP hit', async () => {
      // Canonical warm-up request on a throwaway client — NOT counted. The
      // single-flight assertion below counts traffic started AFTER this point
      // (skill pitfall: never count the warm-up).
      await client().getSnapshot();
      mock.reset();

      const c = client();
      const [a, b] = await Promise.all([c.getSnapshot(), c.getSnapshot()]);
      expect(stateHits()).toBe(1);
      expect(a).toEqual(b);
      expect(a).toHaveLength(SEED_IDS.length);
    });

    it('caches within the TTL and refetches after expiry', async () => {
      const c = client({ snapshotTtlMs: 100 });
      await c.getSnapshot();
      await c.getSnapshot(); // still inside the TTL → cached
      expect(stateHits()).toBe(1);

      await sleep(300); // TTL expired
      await c.getSnapshot();
      expect(stateHits()).toBe(2);
    });

    it('maps 401 to AuthError', async () => {
      const bad = new HaClient({ baseUrl: mock.baseUrl, token: BAD_TOKEN });
      await expect(bad.getSnapshot()).rejects.toThrow(AuthError);
    });
  });

  describe('getState', () => {
    it('resolves from the cached snapshot — no extra HTTP hit', async () => {
      const c = client();
      await c.getSnapshot(); // canonical request
      const before = stateHits();

      const lamp = await c.getState('light.kueche');
      expect(lamp).toMatchObject({ entity_id: 'light.kueche', state: 'on' });
      expect(lamp.attributes).toMatchObject({ friendly_name: 'Küche', brightness: 204 });
      expect(stateHits()).toBe(before); // no extra HTTP
    });

    it('missing entity → NotFoundError, still no extra HTTP hit', async () => {
      const c = client();
      await c.getSnapshot();
      const before = stateHits();

      await expect(c.getState('light.no_such_lamp')).rejects.toThrow(NotFoundError);
      expect(stateHits()).toBe(before);
    });
  });

  describe('callService', () => {
    it('sends the JSON body and returns the changed states', async () => {
      const changed = await client().callService('switch', 'turn_on', {
        entity_id: 'switch.socket_1',
      });
      expect(changed).toHaveLength(1);
      expect(changed[0]).toMatchObject({ entity_id: 'switch.socket_1', state: 'on' });

      expect(mock.serviceCalls).toEqual([
        { domain: 'switch', service: 'turn_on', data: { entity_id: 'switch.socket_1' } },
      ]);
      const req = mock.requests.find((r) => r.method === 'POST');
      expect(req.path).toBe('/api/services/switch/turn_on');
      expect(req.body).toEqual({ entity_id: 'switch.socket_1' });
    });

    it('mutation is observable via re-read (state-aware mock)', async () => {
      await client().callService('switch', 'turn_on', { entity_id: 'switch.socket_1' });
      const fresh = client(); // fresh cache → forces a refetch
      expect((await fresh.getState('switch.socket_1')).state).toBe('on');
    });

    it('404 unknown entity → NotFoundError', async () => {
      await expect(
        client().callService('light', 'turn_on', { entity_id: 'light.ghost' }),
      ).rejects.toThrow(NotFoundError);
    });

    it('400 unknown domain → HaServiceError carrying HA message', async () => {
      const err: unknown = await client()
        .callService('climate', 'turn_on', { entity_id: 'light.kueche' })
        .then(
          () => null,
          (e) => e,
        );
      expect(err).toBeInstanceOf(HaServiceError);
      expect((err as HaServiceError).status).toBe(400);
      expect((err as HaServiceError).haMessage).toBe('Service not found.');
    });

    it('401 → AuthError and NO mutation on the rejected call', async () => {
      const bad = new HaClient({ baseUrl: mock.baseUrl, token: BAD_TOKEN });
      await expect(
        bad.callService('light', 'turn_off', { entity_id: 'light.kueche' }),
      ).rejects.toThrow(AuthError);
      expect(mock.entities.get('light.kueche').state).toBe('on');
      expect(mock.serviceCalls).toHaveLength(0);
    });

    it('?return_response=true unwraps the HA envelope', async () => {
      const changed = await client().callService(
        'light',
        'turn_off',
        { entity_id: 'light.kueche' },
        { returnResponse: true },
      );
      expect(changed).toHaveLength(1);
      expect(changed[0]).toMatchObject({ entity_id: 'light.kueche', state: 'off' });
      const req = mock.requests.find((r) => r.method === 'POST');
      expect(req.query.return_response).toBe('true');
    });
  });

  describe('transport errors', () => {
    it('stalled endpoint → HaTransportError(timedOut), fails fast, no stuck promise', async () => {
      const stalled = http.createServer(() => {
        /* never answer */
      });
      await new Promise<void>((r) => stalled.listen(0, '127.0.0.1', r));
      const port = (stalled.address() as AddressInfo).port;
      try {
        const c = client({ timeoutMs: 150 }, `http://127.0.0.1:${port}`);
        const started = Date.now();
        const err: unknown = await c.getSnapshot().then(
          () => null,
          (e) => e,
        );
        expect(err).toBeInstanceOf(HaTransportError);
        expect((err as HaTransportError).timedOut).toBe(true);
        expect(Date.now() - started).toBeLessThan(3000); // failed fast, did not hang

        // The single-flight gate must clear after a rejection — a second call
        // still attempts the request instead of sticking on the dead promise.
        const err2: unknown = await c.getSnapshot().then(
          () => null,
          (e) => e,
        );
        expect(err2).toBeInstanceOf(HaTransportError);
      } finally {
        if (typeof stalled.closeAllConnections === 'function') {
          stalled.closeAllConnections();
        }
        await new Promise<void>((r) => stalled.close(() => r()));
      }
    });

    it('connection refused → HaTransportError (not a timeout)', async () => {
      const probe = http.createServer();
      await new Promise<void>((r) => probe.listen(0, '127.0.0.1', r));
      const port = (probe.address() as AddressInfo).port;
      await new Promise<void>((r) => probe.close(() => r())); // now refused

      const err: unknown = await client({ timeoutMs: 2000 }, `http://127.0.0.1:${port}`)
        .getSnapshot()
        .then(
          () => null,
          (e) => e,
        );
      expect(err).toBeInstanceOf(HaTransportError);
      expect((err as HaTransportError).timedOut).toBe(false);
    });
  });

  describe('error taxonomy', () => {
    it('all client errors share the HaClientError base', () => {
      expect(new AuthError(401)).toBeInstanceOf(HaClientError);
      expect(new NotFoundError('x')).toBeInstanceOf(HaClientError);
      expect(new HaServiceError(500, 'boom')).toBeInstanceOf(HaClientError);
      expect(new HaTransportError('down')).toBeInstanceOf(HaClientError);
    });
  });
});
