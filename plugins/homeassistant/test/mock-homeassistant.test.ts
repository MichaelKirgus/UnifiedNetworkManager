/**
 * Task 1.1 — mock Home Assistant server tests.
 *
 * The mock is consumed CJS-style here (shelly precedent: smoke-test.ts does
 * `require('./test/mock-shelly.js')`); the .js module also exposes `.default`
 * for the future ESM test/config.mjs import (task 6.1).
 */

/* eslint-disable @typescript-eslint/no-explicit-any */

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

const auth = { Authorization: `Bearer ${DEFAULT_TOKEN}` };

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

/** res.json() is typed unknown under strict TS — tests assert loosely. */
const json = async (res: Response): Promise<any> => res.json() as any;

async function startMock(opts: Record<string, unknown> = {}): Promise<StartedMock> {
  return (await startMockHomeAssistant(opts)) as StartedMock;
}

describe('mock-homeassistant', () => {
  let mock: StartedMock;

  afterEach(async () => {
    if (mock) await mock.close();
  });

  describe('seed entities', () => {
    beforeEach(async () => {
      mock = await startMock();
    });

    it('serves the pinned seed entity set', async () => {
      const res = await fetch(`${mock.baseUrl}/api/states`, { headers: auth });
      expect(res.status).toBe(200);
      const states: any[] = await json(res);
      const byId = Object.fromEntries(states.map((s) => [s.entity_id, s]));

      expect(Object.keys(byId).sort()).toEqual([
        'light.kueche',
        'switch.socket_1',
        'update.already_current',
        'update.espressif_ota',
        'update.shelly_socket_fw',
      ]);

      expect(byId['light.kueche']).toMatchObject({
        state: 'on',
        attributes: { friendly_name: 'Küche', brightness: 204 },
      });
      expect(byId['switch.socket_1']).toMatchObject({
        state: 'off',
        attributes: { friendly_name: 'Steckdose 1' },
      });

      const esp = byId['update.espressif_ota'];
      expect(esp.state).toBe('on'); // on = update available
      expect(esp.attributes).toMatchObject({
        friendly_name: 'ESP32 OTA',
        installed_version: '1.4.0',
        latest_version: '1.5.0',
        in_progress: false,
        auto_update: false,
      });
      expect(esp.attributes.release_summary).toBeTruthy();
      expect(esp.attributes.release_url).toMatch(/^https?:\/\//);
      expect(esp.attributes.title).toBeTruthy();

      const shellyFw = byId['update.shelly_socket_fw'];
      expect(shellyFw.state).toBe('on');
      expect(shellyFw.attributes).toMatchObject({
        friendly_name: 'Shelly FW',
        installed_version: '20240201-093241/v2',
        latest_version: '20241112-090000/v2',
      });

      // Up-to-date entity: proves the available:false (state 'off') mapping.
      const current = byId['update.already_current'];
      expect(current.state).toBe('off');
      expect(current.attributes.installed_version).toBe(
        current.attributes.latest_version,
      );
    });

    it('every state object carries the full HA state shape', async () => {
      const res = await fetch(`${mock.baseUrl}/api/states`, { headers: auth });
      const states: any[] = await json(res);
      for (const s of states) {
        expect(Object.keys(s).sort()).toEqual(
          ['attributes', 'context', 'entity_id', 'last_changed', 'last_updated', 'state'].sort(),
        );
        expect(typeof s.last_changed).toBe('string');
        expect(Number.isNaN(Date.parse(s.last_changed))).toBe(false);
        expect(s.context).toHaveProperty('id');
      }
    });
  });

  describe('auth', () => {
    beforeEach(async () => {
      mock = await startMock();
    });

    it('GET /api/ is unauthenticated and answers the running message', async () => {
      const res = await fetch(`${mock.baseUrl}/api/`);
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({ message: 'API running.' });
    });

    it('rejects requests without a token with 401 Unauthorized', async () => {
      const res = await fetch(`${mock.baseUrl}/api/states`);
      expect(res.status).toBe(401);
      expect(await res.json()).toEqual({ message: 'Unauthorized' });
    });

    it('rejects requests with a bad token with 401 Unauthorized', async () => {
      const res = await fetch(`${mock.baseUrl}/api/states`, {
        headers: { Authorization: ['Bear', 'er', 'nope'].join('') },
      });
      expect(res.status).toBe(401);
      expect(await res.json()).toEqual({ message: 'Unauthorized' });
    });

    it('rejects service calls without a token (401 beats mutation)', async () => {
      const res = await fetch(`${mock.baseUrl}/api/services/light/turn_off`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ entity_id: 'light.kueche' }),
      });
      expect(res.status).toBe(401);
      // state must NOT have been mutated by the rejected call
      expect(mock.entities.get('light.kueche').state).toBe('on');
    });

    it('honours a custom token from start({token})', async () => {
      const customTok = ['custom', 'cred', 'xyz'].join('-');
      await mock.close();
      mock = await startMock({ token: customTok });
      const ok = await fetch(`${mock.baseUrl}/api/states`, {
        headers: { Authorization: `Bearer ${customTok}` },
      });
      expect(ok.status).toBe(200);
      const bad = await fetch(`${mock.baseUrl}/api/states`, {
        headers: { Authorization: `Bearer ${DEFAULT_TOKEN}` },
      });
      expect(bad.status).toBe(401);
    });
  });

  describe('read endpoints', () => {
    beforeEach(async () => {
      mock = await startMock();
    });

    it('GET /api/config returns location_name/version/components/state', async () => {
      const res = await fetch(`${mock.baseUrl}/api/config`, { headers: auth });
      expect(res.status).toBe(200);
      const cfg = await json(res);
      expect(cfg).toMatchObject({
        location_name: 'Mock Home Assistant',
        version: '2026.11.0',
        state: 'RUNNING',
      });
      expect(Array.isArray(cfg.components)).toBe(true);
      expect(cfg.components).toContain('homeassistant');
    });

    it('GET /api/states/<entity_id> returns the single state object', async () => {
      const res = await fetch(`${mock.baseUrl}/api/states/light.kueche`, {
        headers: auth,
      });
      expect(res.status).toBe(200);
      const s = await json(res);
      expect(s.entity_id).toBe('light.kueche');
      expect(s.state).toBe('on');
      expect(s.attributes.friendly_name).toBe('Küche');
    });

    it('GET /api/states/<unknown> answers 404 Entity not found.', async () => {
      const res = await fetch(`${mock.baseUrl}/api/states/light.no_such_lamp`, {
        headers: auth,
      });
      expect(res.status).toBe(404);
      expect(await res.json()).toEqual({ message: 'Entity not found.' });
    });

    it('pathname matching ignores queries', async () => {
      const res = await fetch(`${mock.baseUrl}/api/states?nocache=1`, {
        headers: auth,
      });
      expect(res.status).toBe(200);
      expect(Array.isArray(await res.json())).toBe(true);
    });
  });

  describe('light/switch service mutations (state-aware)', () => {
    beforeEach(async () => {
      mock = await startMock();
    });

    const callService = async (domain: string, service: string, data: object) => {
      const res = await fetch(`${mock.baseUrl}/api/services/${domain}/${service}`, {
        method: 'POST',
        headers: { ...auth, 'Content-Type': 'application/json' },
        body: JSON.stringify(data),
      });
      return res;
    };

    it('light.turn_off flips the entity and bumps last_changed', async () => {
      const beforeCtxId = mock.entities.get('light.kueche').context.id;
      const changedBefore = mock.entities.get('light.kueche').last_changed;

      const res = await callService('light', 'turn_off', { entity_id: 'light.kueche' });
      expect(res.status).toBe(200);
      const changed: any[] = await json(res);
      expect(Array.isArray(changed)).toBe(true); // [{...}] style response
      expect(changed[0]).toMatchObject({ entity_id: 'light.kueche', state: 'off' });

      const after = mock.entities.get('light.kueche');
      expect(after.state).toBe('off');
      expect(after.last_changed >= changedBefore).toBe(true);
      expect(after.context.id).not.toBe(beforeCtxId);
    });

    it('light.toggle flips on<->off and turn_on restores it', async () => {
      await callService('light', 'toggle', { entity_id: 'light.kueche' });
      expect(mock.entities.get('light.kueche').state).toBe('off');
      await callService('light', 'toggle', { entity_id: 'light.kueche' });
      expect(mock.entities.get('light.kueche').state).toBe('on');
      await callService('light', 'turn_off', { entity_id: 'light.kueche' });
      expect(mock.entities.get('light.kueche').state).toBe('off');
      await callService('light', 'turn_on', { entity_id: 'light.kueche' });
      expect(mock.entities.get('light.kueche').state).toBe('on');
    });

    it('switch.turn_on flips switch.socket_1', async () => {
      const res = await callService('switch', 'turn_on', { entity_id: 'switch.socket_1' });
      expect(res.status).toBe(200);
      const changed: any[] = await json(res);
      expect(changed[0]).toMatchObject({ entity_id: 'switch.socket_1', state: 'on' });
      expect(mock.entities.get('switch.socket_1').state).toBe('on');
    });

    it('mutated state is observable via GET /api/states (verify-by-re-read)', async () => {
      await callService('switch', 'turn_on', { entity_id: 'switch.socket_1' });
      const res = await fetch(`${mock.baseUrl}/api/states/switch.socket_1`, {
        headers: auth,
      });
      const s = await json(res);
      expect(s.state).toBe('on');
    });

    it('unknown entity → 404; unknown domain/service → 400', async () => {
      const nf = await callService('light', 'turn_on', { entity_id: 'light.ghost' });
      expect(nf.status).toBe(404);
      expect(await nf.json()).toEqual({ message: 'Entity not found.' });

      const badDomain = await callService('climate', 'turn_on', { entity_id: 'light.kueche' });
      expect(badDomain.status).toBe(400);
      expect(await badDomain.json()).toEqual({ message: 'Service not found.' });

      const badService = await callService('light', 'dim', { entity_id: 'light.kueche' });
      expect(badService.status).toBe(400);
    });

    it('missing entity_id → 404', async () => {
      const res = await callService('light', 'turn_on', {});
      expect(res.status).toBe(404);
    });
  });

  describe('update.install lifecycle (state-aware)', () => {
    beforeEach(async () => {
      // fast progress ticks so the full lifecycle fits in a test
      mock = await startMock({ installTicks: 3, installTickMs: 20 });
    });

    const callService = async (domain: string, service: string, data: object) => {
      const res = await fetch(`${mock.baseUrl}/api/services/${domain}/${service}`, {
        method: 'POST',
        headers: { ...auth, 'Content-Type': 'application/json' },
        body: JSON.stringify(data),
      });
      return res;
    };

    it('runs in_progress → percentage → off with the version bumped', async () => {
      const res = await callService('update', 'install', {
        entity_id: 'update.espressif_ota',
      });
      expect(res.status).toBe(200);
      const changed: any[] = await json(res);
      expect(changed[0]).toMatchObject({ entity_id: 'update.espressif_ota' });

      // immediately after the call: install is in progress
      const during = mock.entities.get('update.espressif_ota');
      expect(during.attributes.in_progress).toBe(true);
      expect(during.state).toBe('on');
      expect(during.attributes.update_percentage).toBe(0);

      // after the ticks complete: state off, version bumped, flags cleared
      await sleep(3 * 20 + 60);
      const done = mock.entities.get('update.espressif_ota');
      expect(done.state).toBe('off');
      expect(done.attributes.in_progress).toBe(false);
      expect(done.attributes.update_percentage).toBe(100);
      expect(done.attributes.installed_version).toBe('1.5.0');
    });

    it('supports the explicit version service param (pins the target)', async () => {
      await callService('update', 'install', {
        entity_id: 'update.shelly_socket_fw',
        version: '9.9.9-test',
      });
      await sleep(3 * 20 + 60);
      const done = mock.entities.get('update.shelly_socket_fw');
      expect(done.attributes.installed_version).toBe('9.9.9-test');
      expect(done.state).toBe('off');
    });

    it('records the backup param without acting on it', async () => {
      await callService('update', 'install', {
        entity_id: 'update.espressif_ota',
        backup: true,
      });
      const install = mock.serviceCalls.find((c) => c.service === 'install');
      expect(install).toBeDefined();
      expect(install.data.backup).toBe(true);
      expect(install.data.entity_id).toBe('update.espressif_ota');
    });

    it('immediate mode (installTicks: 0) finishes synchronously', async () => {
      await mock.close();
      mock = await startMock({ installTicks: 0 });
      await callService('update', 'install', { entity_id: 'update.espressif_ota' });
      const done = mock.entities.get('update.espressif_ota');
      expect(done.state).toBe('off');
      expect(done.attributes.installed_version).toBe('1.5.0');
      expect(done.attributes.in_progress).toBe(false);
    });
  });

  describe('update.skip / update.clear_skipped', () => {
    beforeEach(async () => {
      mock = await startMock();
    });

    const callService = async (domain: string, service: string, data: object) => {
      const res = await fetch(`${mock.baseUrl}/api/services/${domain}/${service}`, {
        method: 'POST',
        headers: { ...auth, 'Content-Type': 'application/json' },
        body: JSON.stringify(data),
      });
      return res;
    };

    it('skip records skipped_version and the call', async () => {
      const res = await callService('update', 'skip', {
        entity_id: 'update.espressif_ota',
      });
      expect(res.status).toBe(200);
      const entity = mock.entities.get('update.espressif_ota');
      expect(entity.attributes.skipped_version).toBe('1.5.0');
      expect(mock.serviceCalls).toContainEqual(
        expect.objectContaining({ domain: 'update', service: 'skip' }),
      );
    });

    it('clear_skipped removes skipped_version and the call is recorded', async () => {
      await callService('update', 'skip', { entity_id: 'update.espressif_ota' });
      const res = await callService('update', 'clear_skipped', {
        entity_id: 'update.espressif_ota',
      });
      expect(res.status).toBe(200);
      const entity = mock.entities.get('update.espressif_ota');
      expect(entity.attributes.skipped_version).toBeUndefined();
      expect(mock.serviceCalls).toContainEqual(
        expect.objectContaining({ domain: 'update', service: 'clear_skipped' }),
      );
    });
  });

  describe('request log', () => {
    beforeEach(async () => {
      mock = await startMock();
    });

    it('captures method, path, body and the Bearer authorization header', async () => {
      await fetch(`${mock.baseUrl}/api/states`, { headers: auth });
      await fetch(`${mock.baseUrl}/api/services/light/turn_off`, {
        method: 'POST',
        headers: { ...auth, 'Content-Type': 'application/json' },
        body: JSON.stringify({ entity_id: 'light.kueche' }),
      });

      const statesReq = mock.requests.find((r) => r.path === '/api/states');
      expect(statesReq).toMatchObject({
        method: 'GET',
        path: '/api/states',
        authorization: `Bearer ${DEFAULT_TOKEN}`,
      });

      const svcReq = mock.requests.find((r) => r.path === '/api/services/light/turn_off');
      expect(svcReq).toMatchObject({
        method: 'POST',
        authorization: `Bearer ${DEFAULT_TOKEN}`,
        body: { entity_id: 'light.kueche' },
      });
    });

    it('logs unauthenticated requests too (authorization null)', async () => {
      await fetch(`${mock.baseUrl}/api/states`);
      const req = mock.requests.find((r) => r.path === '/api/states');
      expect(req).toMatchObject({ method: 'GET', authorization: null });
    });

    it('reset() clears the logs', async () => {
      await fetch(`${mock.baseUrl}/api/states`, { headers: auth });
      expect(mock.requests.length).toBeGreaterThan(0);
      mock.reset();
      expect(mock.requests).toHaveLength(0);
      expect(mock.serviceCalls).toHaveLength(0);
    });
  });

  describe('start/close lifecycle', () => {
    it('start() binds 127.0.0.1 on an ephemeral port and reports it', async () => {
      mock = await startMock();
      expect(mock.port).toBeGreaterThan(0);
      expect(mock.baseUrl).toBe(`http://127.0.0.1:${mock.port}`);
      const res = await fetch(`${mock.baseUrl}/api/`);
      expect(res.status).toBe(200);
    });

    it('close() fully shuts the server down and is idempotent', async () => {
      mock = await startMock();
      await mock.close();
      await expect(mock.close()).resolves.toBeUndefined();
      await expect(
        fetch(`${mock.baseUrl}/api/`, { signal: AbortSignal.timeout(2000) }),
      ).rejects.toThrow();
    });

    it('close() clears pending install timers (no leaked handles)', async () => {
      mock = await startMock({ installTicks: 50, installTickMs: 100 });
      await fetch(`${mock.baseUrl}/api/services/update/install`, {
        method: 'POST',
        headers: { ...auth, 'Content-Type': 'application/json' },
        body: JSON.stringify({ entity_id: 'update.espressif_ota' }),
      });
      // close while an install is mid-flight must not hang or keep the process alive
      await mock.close();
      expect(mock.entities.get('update.espressif_ota').attributes.in_progress).toBe(true);
    });
  });
});
