'use strict';
/**
 * State-aware mock Home Assistant REST server for plugin tests.
 *
 * Plain `node:http` — zero new dependencies. Consumed two ways (pinned by
 * plan ledger P3/P10):
 *   - CJS/TS/jest:  const start = require('./mock-homeassistant.js');
 *   - ESM (task 6.1 test/config.mjs): import mock from './mock-homeassistant.js';
 *
 * Surface (matches the HA REST API shapes the plugin client speaks):
 *   GET  /api/                              → {"message":"API running."}  (auth-free)
 *   GET  /api/config                        → {location_name, version, components, state}
 *   GET  /api/states                        → full state array
 *   GET  /api/states/<entity_id>            → one state object, or 404 {"message":"Entity not found."}
 *   POST /api/services/<domain>/<service>   → mutates in-memory state, answers with the
 *                                              changed-state array [{...}]; 404 unknown
 *                                              entity, 400 unknown domain/service.
 *                                              With ?return_response=true the answer is
 *                                              the {changed_states, service_response}
 *                                              envelope instead (service_response: {}).
 *
 * Auth: every endpoint except GET /api/ requires `Authorization: Bearer <token>`;
 * missing/invalid → 401 {"message":"Unauthorized"}. Token via start({token}),
 * default DEFAULT_TOKEN.
 *
 * State-aware mutations (the verify-by-re-read path must observe them):
 *   light/switch.turn_on|turn_off|toggle  → flips entity state, bumps last_changed.
 *   update.install {entity_id, version?, backup?} → in_progress true, update_percentage
 *     progresses 0→100 over `installTicks` ticks of `installTickMs` (0 ticks =
 *     immediate), then state 'off', installed_version = version ?? latest_version,
 *     in_progress false. `backup` is recorded, no-op.
 *   update.skip / update.clear_skipped → sets/clears skipped_version and records the
 *     call in `serviceCalls` for assertions.
 *
 * Observability: `requests` logs every request (method, path, query, raw
 * authorization header, parsed body) so tests can assert Bearer-header presence;
 * `serviceCalls` logs every accepted service call; `entities` is the live state map.
 */

const http = require('node:http');

const DEFAULT_TOKEN = 'mock-ha-token';
const HA_VERSION = '2026.11.0';

const TOGGLEABLE_DOMAINS = new Set(['light', 'switch']);
const TURN_SERVICES = new Set(['turn_on', 'turn_off', 'toggle']);
const UPDATE_SERVICES = new Set(['install', 'skip', 'clear_skipped']);

let contextSeq = 0;
function nextContextId() {
  contextSeq += 1;
  return `mock-ctx-${contextSeq}-${Math.random().toString(16).slice(2, 10)}`;
}

function nowIso() {
  return new Date().toISOString();
}

function makeContext() {
  return { id: nextContextId(), user_id: null, parent_id: null };
}

/** The pinned seed entities (plan ledger rulings — do not change ids/versions). */
function seedEntities() {
  const made = nowIso();
  const mk = (entityId, state, attributes) => ({
    entity_id: entityId,
    state,
    attributes,
    last_changed: made,
    last_updated: made,
    context: makeContext(),
  });
  const entities = new Map();
  const add = (e) => entities.set(e.entity_id, e);

  add(mk('light.kueche', 'on', {
    friendly_name: 'Küche',
    brightness: 204,
  }));
  add(mk('switch.socket_1', 'off', {
    friendly_name: 'Steckdose 1',
  }));
  add(mk('update.espressif_ota', 'on', {
    friendly_name: 'ESP32 OTA',
    title: 'ESP32 OTA 1.5.0',
    installed_version: '1.4.0',
    latest_version: '1.5.0',
    release_summary: 'Bugfixes and improvements for the ESP32 OTA integration.',
    release_url: 'https://example.invalid/releases/espressif-ota-1.5.0',
    in_progress: false,
    auto_update: false,
    update_percentage: 100,
    device_class: 'firmware',
    supported_features: 15,
  }));
  add(mk('update.shelly_socket_fw', 'on', {
    friendly_name: 'Shelly FW',
    title: 'Shelly Socket FW 20241112',
    installed_version: '20240201-093241/v2',
    latest_version: '20241112-090000/v2',
    release_summary: 'Firmware update for Shelly sockets.',
    release_url: 'https://example.invalid/releases/shelly-fw-20241112',
    in_progress: false,
    auto_update: false,
    update_percentage: 100,
    device_class: 'firmware',
    supported_features: 15,
  }));
  // Up-to-date update entity — proves the available:false (state 'off') mapping.
  add(mk('update.already_current', 'off', {
    friendly_name: 'Already Current FW',
    title: 'Already Current FW 1.0.0',
    installed_version: '1.0.0',
    latest_version: '1.0.0',
    release_summary: '',
    release_url: '',
    in_progress: false,
    auto_update: false,
    update_percentage: 100,
    device_class: 'firmware',
    supported_features: 15,
  }));

  return entities;
}

/**
 * Starts one mock Home Assistant instance on 127.0.0.1 (ephemeral port by default).
 *
 * @param {object}  [opts]
 * @param {number}  [opts.port=0]          TCP port (0 = ephemeral).
 * @param {string}  [opts.host='127.0.0.1']
 * @param {string}  [opts.token=DEFAULT_TOKEN]  Required Bearer token.
 * @param {number}  [opts.installTicks=4]       update.install progress ticks (0 = immediate).
 * @param {number}  [opts.installTickMs=10]     ms between install progress ticks.
 * @param {string}  [opts.locationName='Mock Home Assistant']
 * @returns {Promise<{
 *   port: number, baseUrl: string, server: http.Server,
 *   entities: Map<string, object>, requests: object[], serviceCalls: object[],
 *   reset(): void, close(): Promise<void>
 * }>}
 */
function startMockHomeAssistant(opts = {}) {
  const host = opts.host ?? '127.0.0.1';
  const port = opts.port ?? 0;
  const token = opts.token === undefined ? DEFAULT_TOKEN : opts.token;
  const installTicks = opts.installTicks ?? 4;
  const installTickMs = opts.installTickMs ?? 10;
  const locationName = opts.locationName ?? 'Mock Home Assistant';

  const entities = seedEntities();
  const requests = [];
  const serviceCalls = [];
  const timers = new Set();
  let closed = false;

  const later = (fn, ms) => {
    const t = setTimeout(() => {
      timers.delete(t);
      fn();
    }, ms);
    timers.add(t);
    return t;
  };

  /** Bump last_changed/last_updated + fresh context on every mutation. */
  function touch(entity) {
    const now = nowIso();
    entity.last_changed = now;
    entity.last_updated = now;
    entity.context = makeContext();
  }

  function sendJson(res, status, payload) {
    res.writeHead(status, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify(payload));
  }

  // ?return_response=true (HA REST docs, "Actions") makes a service call answer
  // with the {changed_states, service_response} envelope instead of the bare
  // changed-state array. Real HA only populates service_response for services
  // that return data and 400s on misuse; this mock's services return no data,
  // so service_response stays {} here.
  function sendServiceResult(res, returnResponse, changed) {
    sendJson(
      res,
      200,
      returnResponse ? { changed_states: changed, service_response: {} } : changed,
    );
  }

  function readBody(req) {
    return new Promise((resolve) => {
      let raw = '';
      req.on('data', (c) => (raw += c));
      req.on('end', () => resolve(raw));
    });
  }

  function configPayload() {
    return {
      location_name: locationName,
      version: HA_VERSION,
      components: ['homeassistant', 'light', 'switch', 'update'],
      state: 'RUNNING',
    };
  }

  // --- update.install progress simulation ---------------------------------

  function finishInstall(entity, targetVersion) {
    entity.attributes.installed_version = targetVersion;
    entity.attributes.in_progress = false;
    entity.attributes.update_percentage = 100;
    entity.state = 'off'; // HA: state off = up to date
    touch(entity);
  }

  function runInstall(entity, targetVersion) {
    entity.attributes.in_progress = true;
    entity.attributes.update_percentage = 0;
    touch(entity);
    if (installTicks <= 0) {
      finishInstall(entity, targetVersion);
      return;
    }
    for (let i = 1; i <= installTicks; i += 1) {
      later(() => {
        entity.attributes.update_percentage = Math.round((100 * i) / installTicks);
        if (i === installTicks) finishInstall(entity, targetVersion);
        else touch(entity);
      }, installTickMs * i);
    }
  }

  // --- service dispatch ------------------------------------------------------

  function handleService(res, domain, service, body, returnResponse) {
    if (body === null || typeof body !== 'object' || Array.isArray(body)) {
      sendJson(res, 400, { message: 'Invalid JSON body.' });
      return;
    }

    const knownDomain = TOGGLEABLE_DOMAINS.has(domain) || domain === 'update';
    const knownService = knownDomain
      ? (domain === 'update' ? UPDATE_SERVICES : TURN_SERVICES).has(service)
      : false;
    if (!knownDomain || !knownService) {
      sendJson(res, 400, { message: 'Service not found.' });
      return;
    }

    const entityId = typeof body.entity_id === 'string' ? body.entity_id : null;
    const entity = entityId ? entities.get(entityId) : undefined;
    if (!entity) {
      sendJson(res, 404, { message: 'Entity not found.' });
      return;
    }

    if (domain === 'update') {
      if (service === 'install') {
        const targetVersion =
          typeof body.version === 'string' && body.version.length > 0
            ? body.version
            : entity.attributes.latest_version;
        serviceCalls.push({ domain, service, data: { ...body } });
        runInstall(entity, targetVersion);
        sendServiceResult(res, returnResponse, [entity]);
        return;
      }
      if (service === 'skip') {
        entity.attributes.skipped_version = entity.attributes.latest_version ?? null;
        touch(entity);
        serviceCalls.push({ domain, service, data: { ...body } });
        sendServiceResult(res, returnResponse, [entity]);
        return;
      }
      // clear_skipped
      delete entity.attributes.skipped_version;
      touch(entity);
      serviceCalls.push({ domain, service, data: { ...body } });
      sendServiceResult(res, returnResponse, [entity]);
      return;
    }

    // light / switch toggle services
    if (service === 'turn_on') entity.state = 'on';
    else if (service === 'turn_off') entity.state = 'off';
    else entity.state = entity.state === 'on' ? 'off' : 'on'; // toggle
    touch(entity);
    serviceCalls.push({ domain, service, data: { ...body } });
    sendServiceResult(res, returnResponse, [entity]);
  }

  // --- HTTP server ------------------------------------------------------------

  async function handle(req, res) {
    const url = new URL(req.url ?? '/', `http://${host}:${port}`);
    const path = url.pathname;

    let body = null;
    if (req.method === 'POST' || req.method === 'PUT' || req.method === 'PATCH') {
      const raw = await readBody(req);
      try {
        body = raw ? JSON.parse(raw) : {};
      } catch {
        body = null; // invalid JSON — surfaced by the service/400 handler
      }
    }

    // Request log: EVERY request, including unauthenticated ones (tests assert
    // Bearer-header presence/absence). The token is a test-only fixture value.
    requests.push({
      method: req.method,
      path,
      query: Object.fromEntries(url.searchParams),
      authorization: req.headers.authorization ?? null,
      body,
    });

    if (req.method === 'GET' && path === '/api/') {
      sendJson(res, 200, { message: 'API running.' });
      return;
    }

    if (req.headers.authorization !== `Bearer ${token}`) {
      sendJson(res, 401, { message: 'Unauthorized' });
      return;
    }

    if (req.method === 'GET' && path === '/api/config') {
      sendJson(res, 200, configPayload());
      return;
    }
    if (req.method === 'GET' && path === '/api/states') {
      sendJson(res, 200, [...entities.values()]);
      return;
    }
    const stateMatch = /^\/api\/states\/([^/]+)$/.exec(path);
    if (req.method === 'GET' && stateMatch) {
      const entity = entities.get(decodeURIComponent(stateMatch[1]));
      if (!entity) {
        sendJson(res, 404, { message: 'Entity not found.' });
        return;
      }
      sendJson(res, 200, entity);
      return;
    }
    const svcMatch = /^\/api\/services\/([^/]+)\/([^/]+)$/.exec(path);
    if (req.method === 'POST' && svcMatch) {
      const returnResponse = url.searchParams.get('return_response') === 'true';
      handleService(
        res,
        decodeURIComponent(svcMatch[1]),
        decodeURIComponent(svcMatch[2]),
        body,
        returnResponse,
      );
      return;
    }

    sendJson(res, 404, { message: `Not found: ${req.method} ${path}` });
  }

  const server = http.createServer((req, res) => {
    handle(req, res).catch(() => {
      if (!res.headersSent) sendJson(res, 500, { message: 'Internal mock error.' });
      else res.end();
    });
  });

  const api = {
    port: 0,
    baseUrl: '',
    server,
    entities,
    requests,
    serviceCalls,
    /** Clear the request + service-call logs (entity state is left as-is). */
    reset() {
      requests.length = 0;
      serviceCalls.length = 0;
    },
    /** Fully shut down: pending install timers cleared, sockets destroyed. Idempotent. */
    async close() {
      if (closed) return;
      closed = true;
      for (const t of timers) clearTimeout(t);
      timers.clear();
      if (typeof server.closeAllConnections === 'function') server.closeAllConnections();
      await new Promise((resolve) => server.close(() => resolve()));
    },
  };

  return new Promise((resolve, reject) => {
    server.once('error', reject);
    // Pass the ACTUAL port to listen (skill pitfall: undefined port → ECONNREFUSED).
    server.listen(port, host, () => {
      const addr = server.address();
      api.port = typeof addr === 'number' ? addr : addr.port;
      api.baseUrl = `http://${host}:${api.port}`;
      resolve(api);
    });
  });
}

// Dual-consumption export: CJS require(), ESM default import (task 6.1
// test/config.mjs), and named `start` — all resolve to the same function.
module.exports = startMockHomeAssistant;
module.exports.default = startMockHomeAssistant;
module.exports.start = startMockHomeAssistant;
module.exports.startMockHomeAssistant = startMockHomeAssistant;
module.exports.DEFAULT_TOKEN = DEFAULT_TOKEN;
module.exports.HA_VERSION = HA_VERSION;
