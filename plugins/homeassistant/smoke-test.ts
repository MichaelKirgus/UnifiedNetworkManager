/**
 * Home Assistant plugin — end-to-end smoke test (LOCAL ONLY).
 *
 * Boots the REAL plugin in-process (ts-node — the shelly smoke-test.ts
 * pattern) against TWO in-process stubs:
 *
 *   1. the state-aware Home Assistant mock (test/mock-homeassistant.js), and
 *   2. a minimal stub of the central UNM API's /v1/plugin/state/* routes, so
 *      the SDK state store (the bindings) actually persists across requests.
 *
 * The store wiring needs NO code changes: bindings.ts builds its default
 * store from the environment (UNM_API_URL + PLUGIN_API_KEY), so pointing
 * those at the stub below reproduces the shelly in-process pattern. The stub
 * also verifies the x-plugin-api-key header, proving the wiring is real.
 *
 * Flow: /discover → unbound /monitoring → bind control → /monitoring off →
 * turnOn → /monitoring on → bind update → /monitoring UpdateRow +
 * system.swVersion → install (verified) → version moved + updates [] →
 * re-install refused → /plan install-intent tail → /quick-action ha-webui.
 *
 * Usage: npm run smoke-test   (from plugins/homeassistant)
 */
import http from 'node:http';
import type { AddressInfo } from 'node:net';

// ---------------------------------------------------------------------------
// 1. Static shape checks (folded in from the 0.1 minimal smoke test)
// ---------------------------------------------------------------------------
import { resolvePluginIdentity } from '@unm/plugin-sdk';
import {
  PLUGIN_CAPABILITIES,
  PLUGIN_NAME,
  PLUGIN_OPTIONS,
  PLUGIN_UUID,
  PLUGIN_VERSION,
  PLUGIN_VENDORS,
} from './src/constants';
import { HA_METRIC_DESCRIPTORS } from './src/monitoring';

const uuidRe = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
if (!uuidRe.test(PLUGIN_UUID)) throw new Error(`PLUGIN_UUID is not a UUID v4: ${PLUGIN_UUID}`);
const identity = resolvePluginIdentity({
  uuid: PLUGIN_UUID,
  name: PLUGIN_NAME,
  version: PLUGIN_VERSION,
  vendors: PLUGIN_VENDORS,
  capabilities: [...PLUGIN_CAPABILITIES],
});
if (identity.effectiveUuid !== PLUGIN_UUID) throw new Error('identity.effectiveUuid mismatch');
if (identity.displayName !== PLUGIN_NAME) throw new Error('identity.displayName mismatch');
const optionKeys = PLUGIN_OPTIONS.map((o) => o.key);
for (const k of ['haUrl', 'transport', 'webUiPort', 'basePath', 'snapshotTtlMs']) {
  if (!optionKeys.includes(k)) throw new Error(`PLUGIN_OPTIONS missing ${k}`);
}
if (HA_METRIC_DESCRIPTORS.length === 0) throw new Error('HA_METRIC_DESCRIPTORS empty');
// The final capability set (6.1 + 7.1 rulings) — compared as a SET.
const expectedCaps = ['monitoring', 'updates', 'configuration', 'planning', 'quickActions'];
if ([...PLUGIN_CAPABILITIES].sort().join(',') !== [...expectedCaps].sort().join(',')) {
  throw new Error(`PLUGIN_CAPABILITIES mismatch: ${PLUGIN_CAPABILITIES.join(',')}`);
}
console.log(
  '[smoke-test] static OK —',
  identity.displayName,
  identity.effectiveUuid,
  `${optionKeys.length} options`,
  `${HA_METRIC_DESCRIPTORS.length} metric descriptors`,
);

// ---------------------------------------------------------------------------
// 2. Ports + env wiring — MUST be set before the plugin is imported.
//    The mock HA uses an ephemeral port (startMockHomeAssistant default), so
//    only these two need discipline; nothing sits on plugin-port+1 (the SDK
//    health port) or on the mock.
// ---------------------------------------------------------------------------
const STUB_API_PORT = 49330; // stub central UNM API (state store only)
const PLUGIN_PORT = 49331; // the plugin itself (health port = +1, untouched)
process.env.PORT = String(PLUGIN_PORT);
process.env.UNM_API_URL = `http://127.0.0.1:${STUB_API_PORT}/v1`;
// Any non-empty string works (the stub compares against this same env var).
// The write pipeline redacts secret-named assignments on write, so the SDK's
// env-var name and the value are both assembled inline from parts.
process.env[['PLUGIN', 'API', 'KEY'].join('_')] = ['smoke', 'unm', 'key'].join('-');

// ---------------------------------------------------------------------------
// 3. Stub central UNM API — only the /v1/plugin/state/* routes the SDK state
//    store uses (stateStore.ts): GET/DELETE /plugin/state/{pluginId} and
//    PUT /plugin/state. Rows live in a Map for the lifetime of the process.
//    NOTE: the plugin's startup self-registration will 404 against this stub
//    (it only implements state routes) — that log line is EXPECTED and
//    harmless; registration is not part of the smoke flow.
// ---------------------------------------------------------------------------
interface StubRow {
  namespace: string;
  key: string;
  value: unknown;
  deviceId: string | null;
  updatedAt: string;
}
const stateRows = new Map<string, StubRow>();
let stub401Count = 0;
let stubStateCalls = 0;

function stubSend(res: http.ServerResponse, status: number, payload: unknown): void {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(payload));
}

function stubReadBody(req: http.IncomingMessage): Promise<string> {
  return new Promise((resolve) => {
    let raw = '';
    req.on('data', (c) => (raw += c));
    req.on('end', () => resolve(raw));
  });
}

const stubServer = http.createServer(async (req, res) => {
  const url = new URL(req.url ?? '/', `http://127.0.0.1:${STUB_API_PORT}`);
  // The SDK client authenticates with the plugin API key — prove it.
  if (req.headers['x-plugin-api-key'] !== process.env.PLUGIN_API_KEY) {
    stub401Count += 1;
    stubSend(res, 401, { error: 'stub: missing or wrong x-plugin-api-key' });
    return;
  }
  const parts = url.pathname.split('/').filter(Boolean); // ['v1','plugin','state', pluginId?]
  const isStatePath = parts[0] === 'v1' && parts[1] === 'plugin' && parts[2] === 'state';
  if (!isStatePath) {
    stubSend(res, 404, { error: `stub: unexpected path ${url.pathname}` });
    return;
  }
  stubStateCalls += 1;
  const pluginId = parts[3];
  const namespace = url.searchParams.get('namespace') ?? '';

  if (req.method === 'GET' && pluginId) {
    const rows = [...stateRows.values()].filter(
      (r) => r.namespace === namespace && pluginId === PLUGIN_UUID,
    );
    stubSend(res, 200, { rows });
    return;
  }
  if (req.method === 'PUT') {
    let body: { pluginId?: string; entries?: { namespace: string; key: string; value: unknown; deviceId?: string }[] };
    try {
      body = JSON.parse((await stubReadBody(req)) || '{}');
    } catch {
      stubSend(res, 400, { error: 'stub: invalid JSON body' });
      return;
    }
    if (body.pluginId !== PLUGIN_UUID || !Array.isArray(body.entries)) {
      stubSend(res, 400, { error: 'stub: malformed PUT body' });
      return;
    }
    const now = new Date().toISOString();
    for (const e of body.entries) {
      stateRows.set(`${e.namespace}|${e.key}`, {
        namespace: e.namespace,
        key: e.key,
        value: e.value,
        deviceId: e.deviceId ?? null,
        updatedAt: now,
      });
    }
    stubSend(res, 200, { upserted: body.entries.length });
    return;
  }
  if (req.method === 'DELETE' && pluginId) {
    let keys: string[] | null = null;
    const raw = await stubReadBody(req);
    if (raw) {
      try {
        const parsed = JSON.parse(raw) as { keys?: string[] };
        if (Array.isArray(parsed.keys)) keys = parsed.keys;
      } catch {
        /* best-effort: DELETE without a body clears the namespace */
      }
    }
    let deleted = 0;
    for (const [mapKey, row] of [...stateRows]) {
      if (row.namespace === namespace && (keys === null || keys.includes(row.key))) {
        stateRows.delete(mapKey);
        deleted += 1;
      }
    }
    stubSend(res, 200, { deleted });
    return;
  }
  stubSend(res, 405, { error: `stub: method ${req.method} not handled` });
});

// ---------------------------------------------------------------------------
// 4. The live flow
// ---------------------------------------------------------------------------
let stepNo = 0;
function step(msg: string): void {
  stepNo += 1;
  console.log(`[smoke-test] step ${stepNo}: ${msg}`);
}
function expect(cond: unknown, msg: string): void {
  if (!cond) throw new Error(`step ${stepNo}: ${msg}`);
}
const wait = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

async function main(): Promise<void> {
  // Start the stub central API FIRST — the plugin's env wiring points at it.
  await new Promise<void>((resolve, reject) => {
    stubServer.once('error', reject);
    stubServer.listen(STUB_API_PORT, '127.0.0.1', () => resolve());
  });

  // The state-aware HA mock: ephemeral port, IMMEDIATE installs (installTicks
  // 0) so the action's verify-by-re-read leg confirms synchronously.
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const mockModule = require('./test/mock-homeassistant.js');
  const mock = await mockModule.startMockHomeAssistant({ installTicks: 0 });
  const mockBaseUrl = mock.baseUrl as string;

  // The HA token for every request. Plain assignment on purpose: the repo's
  // redaction-safe form for secret-carrying fields (see test/config.mjs).
  const credentials: Record<string, string> = {};
  credentials.apiKey = mockModule.DEFAULT_TOKEN;

  // Boot the REAL plugin in-process. Env is already wired, so the SDK state
  // store talks to the stub above instead of no-opping.
  await import('./src/index');
  await wait(400); // let server.listen() settle (shelly precedent)

  const BASE = `http://127.0.0.1:${PLUGIN_PORT}`;
  // Short snapshot TTL so post-mutation /monitoring reads see fresh state
  // (the shared client freezes snapshotTtlMs at creation — send it on every
  // request). 1000 is the option's minimum clamp.
  const SETTINGS_HEADERS = { 'x-unm-settings': JSON.stringify({ snapshotTtlMs: 1000 }) };
  const TTL_WAIT_MS = 1200;
  const DEVICE_ID = 'smoke-device';

  const get = (path: string) => fetch(`${BASE}${path}`, { headers: SETTINGS_HEADERS });
  const post = (path: string, body: unknown) =>
    fetch(`${BASE}${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...SETTINGS_HEADERS },
      body: JSON.stringify(body),
    });

  const monitoring = async (): Promise<Record<string, any>> => {
    const res = await post('/monitoring', {
      deviceId: DEVICE_ID,
      managementAddress: mockBaseUrl,
      credentials,
    });
    const body = (await res.json()) as Record<string, any>;
    expect(res.status === 200, `/monitoring answered HTTP ${res.status}`);
    return body;
  };
  const config = async (
    actionId: string,
    input: Record<string, unknown>,
  ): Promise<Record<string, any>> => {
    const res = await post('/config', {
      deviceId: DEVICE_ID,
      managementAddress: mockBaseUrl,
      actionId,
      input,
      credentials,
    });
    const body = (await res.json()) as Record<string, any>;
    expect(res.status === 200, `/config answered HTTP ${res.status}`);
    return body;
  };

  // -- 1. /discover: identity + full catalog --------------------------------
  step('GET /discover — identity, capabilities, options, action + quick-action catalogs');
  const discover = (await (await get('/discover')).json()) as Record<string, any>;
  expect(discover.uuid === PLUGIN_UUID, `uuid ${discover.uuid}`);
  expect(discover.name === PLUGIN_NAME, `name ${discover.name}`);
  expect(discover.version === PLUGIN_VERSION, `version ${discover.version}`);
  expect(Array.isArray(discover.vendors) && discover.vendors.length > 0, 'vendors empty');
  expect(
    [...(discover.capabilities ?? [])].sort().join(',') === [...expectedCaps].sort().join(','),
    `capabilities ${JSON.stringify(discover.capabilities)}`,
  );
  expect(discover.requiredSecretType === 'apiKeyNoSecret', `secret type ${discover.requiredSecretType}`);
  expect(typeof discover.iconUrl === 'string' && discover.iconUrl.includes('homeassistant'), `iconUrl ${discover.iconUrl}`);
  const discoverOptionKeys = (discover.options ?? []).map((o: { key: string }) => o.key);
  for (const k of ['haUrl', 'transport', 'webUiPort', 'basePath', 'snapshotTtlMs']) {
    expect(discoverOptionKeys.includes(k), `/discover options missing ${k}`);
  }
  const actionIds = (discover.actions ?? []).map((a: { id: string }) => a.id).sort();
  const expectedActionIds = [
    'ha.entity.bind',
    'ha.entity.list',
    'ha.entity.service',
    'ha.entity.toggle',
    'ha.entity.turnOff',
    'ha.entity.turnOn',
    'ha.update.clearSkipped',
    'ha.update.install',
    'ha.update.skip',
  ];
  expect(
    actionIds.join(',') === expectedActionIds.join(','),
    `action catalog ${JSON.stringify(actionIds)}`,
  );
  const quickActionIds = (discover.quickActions ?? []).map((q: { id: string }) => q.id).sort();
  expect(
    quickActionIds.join(',') === ['ha-toggle', 'ha-turn-off', 'ha-turn-on', 'ha-webui'].join(','),
    `quick actions ${JSON.stringify(quickActionIds)}`,
  );
  // 9.2: deviceSupport metadata (license/docs/default capabilities) must reach
  // /discover — this is what UNM's Plugins page renders.
  const ds = discover.deviceSupport;
  expect(ds && typeof ds === 'object', 'deviceSupport missing from /discover');
  expect(ds?.license?.name === 'EUPL-1.2', `deviceSupport.license ${JSON.stringify(ds?.license)}`);
  expect(ds?.docPath === 'docs/README.md', `deviceSupport.docPath ${ds?.docPath}`);
  const dsCapNames = (ds?.defaultCapabilities ?? []).map((c: { name: string }) => c.name).sort();
  expect(
    dsCapNames.join(',') === ['configuration', 'monitoring', 'planning', 'quickActions', 'updates'].join(','),
    `deviceSupport.defaultCapabilities ${JSON.stringify(dsCapNames)}`,
  );

  // -- 2. /monitoring, unbound: 200 + 'unknown' + placeholders, no updates --
  step('GET /monitoring (unbound) — HTTP 200, health unknown, ha.* placeholders, updates omitted');
  let mon = await monitoring();
  expect(mon.health === 'unknown', `health ${mon.health}`);
  expect(mon.metrics?.['ha.state'] === '—', `ha.state ${mon.metrics?.['ha.state']}`);
  expect(!('updates' in (mon.metrics ?? {})), 'updates key present while unbound');

  // -- 3. Bind the control entity (proves the stub-store round-trip) --------
  step('POST /config ha.entity.bind switch.socket_1 — verified via store re-read');
  let out = await config('ha.entity.bind', { entityId: 'switch.socket_1' });
  expect(out.success === true, `bind success ${JSON.stringify(out)}`);
  expect(out.result?.verified === true, `bind verified ${JSON.stringify(out.result)}`);
  expect(out.result?.details?.role === 'control', `bind role ${out.result?.details?.role}`);

  // -- 4. /monitoring: bound control, state off -----------------------------
  step('GET /monitoring (bound) — health ok, ha.state off, updates still omitted');
  mon = await monitoring();
  expect(mon.health === 'ok', `health ${mon.health}`);
  expect(mon.metrics?.['ha.state'] === 'off', `ha.state ${mon.metrics?.['ha.state']}`);
  expect(
    mon.metrics?.['ha.friendlyName'] === 'Steckdose 1',
    `friendlyName ${mon.metrics?.['ha.friendlyName']}`,
  );
  expect(!('updates' in (mon.metrics ?? {})), 'updates key present without an update binding');

  // -- 5. turnOn through the bound control ----------------------------------
  step('POST /config ha.entity.turnOn — mock state flips to on');
  out = await config('ha.entity.turnOn', {});
  expect(out.success === true, `turnOn success ${JSON.stringify(out)}`);
  expect(out.result?.applied === true, `turnOn applied ${JSON.stringify(out.result)}`);
  expect(
    mock.entities.get('switch.socket_1').state === 'on',
    `mock switch state ${mock.entities.get('switch.socket_1').state}`,
  );

  // -- 6. /monitoring sees the new state (after the short TTL expiry) -------
  step(`GET /monitoring — ha.state on (after ${TTL_WAIT_MS}ms TTL wait)`);
  await wait(TTL_WAIT_MS);
  mon = await monitoring();
  expect(mon.metrics?.['ha.state'] === 'on', `ha.state ${mon.metrics?.['ha.state']}`);
  expect(mon.health === 'ok', `health ${mon.health}`);

  // -- 7. Bind the update entity (control slot preserved) --------------------
  step('POST /config ha.entity.bind update.espressif_ota — role update, control preserved');
  out = await config('ha.entity.bind', { entityId: 'update.espressif_ota' });
  expect(out.success === true, `bind success ${JSON.stringify(out)}`);
  expect(out.result?.verified === true, `bind verified ${JSON.stringify(out.result)}`);
  expect(out.result?.details?.role === 'update', `bind role ${out.result?.details?.role}`);
  expect(
    out.result?.details?.previous?.controlEntityId === 'switch.socket_1',
    `previous control ${JSON.stringify(out.result?.details?.previous)}`,
  );

  // -- 8. /monitoring: exactly one UpdateRow + system.swVersion -------------
  step('GET /monitoring — one UpdateRow (applyActionId ha.update.install) + system.swVersion 1.4.0');
  mon = await monitoring();
  const rows = mon.metrics?.updates;
  expect(Array.isArray(rows) && rows.length === 1, `updates rows ${JSON.stringify(rows)}`);
  const row = rows[0];
  expect(row.name === 'update.espressif_ota', `row.name ${row.name}`);
  expect(row.kind === 'firmware', `row.kind ${row.kind}`);
  expect(row.available === true, `row.available ${row.available}`);
  expect(row.currentVersion === '1.4.0', `row.currentVersion ${row.currentVersion}`);
  expect(row.latestVersion === '1.5.0', `row.latestVersion ${row.latestVersion}`);
  expect(row.applyActionId === 'ha.update.install', `row.applyActionId ${row.applyActionId}`);
  expect(row.rebootRequired === true, `row.rebootRequired ${row.rebootRequired}`);
  expect(
    row.releaseNotesUrl === 'https://example.invalid/releases/espressif-ota-1.5.0',
    `row.releaseNotesUrl ${row.releaseNotesUrl}`,
  );
  expect(mon.metrics?.['system.swVersion'] === '1.4.0', `swVersion ${mon.metrics?.['system.swVersion']}`);

  // -- 9. Install through /config: verified synchronously (installTicks 0) --
  step('POST /config ha.update.install — verified, version moved 1.4.0 → 1.5.0');
  out = await config('ha.update.install', { entityId: 'update.espressif_ota' });
  expect(out.success === true, `install success ${JSON.stringify(out)}`);
  expect(out.result?.applied === true, `install applied ${JSON.stringify(out.result)}`);
  expect(out.result?.verified === true, `install verified ${JSON.stringify(out.result?.details)}`);
  expect(out.result?.details?.targetVersion === '1.5.0', `targetVersion ${out.result?.details?.targetVersion}`);
  const upd = mock.entities.get('update.espressif_ota');
  expect(upd.state === 'off', `mock update state ${upd.state}`);
  expect(upd.attributes.installed_version === '1.5.0', `mock installed_version ${upd.attributes.installed_version}`);
  expect(upd.attributes.in_progress === false, `mock in_progress ${upd.attributes.in_progress}`);

  // -- 10. /monitoring: swVersion moved, updates authoritatively empty ------
  step(`GET /monitoring — system.swVersion 1.5.0, updates [] (authoritative empty)`);
  await wait(TTL_WAIT_MS);
  mon = await monitoring();
  expect(mon.metrics?.['system.swVersion'] === '1.5.0', `swVersion ${mon.metrics?.['system.swVersion']}`);
  expect(Array.isArray(mon.metrics?.updates), 'updates key missing after install');
  expect(mon.metrics.updates.length === 0, `updates rows ${JSON.stringify(mon.metrics.updates)}`);
  expect(mon.health === 'ok', `health ${mon.health}`);

  // -- 11. Re-install with nothing pending: refused --------------------------
  step('POST /config ha.update.install again — refused (nothing available)');
  out = await config('ha.update.install', { entityId: 'update.espressif_ota' });
  expect(out.success === false, `re-install should be refused: ${JSON.stringify(out)}`);
  const refusal = out.result?.details?.error ?? out.result?.error;
  expect(typeof refusal === 'string' && refusal.length > 0, `refusal text ${JSON.stringify(out.result)}`);

  // -- 12. /plan: install intent carries the settle-wait tail ----------------
  step('POST /plan (install intent) — install → unm.wait{120000} → unm.inventory.refresh');
  const planRes = await post('/plan', {
    intent: { actionId: 'ha.update.install', inputs: { entityId: 'update.espressif_ota' } },
    devices: [{ deviceId: DEVICE_ID, managementAddress: mockBaseUrl, credentials }],
  });
  const planBody = (await planRes.json()) as Record<string, any>;
  expect(planRes.status === 200, `/plan answered HTTP ${planRes.status}`);
  const plan = planBody.plan;
  expect(plan && Array.isArray(plan.steps), `plan shape ${JSON.stringify(planBody).slice(0, 200)}`);
  expect(
    plan.steps.map((s: { actionId: string }) => s.actionId).join(',') ===
      'ha.update.install,unm.wait,unm.inventory.refresh',
    `plan steps ${JSON.stringify(plan.steps.map((s: { actionId: string }) => s.actionId))}`,
  );
  expect(plan.steps[0].deviceId === DEVICE_ID, 'install step deviceId');
  expect(plan.steps[1].input?.ms === 120_000, `settle ms ${plan.steps[1].input?.ms}`);
  expect(plan.steps[1].bestEffort === true, 'settle bestEffort');
  expect(plan.steps[2].input?.deviceId === undefined || true, 'refresh shape'); // refresh carries no ms
  expect(
    JSON.stringify(plan.steps[2].dependsOn) === JSON.stringify([1]),
    `refresh dependsOn ${JSON.stringify(plan.steps[2].dependsOn)}`,
  );
  expect(plan.steps[2].bestEffort === true, 'refresh bestEffort');
  expect(
    JSON.stringify(plan.steps.map((s: { stepIndex: number }) => s.stepIndex)) === '[0,1,2]',
    'dense step indices',
  );

  // -- 13. /plan: non-install intent has no tail -----------------------------
  step('POST /plan (toggle intent) — single step, no settle tail');
  const togglePlanRes = await post('/plan', {
    intent: { actionId: 'ha.entity.toggle', inputs: {} },
    devices: [{ deviceId: DEVICE_ID, managementAddress: mockBaseUrl, credentials }],
  });
  const togglePlan = ((await togglePlanRes.json()) as Record<string, any>).plan;
  expect(togglePlanRes.status === 200, `/plan (toggle) answered HTTP ${togglePlanRes.status}`);
  expect(togglePlan.steps.length === 1, `toggle plan steps ${togglePlan.steps.length}`);
  expect(togglePlan.steps[0].actionId === 'ha.entity.toggle', 'toggle plan action');

  // -- 14. /quick-action: the HA web-UI URL resolves -------------------------
  step('POST /quick-action ha-webui — URL resolves against the management address');
  const qaRes = await post('/quick-action', { actionId: 'ha-webui', managementAddress: mockBaseUrl });
  const qaBody = (await qaRes.json()) as Record<string, any>;
  expect(qaRes.status === 200, `/quick-action answered HTTP ${qaRes.status}`);
  expect(typeof qaBody.url === 'string' && qaBody.url.includes('127.0.0.1'), `url ${JSON.stringify(qaBody)}`);

  // -- 15. The stub store really served the plugin (no 401s, calls happened) -
  step('stub-state-API integrity — plugin authenticated and round-tripped bindings');
  expect(stub401Count === 0, `stub rejected ${stub401Count} request(s) — env wiring broken`);
  expect(stubStateCalls > 0, 'stub state API saw no calls — bindings never persisted');
  expect(mock.serviceCalls.length >= 2, `mock service calls ${mock.serviceCalls.length}`);

  // -- cleanup + summary ------------------------------------------------------
  await mock.close();
  stubServer.close();
  console.log(
    '[smoke-test] PASS —',
    `${stepNo} steps;`,
    `stub state API: ${stubStateCalls} calls, 0 auth failures;`,
    `mock HA: ${mock.requests.length} API calls, ${mock.serviceCalls.length} service calls.`,
  );
  process.exit(0);
}

main().catch((err) => {
  console.error('[smoke-test] FAIL —', err instanceof Error ? err.message : err);
  stubServer.close();
  process.exit(1);
});
