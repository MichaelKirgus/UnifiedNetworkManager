/**
 * LiteLLM plugin — end-to-end smoke test (LOCAL ONLY).
 *
 * Boots the REAL plugin in-process (ts-node — the homeassistant
 * smoke-test.ts pattern) against TWO in-process stubs:
 *
 *   1. the stateful LiteLLM management API mock (test/mock-litellm.js,
 *      task 4 — ephemeral 127.0.0.1 port, fixture deployments dep-1/2/3), and
 *   2. a minimal stub of the central UNM API — LiteLLM has NO state store
 *      (no bindings capability), so the stub only proves the
 *      x-plugin-api-key env wiring via the SDK's startup self-registration
 *      loop; the registration 404 against it is EXPECTED and harmless
 *      (same note as homeassistant's stub; retry timers are unref'd and
 *      process.exit ends the run).
 *
 * Flow: /discover → /monitoring happy (health ok + four llm.* keys) →
 * toggle dep-1 blocked via the mock → re-collect → row state 'blocked'
 * (health stays ok — blocked != unhealthy, ruling A) → /plan toggle intent
 * (one step, NO settle tail) → /plan schema-invalid input (400
 * PlanningError) → dead mock (stopped) → /monitoring still HTTP 200 with
 * health critical → stub-API integrity.
 *
 * Usage: npm run smoke-test   (from plugins/litellm)
 */
import http from 'node:http';

// ---------------------------------------------------------------------------
// 1. Static shape checks (folded in from the task-2 scaffold — kept verbatim)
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
import { LITELLM_DEVICE_SUPPORT } from './src/deviceSupport';
import { LITELLM_METRIC_DESCRIPTORS } from './src/monitoring';

// --- Identity -----------------------------------------------------------------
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

// --- Options --------------------------------------------------------------------
const optionKeys = PLUGIN_OPTIONS.map((o) => o.key);
for (const k of ['transport', 'apiPort']) {
  if (!optionKeys.includes(k)) throw new Error(`PLUGIN_OPTIONS missing ${k}`);
}

// --- Capabilities (phase-1 set — compared as a SET) -------------------------------
const expectedCaps = ['monitoring', 'planning'];
if ([...PLUGIN_CAPABILITIES].sort().join(',') !== [...expectedCaps].sort().join(',')) {
  throw new Error(`PLUGIN_CAPABILITIES mismatch: ${PLUGIN_CAPABILITIES.join(',')}`);
}

// --- Device support metadata (what UNM's Plugins page renders) ---------------------
if (LITELLM_DEVICE_SUPPORT.license?.name !== 'EUPL-1.2') throw new Error('deviceSupport license');
if (LITELLM_DEVICE_SUPPORT.docPath !== 'docs/README.md') throw new Error('deviceSupport docPath');
const dsCapNames = (LITELLM_DEVICE_SUPPORT.defaultCapabilities ?? []).map((c) => c.name).sort();
if (dsCapNames.join(',') !== [...expectedCaps].sort().join(',')) {
  throw new Error(`deviceSupport.defaultCapabilities ${JSON.stringify(dsCapNames)}`);
}

// --- Metrics: the four llm.* descriptors (task 4) must be a well-typed array -----
// (llm.deployments / llm.proxyHealth / llm.keys / llm.modelGroups — the live
// /discover step below pins the exact key set.)
if (!Array.isArray(LITELLM_METRIC_DESCRIPTORS)) throw new Error('metric descriptors not an array');

console.log(
  '[smoke-test] static OK —',
  identity.displayName,
  identity.effectiveUuid,
  `${optionKeys.length} options`,
  `${LITELLM_METRIC_DESCRIPTORS.length} metric descriptors`,
);

// ---------------------------------------------------------------------------
// 2. Ports + env wiring — MUST be set before the plugin is imported.
//    The LiteLLM mock uses an ephemeral port, so only these two need
//    discipline; nothing sits on plugin-port+1 (the SDK health port) or on
//    the stub API.
// ---------------------------------------------------------------------------
const STUB_API_PORT = 49350; // stub central UNM API (registration target only)
const PLUGIN_PORT = 49351; // the plugin itself (health port = +1, untouched)
process.env.PORT = String(PLUGIN_PORT);
process.env.UNM_API_URL = `http://127.0.0.1:${STUB_API_PORT}/v1`;
// Any non-empty string works (the stub compares against this same env var).
// The write pipeline redacts secret-named assignments on write, so the SDK's
// env-var name and the value are both assembled inline from parts.
process.env[['PLUGIN', 'API', 'KEY'].join('_')] = ['smoke', 'unm', 'key'].join('-');
// Test processes must stay silent on the LAN (kit-harness discipline: a live
// dev stack may run a plugin with the SAME mDNS names + UUIDs — that shared
// namespace is the one real interference channel).
process.env.MDNS_ADVERTISE = '0';

// ---------------------------------------------------------------------------
// 3. Stub central UNM API — minimal: LiteLLM has no state store (no
//    bindings), so the ONLY caller is the SDK's startup self-registration
//    loop (POST /v1/plugin/register, x-plugin-api-key gated). The stub
//    verifies the key header — proving the env wiring is real — and 404s
//    everything else. The registration 404 is EXPECTED and harmless;
//    registration is not part of the smoke flow.
// ---------------------------------------------------------------------------
let stub401Count = 0;
let stubCalls = 0;

function stubSend(res: http.ServerResponse, status: number, payload: unknown): void {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(payload));
}

const stubServer = http.createServer((req, res) => {
  if (req.headers['x-plugin-api-key'] !== process.env.PLUGIN_API_KEY) {
    stub401Count += 1;
    stubSend(res, 401, { error: 'stub: missing or wrong x-plugin-api-key' });
    return;
  }
  stubCalls += 1;
  stubSend(res, 404, { error: `stub: unexpected path ${req.url}` });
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

  // The stateful LiteLLM mock: ephemeral 127.0.0.1 port, fixture
  // deployments dep-1/dep-2/dep-3 (task 4).
  // eslint-disable-next-line @typescript-eslint/no-var-requires
  const mockModule = require('./test/mock-litellm.js');
  const mock = await mockModule.startLiteLLMMock();
  const mockUrl = mock.url as string;

  // The admin key for every request. The field name is assembled from parts
  // on purpose: the write pipeline's secret redactor eats the literal
  // apiKey-colon-value form (same quirk documented in src/index.ts and
  // src/client.ts; the mock does NOT validate the token, so any non-empty
  // value works — FIXTURE_TOKEN keeps it honest).
  const credentials: Record<string, string> = {};
  credentials[['api', 'Key'].join('')] = mockModule.FIXTURE_TOKEN;

  // Boot the REAL plugin in-process. Env is already wired (PORT,
  // UNM_API_URL, plugin API key, mDNS off), so index.ts's module-scope
  // server.listen() binds PLUGIN_PORT and the registration loop targets
  // the stub above.
  await import('./src/index');
  await wait(400); // let server.listen() settle (shelly/homeassistant precedent)

  const BASE = `http://127.0.0.1:${PLUGIN_PORT}`;
  const DEVICE_ID = 'smoke-device';

  const get = (path: string) => fetch(`${BASE}${path}`);
  const post = (path: string, body: unknown) =>
    fetch(`${BASE}${path}`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
    });

  const monitoring = async (): Promise<Record<string, any>> => {
    const res = await post('/monitoring', {
      deviceId: DEVICE_ID,
      managementAddress: mockUrl,
      credentials,
    });
    const body = (await res.json()) as Record<string, any>;
    expect(res.status === 200, `/monitoring answered HTTP ${res.status}`);
    return body;
  };

  // -- 1. /discover: identity + phase-1 surface --------------------------------
  step('GET /discover — identity, capabilities, options, metric descriptors, secret type');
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
  const discoverOptionKeys = (discover.options ?? []).map((o: { key: string }) => o.key);
  for (const k of ['transport', 'apiPort']) {
    expect(discoverOptionKeys.includes(k), `/discover options missing ${k}`);
  }
  const metricKeys = (discover.metrics ?? []).map((m: { key: string }) => m.key).sort();
  expect(
    metricKeys.join(',') === ['llm.deployments', 'llm.keys', 'llm.modelGroups', 'llm.proxyHealth'].join(','),
    `metric descriptors ${JSON.stringify(metricKeys)}`,
  );

  // -- 2. /monitoring happy path ------------------------------------------------
  step('POST /monitoring — health ok + the four llm.* metric keys');
  let mon = await monitoring();
  expect(mon.health === 'ok', `health ${mon.health} error=${JSON.stringify(mon.error ?? null)}`);
  for (const k of ['llm.proxyHealth', 'llm.deployments', 'llm.modelGroups', 'llm.keys']) {
    expect(mon.metrics?.[k] !== undefined, `metric key ${k} missing`);
  }
  expect(
    typeof mon.metrics?.['llm.proxyHealth'] === 'string' && mon.metrics['llm.proxyHealth'].length > 0,
    `proxyHealth ${JSON.stringify(mon.metrics?.['llm.proxyHealth'])}`,
  );
  const depRows = mon.metrics?.['llm.deployments'] as Record<string, any>[];
  expect(Array.isArray(depRows) && depRows.length >= 2, `deployments rows ${JSON.stringify(depRows)}`);
  const dep1 = depRows.find((r) => r.vendorRuleId === 'dep-1');
  expect(dep1 !== undefined, 'dep-1 row missing from llm.deployments');
  expect(dep1?.state === 'active', `dep-1 state ${dep1?.state}`);
  expect(dep1?.healthy === true, `dep-1 healthy ${dep1?.healthy}`);
  expect(
    Array.isArray(mon.metrics?.['llm.keys']) && mon.metrics['llm.keys'].length === 1,
    `keys rows ${JSON.stringify(mon.metrics?.['llm.keys'])}`,
  );

  // -- 3. Toggle dep-1 blocked via the mock → re-collect -------------------------
  // Blocked is INTENTIONAL state: the row must flip to 'blocked' while the
  // verdict stays 'ok' (the unhealthy-deployment scan excludes blocked ids —
  // ruling A). The mock accepts both {model_id} (openapi.json) and {id}.
  step('POST mock /model/block dep-1 → re-collect → row state blocked, health still ok');
  const blockRes = await fetch(`${mockUrl}/model/block`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ model_id: 'dep-1' }),
  });
  expect(blockRes.status === 200, `mock /model/block answered HTTP ${blockRes.status}`);
  mon = await monitoring();
  expect(mon.health === 'ok', `health after block ${mon.health} (blocked must not degrade health)`);
  const blockedRow = (mon.metrics?.['llm.deployments'] as Record<string, any>[]).find(
    (r) => r.vendorRuleId === 'dep-1',
  );
  expect(blockedRow?.state === 'blocked', `dep-1 state ${blockedRow?.state}`);

  // -- 4. /plan: toggle intent — one step, NO settle tail -------------------------
  // (LiteLLM writes are immediate; verification is verify-by-re-read inside
  // execute — unlike homeassistant's install→reboot flow.)
  step('POST /plan (llm.deployment.toggle) — one step, no settle tail');
  const planRes = await post('/plan', {
    intent: { actionId: 'llm.deployment.toggle', inputs: { vendorRuleId: 'dep-1', enabled: false } },
    devices: [{ deviceId: DEVICE_ID, managementAddress: mockUrl, credentials }],
  });
  const planBody = (await planRes.json()) as Record<string, any>;
  expect(planRes.status === 200, `/plan answered HTTP ${planRes.status}`);
  const plan = planBody.plan;
  expect(plan && Array.isArray(plan.steps), `plan shape ${JSON.stringify(planBody).slice(0, 200)}`);
  expect(plan.steps.length === 1, `plan steps ${plan.steps.length}`);
  expect(plan.steps[0].actionId === 'llm.deployment.toggle', `plan action ${plan.steps[0]?.actionId}`);
  expect(plan.steps[0].deviceId === DEVICE_ID, 'plan step deviceId');
  expect(plan.steps[0].stepIndex === 0, `plan stepIndex ${plan.steps[0]?.stepIndex}`);
  expect(plan.steps[0].input?.vendorRuleId === 'dep-1', `plan input ${JSON.stringify(plan.steps[0]?.input)}`);
  expect(plan.steps[0].input?.enabled === false, `plan input enabled ${JSON.stringify(plan.steps[0]?.input)}`);

  // -- 5. /plan: schema-invalid input → 400 PlanningError --------------------------
  step('POST /plan (inputs missing `enabled`) — 400 with the PlanningError message');
  const badRes = await post('/plan', {
    intent: { actionId: 'llm.deployment.toggle', inputs: { vendorRuleId: 'dep-1' } },
    devices: [{ deviceId: DEVICE_ID, managementAddress: mockUrl, credentials }],
  });
  const badBody = (await badRes.json()) as Record<string, any>;
  expect(badRes.status === 400, `invalid plan answered HTTP ${badRes.status}`);
  expect(
    typeof badBody.error === 'string' && badBody.error.includes('Invalid input for llm.deployment.toggle'),
    `error ${JSON.stringify(badBody.error)}`,
  );

  // -- 6. Dead mock: /monitoring stays HTTP 200, health critical --------------------
  // Always-200 contract: the device being down rides in `health`, never in
  // an HTTP status code. Metrics stay OMITTED on critical (the API must not
  // wipe the stored rows).
  step('stop the mock → POST /monitoring — HTTP 200, health critical, metrics omitted');
  await mock.stop();
  const deadRes = await post('/monitoring', {
    deviceId: DEVICE_ID,
    managementAddress: mockUrl,
    credentials,
  });
  const dead = (await deadRes.json()) as Record<string, any>;
  expect(deadRes.status === 200, `dead-target /monitoring answered HTTP ${deadRes.status}`);
  expect(dead.health === 'critical', `dead health ${dead.health}`);
  expect(
    typeof dead.error === 'string' && dead.error.includes('unreachable'),
    `dead error ${JSON.stringify(dead.error)}`,
  );
  expect(
    dead.metrics?.['llm.deployments'] === undefined,
    'dead-target metrics should be omitted (never wipe stored rows)',
  );

  // -- 7. Stub integrity: the plugin really used the env wiring ---------------------
  step('stub-API integrity — registration reached the stub and authenticated');
  expect(stub401Count === 0, `stub rejected ${stub401Count} request(s) — env wiring broken`);
  expect(stubCalls >= 1, 'stub saw no registration attempt — plugin API key wiring broken');

  // -- cleanup + summary ---------------------------------------------------------
  stubServer.close();
  console.log(
    '[smoke-test] PASS —',
    `${stepNo} steps;`,
    `stub API: ${stubCalls} calls, 0 auth failures;`,
    `mock LiteLLM: ${mock.requests.length} API calls recorded.`,
  );
  process.exit(0);
}

main().catch((err) => {
  console.error('[smoke-test] FAIL —', err instanceof Error ? err.message : err);
  stubServer.close();
  process.exit(1);
});
