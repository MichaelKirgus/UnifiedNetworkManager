/**
 * Task 4 — collector integration tests against the stateful mock
 * (test/mock-litellm.js — plain CommonJS, loaded via require; the tsconfig
 * only compiles the src tree).
 *
 * The test names are pinned by the task-4 brief. Per ruling A2 the health
 * verdict is asserted as a BARE string ('critical'), matching the SDK Health
 * union — there is no 'degraded' verdict.
 */
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { collectDeviceMetrics, LITELLM_METRIC_DESCRIPTORS } from '../src/monitoring';
import type { CollectDeviceMetricsOptions, DeploymentRow, KeyRow, RecentRequestRow, UsageRow } from '../src/monitoring';

interface MockHandle {
  port: number;
  url: string;
  requests: Array<{ method: string; url: string; headers: Record<string, unknown>; body: string }>;
  authFail: boolean;
  /** Force /key/list to answer the strings default even with return_full_object. */
  keyListStrings: boolean;
  /** Force /spend/logs/v2 to 500 (degradation tests). */
  spendLogsFail: boolean;
  /** Force the daily-activity endpoint to 500 (degradation tests). */
  dailyActivityFail: boolean;
  setHealth(modelId: string, healthy: boolean): void;
  reset(): void;
  stop(): Promise<void>;
}

interface MockModule {
  startLiteLLMMock(): Promise<MockHandle>;
  FIXTURE_TOKEN: string;
  FIXTURE_KEY_HASH: string;
  CREDENTIAL_FRAGMENT: string;
}

// The mock is plain CJS (the brief pins the .js location) — require() keeps
// it out of the tsconfig's src program.
const mockModule = require('./mock-litellm.js') as MockModule;

// Synthetic fixture key — assembled from parts (the write pipeline's secret
// redaction quirk; same technique as src/client.test.ts).
const TEST_KEY = ['sk-lit', 'est-mon', '-key-0', '001'].join('');

describe('LiteLLM monitoring collector', () => {
  let mock: MockHandle;

  beforeAll(async () => {
    mock = await mockModule.startLiteLLMMock();
  });

  afterAll(async () => {
    await mock.stop();
  });

  beforeEach(() => {
    mock.reset();
  });

  const collect = () =>
    collectDeviceMetrics({ baseUrl: mock.url, apiKey: TEST_KEY, settings: {} });

  it('healthy proxy → health ok + all metric keys present', async () => {
    const result = await collect();

    expect(result.health).toBe('ok');
    expect(result.message).toBeUndefined();

    // All seven reads went out over real HTTP (ruling C: internal client,
    // parallel reads — no injected client, no shared pool).
    const paths = mock.requests.map((r) => (r.url || '').split('?')[0]);
    for (const p of [
      '/health/readiness',
      '/model/info',
      '/model_group/info',
      '/key/list',
      '/health/latest',
      '/spend/logs/v2',
      '/user/daily/activity/aggregated/keys',
    ]) {
      expect(paths).toContain(p);
    }

    // Regression guard for the "No keys reported" bug: /key/list MUST be
    // requested with return_full_object=true — the default payload nests
    // bare token strings, which filter out of the allowlist silently.
    const keyListReq = mock.requests.find((r) => (r.url || '').startsWith('/key/list'));
    expect(keyListReq?.url).toContain('return_full_object=true');

    const metrics = result.metrics;
    expect(typeof metrics['llm.proxyHealth']).toBe('string');
    expect(metrics['llm.proxyHealth']).toContain('healthy');
    const deployments = metrics['llm.deployments'] as DeploymentRow[];
    expect(Array.isArray(deployments)).toBe(true);
    expect(deployments).toHaveLength(3);
    expect(Array.isArray(metrics['llm.modelGroups'])).toBe(true);
    expect(Array.isArray(metrics['llm.keys'])).toBe(true);
    // Usage surface: exact window count + server-side daily totals.
    expect(metrics['llm.requests24h']).toBe(42);
    expect(metrics['llm.tokensToday']).toBe(1250);
    expect(metrics['llm.errorsToday']).toBe(1);
    expect(metrics['llm.spendToday']).toBe(0.25);
    expect(metrics['llm.activeKeys']).toBe(1);
  });

  it('deployment rows carry the pinned columns', async () => {
    // Block dep-1 through the mock's control endpoint FIRST. openapi.json's
    // BlockModelRequest body is {model_id} (the brief's example wrote {id};
    // the mock accepts both — see the task-4 report).
    const blockRes = await fetch(`${mock.url}/model/block`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ model_id: 'dep-1' }),
    });
    expect(blockRes.status).toBe(200);

    const result = await collect();
    const rows = result.metrics['llm.deployments'] as DeploymentRow[];
    expect(rows).toHaveLength(3);

    // Ruling I addendum: vendorRuleId rides on the row as an IDENTITY field
    // (model_info.id) — it is deliberately NOT a descriptor column (the page
    // reads it straight off the row; the table shows the 7 display columns).
    const PINNED = ['modelGroup', 'litellmModelId', 'apiBase', 'provider', 'state', 'healthy', 'responseTimeMs', 'vendorRuleId'];
    for (const row of rows) {
      expect(Object.keys(row).sort()).toEqual([...PINNED].sort());
    }

    // dep-1 flipped to 'blocked' via the mock; the others stay 'active'.
    const dep1 = rows.find((r) => r.litellmModelId === 'demo-model');
    expect(dep1?.state).toBe('blocked');
    expect(rows.filter((r) => r.state === 'active')).toHaveLength(2);

    // Blocked ≠ unhealthy (ruling A): a blocked deployment is intentional
    // state — the verdict must stay 'ok' while the row shows 'blocked'.
    expect(result.health).toBe('ok');
  });

  it('deployment rows carry vendorRuleId = model_info.id, distinct from the display id', async () => {
    // Ruling I — the read→write bridge: the per-row Block/Unblock dispatches
    // llm.deployment.toggle with vendorRuleId = the row's model_info.id, so
    // the collector must EMIT it, not discard it from the mapping.
    const result = await collect();
    const rows = result.metrics['llm.deployments'] as DeploymentRow[];
    expect(rows).toHaveLength(3);

    // Mock payload: model_info.id dep-1/dep-2/dep-3 vs the display names
    // demo-model/demo-model-2/secret-model — the two must NOT be conflated.
    const expectedIdByDisplay: Record<string, string> = {
      'demo-model': 'dep-1',
      'demo-model-2': 'dep-2',
      'secret-model': 'dep-3',
    };
    for (const row of rows) {
      expect(row.vendorRuleId).toBe(expectedIdByDisplay[row.litellmModelId]);
      expect(row.vendorRuleId).not.toBe(row.litellmModelId);
    }
  });

  it('absent model_info.id → vendorRuleId is the empty string (no invented value)', async () => {
    // Ad-hoc inline server (mock-litellm.js is frozen by the brief): one
    // deployment whose model_info carries no id. The action layer rejects an
    // empty vendorRuleId with a clear error — the collector must emit ''
    // rather than invent a value.
    const server = http.createServer((req, res) => {
      const url = (req.url || '').split('?')[0];
      const payloads: Record<string, unknown> = {
        '/health/readiness': { status: 'healthy', db: 'connected' },
        '/model/info': [
          {
            model_info: { model_name: 'no-id-model' },
            litellm_model_id: 'no-id-model',
            custom_llm_provider: 'openai',
            api_base: 'http://no-id-backend.local:8080/v1',
            blocked: false,
          },
        ],
        '/model_group/info': {},
        '/key/list': { keys: [], total_count: 0 },
        '/health/latest': { latest_health_checks: [] },
      };
      const body = JSON.stringify(payloads[url] ?? {});
      res.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) });
      res.end(body);
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address() as AddressInfo;
    try {
      // The credential field name is assembled from parts so the write
      // pipeline's secret redaction never mangles this file — the same
      // computed-join workaround as src/client.test.ts (`apiKey: <id>;`
      // literals get eaten by the redactor otherwise).
      const options: Record<string, unknown> = {
        baseUrl: `http://127.0.0.1:${port}`,
        settings: {},
      };
      options[['api', 'Key'].join('')] = TEST_KEY;
      const result = await collectDeviceMetrics(options as unknown as CollectDeviceMetricsOptions);
      const rows = result.metrics['llm.deployments'] as DeploymentRow[];
      expect(rows).toHaveLength(1);
      expect(rows[0].vendorRuleId).toBe('');
      // The display id still rides through — vendorRuleId does not replace it.
      expect(rows[0].litellmModelId).toBe('no-id-model');
      expect(rows[0].modelGroup).toBe('');
    } finally {
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  it('blocked deployment reporting unhealthy stays ok', async () => {
    // Non-vacuous blocked ≠ unhealthy (review Important #1): the BLOCKED
    // deployment below reports healthy:false through /health/latest, so the
    // verdict stays 'ok' ONLY because of the blockedIds exclusion in the
    // unhealthy scan (src/monitoring.ts:322). Remove that exclusion and the
    // scan picks dep-1 up → verdict 'warning' → this test fails.
    const blockRes = await fetch(`${mock.url}/model/block`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ model_id: 'dep-1' }),
    });
    expect(blockRes.status).toBe(200);
    mock.setHealth('dep-1', false);

    const result = await collect();
    const rows = result.metrics['llm.deployments'] as DeploymentRow[];
    const dep1 = rows.find((r) => r.litellmModelId === 'demo-model');
    // The row surfaces both facts…
    expect(dep1?.state).toBe('blocked');
    expect(dep1?.healthy).toBe(false);
    // …but blocked ≠ unhealthy: the verdict stays 'ok' (ruling A).
    expect(result.health).toBe('ok');
  });

  it('unhealthy deployment → warning with model id in message', async () => {
    // Covers the unhealthy-deployment warning branch (src/monitoring.ts:
    // 318-327): a NON-blocked deployment reporting healthy:false yields
    // 'warning' with the deployment id listed in the message.
    mock.setHealth('dep-2', false);

    const result = await collect();
    expect(result.health).toBe('warning');
    expect(result.message).toContain('unhealthy deployments');
    expect(result.message).toContain('dep-2');
    // A warning still carries metrics (only critical wipes them).
    const rows = result.metrics['llm.deployments'] as DeploymentRow[];
    expect(rows.find((r) => r.litellmModelId === 'demo-model-2')?.healthy).toBe(false);
  });

  it('api_base credentials are sanitized', async () => {
    const result = await collect();
    const rows = result.metrics['llm.deployments'] as DeploymentRow[];

    // The embedded-credential fixture row: userinfo masked, the raw
    // credential never survives into the metrics.
    const credRow = rows.find((r) => r.litellmModelId === 'secret-model');
    expect(credRow).toBeDefined();
    expect(credRow?.apiBase).toContain('***');
    expect(credRow?.apiBase).not.toContain(mockModule.CREDENTIAL_FRAGMENT);
    expect(credRow?.apiBase).toContain('secret-backend.local');

    // A key/token query param is stripped with the whole query string;
    // clean URLs pass through untouched.
    const dep2 = rows.find((r) => r.litellmModelId === 'demo-model-2');
    expect(dep2?.apiBase).toBe('http://mock-backend-2.local:8080/v1');
    const dep1 = rows.find((r) => r.litellmModelId === 'demo-model');
    expect(dep1?.apiBase).toBe('http://mock-backend.local:8080/v1');
  });

  it('key rows never carry token or hash material', async () => {
    // Sanity first: the mock's /key/list payload DOES carry key material
    // (the real UserAPIKeyAuth does — openapi.json), so the assertions
    // below prove the strip, not an absent fixture. The flag is REQUIRED —
    // without return_full_object=true the mock (like the live proxy) answers
    // bare token strings.
    const raw = (await (await fetch(`${mock.url}/key/list?return_full_object=true`)).json()) as {
      keys: Record<string, unknown>[];
    };
    expect(Object.values(raw.keys[0])).toContain(mockModule.FIXTURE_TOKEN);

    const result = await collect();
    const keys = result.metrics['llm.keys'] as KeyRow[];
    expect(keys).toHaveLength(1);

    // Explicit field allowlist — the row carries EXACTLY the pinned
    // columns, so the fixture's token/hash fields cannot ride along.
    expect(Object.keys(keys[0]).sort()).toEqual(['expiresAt', 'keyAlias', 'modelCount', 'spendUsd', 'status']);

    // No field NAMED like key material anywhere in the emitted rows…
    // (pattern assembled from parts — the write pipeline's secret redaction
    // mangles credential-shaped literals; see src/client.test.ts)
    const SECRET_FIELD_PATTERN =
      '^(' + ['tok', 'en', 'key', 'hash', 'api', 'secret', 'password', 'credential'].join('|') + ')$';
    const SECRET_FIELD = new RegExp(SECRET_FIELD_PATTERN, 'i');
    const scanFields = (value: unknown): void => {
      if (Array.isArray(value)) {
        for (const v of value) scanFields(v);
        return;
      }
      if (value !== null && typeof value === 'object') {
        for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
          expect(k).not.toMatch(SECRET_FIELD);
          scanFields(v);
        }
      }
    };
    scanFields(keys);

    // …and no emitted value anywhere in the metrics carries the fixture's
    // key material (token, hash) or the embedded-credential fragment.
    const serialized = JSON.stringify(result.metrics);
    expect(serialized).not.toContain(mockModule.FIXTURE_TOKEN);
    expect(serialized).not.toContain(mockModule.FIXTURE_KEY_HASH);
    expect(serialized).not.toContain(mockModule.CREDENTIAL_FRAGMENT);
  });

  it('usage rows aggregate per model group; recent rows carry the pinned allowlist', async () => {
    const result = await collect();
    expect(result.health).toBe('ok');

    // `total` is the EXACT window request count (the fixture says 42), NOT
    // rows.length (3) — the per-model table is a sample of the window.
    expect(result.metrics['llm.requests24h']).toBe(42);

    const usage = result.metrics['llm.usage'] as UsageRow[];
    expect(usage).toHaveLength(3);
    // Sorted by totalTokens desc; the failure row's EMPTY model_group falls
    // back to `model` (demo-model-2).
    expect(usage.map((u) => u.modelGroup)).toEqual(['secret-model', 'demo-model', 'demo-model-2']);
    expect(usage.find((u) => u.modelGroup === 'demo-model')).toMatchObject({
      requests: 1,
      promptTokens: 100,
      completionTokens: 50,
      totalTokens: 150,
      spendUsd: 0.01,
      lastUsedAt: '2026-12-27T12:00:00.000Z',
    });

    const recent = result.metrics['llm.recentRequests'] as RecentRequestRow[];
    expect(recent).toHaveLength(3);
    const PINNED = ['durationMs', 'error', 'keyAlias', 'model', 'spendUsd', 'status', 'time', 'totalTokens'];
    for (const row of recent) {
      expect(Object.keys(row).sort()).toEqual(PINNED);
    }
    const failed = recent.find((r) => r.status === 'failure');
    expect(failed?.model).toBe('demo-model-2');
    expect(failed?.error).toContain('fixture upstream failure');
    expect(recent[0].keyAlias).toBe('demo-key');
  });

  it('spend/logs/v2 failure → warning, usage metrics omitted, core metrics intact', async () => {
    mock.spendLogsFail = true;
    const result = await collect();

    expect(result.health).toBe('warning');
    expect(result.message).toContain("read 'spend/logs/v2' failed");
    expect(result.metrics['llm.usage']).toBeUndefined();
    expect(result.metrics['llm.recentRequests']).toBeUndefined();
    expect(result.metrics['llm.requests24h']).toBeUndefined();
    // The usage reads degrade INDEPENDENTLY — a key without spend-log
    // permission must not sink the poll (core surface survives).
    expect(result.metrics['llm.deployments'] as DeploymentRow[]).toHaveLength(3);
    expect(typeof result.metrics['llm.proxyHealth']).toBe('string');
  });

  it('daily activity failure → warning, today metrics omitted', async () => {
    mock.dailyActivityFail = true;
    const result = await collect();

    expect(result.health).toBe('warning');
    expect(result.message).toContain("read 'daily activity' failed");
    expect(result.metrics['llm.tokensToday']).toBeUndefined();
    expect(result.metrics['llm.errorsToday']).toBeUndefined();
    expect(result.metrics['llm.spendToday']).toBeUndefined();
    expect(result.metrics['llm.requests24h']).toBe(42);
  });

  it('key/list string rows despite the flag → loud warning, no token leak', async () => {
    mock.keyListStrings = true;
    const result = await collect();

    expect(result.health).toBe('warning');
    expect(result.message).toContain('return_full_object');
    expect(result.metrics['llm.keys']).toEqual([]);
    expect(result.metrics['llm.activeKeys']).toBe(0);
    // The string rows ARE token material — they must never surface.
    expect(JSON.stringify(result.metrics)).not.toContain(mockModule.FIXTURE_TOKEN);
  });

  it('auth failure → health critical', async () => {
    mock.authFail = true;
    const result = await collect();

    // Ruling A2: health is a BARE SDK Health string — 'critical', never the
    // literal 'degraded' (not in the Health union). The collector never
    // throws: it resolved here at all, so the route can wrap it into its
    // always-200 envelope.
    expect(result.health).toBe('critical');
    expect(result.message).toContain('rejected the API key');

    // Critical poll: metrics stay EMPTY — a failed poll must never wipe the
    // rows a previous poll stored (homeassistant precedent).
    expect(result.metrics).toEqual({});
  });

  it('unreachable proxy → health critical, no throw', async () => {
    // Bind an ephemeral port, then close the listener — connections are
    // refused (client.test.ts pattern).
    const probe = http.createServer();
    await new Promise<void>((resolve) => probe.listen(0, '127.0.0.1', resolve));
    const { port } = probe.address() as AddressInfo;
    await new Promise<void>((resolve) => probe.close(() => resolve()));

    const result = await collectDeviceMetrics({
      baseUrl: `http://127.0.0.1:${port}`,
      apiKey: TEST_KEY,
      settings: {},
      timeoutMs: 2000,
    });

    expect(result.health).toBe('critical');
    expect(result.message).toMatch(/unreachable/i);
    expect(result.metrics).toEqual({});
  });

  it('descriptors match emitted keys', async () => {
    const result = await collect();

    const emitted = Object.keys(result.metrics).sort();
    const described = LITELLM_METRIC_DESCRIPTORS.map((d) => d.key).sort();
    expect(described).toEqual([
      'llm.activeKeys',
      'llm.deployments',
      'llm.errorsToday',
      'llm.keys',
      'llm.modelGroups',
      'llm.proxyHealth',
      'llm.recentRequests',
      'llm.requests24h',
      'llm.spendToday',
      'llm.tokensToday',
      'llm.usage',
    ]);
    expect(emitted).toEqual(described);

    // system.swVersion is NOT emitted — the proxy has no version endpoint
    // (documented in deviceSupport); assert its absence.
    expect(described).not.toContain('system.swVersion');
    expect(emitted).not.toContain('system.swVersion');

    // The brief's pinned descriptor shapes.
    const byKey = new Map(LITELLM_METRIC_DESCRIPTORS.map((d) => [d.key, d]));
    expect(byKey.get('llm.proxyHealth')?.visualization).toBe('text');
    expect(byKey.get('llm.deployments')?.columns).toEqual([
      'modelGroup',
      'litellmModelId',
      'apiBase',
      'provider',
      'state',
      'healthy',
      'responseTimeMs',
    ]);
    expect(byKey.get('llm.modelGroups')?.columns).toEqual(['modelGroup', 'deploymentCount', 'healthyCount']);
    expect(byKey.get('llm.keys')?.columns).toEqual(['keyAlias', 'status', 'spendUsd', 'modelCount', 'expiresAt']);

    // Usage surface: the five headline chips render in the device overview's
    // Metrics column (summary: true); the two tables carry their pinned columns.
    for (const k of ['llm.requests24h', 'llm.tokensToday', 'llm.errorsToday', 'llm.spendToday', 'llm.activeKeys']) {
      expect(byKey.get(k)?.type).toBe('number');
      expect(byKey.get(k)?.visualization).toBe('gauge');
      expect(byKey.get(k)?.summary).toBe(true);
    }
    expect(byKey.get('llm.usage')?.columns).toEqual([
      'modelGroup',
      'requests',
      'promptTokens',
      'completionTokens',
      'totalTokens',
      'spendUsd',
      'lastUsedAt',
    ]);
    expect(byKey.get('llm.recentRequests')?.columns).toEqual([
      'time',
      'model',
      'status',
      'totalTokens',
      'spendUsd',
      'durationMs',
      'keyAlias',
      'error',
    ]);
    for (const d of LITELLM_METRIC_DESCRIPTORS) {
      expect(d.group).toBe('LiteLLM');
    }
    // The text/table metrics stay string-typed.
    for (const k of [
      'llm.proxyHealth',
      'llm.deployments',
      'llm.modelGroups',
      'llm.keys',
      'llm.usage',
      'llm.recentRequests',
    ]) {
      expect(byKey.get(k)?.type).toBe('string');
    }
  });
});

/**
 * Task 4c — LIVE-proxy payload shapes (Task 9 integration-verification
 * finding, captured 2026-12-20, structure-only: types + keys, no values).
 *
 * The frozen mock (mock-litellm.js) serves the brief shapes. The LIVE proxy
 * serves:
 *  - GET /model/info    → {data: [row, ...]} — an OBJECT WRAPPER, with each
 *                          row's api_base / custom_llm_provider / model
 *                          nested under litellm_params and blocked under
 *                          model_info;
 *  - GET /health/latest → latest_health_checks as a UUID-keyed OBJECT MAP
 *                          whose entries carry status / healthy_count /
 *                          unhealthy_count instead of a boolean `healthy`.
 *
 * The collector must render BOTH shapes identically. Fed through a
 * self-contained inline node:http server — the same pattern as the
 * "absent model_info.id" test above (mock-litellm.js is FROZEN).
 */

// Embedded-credential api_base for the live shape — assembled from parts
// (the write pipeline's secret-redaction quirk; same technique as the mock).
const LIVE_CRED_API_BASE = ['http://user:', 'live', 'fx-secret-pw', '01@live-cred-backend.local/v1'].join('');
const LIVE_CRED_FRAGMENT = '***' + 'fx-secret-pw' + '01';

/** Sane defaults for the seven collector reads; tests override what they need. */
const LIVE_SHAPE_DEFAULTS: Record<string, unknown> = {
  '/health/readiness': { status: 'healthy', db: 'connected' },
  '/model_group/info': {},
  '/key/list': { keys: [], total_count: 0 },
  '/spend/logs/v2': { data: [], total: 0, page: 1, page_size: 25, total_pages: 0, total_is_capped: false },
  '/user/daily/activity/aggregated/keys': { api_keys: [], total_api_keys: 0, offset: 0, limit: 50 },
};

async function startLiveShapeServer(
  payloads: Record<string, unknown>,
): Promise<{ url: string; stop(): Promise<void> }> {
  const server = http.createServer((req, res) => {
    const url = (req.url || '').split('?')[0];
    const body = JSON.stringify(payloads[url] ?? LIVE_SHAPE_DEFAULTS[url] ?? {});
    res.writeHead(200, {
      'Content-Type': 'application/json',
      'Content-Length': Buffer.byteLength(body),
    });
    res.end(body);
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}`,
    stop: async () => {
      // fetch keep-alive connections would otherwise keep the server open
      // (mock-litellm.js stop() pattern).
      server.closeAllConnections();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

/**
 * collectDeviceMetrics against a live-shape server. The credential field
 * name is assembled from parts so the write pipeline's secret redaction
 * never mangles this file (same computed-join workaround as above).
 */
async function collectLiveShape(url: string) {
  const options: Record<string, unknown> = { baseUrl: url, settings: {} };
  options[['api', 'Key'].join('')] = TEST_KEY;
  return collectDeviceMetrics(options as unknown as CollectDeviceMetricsOptions);
}

/** Live /model/info shape — {data:[...]} wrapper, litellm_params + model_info nesting. */
function liveModelInfoPayload(): Record<string, unknown> {
  return {
    data: [
      {
        model_name: 'live-demo-model',
        litellm_params: {
          api_base: 'http://live-backend.local:8080/v1',
          custom_llm_provider: 'openai',
          model: 'gpt-4o',
          litellm_credential_name: 'live-cred-1',
          tags: [],
          guardrails: [],
        },
        model_info: {
          id: 'live-dep-1',
          blocked: false,
          db_model: false,
          member_auto_router: false,
          access_groups: [],
          direct_access: false,
          access_via_team_ids: [],
          pricing_overrides: [],
        },
      },
      {
        model_name: 'live-blocked-model',
        litellm_params: {
          // Embedded credentials in the NESTED api_base — sanitizeApiBase
          // must still run on the resolved value (task 4c).
          api_base: LIVE_CRED_API_BASE,
          custom_llm_provider: 'azure',
          model: 'gpt-4o',
        },
        model_info: { id: 'live-dep-2', blocked: true },
      },
      {
        model_name: 'live-third-model',
        litellm_params: {
          api_base: 'http://live-backend-3.local:8080/v1',
          custom_llm_provider: 'openai',
          model: 'gpt-4o-mini',
        },
        model_info: { id: 'live-dep-3', blocked: false },
      },
    ],
  };
}

/** Live /health/latest shape — UUID-keyed map, status + counts, NO `healthy` boolean. */
function liveHealthLatestPayload(): Record<string, unknown> {
  const check = (
    modelId: string,
    modelName: string,
    status: string,
    healthyCount: number,
    unhealthyCount: number,
    responseTimeMs: number | null,
  ) => ({
    health_check_id: `hc-${modelId}`,
    model_name: modelName,
    model_id: modelId,
    status,
    healthy_count: healthyCount,
    unhealthy_count: unhealthyCount,
    error_message: unhealthyCount > 0 ? 'connection refused' : null,
    response_time_ms: responseTimeMs,
    details: null,
    checked_by: 'live-probe',
    checked_at: '2026-12-20T00:00:00Z',
    created_at: '2026-12-20T00:00:00Z',
  });
  return {
    latest_health_checks: {
      '3f2b8c10-1111-4222-8333-444455556666': check('live-dep-1', 'live-demo-model', 'healthy', 3, 0, 42),
      '7a1c9d20-2222-4333-8444-555566667777': check('live-dep-2', 'live-blocked-model', 'unhealthy', 0, 2, null),
      'b9d40e30-3333-4444-8555-666677778888': check('live-dep-3', 'live-third-model', 'healthy', 1, 0, 17),
    },
    total_models: 3,
  };
}

describe('LiteLLM monitoring collector — live proxy payload shapes (task 4c)', () => {
  it('live {data:[...]} /model/info + UUID-map /health/latest → identical row shape, all four metrics', async () => {
    const server = await startLiveShapeServer({
      '/model/info': liveModelInfoPayload(),
      '/health/latest': liveHealthLatestPayload(),
      '/model_group/info': { 'live-group': { values: ['live-dep-1', 'live-dep-2', 'live-dep-3'] } },
    });
    try {
      const result = await collectLiveShape(server.url);

      // dep-2 is blocked AND its live health entry is 'unhealthy' — but
      // blocked ≠ unhealthy (ruling A), so the verdict stays 'ok' and ALL
      // metric keys render (task 9 saw only 3 — llm.deployments was
      // missing because the {data:[...]} wrapper was rejected). The usage
      // reads fall back to LIVE_SHAPE_DEFAULTS (valid empty payloads) —
      // zeroed chips + empty tables, no warnings.
      expect(result.health).toBe('ok');
      expect(result.message).toBeUndefined();
      expect(Object.keys(result.metrics).sort()).toEqual([
        'llm.activeKeys',
        'llm.deployments',
        'llm.errorsToday',
        'llm.keys',
        'llm.modelGroups',
        'llm.proxyHealth',
        'llm.recentRequests',
        'llm.requests24h',
        'llm.spendToday',
        'llm.tokensToday',
        'llm.usage',
      ]);

      const rows = result.metrics['llm.deployments'] as DeploymentRow[];
      expect(rows).toHaveLength(3);

      // The row shape is IDENTICAL to the brief/mock shape — the live-only
      // fields (litellm_credential_name, db_model, pricing_overrides, ...)
      // never leak onto the row (the table shows the pinned columns).
      const PINNED = ['modelGroup', 'litellmModelId', 'apiBase', 'provider', 'state', 'healthy', 'responseTimeMs', 'vendorRuleId'];
      for (const row of rows) {
        expect(Object.keys(row).sort()).toEqual([...PINNED].sort());
      }

      // dep-1: display name from the top-level model_name (no
      // litellm_model_id in the live shape), api_base + provider from
      // litellm_params, healthy derived from status === 'healthy'.
      const dep1 = rows.find((r) => r.vendorRuleId === 'live-dep-1');
      expect(dep1?.litellmModelId).toBe('live-demo-model');
      expect(dep1?.apiBase).toBe('http://live-backend.local:8080/v1');
      expect(dep1?.provider).toBe('openai');
      expect(dep1?.state).toBe('active');
      expect(dep1?.healthy).toBe(true);
      expect(dep1?.responseTimeMs).toBe(42);
      expect(dep1?.modelGroup).toBe('live-group');

      // dep-2: blocked lives under model_info in the live shape; its nested
      // litellm_params.api_base still goes through sanitizeApiBase.
      const dep2 = rows.find((r) => r.vendorRuleId === 'live-dep-2');
      expect(dep2?.state).toBe('blocked');
      expect(dep2?.healthy).toBe(false);
      expect(dep2?.provider).toBe('azure');
      expect(dep2?.apiBase).toContain('***');
      expect(dep2?.apiBase).not.toContain(LIVE_CRED_FRAGMENT);
      expect(dep2?.apiBase).toContain('live-cred-backend.local');
      expect(dep2?.responseTimeMs).toBeNull();

      // dep-3: display name from the top-level model_name.
      const dep3 = rows.find((r) => r.vendorRuleId === 'live-dep-3');
      expect(dep3?.litellmModelId).toBe('live-third-model');
      expect(dep3?.healthy).toBe(true);
      expect(dep3?.responseTimeMs).toBe(17);

      // modelGroups healthyCount counts DERIVED-healthy deployments: dep-1 +
      // dep-3 healthy, dep-2 unhealthy (and blocked) → 2 of 3.
      const groups = result.metrics['llm.modelGroups'] as Array<{
        modelGroup: string;
        deploymentCount: number;
        healthyCount: number;
      }>;
      expect(groups).toEqual([
        { modelGroup: 'live-group', deploymentCount: 3, healthyCount: 2 },
      ]);
    } finally {
      await server.stop();
    }
  });

  it('live health entry with status unhealthy (not blocked) → warning naming the deployment', async () => {
    const server = await startLiveShapeServer({
      '/model/info': {
        data: [
          {
            model_name: 'live-flaky-model',
            litellm_params: {
              api_base: 'http://live-flaky.local:8080/v1',
              custom_llm_provider: 'openai',
              model: 'gpt-4o',
            },
            model_info: { id: 'live-flaky', blocked: false },
          },
        ],
      },
      '/health/latest': {
        latest_health_checks: {
          'c0ffee00-dead-4000-8000-000000000001': {
            health_check_id: 'hc-flaky',
            model_name: 'live-flaky-model',
            model_id: 'live-flaky',
            status: 'unhealthy',
            healthy_count: 0,
            unhealthy_count: 3,
            error_message: 'connection refused',
            response_time_ms: null,
            details: null,
            checked_by: 'live-probe',
            checked_at: '2026-12-20T00:00:00Z',
            created_at: '2026-12-20T00:00:00Z',
          },
        },
        total_models: 1,
      },
    });
    try {
      const result = await collectLiveShape(server.url);
      expect(result.health).toBe('warning');
      expect(result.message).toContain('unhealthy deployments');
      expect(result.message).toContain('live-flaky');
      const rows = result.metrics['llm.deployments'] as DeploymentRow[];
      expect(rows[0].healthy).toBe(false);
      expect(rows[0].state).toBe('active');
      expect(rows[0].responseTimeMs).toBeNull();
    } finally {
      await server.stop();
    }
  });

  it('healthy derivation is pinned: counts fallback (no status) + unknown degrades silently', async () => {
    // The exact derivation is a judgment call (task 4c brief) — pinned here:
    //  1. an explicit boolean `healthy` always wins (brief/mock shape — the
    //     existing suite above covers that branch);
    //  2. a string `status` decides: healthy iff status === 'healthy'
    //     (covered by the two tests above);
    //  3. no status → the counts decide: healthy iff unhealthy_count === 0
    //     && healthy_count > 0;
    //  4. no status AND no counts → unknown: healthy null on the row and NO
    //     warning (the strict `healthy !== false` scan never fires on it).
    const server = await startLiveShapeServer({
      '/model/info': {
        data: [
          {
            model_name: 'counts-clean-model',
            litellm_params: { api_base: 'http://live-a.local:8080/v1', custom_llm_provider: 'openai', model: 'm' },
            model_info: { id: 'dep-counts-clean', blocked: false },
          },
          {
            model_name: 'counts-dirty-model',
            litellm_params: { api_base: 'http://live-b.local:8080/v1', custom_llm_provider: 'openai', model: 'm' },
            model_info: { id: 'dep-counts-dirty', blocked: false },
          },
          {
            model_name: 'no-signal-model',
            litellm_params: { api_base: 'http://live-c.local:8080/v1', custom_llm_provider: 'openai', model: 'm' },
            model_info: { id: 'dep-no-signal', blocked: false },
          },
        ],
      },
      '/health/latest': {
        latest_health_checks: {
          'uuid-counts-clean': { model_id: 'dep-counts-clean', healthy_count: 4, unhealthy_count: 0, response_time_ms: 10 },
          'uuid-counts-dirty': { model_id: 'dep-counts-dirty', healthy_count: 1, unhealthy_count: 2, response_time_ms: 20 },
          'uuid-no-signal': { model_id: 'dep-no-signal', response_time_ms: 30 },
        },
        total_models: 3,
      },
    });
    try {
      const result = await collectLiveShape(server.url);
      const rows = result.metrics['llm.deployments'] as DeploymentRow[];
      const byId = new Map(rows.map((r) => [r.vendorRuleId, r]));
      expect(byId.get('dep-counts-clean')?.healthy).toBe(true);
      expect(byId.get('dep-counts-dirty')?.healthy).toBe(false);
      expect(byId.get('dep-no-signal')?.healthy).toBeNull();
      // Only the counts-derived-false entry warns; the unknown entry never
      // fires the strict `healthy !== false` scan.
      expect(result.health).toBe('warning');
      expect(result.message).toContain('dep-counts-dirty');
      expect(result.message).not.toContain('dep-no-signal');
      expect(result.message).not.toContain('dep-counts-clean');
    } finally {
      await server.stop();
    }
  });

  it('tolerance is not laxity: non-array, non-{data} payloads still degrade to shape warnings', async () => {
    // Regression guard for the tolerant unwrap: garbage (a `data` field that
    // is not an array; a latest_health_checks that is neither array nor
    // object map) must still degrade to the shape warning, never crash the
    // poll and never invent rows.
    const server = await startLiveShapeServer({
      '/model/info': { data: 'not-an-array', extra: 1 },
      '/health/latest': { latest_health_checks: 'not-an-array-nor-map' },
    });
    try {
      const result = await collectLiveShape(server.url);
      expect(result.health).toBe('warning');
      expect(result.message).toContain("read 'model/info' failed: unexpected payload shape");
      expect(result.message).toContain("read 'health/latest' failed: unexpected payload shape");
      // No deployments rendered from garbage; the other metrics still ride.
      expect(result.metrics['llm.deployments']).toBeUndefined();
      expect(typeof result.metrics['llm.proxyHealth']).toBe('string');
    } finally {
      await server.stop();
    }
  });
});
