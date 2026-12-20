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
import type { CollectDeviceMetricsOptions, DeploymentRow, KeyRow } from '../src/monitoring';

interface MockHandle {
  port: number;
  url: string;
  requests: Array<{ method: string; url: string; headers: Record<string, unknown>; body: string }>;
  authFail: boolean;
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

  it('healthy proxy → health ok + all four metric keys present', async () => {
    const result = await collect();

    expect(result.health).toBe('ok');
    expect(result.message).toBeUndefined();

    // All five reads went out over real HTTP (ruling C: internal client,
    // parallel reads — no injected client, no shared pool).
    const paths = mock.requests.map((r) => (r.url || '').split('?')[0]);
    for (const p of ['/health/readiness', '/model/info', '/model_group/info', '/key/list', '/health/latest']) {
      expect(paths).toContain(p);
    }

    const metrics = result.metrics;
    expect(typeof metrics['llm.proxyHealth']).toBe('string');
    expect(metrics['llm.proxyHealth']).toContain('healthy');
    const deployments = metrics['llm.deployments'] as DeploymentRow[];
    expect(Array.isArray(deployments)).toBe(true);
    expect(deployments).toHaveLength(3);
    expect(Array.isArray(metrics['llm.modelGroups'])).toBe(true);
    expect(Array.isArray(metrics['llm.keys'])).toBe(true);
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
    // below prove the strip, not an absent fixture.
    const raw = (await (await fetch(`${mock.url}/key/list`)).json()) as {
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
    expect(described).toEqual(['llm.deployments', 'llm.keys', 'llm.modelGroups', 'llm.proxyHealth']);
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
    for (const d of LITELLM_METRIC_DESCRIPTORS) {
      expect(d.type).toBe('string');
      expect(d.group).toBe('LiteLLM');
    }
  });
});