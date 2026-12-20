/**
 * Task-5 action tests (brief step 1): the two canonical LLM actions against
 * the stateful task-4 mock, plus the catalog contract pins.
 *
 * Harness mirrors test/monitoring.test.ts — the mock is plain CJS (the brief
 * pins the .js location), so require() keeps it out of the tsconfig's src
 * program. The admin-key fixture is assembled from string parts and passed as
 * a VARIABLE reference: the write pipeline's secret redactor mangles
 * credential-shaped literals (same quirk documented in src/client.test.ts and
 * the mock's header). Synthetic fixture — never a real secret.
 */
import {
  INTENT_LLM_DEPLOYMENT_TOGGLE,
  INTENT_LLM_TEST_CONNECTION,
  LLM_DEPLOYMENT_TOGGLE_SCHEMA,
  LLM_TEST_CONNECTION_SCHEMA,
} from '@unm/plugin-sdk';
import { LiteLLMClient } from '../src/client';
import { litellmActions } from '../src/actions';
import type { LiteLLMActionClient, LiteLLMActionContext } from '../src/actions';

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

const mockModule = require('./mock-litellm.js') as MockModule;

// Synthetic admin-key fixture, assembled from parts (redaction quirk — see
// header). The mock does not validate the key, but the client requires one.
const TEST_KEY = ['sk-lit', 'est-act', '-key-0', '002'].join('');

/** The /model/info row subset the verify-by-re-read keys off. */
interface ModelInfoRow {
  model_info?: { id?: string; model_name?: string };
  blocked?: boolean;
}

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

/** Fresh client per call (ruling D: no shared-client pool). */
function client(): LiteLLMClient {
  return new LiteLLMClient({ baseUrl: mock.url, apiKey: TEST_KEY });
}

function ctxFor(c: LiteLLMActionClient): LiteLLMActionContext {
  return { client: c, deviceId: 'dev-0001', managementAddress: mock.url, settings: {} };
}

/** The first recorded request to `path`, or undefined. */
function postedTo(path: string): MockHandle['requests'][number] | undefined {
  return mock.requests.find((r) => r.method === 'POST' && r.url === path);
}

async function blockedOf(deploymentId: string): Promise<boolean | undefined> {
  const rows = await client().getJson<ModelInfoRow[]>('/model/info');
  return rows.find((r) => r.model_info?.id === deploymentId)?.blocked;
}

describe('llm.deployment.toggle', () => {
  it('toggle block → mock state flips + result verified', async () => {
    const action = litellmActions.getAction(INTENT_LLM_DEPLOYMENT_TOGGLE);
    expect(action).toBeDefined();

    const result = await action!.execute(ctxFor(client()), { vendorRuleId: 'dep-1', enabled: false });

    expect(result.success).toBe(true);
    expect(result.applied).toBe(true);
    expect(result.verified).toBe(true);
    // Wire-format pin (ruling F — openapi BlockModelRequest): the body's
    // single field is `model_id`, NOT the brief's example `id`.
    const post = postedTo('/model/block');
    expect(post).toBeDefined();
    expect(JSON.parse(post!.body)).toEqual({ model_id: 'dep-1' });
    // The mock's dep-1 actually flipped to blocked.
    expect(await blockedOf('dep-1')).toBe(true);
  });

  it('toggle unblock → flips back', async () => {
    const action = litellmActions.getAction(INTENT_LLM_DEPLOYMENT_TOGGLE)!;
    const ctx = ctxFor(client());

    // Seed: block dep-2 first, then unblock it through the action.
    const blocked = await action.execute(ctx, { vendorRuleId: 'dep-2', enabled: false });
    expect(blocked.verified).toBe(true);
    expect(await blockedOf('dep-2')).toBe(true);

    const result = await action.execute(ctx, { vendorRuleId: 'dep-2', enabled: true });

    expect(result.success).toBe(true);
    expect(result.verified).toBe(true);
    const post = postedTo('/model/unblock');
    expect(post).toBeDefined();
    expect(JSON.parse(post!.body)).toEqual({ model_id: 'dep-2' });
    expect(await blockedOf('dep-2')).toBe(false);
  });

  it('toggle verification catches a non-flipping write', async () => {
    // The write answers 200 WITHOUT flipping state: an injected fake client
    // (the action's client is injected, so the test fully controls it — no
    // mock change needed). /model/info keeps reporting dep-1 unblocked, so
    // pollUntil exhausts its short budget and the action reports
    // verified:false with a re-read-mismatch reason (the plan executor then
    // lands the plan 'unverified', never 'succeeded').
    const nonFlipping: LiteLLMActionClient = {
      async getJson<T>(): Promise<T> {
        return [{ model_info: { id: 'dep-1', model_name: 'demo-model' }, blocked: false }] as T;
      },
      async postJson<T>(): Promise<T> {
        return { message: 'success' } as T;
      },
    };

    const action = litellmActions.getAction(INTENT_LLM_DEPLOYMENT_TOGGLE)!;
    const result = await action.execute(ctxFor(nonFlipping), { vendorRuleId: 'dep-1', enabled: false });

    expect(result.success).toBe(true);
    expect(result.applied).toBe(true);
    expect(result.verified).toBe(false);
    expect(result.details).toMatchObject({ reason: expect.stringContaining('re-read mismatch') });
  }, 15_000); // pollUntil's 5×1s budget ≈ 5s — jest's 5s default would flake.
});

describe('llm.test_connection', () => {
  it('test_connection posts the model and returns per-deployment results', async () => {
    const action = litellmActions.getAction(INTENT_LLM_TEST_CONNECTION);
    expect(action).toBeDefined();

    const result = await action!.execute(ctxFor(client()), { model: 'demo-model' });

    expect(result.success).toBe(true);
    expect(result.verified).toBe(true);
    // Wire-format pin (ruling G — the brief's shape, do not restructure):
    // the body's single field is `model`.
    const post = postedTo('/health/test_connection');
    expect(post).toBeDefined();
    expect(JSON.parse(post!.body)).toEqual({ model: 'demo-model' });
    // The result carries the mock's per-deployment results array.
    expect(result.details?.results).toEqual([
      { model_id: 'dep-1', model_group: 'demo-model', result: 'success' },
      { model_id: 'dep-2', model_group: 'demo-model', result: 'success' },
      { model_id: 'dep-3', model_group: 'secret-model', result: 'success' },
    ]);
  });
});

describe('catalog', () => {
  it('catalog entries pin the canonical contract', () => {
    const byId = new Map(litellmActions.listCatalog().map((c) => [c.id, c]));

    const toggle = byId.get('llm.deployment.toggle');
    expect(toggle).toBeDefined();
    expect(toggle!.riskLevel).toBe('write');
    expect(toggle!.deviceCount).toBe(1);
    expect(toggle!.inputSchema).toEqual(LLM_DEPLOYMENT_TOGGLE_SCHEMA);

    const probe = byId.get('llm.test_connection');
    expect(probe).toBeDefined();
    expect(probe!.riskLevel).toBe('write');
    expect(probe!.deviceCount).toBe(1);
    expect(probe!.inputSchema).toEqual(LLM_TEST_CONNECTION_SCHEMA);
  });
});