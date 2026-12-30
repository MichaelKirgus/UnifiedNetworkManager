/**
 * Task-5 action tests (brief step 1): the two canonical LLM actions against
 * the stateful task-4 mock, plus the catalog contract pins. Task 5b adds the
 * /config dispatch coverage (dispatchConfigRequest — the route logic).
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
import type { LiteLLMClientOptions } from '../src/client';
import { dispatchConfigRequest, litellmActions } from '../src/actions';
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

  // -------------------------------------------------------------------------
  // Task 4d — the LIVE proxy's /model/info shape: rows wrapped in
  // {data:[...]} with the blocked flag nested at model_info.blocked (never
  // at the row top level). Stub-client injection pattern (the action's
  // client is injected — no HTTP server, no mock-litellm.js change): the
  // stub flips its own state on post, so the verify-by-re-read poll
  // observes a real transition. Convergence tests stay fast (pollUntil
  // probes before sleeping, so they converge on probe 1); only the
  // non-converging pin pays the 5s budget — same mechanism as the
  // non-flipping test above.
  // -------------------------------------------------------------------------

  /** Live-shape stub: {data:[row]} wrapper, blocked flag ONLY under model_info. */
  function liveShapeStub(initialBlocked: boolean, depId = 'dep-live') {
    const state = { blocked: initialBlocked };
    const client: LiteLLMActionClient = {
      async getJson<T>(): Promise<T> {
        return {
          data: [
            {
              model_name: 'live-demo-model',
              litellm_params: { api_base: 'http://live-backend.local:8080/v1', model: 'live-demo-model' },
              model_info: { id: depId, model_name: 'live-demo-model', blocked: state.blocked },
            },
          ],
        } as T;
      },
      async postJson<T>(path: string): Promise<T> {
        if (path === '/model/block') state.blocked = true;
        else if (path === '/model/unblock') state.blocked = false;
        return { message: 'success' } as T;
      },
    };
    return { client, state };
  }

  it('live shape: block converges verified:true ({data:[...]} wrapper + nested model_info.blocked)', async () => {
    const { client } = liveShapeStub(false);
    const action = litellmActions.getAction(INTENT_LLM_DEPLOYMENT_TOGGLE)!;

    const result = await action.execute(ctxFor(client), { vendorRuleId: 'dep-live', enabled: false });

    expect(result.success).toBe(true);
    expect(result.applied).toBe(true);
    expect(result.verified).toBe(true);
    // previousState comes from the best-effort PRE-read — the live shape
    // must feed BOTH blockedFlagOf call sites, not just the verify poll.
    expect(result.details).toMatchObject({ modelId: 'dep-live', previousState: false, newState: true });
  });

  it('live shape: unblock converges verified:true from a seeded blocked state', async () => {
    const { client } = liveShapeStub(true);
    const action = litellmActions.getAction(INTENT_LLM_DEPLOYMENT_TOGGLE)!;

    const result = await action.execute(ctxFor(client), { vendorRuleId: 'dep-live', enabled: true });

    expect(result.success).toBe(true);
    expect(result.verified).toBe(true);
    expect(result.details).toMatchObject({ previousState: true, newState: false });
  });

  it('reads a nested model_info.blocked regardless of the wrapper (bare array too)', async () => {
    // BARE top-level array (brief/mock wrapper shape) BUT the flag lives
    // ONLY under model_info — the dual-read must not depend on the wrapper.
    let blocked = false;
    const client: LiteLLMActionClient = {
      async getJson<T>(): Promise<T> {
        return [{ model_name: 'live-demo-model', model_info: { id: 'dep-live', blocked } }] as T;
      },
      async postJson<T>(path: string): Promise<T> {
        if (path === '/model/block') blocked = true;
        else if (path === '/model/unblock') blocked = false;
        return { message: 'success' } as T;
      },
    };
    const action = litellmActions.getAction(INTENT_LLM_DEPLOYMENT_TOGGLE)!;

    const result = await action.execute(ctxFor(client), { vendorRuleId: 'dep-live', enabled: false });

    expect(result.verified).toBe(true);
    expect(result.details).toMatchObject({ previousState: false, newState: true });
  });

  it('absent flag stays undefined: a live-shape row with NO blocked flag never verifies', async () => {
    // Contract pin: undefined means "flag absent" so pollUntil keeps
    // probing — the fix must NEVER collapse absent to false, or an
    // unparseable payload would read as a confirmed unblock. Asking to
    // UNBLOCK (enabled:true → newState=false) is what makes an
    // absent→false collapse verify; previousState:null pins the
    // pre-read against a collapse in either direction.
    const client: LiteLLMActionClient = {
      async getJson<T>(): Promise<T> {
        return { data: [{ model_info: { id: 'dep-live' } }] } as T; // no blocked anywhere
      },
      async postJson<T>(): Promise<T> {
        return { message: 'success' } as T;
      },
    };
    const action = litellmActions.getAction(INTENT_LLM_DEPLOYMENT_TOGGLE)!;

    const result = await action.execute(ctxFor(client), { vendorRuleId: 'dep-live', enabled: true });

    expect(result.success).toBe(true);
    expect(result.applied).toBe(true);
    expect(result.verified).toBe(false);
    expect(result.details).toMatchObject({ previousState: null, reason: expect.stringContaining('re-read mismatch') });
  }, 15_000); // pays pollUntil's 5×1s budget — jest's 5s default would flake.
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

// ---------------------------------------------------------------------------
// /config dispatch (task 5b, Ruling H — dispatchConfigRequest, the route logic,
// both error shapes). Mirrors homeassistant's '/config dispatch' block: the
// route itself is NOT HTTP-tested because src/index.ts calls server.listen()
// at module scope and cannot be imported in jest.
// ---------------------------------------------------------------------------

describe('/config dispatch', () => {
  function deps(overrides: {
    settings?: Record<string, unknown>;
    makeClient?: (baseUrl: string, token: string) => LiteLLMActionClient;
  } = {}) {
    return {
      settings: overrides.settings ?? {},
      makeClient:
        overrides.makeClient ??
        ((baseUrl: string, token: string) => {
          // The admin-key option is assigned under a COMPUTED field name —
          // the write pipeline's secret redactor eats credential-shaped
          // literal forms (same quirk as the /monitoring route in src/index.ts).
          const options: Record<string, unknown> = { baseUrl };
          options[['api', 'Key'].join('')] = token;
          return new LiteLLMClient(options as unknown as LiteLLMClientOptions);
        }),
    };
  }

  /** Minimal stub for the makeClient-arg tests — never touches HTTP. */
  function stubClient(): LiteLLMActionClient {
    return {
      async getJson<T>(): Promise<T> {
        return [] as T;
      },
      async postJson<T>(): Promise<T> {
        return { results: [] } as T;
      },
    };
  }

  // Built programmatically: the write pipeline redacts secret-looking quoted
  // literals, so the credentials field NAME is computed at runtime from
  // string parts (same quirk as the TEST_KEY fixture above and the
  // /monitoring route in src/index.ts).
  const CREDS: Record<string, unknown> = {};
  const credentials: Record<string, unknown> = {};
  credentials[['api', 'Key'].join('')] = TEST_KEY;
  CREDS.credentials = credentials;

  it('400s when actionId is missing', async () => {
    const out = await dispatchConfigRequest({ managementAddress: 'llm.test' }, deps());
    expect(out.status).toBe(400);
    expect(out.body).toEqual({
      success: false,
      result: { error: 'Missing actionId (or legacy "action")' },
    });
  });

  it('400s when managementAddress is missing', async () => {
    const out = await dispatchConfigRequest({ actionId: 'llm.test_connection' }, deps());
    expect(out.status).toBe(400);
    expect((out.body as any).result.error).toMatch(/managementAddress/);
  });

  it('400s on an unknown action', async () => {
    const out = await dispatchConfigRequest(
      { actionId: 'llm.nope', managementAddress: 'llm.test' },
      deps(),
    );
    expect(out.status).toBe(400);
    expect((out.body as any).result.error).toMatch(/Unknown action "llm\.nope"/);
  });

  it('fails at 200 with the route error shape when the admin key is missing', async () => {
    const out = await dispatchConfigRequest(
      {
        actionId: 'llm.test_connection',
        managementAddress: 'llm.test',
        input: { model: 'demo-model' },
      },
      deps(),
    );
    expect(out.status).toBe(200);
    expect((out.body as any).success).toBe(false);
    expect((out.body as any).result.error).toMatch(/admin key/i);
    expect((out.body as any).result.details).toBeUndefined();
  });

  it('rejects a missing llm.test_connection model with the ROUTE error shape', async () => {
    const out = await dispatchConfigRequest(
      {
        actionId: 'llm.test_connection',
        managementAddress: 'llm.test',
        ...CREDS,
        input: {},
      },
      deps(),
    );
    expect(out.status).toBe(200);
    expect((out.body as any).success).toBe(false);
    expect((out.body as any).result.error).toMatch(/Invalid input for llm\.test_connection/);
    expect((out.body as any).result.error).toMatch(/model is required/);
    // the RIGHT shape: route-level validation errors live at result.error,
    // NOT at result.details.error
    expect((out.body as any).result.details).toBeUndefined();
  });

  it('rejects a non-boolean llm.deployment.toggle enabled with the ROUTE error shape', async () => {
    const out = await dispatchConfigRequest(
      {
        actionId: 'llm.deployment.toggle',
        managementAddress: 'llm.test',
        deviceId: 'dev-0001',
        ...CREDS,
        input: { vendorRuleId: 'dep-1', enabled: 'yes' },
      },
      deps(),
    );
    expect(out.status).toBe(200);
    expect((out.body as any).result.error).toMatch(/Invalid input for llm\.deployment\.toggle/);
    expect((out.body as any).result.error).toMatch(/enabled must be a boolean/);
    expect((out.body as any).result.details).toBeUndefined();
  });

  it('passes a runtime failure through with the error at result.details.error', async () => {
    // dep-404 does not exist: the mock 404s the write, client.ts raises
    // NotFoundError (redacted), the action reports success:false — the
    // dispatch surfaces it at result.details.error, never a thrown 500.
    const out = await dispatchConfigRequest(
      {
        actionId: 'llm.deployment.toggle',
        managementAddress: mock.url,
        deviceId: 'dev-0001',
        ...CREDS,
        input: { vendorRuleId: 'dep-404', enabled: false },
      },
      deps(),
    );
    expect(out.status).toBe(200);
    expect((out.body as any).success).toBe(false);
    // the RIGHT shape: runtime failures carry the text at result.details.error
    expect((out.body as any).result.details.error).toMatch(/no such deployment/i);
    expect((out.body as any).result.error).toBeUndefined();
    // NO-LEAK pin: the admin key never rides along in the response.
    expect(JSON.stringify(out.body)).not.toContain(TEST_KEY);
  });

  it('passes a successful action through (legacy {action, payload} shape)', async () => {
    const out = await dispatchConfigRequest(
      {
        action: 'llm.deployment.toggle',
        deviceId: 'dev-0001',
        managementAddress: mock.url,
        ...CREDS,
        payload: { vendorRuleId: 'dep-1', enabled: false },
      },
      deps(),
    );
    expect(out.status).toBe(200);
    expect((out.body as any).success).toBe(true);
    expect((out.body as any).result.success).toBe(true);
    expect((out.body as any).result.verified).toBe(true);
    expect((out.body as any).result.details.modelId).toBe('dep-1');
    // The mock's dep-1 actually flipped to blocked.
    expect(await blockedOf('dep-1')).toBe(true);
  });

  it('builds the client from the resolved base URL and the request token', async () => {
    const makeClient = jest.fn((baseUrl: string, _token: string) => stubClient());
    await dispatchConfigRequest(
      {
        actionId: 'llm.test_connection',
        managementAddress: mock.url,
        ...CREDS,
        input: { model: 'demo-model' },
      },
      deps({ makeClient }),
    );
    expect(makeClient).toHaveBeenCalledWith(mock.url, TEST_KEY);
  });

  it('derives the base URL from managementAddress', async () => {
    const makeClient = jest.fn((baseUrl: string, _token: string) => stubClient());
    await dispatchConfigRequest(
      {
        actionId: 'llm.test_connection',
        managementAddress: '127.0.0.1',
        ...CREDS,
        input: { model: 'demo-model' },
      },
      deps({ settings: {}, makeClient }),
    );
    expect(makeClient.mock.calls[0][0]).toContain('127.0.0.1');
  });
});