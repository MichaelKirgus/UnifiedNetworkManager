/**
 * Canonical LiteLLM actions (task 5) — llm.deployment.toggle +
 * llm.test_connection (design spec §7, the two phase-1 write actions).
 *
 * Structure mirrors plugins/homeassistant/src/actions.ts: ActionDescriptor
 * catalog exported through the SDK's createRegistry. Actions receive an
 * INJECTED client (never constructed here — ruling D keeps the fresh-per-call
 * LiteLLMClient construction in the caller). Both actions are riskLevel
 * 'write' / deviceCount 1 per the spec: test_connection consumes
 * tokens/quota even though the endpoint is a probe, not a mutation.
 *
 * No-leak rule (see client.ts header): the admin key rides in the injected
 * credentials only — it is never logged and never echoed in error details;
 * client.ts redacts error text before it can reach an Error.
 */

import {
  INTENT_LLM_DEPLOYMENT_TOGGLE,
  INTENT_LLM_TEST_CONNECTION,
  LLM_DEPLOYMENT_TOGGLE_SCHEMA,
  LLM_TEST_CONNECTION_SCHEMA,
  createRegistry,
  isDestructiveActionId,
  pollUntil,
  validateInput,
} from '@unm/plugin-sdk';
import type { ActionResult, ActionDescriptor } from '@unm/plugin-sdk';
import { resolveBaseUrl } from './client';

/**
 * The minimal client surface the actions need. LiteLLMClient satisfies this
 * structurally; tests inject stubs. Injected — never constructed here.
 */
export interface LiteLLMActionClient {
  getJson<T>(path: string, query?: Record<string, string | number | boolean | undefined>): Promise<T>;
  postJson<T>(path: string, body: unknown): Promise<T>;
}

/**
 * What the caller has when it dispatches an action. Mirrors homeassistant's
 * HaActionContext (minus `store` — LiteLLM has no local bindings).
 */
export interface LiteLLMActionContext {
  client: LiteLLMActionClient;
  deviceId: string | null;
  managementAddress: string;
  settings: Record<string, unknown>;
}

function errMessage(err: unknown): string {
  return err instanceof Error && err.message ? err.message : String(err);
}

/**
 * Verify-by-re-read budget (brief step 4: "short budget e.g. 5×1s").
 * pollUntil clamps to ≥1000 ms timeout / ≥250 ms interval anyway.
 */
const VERIFY_TIMEOUT_MS = 5_000;
const VERIFY_INTERVAL_MS = 1_000;

/** The /model/info row subset the verify-by-re-read keys off. */
interface LiteLLMModelInfoRow {
  model_info?: { id?: string; model_name?: string; blocked?: boolean };
  blocked?: boolean;
}

/**
 * Current `blocked` flag for `vendorRuleId` from a /model/info payload —
 * undefined when the row (or the flag) is absent, so pollUntil keeps probing
 * instead of concluding on garbage.
 *
 * Task 4d: tolerate BOTH payload shapes. The brief/mock shape is a bare
 * top-level array; the LIVE proxy wraps the rows in `{ data: [...] }` and
 * nests the flag at `model_info.blocked` instead of the row top level. The
 * flag is read from EITHER location (top-level `blocked` OR
 * `model_info.blocked` — same locations as monitoring.ts's rowBlocked, task
 * 4c, duplicated here per the hands-off constraint; do NOT import it).
 * Anything else degrades to undefined — never collapse absent to `false`,
 * or an unparseable payload would read as a confirmed unblock.
 */
function blockedFlagOf(rows: unknown, vendorRuleId: string): boolean | undefined {
  let list: unknown[];
  if (Array.isArray(rows)) {
    list = rows;
  } else if (rows !== null && typeof rows === 'object' && Array.isArray((rows as { data?: unknown }).data)) {
    list = (rows as { data: unknown[] }).data;
  } else {
    return undefined;
  }
  for (const row of list) {
    const r = row as LiteLLMModelInfoRow;
    if (r?.model_info?.id === vendorRuleId) {
      // Precedence: the first boolean found wins — a top-level `blocked`
      // beats `model_info.blocked` on disagreement (intentionally differs
      // from monitoring.ts's rowBlocked, which ORs the two).
      if (typeof r.blocked === 'boolean') return r.blocked;
      if (typeof r.model_info?.blocked === 'boolean') return r.model_info.blocked;
      return undefined;
    }
  }
  return undefined;
}

// --- llm.deployment.toggle ----------------------------------------------------
// POST /model/block | /model/unblock, then VERIFY-BY-RE-READ: pollUntil
// re-fetches /model/info until the deployment's `blocked` flag converges to
// `!enabled`. Wire body: openapi.json's BlockModelRequest requires `model_id`
// (the brief's example wrote `{id}` — mirror the live spec; the task-4 mock
// accepts both shapes).
const deploymentToggleDescriptor: ActionDescriptor<LiteLLMActionContext> = {
  id: INTENT_LLM_DEPLOYMENT_TOGGLE,
  label: 'Toggle deployment',
  description:
    'Block or unblock a LiteLLM deployment (POST /model/block | /model/unblock), verified by re-reading /model/info.',
  module: 'LLM',
  riskLevel: 'write',
  deviceCount: 1,
  inputSchema: LLM_DEPLOYMENT_TOGGLE_SCHEMA,
  async execute(ctx: LiteLLMActionContext, input: Record<string, unknown>): Promise<ActionResult> {
    // Defensive input checks (the future /config dispatch validates via
    // validateInput, but execute must never throw on garbage — HA pattern).
    const vendorRuleId = typeof input.vendorRuleId === 'string' ? input.vendorRuleId.trim() : '';
    if (vendorRuleId === '') {
      return { success: false, details: { error: 'llm.deployment.toggle: vendorRuleId is required (deployment model_info.id)' } };
    }
    if (typeof input.enabled !== 'boolean') {
      return { success: false, details: { error: 'llm.deployment.toggle: enabled must be a boolean' } };
    }
    const enabled = input.enabled;

    // previousState: best-effort diagnostic read BEFORE the write — a failed
    // pre-read never fails the action (stays null).
    let previousState: boolean | null = null;
    try {
      const blocked = blockedFlagOf(await ctx.client.getJson<unknown>('/model/info'), vendorRuleId);
      if (blocked !== undefined) previousState = blocked;
    } catch {
      /* best-effort */
    }

    // The write. Non-2xx / transport failures fail the action — client.ts
    // redacts error text before it reaches us (no-leak rule).
    try {
      await ctx.client.postJson<unknown>(enabled ? '/model/unblock' : '/model/block', { model_id: vendorRuleId });
    } catch (err) {
      return { success: false, details: { error: errMessage(err) } };
    }

    // Verify-by-re-read: the row must converge to blocked === !enabled.
    // Timeout → success+applied with verified:false — the SDK plan executor
    // lands such plans 'unverified' (applied, not confirmed), never
    // 'succeeded'.
    const newState = !enabled;
    const wait = await pollUntil(
      async () => blockedFlagOf(await ctx.client.getJson<unknown>('/model/info'), vendorRuleId),
      (blocked) => blocked === newState,
      { timeoutMs: VERIFY_TIMEOUT_MS, intervalMs: VERIFY_INTERVAL_MS },
    );

    if (wait.ok) {
      return {
        success: true,
        applied: true,
        verified: true,
        details: { modelId: vendorRuleId, previousState, newState: wait.value ?? newState },
      };
    }
    return {
      success: true,
      applied: true,
      verified: false,
      details: {
        modelId: vendorRuleId,
        previousState,
        newState: wait.value ?? null,
        reason: `re-read mismatch: /model/info still reports blocked=${String(wait.value)} for ${vendorRuleId} after ${wait.attempts} probe(s) — expected blocked=${newState}`,
      },
    };
  },
};

// --- llm.test_connection -------------------------------------------------------
// POST /health/test_connection with the brief's pinned body — a single `model`
// field (do NOT restructure toward the live OpenAPI body; the divergence is
// deferred to task 9 live verification). The endpoint is a probe, not a
// mutation: a 2xx with a parseable body IS the verification (client.ts throws
// on non-JSON bodies), so the result carries verified:true and the proxy's
// per-deployment results.
const testConnectionDescriptor: ActionDescriptor<LiteLLMActionContext> = {
  id: INTENT_LLM_TEST_CONNECTION,
  label: 'Test connection',
  description:
    'Probe a model from the LiteLLM proxy (POST /health/test_connection). Consumes tokens/quota, so it is riskLevel write — but it mutates nothing.',
  module: 'LLM',
  riskLevel: 'write',
  deviceCount: 1,
  inputSchema: LLM_TEST_CONNECTION_SCHEMA,
  async execute(ctx: LiteLLMActionContext, input: Record<string, unknown>): Promise<ActionResult> {
    const model = typeof input.model === 'string' ? input.model.trim() : '';
    if (model === '') {
      return { success: false, details: { error: 'llm.test_connection: model is required' } };
    }
    try {
      const body = await ctx.client.postJson<unknown>('/health/test_connection', { model });
      // The mock/live shape nests per-deployment results under `results`;
      // pass the body through when it doesn't (probe responses vary).
      const results =
        body !== null && typeof body === 'object' && Array.isArray((body as { results?: unknown }).results)
          ? (body as { results: unknown }).results
          : body;
      return { success: true, verified: true, details: { results } };
    } catch (err) {
      return { success: false, details: { error: errMessage(err) } };
    }
  },
};

/**
 * Writes the D1 audit promoted from `litellm:write` to a per-action
 * `litellm:<actionId>` permission. Currently EMPTY: both catalog writes were
 * audited against the four D1 boxes (irreversible data loss / irrecoverable
 * replacement / forced workload termination / security-boundary change) and
 * neither hit one — see docs/README.md for the per-action rationale. The
 * mechanism is kept (mirroring plugins/docker's declareDockerPermissions) so
 * a future write that crosses a box has an obvious promotion point.
 */
const LITELLM_AUDIT_PROMOTED_WRITES: readonly string[] = [];

/**
 * Derives the fine-grained RBAC declarations (permission namespace `litellm`):
 * reads declare nothing; dangerous actions, destructive-id actions and
 * audit-promoted writes declare their own `litellm:<actionId>`; every other
 * write shares `litellm:write`. Applied to the actions array before
 * createRegistry — its `permissionPrefix` option then runs the SDK validator
 * at module import, so a declaration violation fails the plugin's startup
 * instead of drifting into the persisted catalog. Final values are pinned by
 * src/permissions.test.ts (derivation and contract cannot drift).
 */
function declareLitellmPermissions(
  actions: ActionDescriptor<LiteLLMActionContext>[],
): ActionDescriptor<LiteLLMActionContext>[] {
  return actions.map((a) => {
    if (a.riskLevel === 'read') return a;
    const perAction =
      a.riskLevel === 'dangerous' ||
      isDestructiveActionId(a.id) ||
      LITELLM_AUDIT_PROMOTED_WRITES.includes(a.id);
    return { ...a, requiredPermission: perAction ? `litellm:${a.id}` : 'litellm:write' };
  });
}

export const litellmActions = createRegistry<LiteLLMActionContext>(declareLitellmPermissions([
  deploymentToggleDescriptor,
  testConnectionDescriptor,
]), { permissionPrefix: 'litellm' });

/**
 * Direct-dispatch entry point (mirrors homeassistant's execute()) — the
 * /config route's dispatchConfigRequest (below) resolves the action for the
 * route-level guards + input validation, then delegates the execution here.
 */
export async function execute(
  actionId: string,
  params: Record<string, unknown>,
  ctx: LiteLLMActionContext,
): Promise<ActionResult> {
  const action = litellmActions.getAction(actionId);
  if (!action) return { success: false, details: { error: `Unknown action "${actionId}"` } };
  return action.execute(ctx, params);
}

// ---------------------------------------------------------------------------
// /config dispatch
// ---------------------------------------------------------------------------

export interface ConfigRequestDeps {
  /** Declared plugin options (readSettings output). */
  settings: Record<string, unknown>;
  /**
   * Builds the client for this request. LiteLLM has no shared-client pool
   * (ruling D) — the route injects a fresh LiteLLMClient per call, the same
   * way /monitoring does; tests inject stubs. The admin key is a secret —
   * never log it (client.ts redaction rules apply here too).
   */
  makeClient: (baseUrl: string, token: string) => LiteLLMActionClient;
}

export interface ConfigRequestOutcome {
  status: number;
  body: Record<string, unknown>;
}

/**
 * The /config route logic. It lives HERE (not in src/index.ts) because
 * index.ts calls server.listen() at module scope and cannot be imported in
 * jest — the same reason the route itself has no HTTP test (homeassistant's
 * /config is likewise un-HTTP-tested). The shape mirrors homeassistant's
 * dispatchConfigRequest exactly:
 *
 *  - 400 for a missing actionId, a missing managementAddress, or an unknown
 *    action (route-level request errors);
 *  - 200 {success:false, result:{error}} for input-validation and
 *    credential problems (the API only marks a job failed on success:false;
 *    non-200 would read as a transport failure);
 *  - 200 {success, result:{...result}} for execution outcomes — runtime
 *    failures carry their text at result.details.error;
 *  - 200 {success:false, result:{error}} for unexpected throws.
 *
 * Accepts BOTH request shapes per docs/PLUGIN-DEVELOPMENT.md §Actions:
 * {actionId, input} and the legacy {action, payload}.
 */
export async function dispatchConfigRequest(
  body: unknown,
  deps: ConfigRequestDeps,
): Promise<ConfigRequestOutcome> {
  const b =
    body && typeof body === 'object' && !Array.isArray(body)
      ? (body as Record<string, unknown>)
      : {};
  const deviceId = typeof b.deviceId === 'string' ? b.deviceId : null;
  const managementAddress = typeof b.managementAddress === 'string' ? b.managementAddress : '';
  const actionId =
    typeof b.actionId === 'string' ? b.actionId : typeof b.action === 'string' ? b.action : undefined;
  const input =
    b.input && typeof b.input === 'object' && !Array.isArray(b.input)
      ? (b.input as Record<string, unknown>)
      : b.payload && typeof b.payload === 'object' && !Array.isArray(b.payload)
        ? (b.payload as Record<string, unknown>)
        : {};

  if (!actionId) {
    return {
      status: 400,
      body: { success: false, result: { error: 'Missing actionId (or legacy "action")' } },
    };
  }
  if (!managementAddress.trim()) {
    return { status: 400, body: { success: false, result: { error: 'Missing managementAddress' } } };
  }
  const action = litellmActions.getAction(actionId);
  if (!action) {
    return {
      status: 400,
      body: { success: false, result: { error: `Unknown action "${actionId}"` } },
    };
  }

  // Credentials: the API injects the device's decrypted secret into the
  // request body (same pattern as /monitoring) — for requiredSecretType
  // 'apiKeyNoSecret' the single field is `apiKey` (the LiteLLM admin key).
  const credentials =
    b.credentials && typeof b.credentials === 'object' && !Array.isArray(b.credentials)
      ? (b.credentials as Record<string, unknown>)
      : {};
  const token = typeof credentials.apiKey === 'string' ? credentials.apiKey.trim() : '';
  if (!token) {
    return {
      status: 200,
      body: {
        success: false,
        result: { error: 'No LiteLLM admin key — bind an apiKeyNoSecret secret (field `apiKey`).' },
      },
    };
  }

  let client: LiteLLMActionClient;
  try {
    client = deps.makeClient(resolveBaseUrl(managementAddress, deps.settings), token);
  } catch (err) {
    return {
      status: 200,
      body: {
        success: false,
        result: { error: `Could not prepare the LiteLLM client — ${errMessage(err)}` },
      },
    };
  }

  // Input validation — shelly's mechanism, unchanged: the descriptor's
  // inputSchema IS the SDK validator's input.
  const issues = validateInput(action.inputSchema, input);
  if (issues.length > 0) {
    return {
      status: 200,
      body: {
        success: false,
        result: {
          error: `Invalid input for ${actionId}: ${issues.map((i) => `${i.path}: ${i.message}`).join('; ')}`,
        },
      },
    };
  }

  const ctx: LiteLLMActionContext = {
    client,
    deviceId,
    managementAddress,
    settings: deps.settings,
  };
  try {
    // Delegate to the exported execute() helper (task 5) — the same path the
    // plan executor's ad-hoc dispatches take. homeassistant's handler calls
    // action.execute() on the already-resolved descriptor; execute() resolves
    // the SAME catalog entry, so the behavior is identical (execute()'s own
    // unknown-action fallback is unreachable here — the guard above 400s).
    // No settle tail: LiteLLM writes are immediate and verification lives
    // inside the action (verify-by-re-read).
    const result = await execute(actionId, input, ctx);
    return { status: 200, body: { success: result.success, result: { ...result } } };
  } catch (err) {
    return { status: 200, body: { success: false, result: { error: errMessage(err) } } };
  }
}
