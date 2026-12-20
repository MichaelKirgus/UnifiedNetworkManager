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
  pollUntil,
} from '@unm/plugin-sdk';
import type { ActionResult, ActionDescriptor } from '@unm/plugin-sdk';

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
  model_info?: { id?: string; model_name?: string };
  blocked?: boolean;
}

/**
 * Current `blocked` flag for `vendorRuleId` from a /model/info payload —
 * undefined when the row (or the flag) is absent, so pollUntil keeps probing
 * instead of concluding on garbage.
 */
function blockedFlagOf(rows: unknown, vendorRuleId: string): boolean | undefined {
  if (!Array.isArray(rows)) return undefined;
  for (const row of rows) {
    const r = row as LiteLLMModelInfoRow;
    if (r?.model_info?.id === vendorRuleId) {
      return typeof r.blocked === 'boolean' ? r.blocked : undefined;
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

export const litellmActions = createRegistry<LiteLLMActionContext>([
  deploymentToggleDescriptor,
  testConnectionDescriptor,
]);

/**
 * Direct-dispatch entry point (mirrors homeassistant's execute()) — when the
 * /config route lands (a later task; see the task-5 report), it resolves the
 * action and delegates here.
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