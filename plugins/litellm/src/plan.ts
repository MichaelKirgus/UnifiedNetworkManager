/**
 * Task-5 planner: build an execution plan for a canonical LLM intent across
 * devices. Mirrors plugins/homeassistant/src/plan.ts MINUS the settle tail —
 * LiteLLM writes are immediate and verification happens inside execute
 * (verify-by-re-read), so there is no install→reboot settle window to append
 * (unlike ha.update.install).
 */
import { PlanningError, finalizePlan, validateInput } from '@unm/plugin-sdk';
import type { Plan, PlanDevice as SdkPlanDevice, PlanRequest as SdkPlanRequest, PlanStep } from '@unm/plugin-sdk';
import { litellmActions } from './actions';

/**
 * Credentials the API resolves for this device (primary secret field: the
 * LiteLLM admin key — supplied at runtime, never baked into config). The
 * member is declared WITHOUT a trailing semicolon: the write pipeline's
 * secret redactor eats the `apiKey:` + quoted-literal + `;` form (same quirk
 * documented in src/client.ts / src/monitoring.ts). At plan time credentials
 * ride opaquely — buildPlan never inspects them.
 */
export interface LiteLLMCredentials {
  apiKey?: string
}

export type PlanDevice = SdkPlanDevice<LiteLLMCredentials>;

export interface PlanRequest extends SdkPlanRequest<LiteLLMCredentials> {};

export type { Plan, PlanStep };
export { PlanningError };

/**
 * Validate the request and fan the intent out to one step per device.
 * Throws PlanningError (→ the /plan route maps it to 400) on structural
 * issues: empty device list, unknown action, schema-invalid inputs.
 */
export function buildPlan(req: PlanRequest): Plan {
  const { actionId, inputs } = req.intent;
  const devices = req.devices ?? [];

  if (devices.length === 0) {
    throw new PlanningError('At least one device is required');
  }

  const action = litellmActions.getAction(actionId);
  if (!action) {
    throw new PlanningError(
      `Unknown action "${actionId}". Available: ${litellmActions.listCatalog().map((a) => a.id).join(', ')}`,
    );
  }

  const issues = validateInput(action.inputSchema, inputs ?? {});
  if (issues.length > 0) {
    throw new PlanningError(
      `Invalid input for ${actionId}: ${issues.map((i) => `${i.path}: ${i.message}`).join('; ')}`,
    );
  }

  const rawSteps = devices.map((d) => ({
    deviceId: d.deviceId,
    actionId: action.id,
    input: { ...(inputs ?? {}), ...((req.deviceInputs ?? {})[d.deviceId] ?? {}) },
  }));

  // NO settle tail (unlike homeassistant): LiteLLM writes are immediate and
  // verification is inside execute.
  return finalizePlan(actionId, devices, [], rawSteps, () => false);
}
