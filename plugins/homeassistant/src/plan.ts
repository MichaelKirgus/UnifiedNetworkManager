/**
 * The Home Assistant planner: turns an intent (one action + inputs) into an
 * ordered execution plan. Every catalog action targets exactly one device
 * (deviceCount 1), so planning is a pure fan-out — no multi-device intents,
 * no dependencies between steps.
 *
 * The one structural tail (task 7.1): `ha.update.install` makes the HA
 * instance restart during the OTA apply — it is unreachable for roughly two
 * minutes afterwards (and an unconfirmed install may still be mid-reboot when
 * the action returns verified:false). Every device that received an install
 * step therefore gets a best-effort `unm.wait` (settle) + `unm.inventory.refresh`
 * tail, appended AFTER all action steps, so the executor tolerates the
 * unreachable window and the Updates-page row clears without waiting for the
 * next poll cycle. Non-install actions (turnOn/toggle/service/skip/…) get no
 * tail — same idiom as wled's post-flash tail and shelly's post-update tail.
 *
 * No binding resolution happens at plan time: the Updates-page install flow
 * passes `applyInput = {entityId}` explicitly into the step input (task 4.1),
 * and the action's own execute() falls back to the device binding at
 * /config time when entityId is absent. Planning is purely structural.
 */

import { PlanningError, appendSettleAndRefresh, finalizePlan, validateInput } from '@unm/plugin-sdk';
import type { Plan, PlanDevice as SdkPlanDevice, PlanRequest as SdkPlanRequest, PlanStep } from '@unm/plugin-sdk';
import { haActions } from './actions';

/** Credentials resolved by the API for this device (primary secret field: `apiKey`). */
type HaCredentials = Record<string, unknown>;

export type PlanDevice = SdkPlanDevice<HaCredentials>;

export interface PlanRequest extends SdkPlanRequest<HaCredentials> {}

// Shared plan contract types + error (re-exported so index.ts keeps its imports).
export type { Plan, PlanStep };
export { PlanningError };

/**
 * The HA instance restarts while an update installs — settle before re-polling
 * inventory. ~2 minutes per the task brief (shelly's POST_UPDATE_SETTLE_MS uses
 * the same order of magnitude for its rebooting OTA; wled's 5 s is too short
 * because its flash action verifies the reboot in-action).
 */
const POST_INSTALL_SETTLE_MS = 120_000;

/**
 * Builds an execution plan. Throws PlanningError (→ HTTP 400) on invalid requests.
 * No device probes are needed: HA actions validate against the live instance at
 * execution time, so planning is purely structural.
 */
export function buildPlan(req: PlanRequest): Plan {
  const { actionId, inputs } = req.intent;
  const devices = req.devices ?? [];
  if (devices.length === 0) throw new PlanningError('At least one device is required');

  const action = haActions.getAction(actionId);
  if (!action) {
    throw new PlanningError(`Unknown action "${actionId}". Available: ${haActions.listCatalog().map((a) => a.id).join(', ')}`);
  }

  const issues = validateInput(action.inputSchema, inputs ?? {});
  if (issues.length > 0) {
    throw new PlanningError(`Invalid input for ${actionId}: ${issues.map((i) => `${i.path}: ${i.message}`).join('; ')}`);
  }

  // Fan-out: one step per device. Per-device overrides (PlanRequest.deviceInputs)
  // merge on top of the shared inputs for that device only. Step inputs carry
  // the caller's explicit values (Updates page: {entityId}) verbatim.
  const rawSteps: Omit<PlanStep, 'stepIndex'>[] = devices.map((d) => ({
    deviceId: d.deviceId,
    actionId: action.id,
    input: { ...(inputs ?? {}), ...((req.deviceInputs ?? {})[d.deviceId] ?? {}) },
  }));

  // No rollback prepend: the HA catalog has no config-backup action, and every
  // action is reversible through HA itself (finalizePlan without rollbackStep).
  const plan = finalizePlan(actionId, devices, [], rawSteps, () => false);

  // After every install step the HA instance reboots: append the settle wait +
  // forced inventory refresh per updated device (both best-effort system steps,
  // executed by the API's plan runner — never dispatched to this plugin).
  return appendSettleAndRefresh(plan, ['ha.update.install'], POST_INSTALL_SETTLE_MS);
}