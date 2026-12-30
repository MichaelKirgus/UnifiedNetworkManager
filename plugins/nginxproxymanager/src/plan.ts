/**
 * The NPM planner (Plan 4c Task 4) — turns an intent into an ordered execution
 * plan. v1 has NO multi-device intents: every catalog action is single-device
 * (deviceCount 1) and simply FANS OUT to one independent step per device in
 * the batch (the mailcow contract).
 *
 * No rollback step: NPM has no lightweight undo endpoint that fits the
 * finalizePlan contract (a proxy-host delete is not reversible without a
 * backup of the host config). Failed writes are surfaced per step; deletes are
 * idempotent so re-runs are safe.
 */

import { finalizePlan, type Plan, type PlanRequest, PlanningError } from '@unm/plugin-sdk';
import { NPM_REGISTRY } from './actions';

// Re-exported so index.ts keeps a single import source for the plan contract.
export { PlanningError };

/**
 * True when a step's action mutates the NPM instance (write/dangerous).
 * Exported for direct testing — the dirty semantics (ruling C6: everything
 * but `list` is dirty) only feed finalizePlan's rollback ordering, which v1
 * does not use, so the plan output alone cannot pin them.
 */
export function isDirtyStep(actionId: string): boolean {
  const a = NPM_REGISTRY.getAction(actionId);
  return !!a && a.riskLevel !== 'read';
}

export async function buildPlan(req: PlanRequest): Promise<Plan> {
  const { actionId, inputs } = req.intent;
  const devices = req.devices ?? [];
  if (devices.length === 0) throw new PlanningError('At least one device is required');

  const action = NPM_REGISTRY.getAction(actionId);
  if (!action) {
    throw new PlanningError(
      `Unknown action "${actionId}". Available: ${NPM_REGISTRY.listActions().map((a) => a.id).join(', ')}`,
    );
  }

  // Single-device fan-out — one step per device, same input (copied, never aliased).
  const rawSteps = devices.map((d) => ({ deviceId: d.deviceId, actionId, input: { ...(inputs ?? {}) } }));

  return finalizePlan(actionId, devices, [], rawSteps, isDirtyStep);
}