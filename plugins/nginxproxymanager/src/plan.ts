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

import { appendSettleAndRefresh, finalizePlan, type Plan, type PlanRequest, PlanningError } from '@unm/plugin-sdk';
import { NPM_REGISTRY } from './actions';

// Re-exported so index.ts keeps a single import source for the plan contract.
export { PlanningError };

/**
 * Action ids whose applied writes mutate NPM proxy-host state and therefore
 * invalidate the 15-minute inventory cache: the four canonical
 * reverseproxy.host.* ids plus the five vendor npm.proxyhost.* write ids.
 * `npm.proxyhost.list` is a read action and is deliberately NOT listed —
 * reads must not trigger the refresh tail.
 */
export const WRITE_ACTION_IDS: string[] = [
  'reverseproxy.host.add',
  'reverseproxy.host.update',
  'reverseproxy.host.toggle',
  'reverseproxy.host.delete',
  'npm.proxyhost.create',
  'npm.proxyhost.update',
  'npm.proxyhost.enable',
  'npm.proxyhost.disable',
  'npm.proxyhost.delete',
];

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

  const plan = finalizePlan(actionId, devices, [], rawSteps, isDirtyStep);

  // After any applied proxy-host write, append a best-effort unm.wait +
  // unm.inventory.refresh per device so the change does not look like a
  // no-op inside the 15-minute inventory window. NPM needs no settle time
  // (writes are synchronous), hence waitMs 0. Reads (npm.proxyhost.list)
  // are not in WRITE_ACTION_IDS and get no tail.
  return appendSettleAndRefresh(plan, WRITE_ACTION_IDS, 0);
}