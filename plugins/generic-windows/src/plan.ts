/**
 * Plan building for the generic-windows plugin.
 *
 * Mirrors generic-ssh's plan.ts shape: one step per device (fan-out), then the
 * SDK settle+refresh tail for the long-running/dirty actions:
 *  - windows.update.install → settle 60 s + refresh (install finishes; rows
 *    re-ingest on the next inventory poll)
 *  - system.reboot → settle 120 s + refresh (device drops and comes back; the
 *    refresh picks up the new uptime and clears pending-reboot state)
 *
 * No rollback snapshot action exists for Windows phase 1 → no rollbackStep
 * (finalizePlan's rollback option is optional).
 */

import { appendSettleAndRefresh, finalizePlan, PlanningError } from '@unm/plugin-sdk';
import type { Plan, PlanRequest as SdkPlanRequest } from '@unm/plugin-sdk';
import { getAction } from './actions';

export type PlanRequest = SdkPlanRequest<Record<string, unknown>>;

/** Actions whose plan needs a settle wait + refresh tail (ms). */
const SETTLE_MS: Record<string, number> = {
  'windows.update.install': 60_000,
  'system.reboot': 120_000,
};

function isDirtyStep(actionId: string): boolean {
  const a = getAction(actionId);
  return !!a && a.riskLevel !== 'read';
}

function withSettleTail(plan: Plan, intentId: string): Plan {
  const waitMs = SETTLE_MS[intentId];
  if (waitMs === undefined) return plan;
  return appendSettleAndRefresh(plan, Object.keys(SETTLE_MS), waitMs);
}

export function buildPlan(req: PlanRequest): Plan {
  const intentId = req.intent?.actionId;
  if (!intentId) throw new PlanningError('Missing intent.actionId');
  const action = getAction(intentId);
  if (!action) throw new PlanningError(`Unknown action "${intentId}"`);
  if (action.riskLevel === 'read') {
    // Read actions don't belong in a plan — they're single-step /config calls.
    throw new PlanningError(`Action "${intentId}" is read-only and cannot be planned`);
  }
  if (req.devices.length === 0) throw new PlanningError('No devices supplied');

  const rawSteps = req.devices.map((d) => ({
    deviceId: d.deviceId,
    actionId: intentId,
    input: { ...(req.intent.inputs ?? {}), ...((req.deviceInputs ?? {})[d.deviceId] ?? {}) },
  }));

  return withSettleTail(
    finalizePlan(
      intentId,
      req.devices.map((d) => ({ deviceId: d.deviceId })),
      [],
      rawSteps,
      isDirtyStep,
    ),
    intentId,
  );
}

export { PlanningError };