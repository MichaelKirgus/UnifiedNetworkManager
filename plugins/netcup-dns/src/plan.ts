/**
 * The netcup-dns planner — turns an intent into an ordered execution plan.
 * Every catalog action is single-device (deviceCount 1) and simply FANS OUT to
 * one independent step per device in the batch, so the Zones tab's "add record"
 * flow produces a 1-step plan for the netcup endpoint, created + executed
 * immediately by the webapp (2FA-gated).
 *
 * No rollback step: netcup has no snapshot/backup action, and the record
 * writes are idempotent by design (an identical add comes back
 * applied:false/verified:true), so a plan re-run never hard-fails — the same
 * rationale the zabbix planner documents.
 *
 * Refresh tail: the legacy CCP write is synchronous and the action verifies
 * against the returned record list before the step completes, so the settle
 * wait is 0 ms. The tail only pays off because /config invalidates the
 * device's snapshot-cache entry after a successful write — together they make
 * the Zones tab reflect the change immediately instead of waiting out
 * collectIntervalSec (default 15 min) on a cached hit.
 */

import { appendSettleAndRefresh, finalizePlan, PlanningError, Plan, PlanRequest } from '@unm/plugin-sdk';
import { registry as actionRegistry } from './actions';

// Re-exported so index.ts keeps a single import source for the plan contract.
export { PlanningError };

/** Write actions whose apply invalidates the cached DNS zone inventory. */
const INVALIDATING_ACTIONS = ['dnszone.record.add', 'dnszone.record.update', 'dnszone.record.delete'];

/** True when a step's action mutates a netcup zone (write/dangerous). */
export function isDirtyStep(actionId: string): boolean {
  const a = actionRegistry.getAction(actionId);
  return !!a && a.riskLevel !== 'read';
}

export async function buildPlan(req: PlanRequest): Promise<Plan> {
  const { actionId, inputs } = req.intent;
  const devices = req.devices ?? [];
  if (devices.length === 0) throw new PlanningError('At least one device is required');

  const action = actionRegistry.getAction(actionId);
  if (!action) {
    throw new PlanningError(`Unknown action "${actionId}". Available: ${actionRegistry.listActions().map((a) => a.id).join(', ')}`);
  }

  // Single-device fan-out — one step per device, same input.
  const rawSteps = devices.map((d) => ({ deviceId: d.deviceId, actionId, input: { ...(inputs ?? {}) } }));

  const plan = finalizePlan(actionId, devices, [], rawSteps, isDirtyStep);
  // netcup needs no settle time — the CCP write is synchronous and verified
  // against the returned record list before the step completes.
  return appendSettleAndRefresh(plan, INVALIDATING_ACTIONS, 0);
}