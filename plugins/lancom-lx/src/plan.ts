/**
 * The LCOS-LX planner — turns an intent into an ordered execution plan. v1 has
 * NO multi-device intents: every catalog action is single-device (deviceCount 1)
 * and simply FANS OUT to one independent step per device in the batch. This is
 * what makes the Config page's "execute directly" flow work — a 1-step plan for
 * one AP, created + executed immediately by the webapp.
 *
 * Rollback point: every plan that mutates the AP gets a best-effort
 * `config.backup.download` (GetConfig text → UNM file repo — read-only on the
 * device) prepended per dirty device. A failed backup never blocks the plan;
 * the step result carries details.repoFileId for a later config.restore.
 * Writes are single-cell updates verified by re-read, and flash persistence is
 * an explicit separate step (`config.persist`).
 */

import { finalizePlan, PlanningError, Plan, PlanRequest } from '@unm/plugin-sdk';
import { registry as actionRegistry } from './actions';

// Re-exported so index.ts keeps a single import source for the plan contract.
export { PlanningError };

/** True when a step's action mutates the AP (write/dangerous). */
function isDirtyStep(actionId: string): boolean {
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

  // The auto-prepended rollback backup lands in the SAME file-repo instance
  // the user selected for the action (e.g. firmware.update's providerId
  // picker) — the step then runs through config.backup.download's own
  // selection semantics at execution time; the builder adds no fallback.
  // Same normalization as the action side: trim, blank → absent. The same
  // inheritance extends to retentionPolicyId (Task 4) — the rollback backup
  // carries the SAME retention policy as the firmware action input.
  const rawProviderId = (inputs ?? {}).providerId;
  const providerId = typeof rawProviderId === 'string' && rawProviderId.trim() !== '' ? rawProviderId.trim() : undefined;
  const rawRetentionPolicyId = (inputs ?? {}).retentionPolicyId;
  const retentionPolicyId = typeof rawRetentionPolicyId === 'string' && rawRetentionPolicyId.trim() !== '' ? rawRetentionPolicyId.trim() : undefined;

  return finalizePlan(actionId, devices, [], rawSteps, isDirtyStep, {
    rollbackStep: () => ({ actionId: 'config.backup.download', input: { ...(providerId ? { providerId } : {}), ...(retentionPolicyId ? { retentionPolicyId } : {}) } }),
  });
}
