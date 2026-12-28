/**
 * Plan-shape tests for the lancom-lx planner — the auto-prepended
 * `config.backup.download` rollback step must INHERIT the action input's
 * file-repo instance selection (providerId, Task 5):
 *
 *  - action input carries an explicit providerId → the prepended rollback
 *    step's input is `{ providerId }` (the step then runs through
 *    config.backup.download's own selection semantics at execution time —
 *    the plan builder adds no fallback of its own);
 *  - absent/blank providerId → the rollback step input stays `{}` (today's
 *    shape, byte-for-byte).
 *
 * The same inheritance extends to the optional `retentionPolicyId` input
 * (Task 4): the rollback backup carries the SAME retention policy as the
 * firmware action input (trimmed; blank → absent).
 *
 * Every assertion targets the REAL finalizePlan output — buildPlan delegates
 * to the SDK's finalizePlan, so the step shapes below are the emitted ones
 * (skill rule: plan shapes come from real output, never an interleaved guess).
 */
import type { PlanRequest } from '@unm/plugin-sdk';
import { buildPlan } from './plan';

/** Benign placeholder URL (.test TLD is reserved; planning never fetches). */
const FW_URL = 'https://fw.example.test/LC-LX-6500-7.20.0192.upx';

function reqFor(inputs: Record<string, unknown>, deviceCount = 1): PlanRequest {
  return {
    intent: { actionId: 'firmware.update', inputs },
    devices: Array.from({ length: deviceCount }, (_unused, i) => ({
      deviceId: `dev-${i + 1}`,
      managementAddress: `https://10.0.0.${i + 1}`,
      credentials: {},
    })),
  };
}

describe('buildPlan — the rollback backup inherits the file-repo instance selection', () => {
  it('prepends a config.backup.download step whose input carries the selected providerId', async () => {
    const plan = await buildPlan(reqFor({ url: FW_URL, providerId: 'p-site-b' }));
    expect(plan.intentActionId).toBe('firmware.update');
    expect(plan.steps).toHaveLength(2);
    // Step 0 — the prepended rollback backup (real finalizePlan output):
    expect(plan.steps[0]).toEqual({
      stepIndex: 0,
      deviceId: 'dev-1',
      actionId: 'config.backup.download',
      input: { providerId: 'p-site-b' },
      bestEffort: true,
    });
    // Step 1 — the firmware fan-out step keeps the action input verbatim:
    expect(plan.steps[1]).toEqual({
      stepIndex: 1,
      deviceId: 'dev-1',
      actionId: 'firmware.update',
      input: { url: FW_URL, providerId: 'p-site-b' },
    });
  });

  it("keeps the rollback step input {} when no instance is selected (today's shape)", async () => {
    const plan = await buildPlan(reqFor({ url: FW_URL }));
    expect(plan.steps[0].input).toEqual({});
    expect(plan.steps[1].input).toEqual({ url: FW_URL });
  });

  it('treats a blank providerId as absent', async () => {
    const plan = await buildPlan(reqFor({ url: FW_URL, providerId: '   ' }));
    expect(plan.steps[0].input).toEqual({});
  });

  it('trims the inherited providerId', async () => {
    const plan = await buildPlan(reqFor({ url: FW_URL, providerId: '  p-site-b  ' }));
    expect(plan.steps[0].input).toEqual({ providerId: 'p-site-b' });
  });

  it('inherits the selection for EVERY dirty device in a fan-out batch', async () => {
    const plan = await buildPlan(reqFor({ url: FW_URL, providerId: 'p-site-b' }, 2));
    expect(plan.steps.map((s) => `${s.deviceId}:${s.actionId}`)).toEqual([
      'dev-1:config.backup.download',
      'dev-2:config.backup.download',
      'dev-1:firmware.update',
      'dev-2:firmware.update',
    ]);
    expect(plan.steps[0].input).toEqual({ providerId: 'p-site-b' });
    expect(plan.steps[1].input).toEqual({ providerId: 'p-site-b' });
  });

  it('does not prepend a rollback step for a read-only action (unchanged)', async () => {
    const plan = await buildPlan({
      intent: { actionId: 'config.read', inputs: {} },
      devices: [{ deviceId: 'dev-1', managementAddress: 'https://10.0.0.1', credentials: {} }],
    });
    expect(plan.steps).toHaveLength(1);
    expect(plan.steps[0]).toEqual({ stepIndex: 0, deviceId: 'dev-1', actionId: 'config.read', input: {} });
  });
});

describe('buildPlan — the rollback backup inherits the retention-policy selection', () => {
  it('prepends a config.backup.download step whose input carries the selected retentionPolicyId alongside providerId', async () => {
    const plan = await buildPlan(reqFor({ url: FW_URL, providerId: 'p-site-b', retentionPolicyId: 'pol-1' }));
    expect(plan.steps[0].input).toEqual({ providerId: 'p-site-b', retentionPolicyId: 'pol-1' });
  });

  it('inherits a retentionPolicyId without any providerId', async () => {
    const plan = await buildPlan(reqFor({ url: FW_URL, retentionPolicyId: 'pol-1' }));
    expect(plan.steps[0].input).toEqual({ retentionPolicyId: 'pol-1' });
    expect(plan.steps[1].input).toEqual({ url: FW_URL, retentionPolicyId: 'pol-1' });
  });

  it("keeps the rollback step input to the providerId-only shape when no policy is selected (today's shape)", async () => {
    const plan = await buildPlan(reqFor({ url: FW_URL, providerId: 'p-site-b' }));
    expect(plan.steps[0].input).toEqual({ providerId: 'p-site-b' });
  });

  it('treats a blank retentionPolicyId as absent', async () => {
    const plan = await buildPlan(reqFor({ url: FW_URL, retentionPolicyId: '   ' }));
    expect(plan.steps[0].input).toEqual({});
  });

  it('trims the inherited retentionPolicyId', async () => {
    const plan = await buildPlan(reqFor({ url: FW_URL, retentionPolicyId: '  pol-1  ' }));
    expect(plan.steps[0].input).toEqual({ retentionPolicyId: 'pol-1' });
  });

  it('inherits the policy for EVERY dirty device in a fan-out batch', async () => {
    const plan = await buildPlan(reqFor({ url: FW_URL, retentionPolicyId: 'pol-1' }, 2));
    expect(plan.steps.map((s) => `${s.deviceId}:${s.actionId}`)).toEqual([
      'dev-1:config.backup.download',
      'dev-2:config.backup.download',
      'dev-1:firmware.update',
      'dev-2:firmware.update',
    ]);
    // The two rollback steps inherit the policy; the two firmware steps keep
    // the raw action input verbatim (url included).
    expect(plan.steps[0].input).toEqual({ retentionPolicyId: 'pol-1' });
    expect(plan.steps[1].input).toEqual({ retentionPolicyId: 'pol-1' });
    expect(plan.steps[2].input).toEqual({ url: FW_URL, retentionPolicyId: 'pol-1' });
    expect(plan.steps[3].input).toEqual({ url: FW_URL, retentionPolicyId: 'pol-1' });
  });
});