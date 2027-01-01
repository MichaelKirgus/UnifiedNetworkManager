/**
 * netcup-dns plan-builder tests — RED first.
 *
 * Pins the fan-out contract (one step per device, same input — every
 * dnszone.record.* action is deviceCount 1, and the record writes are
 * idempotent by design, so no rollback step is prepended) and the refresh
 * tail: a record write ends the plan with a best-effort unm.wait +
 * unm.inventory.refresh per device (waitMs 0 — the legacy CCP write is
 * synchronous and the action verifies against the returned record list, so
 * netcup needs no settle time). The refresh only helps because /config
 * invalidates the device's snapshot-cache entry after a successful write —
 * together they make the Zones tab reflect the change immediately instead of
 * at the next collectIntervalSec poll.
 */
import { PlanningError, SYSTEM_STEP_INVENTORY_REFRESH, SYSTEM_STEP_WAIT, type PlanRequest } from '@unm/plugin-sdk';
import { buildPlan, isDirtyStep } from './plan';

const device = (id: string): { deviceId: string } => ({ deviceId: id });

const ADD_INPUTS = { domain: 'kirgus-it.de', hostname: 'unm01', type: 'A', destination: '10.110.1.100' };

function req(actionId: string, inputs: Record<string, unknown>, deviceIds: string[]): PlanRequest {
  return { intent: { actionId, inputs }, devices: deviceIds.map(device) } as unknown as PlanRequest;
}

describe('netcup-dns buildPlan', () => {
  test('rejects an empty device list', async () => {
    await expect(buildPlan(req('dnszone.record.add', ADD_INPUTS, []))).rejects.toThrow(PlanningError);
    await expect(buildPlan(req('dnszone.record.add', ADD_INPUTS, []))).rejects.toThrow(/at least one device/i);
  });

  test('rejects an unknown action and lists the available ones', async () => {
    const err = await buildPlan(req('dnszone.record.nope', ADD_INPUTS, ['dev-1'])).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(PlanningError);
    expect((err as Error).message).toMatch(/Unknown action/);
    expect((err as Error).message).toContain('dnszone.record.add');
  });

  test('fans a single-device intent out to one step per device', async () => {
    const plan = await buildPlan(req('dnszone.record.add', ADD_INPUTS, ['dev-1', 'dev-2']));
    expect(plan.intentActionId).toBe('dnszone.record.add');
    expect(plan.provisionRequests).toEqual([]);
    // Filter system steps out so this pin asserts the fan-out contract only
    // (the exact tail composition is pinned by the refresh-tail tests below).
    expect(plan.steps.filter((s) => !s.actionId.startsWith('unm.'))).toHaveLength(2);
    expect(plan.steps[0]).toMatchObject({ stepIndex: 0, deviceId: 'dev-1', actionId: 'dnszone.record.add', input: ADD_INPUTS });
    expect(plan.steps[1]).toMatchObject({ stepIndex: 1, deviceId: 'dev-2', input: ADD_INPUTS });
  });

  test('copies the intent input (later mutation of the request cannot alter the plan)', async () => {
    const inputs: Record<string, unknown> = { ...ADD_INPUTS };
    const plan = await buildPlan(req('dnszone.record.add', inputs, ['dev-1']));
    inputs.destination = '10.9.9.9'; // mutate the caller's object after planning
    expect(plan.steps[0].input).toEqual(ADD_INPUTS);
  });

  test('a missing intent inputs object is tolerated (empty step input)', async () => {
    const plan = await buildPlan({ intent: { actionId: 'dnszone.record.add' }, devices: [device('dev-1')] } as unknown as PlanRequest);
    expect(plan.steps[0].input).toEqual({});
  });
});

describe('netcup-dns buildPlan refresh tail', () => {
  test('a record write appends a best-effort wait + inventory refresh per device', async () => {
    const plan = await buildPlan(req('dnszone.record.add', ADD_INPUTS, ['dev-1']));
    expect(plan.steps).toHaveLength(3);
    expect(plan.steps[0]).toMatchObject({ stepIndex: 0, deviceId: 'dev-1', actionId: 'dnszone.record.add' });
    expect(plan.steps[1]).toMatchObject({
      stepIndex: 1,
      deviceId: 'dev-1',
      actionId: SYSTEM_STEP_WAIT,
      input: { ms: 0 },
      bestEffort: true,
    });
    expect(plan.steps[2]).toMatchObject({
      stepIndex: 2,
      deviceId: 'dev-1',
      actionId: SYSTEM_STEP_INVENTORY_REFRESH,
      input: {},
      bestEffort: true,
    });
    expect(plan.steps[2].dependsOn).toEqual([1]);
  });

  test('update and delete writes also trigger the tail', async () => {
    for (const actionId of ['dnszone.record.update', 'dnszone.record.delete']) {
      const plan = await buildPlan(req(actionId, { ...ADD_INPUTS, recordId: '12345' }, ['dev-1']));
      expect(plan.steps.map((s) => s.actionId)).toEqual([actionId, SYSTEM_STEP_WAIT, SYSTEM_STEP_INVENTORY_REFRESH]);
    }
  });

  test('a multi-device write gets one wait+refresh pair per device, in first-seen order', async () => {
    const plan = await buildPlan(req('dnszone.record.add', ADD_INPUTS, ['dev-b', 'dev-a']));
    expect(plan.steps).toHaveLength(6);
    expect(plan.steps.slice(2).map((s) => [s.deviceId, s.actionId])).toEqual([
      ['dev-b', SYSTEM_STEP_WAIT],
      ['dev-b', SYSTEM_STEP_INVENTORY_REFRESH],
      ['dev-a', SYSTEM_STEP_WAIT],
      ['dev-a', SYSTEM_STEP_INVENTORY_REFRESH],
    ]);
    // Each refresh depends on its own device's wait step.
    expect(plan.steps[3].dependsOn).toEqual([2]);
    expect(plan.steps[5].dependsOn).toEqual([4]);
  });
});

describe('netcup-dns isDirtyStep', () => {
  test('every record write is dirty (there are no read actions in the registry)', () => {
    expect(isDirtyStep('dnszone.record.add')).toBe(true);
    expect(isDirtyStep('dnszone.record.update')).toBe(true);
    expect(isDirtyStep('dnszone.record.delete')).toBe(true);
  });

  test('unknown actions are not dirty (they never reach the executor)', () => {
    expect(isDirtyStep('dnszone.record.nope')).toBe(false);
  });
});