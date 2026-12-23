/**
 * NPM plan-builder tests (Plan 4c Task 4) — RED first.
 *
 * Pins the mailcow fan-out contract: one step per device, same input;
 * PlanningError on empty devices / unknown action; input copied (not aliased);
 * and the dirty-step semantics (ruling C6: everything but `list` is dirty —
 * delete included, review-focus failure mode 6).
 */
import { PlanningError, type PlanRequest } from '@unm/plugin-sdk';
import { buildPlan, isDirtyStep } from './plan';

const device = (id: string): { deviceId: string } => ({ deviceId: id });

function req(actionId: string, inputs: Record<string, unknown>, deviceIds: string[]): PlanRequest {
  return { intent: { actionId, inputs }, devices: deviceIds.map(device) } as unknown as PlanRequest;
}

describe('NPM buildPlan (Plan 4c Task 4)', () => {
  test('rejects an empty device list', async () => {
    await expect(buildPlan(req('npm.proxyhost.list', {}, []))).rejects.toThrow(PlanningError);
    await expect(buildPlan(req('npm.proxyhost.list', {}, []))).rejects.toThrow(/at least one device/i);
  });

  test('rejects an unknown action and lists the available ones', async () => {
    const err = await buildPlan(req('npm.proxyhost.nope', {}, ['dev-1'])).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(PlanningError);
    expect((err as Error).message).toMatch(/Unknown action/);
    expect((err as Error).message).toContain('npm.proxyhost.list');
  });

  test('fans a single-device intent out to one step per device', async () => {
    const plan = await buildPlan(req('npm.proxyhost.enable', { hostId: 5 }, ['dev-1', 'dev-2']));
    expect(plan.intentActionId).toBe('npm.proxyhost.enable');
    expect(plan.provisionRequests).toEqual([]);
    expect(plan.steps).toHaveLength(2);
    expect(plan.steps[0]).toMatchObject({ stepIndex: 0, deviceId: 'dev-1', actionId: 'npm.proxyhost.enable', input: { hostId: 5 } });
    expect(plan.steps[1]).toMatchObject({ stepIndex: 1, deviceId: 'dev-2', input: { hostId: 5 } });
  });

  test('copies the intent input (later mutation of the request cannot alter the plan)', async () => {
    const inputs: Record<string, unknown> = { hostId: 5 };
    const plan = await buildPlan(req('npm.proxyhost.enable', inputs, ['dev-1']));
    inputs.hostId = 999; // mutate the caller's object after planning
    expect(plan.steps[0].input).toEqual({ hostId: 5 });
  });

  test('a missing intent inputs object is tolerated (empty step input)', async () => {
    const plan = await buildPlan({ intent: { actionId: 'npm.proxyhost.list' }, devices: [device('dev-1')] } as unknown as PlanRequest);
    expect(plan.steps[0].input).toEqual({});
  });
});

describe('NPM isDirtyStep (ruling C6 — review-focus failure mode 6)', () => {
  test('read actions are clean, everything else is dirty', () => {
    expect(isDirtyStep('npm.proxyhost.list')).toBe(false);
    expect(isDirtyStep('npm.proxyhost.enable')).toBe(true);
    expect(isDirtyStep('npm.proxyhost.disable')).toBe(true);
    expect(isDirtyStep('npm.proxyhost.create')).toBe(true);
    expect(isDirtyStep('npm.proxyhost.update')).toBe(true);
    expect(isDirtyStep('npm.proxyhost.delete')).toBe(true);
  });

  test('unknown actions are not dirty (they never reach the executor)', () => {
    expect(isDirtyStep('npm.proxyhost.nope')).toBe(false);
  });
});