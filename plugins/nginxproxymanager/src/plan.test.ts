/**
 * NPM plan-builder tests (Plan 4c Task 4) — RED first.
 *
 * Pins the mailcow fan-out contract: one step per device, same input;
 * PlanningError on empty devices / unknown action; input copied (not aliased);
 * and the dirty-step semantics (ruling C6: everything but `list` is dirty —
 * delete included, review-focus failure mode 6).
 *
 * reverseproxy-hosts Task 5 adds the refresh-tail pins: an applied proxy-host
 * write ends the plan with a best-effort unm.wait + unm.inventory.refresh per
 * device (waitMs 0 — NPM needs no settle); reads get no tail.
 */
import { PlanningError, SYSTEM_STEP_INVENTORY_REFRESH, SYSTEM_STEP_WAIT, type PlanRequest } from '@unm/plugin-sdk';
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
    // Task 5 tail: writes carry a best-effort unm.wait + unm.inventory.refresh
    // per device; filter system steps out so this pin keeps asserting the
    // fan-out contract only (exact tail composition is pinned by the
    // refresh-tail tests below).
    expect(plan.steps.filter((s) => !s.actionId.startsWith('unm.'))).toHaveLength(2);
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

describe('NPM buildPlan refresh tail (reverseproxy-hosts Task 5)', () => {
  test('(a) a canonical write appends a best-effort wait + inventory refresh per device', async () => {
    const plan = await buildPlan(req('reverseproxy.host.toggle', { vendorHostId: 5, enabled: true }, ['dev-1']));
    expect(plan.steps).toHaveLength(3);
    expect(plan.steps[0]).toMatchObject({ stepIndex: 0, deviceId: 'dev-1', actionId: 'reverseproxy.host.toggle' });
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

  test('(b) the vendor write alias npm.proxyhost.create also triggers the tail', async () => {
    const plan = await buildPlan(req('npm.proxyhost.create', { domainNames: ['app.example.com'] }, ['dev-1']));
    expect(plan.steps.map((s) => s.actionId)).toEqual(['npm.proxyhost.create', SYSTEM_STEP_WAIT, SYSTEM_STEP_INVENTORY_REFRESH]);
  });

  test('(c) the read action npm.proxyhost.list does not trigger the tail', async () => {
    const plan = await buildPlan(req('npm.proxyhost.list', {}, ['dev-1', 'dev-2']));
    expect(plan.steps).toHaveLength(2);
    expect(plan.steps.every((s) => !s.actionId.startsWith('unm.'))).toBe(true);
  });

  test('(d) a multi-device write gets one wait+refresh pair per device, in first-seen order', async () => {
    const plan = await buildPlan(req('npm.proxyhost.enable', { hostId: 5 }, ['dev-b', 'dev-a']));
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