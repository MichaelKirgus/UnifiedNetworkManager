/**
 * Unit tests for the shared plan helpers — focused on createAndExecutePlan's
 * step assembly. Pins the original 4-argument contract (first step is the
 * plan's intent, the rest are bulk-appended under the same actionId in one
 * addPlanStepsBulk round-trip, skipped entirely when empty) AND the two
 * optional extensions added when the 10 page-local copies were consolidated:
 *
 *  - `extraSteps`: further steps that each carry their OWN actionId (the
 *    DHCP reservation flows — a mutation step followed by a reconfigure
 *    step on the same plan);
 *  - `staged`: `{ applyActionId }` — one apply step per mutation step,
 *    INCLUDING the first, appended last with empty input (the Firewall
 *    staged-vendor flow).
 *
 * The api client is fully mocked, so the assertions pin the exact
 * createPlan / addPlanStepsBulk / executePlan payloads and call order.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('./api/client', () => ({
  api: {
    createPlan: vi.fn(),
    addPlanStepsBulk: vi.fn(),
    executePlan: vi.fn(),
  },
}));

import { api } from './api/client';
import { createAndExecutePlan, ReadOnlyError } from './executionMode';

const apiMock = api as unknown as {
  createPlan: ReturnType<typeof vi.fn>;
  addPlanStepsBulk: ReturnType<typeof vi.fn>;
  executePlan: ReturnType<typeof vi.fn>;
};

beforeEach(() => {
  vi.clearAllMocks();
  apiMock.createPlan.mockResolvedValue({ id: 'plan-1' });
  apiMock.executePlan.mockResolvedValue({ id: 'run-1' });
});

describe('createAndExecutePlan', () => {
  it('4-arg execute call: first step is the intent, the rest are bulk-appended with the same actionId, then executed', async () => {
    const planId = await createAndExecutePlan(
      'plug',
      'act',
      [
        { deviceId: 'd1', input: { a: 1 } },
        { deviceId: 'd2', input: { b: 2 } },
        { deviceId: 'd3', input: { c: 3 } },
      ],
      'execute',
    );
    expect(planId).toBe('plan-1');
    expect(apiMock.createPlan).toHaveBeenCalledWith({
      pluginId: 'plug',
      intentActionId: 'act',
      inputs: { a: 1 },
      devices: [{ deviceId: 'd1' }],
    });
    expect(apiMock.addPlanStepsBulk).toHaveBeenCalledWith('plan-1', [
      { deviceId: 'd2', actionId: 'act', input: { b: 2 } },
      { deviceId: 'd3', actionId: 'act', input: { c: 3 } },
    ]);
    expect(apiMock.executePlan).toHaveBeenCalledWith('plan-1');
  });

  it('single step: no bulk round-trip', async () => {
    await createAndExecutePlan('plug', 'act', [{ deviceId: 'd1', input: {} }], 'execute');
    expect(apiMock.createPlan).toHaveBeenCalledOnce();
    expect(apiMock.addPlanStepsBulk).not.toHaveBeenCalled();
    expect(apiMock.executePlan).toHaveBeenCalledWith('plan-1');
  });

  it('plan mode: creates and bulk-appends but does NOT execute; returns the plan id', async () => {
    const planId = await createAndExecutePlan(
      'plug',
      'act',
      [{ deviceId: 'd1', input: {} }, { deviceId: 'd2', input: {} }],
      'plan',
    );
    expect(planId).toBe('plan-1');
    expect(apiMock.addPlanStepsBulk).toHaveBeenCalledWith('plan-1', [
      { deviceId: 'd2', actionId: 'act', input: {} },
    ]);
    expect(apiMock.executePlan).not.toHaveBeenCalled();
  });

  it('readonly: rejects with ReadOnlyError before any API call', async () => {
    await expect(
      createAndExecutePlan('plug', 'act', [{ deviceId: 'd1', input: {} }], 'readonly'),
    ).rejects.toBeInstanceOf(ReadOnlyError);
    expect(apiMock.createPlan).not.toHaveBeenCalled();
    expect(apiMock.addPlanStepsBulk).not.toHaveBeenCalled();
    expect(apiMock.executePlan).not.toHaveBeenCalled();
  });

  it('extraSteps: appended after the intent steps, each carrying its OWN actionId (DHCP flows)', async () => {
    await createAndExecutePlan(
      'dhcp',
      'dhcp.reservation.add',
      [{ deviceId: 'd1', input: { mac: 'aa:bb' } }],
      'execute',
      [
        { deviceId: 'd1', actionId: 'dhcp.reconfigure', input: {} },
        { deviceId: 'd2', actionId: 'dhcp.network.add', input: { x: 1 } },
      ],
    );
    expect(apiMock.createPlan).toHaveBeenCalledWith({
      pluginId: 'dhcp',
      intentActionId: 'dhcp.reservation.add',
      inputs: { mac: 'aa:bb' },
      devices: [{ deviceId: 'd1' }],
    });
    expect(apiMock.addPlanStepsBulk).toHaveBeenCalledWith('plan-1', [
      { deviceId: 'd1', actionId: 'dhcp.reconfigure', input: {} },
      { deviceId: 'd2', actionId: 'dhcp.network.add', input: { x: 1 } },
    ]);
  });

  it('staged: one apply step per step — INCLUDING the first — appended last with empty input', async () => {
    await createAndExecutePlan(
      'fw',
      'firewall.rule.add',
      [{ deviceId: 'd1', input: { p: 1 } }, { deviceId: 'd2', input: { p: 2 } }],
      'execute',
      undefined,
      { applyActionId: 'firewall.apply' },
    );
    expect(apiMock.addPlanStepsBulk).toHaveBeenCalledWith('plan-1', [
      { deviceId: 'd2', actionId: 'firewall.rule.add', input: { p: 2 } },
      { deviceId: 'd1', actionId: 'firewall.apply', input: {} },
      { deviceId: 'd2', actionId: 'firewall.apply', input: {} },
    ]);
  });

  it('staged + extraSteps together: order is steps[1..], extraSteps, then the apply steps', async () => {
    await createAndExecutePlan(
      'fw',
      'act',
      [{ deviceId: 'd1', input: {} }, { deviceId: 'd2', input: {} }],
      'execute',
      [{ deviceId: 'd3', actionId: 'extra.act', input: { e: 1 } }],
      { applyActionId: 'apply.act' },
    );
    expect(apiMock.addPlanStepsBulk).toHaveBeenCalledWith('plan-1', [
      { deviceId: 'd2', actionId: 'act', input: {} },
      { deviceId: 'd3', actionId: 'extra.act', input: { e: 1 } },
      { deviceId: 'd1', actionId: 'apply.act', input: {} },
      { deviceId: 'd2', actionId: 'apply.act', input: {} },
    ]);
  });

  it('execute failure: the original error is rethrown unchanged, annotated with the plan id', async () => {
    const err = new Error('two-factor required');
    apiMock.executePlan.mockRejectedValueOnce(err);
    await expect(
      createAndExecutePlan('plug', 'act', [{ deviceId: 'd1', input: {} }], 'execute'),
    ).rejects.toBe(err);
    expect((err as Error & { planId?: string }).planId).toBe('plan-1');
  });
});
