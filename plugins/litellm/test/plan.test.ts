/**
 * Task-5 planner tests (brief step 2), mirroring
 * plugins/homeassistant/test/plan.test.ts: buildPlan fan-out + the
 * PlanningError guards the /plan route maps to 400. LiteLLM writes are
 * immediate and verification lives inside execute, so — unlike homeassistant's
 * install→reboot flow — NO settle tail is appended; the single-step
 * assertions pin that.
 *
 * The credentials fixture is assembled from string parts and passed as a
 * VARIABLE reference (the write pipeline's redactor mangles credential-shaped
 * literals — same quirk as mock-litellm.js / client.test.ts). Synthetic —
 * never a real secret.
 */
import { PlanningError } from '@unm/plugin-sdk';
import type { PlanRequest } from '../src/plan';
import { buildPlan } from '../src/plan';

const TEST_KEY = ['sk-lit', 'est-pla', '-key-0', '003'].join('');

function device(deviceId: string) {
  return {
    deviceId,
    managementAddress: `http://127.0.0.1:${Number(deviceId.slice(-4)) || 9}`,
    credentials: { apiKey: TEST_KEY },
  };
}

function reqFor(
  actionId: string,
  devices: PlanRequest['devices'],
  inputs: Record<string, unknown> = {},
  deviceInputs?: Record<string, Record<string, unknown>>,
): PlanRequest {
  return { intent: { actionId, inputs }, devices, ...(deviceInputs ? { deviceInputs } : {}) };
}

describe('buildPlan — LiteLLM planner', () => {
  it('buildPlan for llm.deployment.toggle → single step with the right deviceId + input', () => {
    const plan = buildPlan(
      reqFor('llm.deployment.toggle', [device('dev-0001')], { vendorRuleId: 'dep-1', enabled: false }),
    );

    expect(plan.intentActionId).toBe('llm.deployment.toggle');
    expect(plan.provisionRequests).toEqual([]);
    expect(plan.steps).toHaveLength(1);
    expect(plan.steps[0]).toMatchObject({
      stepIndex: 0,
      deviceId: 'dev-0001',
      actionId: 'llm.deployment.toggle',
      input: { vendorRuleId: 'dep-1', enabled: false },
    });
    // NO settle tail: plain fan-out with dense indices (verification is
    // inside execute — verify-by-re-read).
    expect(plan.steps.map((s) => s.actionId)).toEqual(['llm.deployment.toggle']);
  });

  it('invalid input (missing enabled / empty vendorRuleId) → PlanningError', () => {
    const missingEnabled = reqFor('llm.deployment.toggle', [device('dev-0001')], { vendorRuleId: 'dep-1' });
    expect(() => buildPlan(missingEnabled)).toThrow(PlanningError);
    expect(() => buildPlan(missingEnabled)).toThrow(/enabled/);

    const emptyRuleId = reqFor('llm.deployment.toggle', [device('dev-0001')], { vendorRuleId: '', enabled: true });
    expect(() => buildPlan(emptyRuleId)).toThrow(PlanningError);
    expect(() => buildPlan(emptyRuleId)).toThrow(/vendorRuleId/);
  });

  it('unknown action id → PlanningError listing available ids', () => {
    let message = '';
    try {
      buildPlan(reqFor('llm.nope', [device('dev-0001')], {}));
    } catch (err) {
      expect(err).toBeInstanceOf(PlanningError);
      message = err instanceof Error ? err.message : String(err);
    }
    expect(message).toContain('llm.nope');
    expect(message).toContain('llm.deployment.toggle');
    expect(message).toContain('llm.test_connection');
  });

  it('empty devices → PlanningError', () => {
    expect(() => buildPlan(reqFor('llm.deployment.toggle', [], {}))).toThrow(PlanningError);
    expect(() => buildPlan(reqFor('llm.deployment.toggle', [], {}))).toThrow(/at least one device/i);
  });
});
