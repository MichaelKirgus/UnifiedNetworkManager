/**
 * Unit tests for the Home Assistant planner (src/plan.ts) — task 7.1.
 *
 * Fan-out, validation errors (PlanningError → the /plan route maps them to
 * HTTP 400 {error}), and the settle-wait + inventory-refresh tail appended
 * after EVERY ha.update.install step (the HA instance restarts during an OTA
 * install; the executor tolerates the ~2-min unreachable window).
 *
 * Everything asserts against ACTUAL buildPlan output — no interleaved
 * guesses about step order.
 */
import { PlanningError, SYSTEM_STEP_INVENTORY_REFRESH, SYSTEM_STEP_WAIT } from '@unm/plugin-sdk';
import type { PlanRequest } from '../src/plan';
import { buildPlan } from '../src/plan';

/** Mirrors POST_INSTALL_SETTLE_MS in src/plan.ts (brief: ~2 min reboot window). */
const SETTLE_MS = 120_000;

function device(deviceId: string) {
  return { deviceId, managementAddress: `http://127.0.0.1:${Number(deviceId.slice(-4)) || 9}`, credentials: {} };
}

function reqFor(
  actionId: string,
  devices: ReturnType<typeof device>[],
  inputs: Record<string, unknown> = {},
  deviceInputs?: Record<string, Record<string, unknown>>,
): PlanRequest {
  return { intent: { actionId, inputs }, devices, ...(deviceInputs ? { deviceInputs } : {}) };
}

describe('buildPlan — structural errors (PlanningError → route 400)', () => {
  it('rejects an empty device list', () => {
    expect(() => buildPlan(reqFor('ha.update.install', [], {}))).toThrow(PlanningError);
    expect(() => buildPlan(reqFor('ha.update.install', [], {}))).toThrow(/at least one device/i);
  });

  it('rejects an unknown action and lists the available ones', () => {
    const msg = (() => {
      try {
        buildPlan(reqFor('ha.nope', [device('dev-0001')], {}));
        return '';
      } catch (e) {
        return (e as Error).message;
      }
    })();
    expect(msg).toContain('ha.nope');
    expect(msg).toContain('ha.update.install');
    expect(msg).toContain('ha.entity.turnOn');
  });

  it('rejects invalid inputs per the action schema (entityId minLength, backup boolean)', () => {
    expect(() => buildPlan(reqFor('ha.update.install', [device('dev-0001')], { entityId: '' }))).toThrow(PlanningError);
    expect(() => buildPlan(reqFor('ha.update.install', [device('dev-0001')], { entityId: '' }))).toThrow(/entityId/);
    expect(() => buildPlan(reqFor('ha.update.install', [device('dev-0001')], { backup: 'yes' }))).toThrow(PlanningError);
    expect(() => buildPlan(reqFor('ha.update.install', [device('dev-0001')], { backup: 'yes' }))).toThrow(/backup/);
  });

  it('accepts valid install inputs (empty, entityId, backup)', () => {
    for (const inputs of [{}, { entityId: 'update.home_assistant_core' }, { entityId: 'update.x', backup: true }]) {
      const plan = buildPlan(reqFor('ha.update.install', [device('dev-0001')], inputs));
      expect(plan.steps.length).toBeGreaterThan(0);
    }
  });
});

describe('buildPlan — single install step: action step + settle tail + refresh tail', () => {
  it('emits install → unm.wait{ms} → unm.inventory.refresh, all dense-indexed', () => {
    const plan = buildPlan(reqFor('ha.update.install', [device('dev-0001')], { entityId: 'update.core' }));
    // ACTUAL order: the device action step first, then the per-device tail.
    expect(plan.intentActionId).toBe('ha.update.install');
    expect(plan.steps.map((s) => s.actionId)).toEqual(['ha.update.install', SYSTEM_STEP_WAIT, SYSTEM_STEP_INVENTORY_REFRESH]);

    const [install, wait, refresh] = plan.steps;
    expect(install.deviceId).toBe('dev-0001');
    expect(install.input).toEqual({ entityId: 'update.core' });
    expect(install.bestEffort).toBeUndefined();

    expect(wait.deviceId).toBe('dev-0001');
    expect(wait.input).toEqual({ ms: SETTLE_MS });
    expect(wait.bestEffort).toBe(true);

    expect(refresh.deviceId).toBe('dev-0001');
    expect(refresh.input).toEqual({});
    expect(refresh.bestEffort).toBe(true);
    // the refresh waits for the settle window to finish
    expect(refresh.dependsOn).toEqual([wait.stepIndex]);

    expect(plan.steps.map((s) => s.stepIndex)).toEqual([0, 1, 2]);
    expect(plan.provisionRequests).toEqual([]);
  });
});

describe('buildPlan — multi-device install: all action steps first, then per-device tails', () => {
  it('keeps the ordering invariant and pairs each refresh with its own wait', () => {
    const plan = buildPlan(reqFor('ha.update.install', [device('dev-0001'), device('dev-0002')], {}));
    // Ordering invariant: BOTH install steps come before ANY system step.
    expect(plan.steps.map((s) => s.actionId)).toEqual([
      'ha.update.install', 'ha.update.install',
      SYSTEM_STEP_WAIT, SYSTEM_STEP_INVENTORY_REFRESH,
      SYSTEM_STEP_WAIT, SYSTEM_STEP_INVENTORY_REFRESH,
    ]);
    expect(plan.steps.map((s) => s.deviceId)).toEqual([
      'dev-0001', 'dev-0002', 'dev-0001', 'dev-0001', 'dev-0002', 'dev-0002',
    ]);
    const waits = plan.steps.filter((s) => s.actionId === SYSTEM_STEP_WAIT);
    const refreshes = plan.steps.filter((s) => s.actionId === SYSTEM_STEP_INVENTORY_REFRESH);
    expect(waits.map((s) => s.deviceId)).toEqual(['dev-0001', 'dev-0002']);
    for (const w of waits) {
      expect(w.input).toEqual({ ms: SETTLE_MS });
      expect(w.bestEffort).toBe(true);
    }
    for (const r of refreshes) {
      const ownWait = plan.steps.find((s) => s.actionId === SYSTEM_STEP_WAIT && s.deviceId === r.deviceId)!;
      expect(r.dependsOn).toEqual([ownWait.stepIndex]);
      expect(r.bestEffort).toBe(true);
    }
    expect(plan.steps.map((s) => s.stepIndex)).toEqual([0, 1, 2, 3, 4, 5]);
  });

  it('merges per-device input overrides onto the shared inputs', () => {
    const plan = buildPlan(
      reqFor('ha.update.install', [device('dev-0001'), device('dev-0002')], { backup: true }, { 'dev-0002': { entityId: 'update.y' } }),
    );
    const byDevice = new Map(
      plan.steps.filter((s) => s.actionId === 'ha.update.install').map((s) => [s.deviceId, s.input]),
    );
    expect(byDevice.get('dev-0001')).toEqual({ backup: true });
    expect(byDevice.get('dev-0002')).toEqual({ backup: true, entityId: 'update.y' });
  });
});

describe('buildPlan — non-install plans get NO settle tail', () => {
  it('ha.entity.turnOn: plain fan-out, no system steps', () => {
    const plan = buildPlan(reqFor('ha.entity.turnOn', [device('dev-0001'), device('dev-0002')], { entityId: 'light.x' }));
    expect(plan.steps.map((s) => s.actionId)).toEqual(['ha.entity.turnOn', 'ha.entity.turnOn']);
    expect(plan.steps.some((s) => s.actionId === SYSTEM_STEP_WAIT || s.actionId === SYSTEM_STEP_INVENTORY_REFRESH)).toBe(false);
    expect(plan.steps.map((s) => s.stepIndex)).toEqual([0, 1]);
  });

  it('ha.update.skip: an update action that does NOT restart HA gets no tail', () => {
    const plan = buildPlan(reqFor('ha.update.skip', [device('dev-0001')], {}));
    expect(plan.steps.map((s) => s.actionId)).toEqual(['ha.update.skip']);
  });
});