/**
 * Update row builder + cache tests, and plan-building tests.
 */

import { finishSearch, getUpdateRows, markSearching, shouldSearch, wuaRowsToUpdates } from './updates';
import type { WuaUpdate } from './types';
import { buildPlan, PlanningError } from './plan';
import type { Plan } from '@unm/plugin-sdk';

describe('wuaRowsToUpdates', () => {
  it('maps WUA rows to the SDK UpdateRow contract', () => {
    const rows: WuaUpdate[] = [
      { title: 'Definition Update for Windows Defender (Version 4.18.26110.10)', kb: '2.1.26050.8', id: 'id-1', mb: 12.5, reboot: false, url: 'http://x' },
      { title: 'Cumulative Update', kb: '', id: 'id-2', mb: null, reboot: true, url: null },
    ];
    const out = wuaRowsToUpdates(rows);
    expect(out[0].kind).toBe('os-package');
    expect(out[0].name).toBe('KB2.1.26050.8');
    expect(out[0].available).toBe(true);
    expect(out[0].applyActionId).toBe('windows.update.install');
    expect(out[0].applyInput).toEqual({ updateIds: ['id-1'] });
    expect(out[0].branch).toBe('windows-update');
    // no KB → title becomes the name
    expect(out[1].name).toBe('Cumulative Update');
    expect(out[1].rebootRequired).toBe(true);
  });
});

describe('update cache', () => {
  it('null until first successful search; [] is authoritative', () => {
    expect(getUpdateRows('k1')).toBeNull();
    markSearching('k1');
    expect(getUpdateRows('k1')).toBeNull(); // still searching → omit
    finishSearch('k1', []);
    expect(getUpdateRows('k1')).toEqual([]); // authoritative empty
  });

  it('failed search keeps previous rows', () => {
    markSearching('k2');
    finishSearch('k2', [{ kind: 'os-package', name: 'X', currentVersion: null, latestVersion: null, available: true, applyActionId: 'a', applyInput: {}, rebootRequired: false, branch: null }]);
    expect(getUpdateRows('k2')).toHaveLength(1);
    markSearching('k2');
    finishSearch('k2', null, 'boom');
    expect(getUpdateRows('k2')).toHaveLength(1); // previous rows kept
  });

  it('markSearching guards concurrent searches', () => {
    expect(markSearching('k3')).toBe(true);
    expect(markSearching('k3')).toBe(false);
    finishSearch('k3', []);
    expect(markSearching('k3')).toBe(true);
  });

  it('shouldSearch: fresh cache → false, stale/missing → true', () => {
    expect(shouldSearch('k4', 3600_000)).toBe(true); // never searched
    markSearching('k4');
    finishSearch('k4', []);
    expect(shouldSearch('k4', 3600_000)).toBe(false); // just searched
    expect(shouldSearch('k4', -1)).toBe(true); // interval in the past
  });
});

describe('buildPlan', () => {
  const rebootReq = {
    intent: { actionId: 'system.reboot', inputs: {} },
    devices: [{ deviceId: 'd1' }, { deviceId: 'd2' }],
    deviceInputs: { d2: { delaySec: 30 } },
  };

  it('fans out one step per device with merged inputs', () => {
    const plan = buildPlan(rebootReq as never) as Plan;
    const deviceSteps = plan.steps.filter((s) => s.actionId === 'system.reboot');
    expect(deviceSteps).toHaveLength(2);
    expect(deviceSteps[0].input).toEqual({});
    expect(deviceSteps[1].input).toEqual({ delaySec: 30 });
  });

  it('reboot plan carries a settle+refresh tail', () => {
    const plan = buildPlan(rebootReq as never) as Plan;
    // appendSettleAndRefresh appends a settle wait + refresh step
    expect(plan.steps.length).toBeGreaterThan(2);
  });

  it('read-only actions cannot be planned', () => {
    expect(() => buildPlan({ intent: { actionId: 'windows.update.search', inputs: {} }, devices: [{ deviceId: 'd1' }], deviceInputs: {} } as never)).toThrow(PlanningError);
  });

  it('unknown action → PlanningError', () => {
    expect(() => buildPlan({ intent: { actionId: 'nope.nope', inputs: {} }, devices: [{ deviceId: 'd1' }], deviceInputs: {} } as never)).toThrow(PlanningError);
  });

  it('no devices → PlanningError', () => {
    expect(() => buildPlan({ intent: { actionId: 'system.reboot', inputs: {} }, devices: [], deviceInputs: {} } as never)).toThrow(PlanningError);
  });
});