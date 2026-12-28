import * as ts from '../client/trafficshaper';
import { ActionContext, ActionDescriptor } from './types';
import { confirmAbsent, confirmByMatch, matchesWritten, rowsOf, sameUuidSet, snapshotUuids } from './verify';

/** Trafficshaper actions (pipes + rules). Writes are staged; reconfigure activates. */

function dataOf(res: { ok: boolean; status: number; data: unknown }): Record<string, unknown> | undefined {
  return res.ok && res.data !== null && typeof res.data === 'object' ? (res.data as Record<string, unknown>) : undefined;
}

// --- Post-write verification (config re-read) --------------------------------
// Invariants match firewall.ts (PR #374): a failed read is never "absent", every
// poll is bounded, `verified: true` only after an affirmative re-read. Mutate
// misses hard-fail; apply (reconfigure) degrades softly to verified:false.

function pipeSearch(ctx: ActionContext) {
  return () => ts.searchPipes(ctx.client);
}

function ruleSearch(ctx: ActionContext) {
  return () => ts.searchRules(ctx.client);
}

async function shaperUuids(ctx: ActionContext): Promise<string[] | null> {
  const pipes = await ts.searchPipes(ctx.client);
  if (!pipes.ok) return null;
  const rules = await ts.searchRules(ctx.client);
  if (!rules.ok) return null;
  return [...snapshotUuids(rowsOf(pipes)), ...snapshotUuids(rowsOf(rules))];
}

export const trafficshaperActions: ActionDescriptor[] = [
  {
    id: 'trafficshaper.pipes.read',
    label: 'Read shaper pipes',
    module: 'TrafficShaper',
    riskLevel: 'read',
    deviceCount: 1,
    inputSchema: {},
    execute: async (ctx) => {
      const res = await ts.searchPipes(ctx.client);
      return { success: res.ok, details: dataOf(res) ?? {} };
    },
  },
  {
    id: 'trafficshaper.pipe.add',
    label: 'Add shaper pipe (staged)',
    module: 'TrafficShaper',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: { pipe: { type: 'object', required: true } },
    execute: async (ctx, input) => {
      const pipe = (input.pipe as Record<string, unknown>) ?? {};
      const res = await ts.addPipe(ctx.client, pipe);
      const details = dataOf(res) ?? {};
      if (!res.ok) return { success: false, applied: false, details };
      const wait = await confirmByMatch(pipeSearch(ctx), (row) => matchesWritten(row, pipe));
      if (!wait.ok) {
        return { success: false, applied: false, details, error: 'Verification failed — shaper pipe not confirmed after re-read' };
      }
      return { success: true, applied: false, details, verified: true };
    },
  },
  {
    id: 'trafficshaper.pipe.delete',
    label: 'Delete shaper pipe (staged)',
    module: 'TrafficShaper',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: { uuid: { type: 'string', required: true } },
    execute: async (ctx, input) => {
      const res = await ts.deletePipe(ctx.client, String(input.uuid));
      const details = dataOf(res) ?? {};
      if (!res.ok) return { success: false, applied: false, details };
      const wait = await confirmAbsent(pipeSearch(ctx), String(input.uuid));
      if (!wait.ok) {
        return { success: false, applied: false, details, error: 'Verification failed — shaper pipe still present after delete' };
      }
      return { success: true, applied: false, details, verified: true };
    },
  },
  {
    id: 'trafficshaper.rule.add',
    label: 'Add shaper rule (staged)',
    module: 'TrafficShaper',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: { rule: { type: 'object', required: true } },
    execute: async (ctx, input) => {
      const rule = (input.rule as Record<string, unknown>) ?? {};
      const res = await ts.addRule(ctx.client, rule);
      const details = dataOf(res) ?? {};
      if (!res.ok) return { success: false, applied: false, details };
      const wait = await confirmByMatch(ruleSearch(ctx), (row) => matchesWritten(row, rule));
      if (!wait.ok) {
        return { success: false, applied: false, details, error: 'Verification failed — shaper rule not confirmed after re-read' };
      }
      return { success: true, applied: false, details, verified: true };
    },
  },
  {
    id: 'trafficshaper.rule.delete',
    label: 'Delete shaper rule (staged)',
    module: 'TrafficShaper',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: { uuid: { type: 'string', required: true } },
    execute: async (ctx, input) => {
      const res = await ts.deleteRule(ctx.client, String(input.uuid));
      const details = dataOf(res) ?? {};
      if (!res.ok) return { success: false, applied: false, details };
      const wait = await confirmAbsent(ruleSearch(ctx), String(input.uuid));
      if (!wait.ok) {
        return { success: false, applied: false, details, error: 'Verification failed — shaper rule still present after delete' };
      }
      return { success: true, applied: false, details, verified: true };
    },
  },
  {
    id: 'trafficshaper.reconfigure',
    label: 'Apply staged trafficshaper changes',
    module: 'TrafficShaper',
    riskLevel: 'write',
    deviceCount: 1,
    inputSchema: {},
    execute: async (ctx) => {
      // Apply-class: SOFT verification — confirm the staged pipe+rule set survives.
      const before = await shaperUuids(ctx);
      const res = await ts.reconfigureService(ctx.client);
      const details = dataOf(res) ?? {};
      const after = await shaperUuids(ctx);
      const verified = res.ok && before !== null && after !== null && sameUuidSet(before, after);
      return {
        success: res.ok,
        applied: res.ok,
        details: { ...details, verification: verified ? 'pipe+rule set survived reconfigure' : 'could not confirm pipe+rule set after reconfigure' },
        verified,
      };
    },
  },
];
