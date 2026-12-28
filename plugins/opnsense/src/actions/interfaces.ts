import * as ifaces from '../client/interfaces';
import { opnsenseWriteOk } from '../client/interfaces';
import { ActionContext, ActionDescriptor } from './types';
import { confirmAbsent, confirmByMatch, confirmWritten, matchesWritten, rowsOf, sameUuidSet, snapshotUuids } from './verify';

/**
 * Interface actions: settings + logical interfaces (VLAN, LAGG, bridge, loopback, VIP).
 */

function dataOf(res: { ok: boolean; status: number; data: unknown }): Record<string, unknown> | undefined {
  return res.ok && res.data !== null && typeof res.data === 'object' ? (res.data as Record<string, unknown>) : undefined;
}

// --- Post-write verification (config re-read) --------------------------------
// Invariants match firewall.ts (PR #374): a failed read is never "absent", every
// poll is bounded, `verified: true` only after an affirmative re-read. Mutate
// misses hard-fail; apply (reconfigure) degrades softly to verified:false.

function vlanSearch(ctx: ActionContext) {
  return () => ifaces.vlans.get(ctx.client);
}

function laggSearch(ctx: ActionContext) {
  return () => ifaces.laggs.get(ctx.client);
}

async function vlanUuids(ctx: ActionContext): Promise<string[] | null> {
  const res = await ifaces.vlans.get(ctx.client);
  return res.ok ? snapshotUuids(rowsOf(res)) : null;
}

async function laggUuids(ctx: ActionContext): Promise<string[] | null> {
  const res = await ifaces.laggs.get(ctx.client);
  return res.ok ? snapshotUuids(rowsOf(res)) : null;
}

async function interfacesReadable(ctx: ActionContext): Promise<boolean> {
  const res = await ifaces.getInterfacesInfo(ctx.client);
  return res.ok;
}

async function settingsHaveKeys(ctx: ActionContext, settings: Record<string, unknown>): Promise<boolean> {
  const res = await ifaces.getInterfaceSettings(ctx.client);
  if (!res.ok) return false;
  const data = res.data as Record<string, unknown> | null;
  if (!data || typeof data !== 'object') return false;
  return Object.keys(settings).every((k) => k in data);
}

export const interfaceActions: ActionDescriptor[] = [
  {
    id: 'interfaces.read',
    label: 'Read interfaces + details',
    module: 'Interfaces',
    riskLevel: 'read',
    deviceCount: 1,
    inputSchema: {},
    execute: async (ctx) => {
      const res = await ifaces.getInterfacesInfo(ctx.client);
      return { success: res.ok, details: dataOf(res) ?? {} };
    },
  },
  {
    id: 'interface.settings.set',
    label: 'Update interface settings (staged)',
    module: 'Interfaces',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: { settings: { type: 'object', required: true, description: 'Interface settings object' } },
    execute: async (ctx, input) => {
      const settings = (input.settings as Record<string, unknown>) ?? {};
      const res = await ifaces.setInterfaceSettings(ctx.client, settings);
      const details = dataOf(res) ?? {};
      if (!res.ok) return { success: false, applied: false, details };
      const confirmed = await settingsHaveKeys(ctx, settings);
      if (!confirmed) {
        return { success: false, applied: false, details, error: 'Verification failed — interface settings not confirmed after re-read' };
      }
      return { success: true, applied: false, details, verified: true };
    },
  },
  {
    id: 'interfaces.reconfigure',
    label: 'Apply staged interface changes',
    module: 'Interfaces',
    riskLevel: 'write',
    deviceCount: 1,
    inputSchema: {},
    execute: async (ctx) => {
      // Apply-class: SOFT verification — confirm the interface subsystem is
      // still readable after activating staged changes (no single uuid set).
      const res = await ifaces.reconfigureInterfaces(ctx.client);
      const ok = opnsenseWriteOk(res);
      const details = dataOf(res) ?? {};
      const verified = ok && (await interfacesReadable(ctx));
      return {
        success: ok,
        applied: ok,
        details: { ...details, verification: verified ? 'interfaces readable after reconfigure' : 'could not confirm interface state after reconfigure' },
        verified,
      };
    },
  },

  // --- VLANs -------------------------------------------------------------------

  {
    id: 'vlan.add',
    label: 'Add VLAN (staged)',
    module: 'Interfaces',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: { item: { type: 'object', required: true, description: 'VLAN object (interface, tag, description)' } },
    execute: async (ctx, input) => {
      const item = (input.item as Record<string, unknown>) ?? {};
      const res = await ifaces.vlans.add(ctx.client, item);
      const ok = opnsenseWriteOk(res);
      const details = dataOf(res) ?? {};
      if (!ok) return { success: false, applied: false, details };
      const newUuid = typeof details['uuid'] === 'string' ? (details['uuid'] as string) : '';
      const wait = newUuid
        ? await confirmWritten(vlanSearch(ctx), newUuid, item)
        : await confirmByMatch(vlanSearch(ctx), (row) => matchesWritten(row, item));
      if (!wait.ok) {
        return { success: false, applied: false, details, error: 'Verification failed — VLAN not confirmed after re-read' };
      }
      return { success: true, applied: false, details, verified: true };
    },
  },
  {
    id: 'vlan.delete',
    label: 'Delete VLAN (staged)',
    module: 'Interfaces',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: { uuid: { type: 'string', required: true } },
    execute: async (ctx, input) => {
      const res = await ifaces.vlans.del(ctx.client, String(input.uuid));
      const ok = opnsenseWriteOk(res);
      const details = dataOf(res) ?? {};
      if (!ok) return { success: false, applied: false, details };
      const wait = await confirmAbsent(vlanSearch(ctx), String(input.uuid));
      if (!wait.ok) {
        return { success: false, applied: false, details, error: 'Verification failed — VLAN still present after delete' };
      }
      return { success: true, applied: false, details, verified: true };
    },
  },
  {
    id: 'vlans.reconfigure',
    label: 'Apply staged VLAN changes',
    module: 'Interfaces',
    riskLevel: 'write',
    deviceCount: 1,
    inputSchema: {},
    execute: async (ctx) => {
      // Apply-class: SOFT verification — confirm the staged VLAN set survives.
      const before = await vlanUuids(ctx);
      const res = await ifaces.vlans.reconfigure(ctx.client);
      const ok = opnsenseWriteOk(res);
      const details = dataOf(res) ?? {};
      const after = await vlanUuids(ctx);
      const verified = ok && before !== null && after !== null && sameUuidSet(before, after);
      return {
        success: ok,
        applied: ok,
        details: { ...details, verification: verified ? 'vlan set survived reconfigure' : 'could not confirm vlan set after reconfigure' },
        verified,
      };
    },
  },

  // --- LAGG ----------------------------------------------------------------------

  {
    id: 'lagg.add',
    label: 'Add LAGG interface (staged)',
    module: 'Interfaces',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: { item: { type: 'object', required: true, description: 'LAGG object (members, protocol)' } },
    execute: async (ctx, input) => {
      const item = (input.item as Record<string, unknown>) ?? {};
      const res = await ifaces.laggs.add(ctx.client, item);
      const ok = opnsenseWriteOk(res);
      const details = dataOf(res) ?? {};
      if (!ok) return { success: false, applied: false, details };
      const newUuid = typeof details['uuid'] === 'string' ? (details['uuid'] as string) : '';
      const wait = newUuid
        ? await confirmWritten(laggSearch(ctx), newUuid, item)
        : await confirmByMatch(laggSearch(ctx), (row) => matchesWritten(row, item));
      if (!wait.ok) {
        return { success: false, applied: false, details, error: 'Verification failed — LAGG not confirmed after re-read' };
      }
      return { success: true, applied: false, details, verified: true };
    },
  },
  {
    id: 'lagg.delete',
    label: 'Delete LAGG interface (staged)',
    module: 'Interfaces',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: { uuid: { type: 'string', required: true } },
    execute: async (ctx, input) => {
      const res = await ifaces.laggs.del(ctx.client, String(input.uuid));
      const ok = opnsenseWriteOk(res);
      const details = dataOf(res) ?? {};
      if (!ok) return { success: false, applied: false, details };
      const wait = await confirmAbsent(laggSearch(ctx), String(input.uuid));
      if (!wait.ok) {
        return { success: false, applied: false, details, error: 'Verification failed — LAGG still present after delete' };
      }
      return { success: true, applied: false, details, verified: true };
    },
  },
  {
    id: 'laggs.reconfigure',
    label: 'Apply staged LAGG changes',
    module: 'Interfaces',
    riskLevel: 'write',
    deviceCount: 1,
    inputSchema: {},
    execute: async (ctx) => {
      // Apply-class: SOFT verification — confirm the staged LAGG set survives.
      const before = await laggUuids(ctx);
      const res = await ifaces.laggs.reconfigure(ctx.client);
      const ok = opnsenseWriteOk(res);
      const details = dataOf(res) ?? {};
      const after = await laggUuids(ctx);
      const verified = ok && before !== null && after !== null && sameUuidSet(before, after);
      return {
        success: ok,
        applied: ok,
        details: { ...details, verification: verified ? 'lagg set survived reconfigure' : 'could not confirm laggs set after reconfigure' },
        verified,
      };
    },
  },
];
