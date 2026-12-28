import * as ntpd from '../client/ntpd';
import * as syslog from '../client/syslog';
import * as monit from '../client/monit';
import { ActionContext, ActionDescriptor } from './types';
import { confirmAbsent, confirmByMatch, matchesWritten, rowsOf, sameUuidSet, snapshotUuids } from './verify';

/** NTP, syslog and monit actions. */

function dataOf(res: { ok: boolean; status: number; data: unknown }): Record<string, unknown> | undefined {
  return res.ok && res.data !== null && typeof res.data === 'object' ? (res.data as Record<string, unknown>) : undefined;
}

// --- Post-write verification (config re-read) --------------------------------
// Invariants match firewall.ts (PR #374): a failed read is never "absent", every
// poll is bounded, `verified: true` only after an affirmative re-read. Mutate
// misses hard-fail; apply (reconfigure) degrades softly to verified:false.

async function ntpdSettingsHaveKeys(ctx: ActionContext, settings: Record<string, unknown>): Promise<boolean> {
  const res = await ntpd.getSettings(ctx.client);
  if (!res.ok) return false;
  const data = res.data as Record<string, unknown> | null;
  if (!data || typeof data !== 'object') return false;
  return Object.keys(settings).every((k) => k in data);
}

function destinationSearch(ctx: ActionContext) {
  return () => syslog.searchDestinations(ctx.client);
}

async function destinationUuids(ctx: ActionContext): Promise<string[] | null> {
  const res = await syslog.searchDestinations(ctx.client);
  return res.ok ? snapshotUuids(rowsOf(res)) : null;
}

function serviceSearch(ctx: ActionContext) {
  return () => monit.searchServices(ctx.client);
}

async function serviceUuids(ctx: ActionContext): Promise<string[] | null> {
  const res = await monit.searchServices(ctx.client);
  return res.ok ? snapshotUuids(rowsOf(res)) : null;
}

export const ntpdActions: ActionDescriptor[] = [
  {
    id: 'ntpd.status.read',
    label: 'Read NTP sync status',
    module: 'NTP',
    riskLevel: 'read',
    deviceCount: 1,
    inputSchema: {},
    execute: async (ctx) => {
      const res = await ntpd.getServiceStatus(ctx.client);
      return { success: res.ok, details: dataOf(res) ?? {} };
    },
  },
  {
    id: 'ntpd.settings.set',
    label: 'Update NTP settings (staged)',
    module: 'NTP',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: { settings: { type: 'object', required: true } },
    execute: async (ctx, input) => {
      const settings = (input.settings as Record<string, unknown>) ?? {};
      const res = await ntpd.setSettings(ctx.client, settings);
      const details = dataOf(res) ?? {};
      if (!res.ok) return { success: false, applied: false, details };
      const confirmed = await ntpdSettingsHaveKeys(ctx, settings);
      if (!confirmed) {
        return { success: false, applied: false, details, error: 'Verification failed — NTP settings not confirmed after re-read' };
      }
      return { success: true, applied: false, details, verified: true };
    },
  },
];

export const syslogActions: ActionDescriptor[] = [
  {
    id: 'syslog.destinations.read',
    label: 'Read syslog destinations',
    module: 'Syslog',
    riskLevel: 'read',
    deviceCount: 1,
    inputSchema: {},
    execute: async (ctx) => {
      const res = await syslog.searchDestinations(ctx.client);
      return { success: res.ok, details: dataOf(res) ?? {} };
    },
  },
  {
    id: 'syslog.destination.add',
    label: 'Add syslog destination (staged)',
    module: 'Syslog',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: { item: { type: 'object', required: true } },
    execute: async (ctx, input) => {
      const item = (input.item as Record<string, unknown>) ?? {};
      const res = await syslog.addDestination(ctx.client, item);
      const details = dataOf(res) ?? {};
      if (!res.ok) return { success: false, applied: false, details };
      const wait = await confirmByMatch(destinationSearch(ctx), (row) => matchesWritten(row, item));
      if (!wait.ok) {
        return { success: false, applied: false, details, error: 'Verification failed — syslog destination not confirmed after re-read' };
      }
      return { success: true, applied: false, details, verified: true };
    },
  },
  {
    id: 'syslog.destination.delete',
    label: 'Delete syslog destination (staged)',
    module: 'Syslog',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: { uuid: { type: 'string', required: true } },
    execute: async (ctx, input) => {
      const res = await syslog.deleteDestination(ctx.client, String(input.uuid));
      const details = dataOf(res) ?? {};
      if (!res.ok) return { success: false, applied: false, details };
      const wait = await confirmAbsent(destinationSearch(ctx), String(input.uuid));
      if (!wait.ok) {
        return { success: false, applied: false, details, error: 'Verification failed — syslog destination still present after delete' };
      }
      return { success: true, applied: false, details, verified: true };
    },
  },
  {
    id: 'syslog.reconfigure',
    label: 'Apply staged syslog changes',
    module: 'Syslog',
    riskLevel: 'write',
    deviceCount: 1,
    inputSchema: {},
    execute: async (ctx) => {
      // Apply-class: SOFT verification — confirm the staged destination set survives.
      const before = await destinationUuids(ctx);
      const res = await syslog.reconfigureService(ctx.client);
      const details = dataOf(res) ?? {};
      const after = await destinationUuids(ctx);
      const verified = res.ok && before !== null && after !== null && sameUuidSet(before, after);
      return {
        success: res.ok,
        applied: res.ok,
        details: { ...details, verification: verified ? 'destination set survived reconfigure' : 'could not confirm destination set after reconfigure' },
        verified,
      };
    },
  },
];

export const monitActions: ActionDescriptor[] = [
  {
    id: 'monit.services.read',
    label: 'Read monitored services',
    module: 'Monit',
    riskLevel: 'read',
    deviceCount: 1,
    inputSchema: {},
    execute: async (ctx) => {
      const res = await monit.searchServices(ctx.client);
      return { success: res.ok, details: dataOf(res) ?? {} };
    },
  },
  {
    id: 'monit.service.add',
    label: 'Add monitored service (staged)',
    module: 'Monit',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: { item: { type: 'object', required: true } },
    execute: async (ctx, input) => {
      const item = (input.item as Record<string, unknown>) ?? {};
      const res = await monit.addService(ctx.client, item);
      const details = dataOf(res) ?? {};
      if (!res.ok) return { success: false, applied: false, details };
      const wait = await confirmByMatch(serviceSearch(ctx), (row) => matchesWritten(row, item));
      if (!wait.ok) {
        return { success: false, applied: false, details, error: 'Verification failed — monit service not confirmed after re-read' };
      }
      return { success: true, applied: false, details, verified: true };
    },
  },
  {
    id: 'monit.service.delete',
    label: 'Delete monitored service (staged)',
    module: 'Monit',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: { uuid: { type: 'string', required: true } },
    execute: async (ctx, input) => {
      const res = await monit.deleteService(ctx.client, String(input.uuid));
      const details = dataOf(res) ?? {};
      if (!res.ok) return { success: false, applied: false, details };
      const wait = await confirmAbsent(serviceSearch(ctx), String(input.uuid));
      if (!wait.ok) {
        return { success: false, applied: false, details, error: 'Verification failed — monit service still present after delete' };
      }
      return { success: true, applied: false, details, verified: true };
    },
  },
  {
    id: 'monit.reconfigure',
    label: 'Apply staged monit changes',
    module: 'Monit',
    riskLevel: 'write',
    deviceCount: 1,
    inputSchema: {},
    execute: async (ctx) => {
      // Apply-class: SOFT verification — confirm the staged service set survives.
      const before = await serviceUuids(ctx);
      const res = await monit.reconfigureService(ctx.client);
      const details = dataOf(res) ?? {};
      const after = await serviceUuids(ctx);
      const verified = res.ok && before !== null && after !== null && sameUuidSet(before, after);
      return {
        success: res.ok,
        applied: res.ok,
        details: { ...details, verification: verified ? 'service set survived reconfigure' : 'could not confirm service set after reconfigure' },
        verified,
      };
    },
  },
];
