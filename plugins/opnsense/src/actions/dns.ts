import * as dns from '../client/dns';
import { ActionContext, ActionDescriptor } from './types';
import { confirmAbsent, confirmByMatch, rowsOf, sameUuidSet, snapshotUuids } from './verify';

/**
 * DNS actions — DUAL BACKEND. Each action dispatches to the appliance's active
 * backend (dnsmasq on older installs, Unbound on newer ones) via ctx.dnsBackend,
 * which the planner resolves by auto-detection or the `dnsBackend` option.
 */

function dataOf(res: { ok: boolean; status: number; data: unknown }): Record<string, unknown> | undefined {
  return res.ok && res.data !== null && typeof res.data === 'object' ? (res.data as Record<string, unknown>) : undefined;
}

// --- Post-write verification (config re-read) --------------------------------
// Dual backend (dnsmasq/Unbound). Invariants match firewall.ts (PR #374): a
// failed read is never "absent", every poll is bounded. Mutate misses hard-fail;
// apply (reconfigure) degrades softly to verified:false.

function hostSearch(ctx: ActionContext) {
  return () => dns.searchHostRecords(ctx.client, ctx.dnsBackend);
}

/** Identifying-field matcher for a host record, tolerant of backend field naming. */
function hostMatches(row: Record<string, unknown>, name: string, ip: string): boolean {
  const rowName = String(row['hostname'] ?? row['name'] ?? '');
  const rowIp = String(row['ip'] ?? row['address'] ?? row['addr'] ?? '');
  return rowName === String(name) && rowIp === String(ip);
}

async function hostUuids(ctx: ActionContext): Promise<string[] | null> {
  const res = await dns.searchHostRecords(ctx.client, ctx.dnsBackend);
  return res.ok ? snapshotUuids(rowsOf(res)) : null;
}

export const dnsActions: ActionDescriptor[] = [
  {
    id: 'dns.host.add',
    label: 'Add DNS host record (staged)',
    module: 'DNS',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: { name: { type: 'string', required: true }, ip: { type: 'string', required: true } },
    execute: async (ctx, input) => {
      const name = String(input.name);
      const ip = String(input.ip);
      const res = await dns.addHostRecord(ctx.client, ctx.dnsBackend, { name, ip });
      const details = dataOf(res) ?? {};
      if (!res.ok) return { success: false, applied: false, details };
      const wait = await confirmByMatch(hostSearch(ctx), (row) => hostMatches(row, name, ip));
      if (!wait.ok) {
        return { success: false, applied: false, details, error: 'Verification failed — DNS host record not confirmed after re-read' };
      }
      return { success: true, applied: false, details, verified: true };
    },
  },
  {
    id: 'dns.host.delete',
    label: 'Delete DNS host record (staged)',
    module: 'DNS',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: { uuid: { type: 'string', required: true } },
    execute: async (ctx, input) => {
      const res = await dns.deleteHostRecord(ctx.client, ctx.dnsBackend, String(input.uuid));
      const details = dataOf(res) ?? {};
      if (!res.ok) return { success: false, applied: false, details };
      const wait = await confirmAbsent(hostSearch(ctx), String(input.uuid));
      if (!wait.ok) {
        return { success: false, applied: false, details, error: 'Verification failed — DNS host record still present after delete' };
      }
      return { success: true, applied: false, details, verified: true };
    },
  },
  {
    id: 'dns.hosts.read',
    label: 'Read DNS host records',
    module: 'DNS',
    riskLevel: 'read',
    deviceCount: 1,
    inputSchema: {},
    execute: async (ctx) => {
      const res = await dns.searchHostRecords(ctx.client, ctx.dnsBackend);
      return { success: res.ok, details: dataOf(res) ?? {} };
    },
  },
  {
    id: 'dns.reconfigure',
    label: 'Apply staged DNS changes (active backend)',
    module: 'DNS',
    riskLevel: 'write',
    deviceCount: 1,
    inputSchema: {},
    execute: async (ctx) => {
      // Apply-class: SOFT verification — confirm the staged host-record set survives.
      const before = await hostUuids(ctx);
      const res = await dns.reconfigureDns(ctx.client, ctx.dnsBackend);
      const details = dataOf(res) ?? {};
      const after = await hostUuids(ctx);
      const verified = res.ok && before !== null && after !== null && sameUuidSet(before, after);
      return {
        success: res.ok,
        applied: res.ok,
        details: { ...details, verification: verified ? 'host-record set survived reconfigure' : 'could not confirm host-record set after reconfigure' },
        verified,
      };
    },
  },
];
