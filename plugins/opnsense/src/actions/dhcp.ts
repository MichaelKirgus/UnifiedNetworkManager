import * as dhcp from '../client/dhcp';
import { post } from '../client/http';
import { ActionContext, ActionDescriptor } from './types';
import { confirmAbsent, confirmByMatch, confirmNoMatch, rowsOf, sameUuidSet, snapshotUuids } from './verify';

/**
 * DHCP actions — DUAL BACKEND. Each action dispatches to the appliance's active
 * backend (dnsmasq on older installs, Kea on newer ones) via ctx.dhcpBackend,
 * which the planner resolves by auto-detection or the `dhcpBackend` option.
 */

function dataOf(res: { ok: boolean; status: number; data: unknown }): Record<string, unknown> | undefined {
  return res.ok && res.data !== null && typeof res.data === 'object' ? (res.data as Record<string, unknown>) : undefined;
}

/**
 * OPNsense endpoints answer HTTP 200 with `{"result":"failed"}` (model
 * mutations — validation error or ACL denial such as user-config-readonly) or
 * `{"status":"failed"}` (service actions like reconfigure) when the appliance
 * rejects a change — an HTTP-only check would mark those steps succeeded.
 * Treat any non-successful result/status value as failure and surface it in details.
 */
function withResultCheck(res: { ok: boolean; status: number; data: unknown }): {
  success: boolean;
  applied: false;
  details: Record<string, unknown>;
} {
  const d = (res.data !== null && typeof res.data === 'object' ? res.data : {}) as Record<string, unknown>;
  if (!res.ok) return { success: false, applied: false, details: d };
  for (const key of ['result', 'status']) {
    const v = d[key];
    if (typeof v === 'string' && !['ok', 'saved', 'deleted'].includes(v)) {
      return { success: false, applied: false, details: { ...d, error: `appliance rejected the change (${key}=${v})` } };
    }
  }
  return { success: true, applied: false, details: d };
}

// --- Post-write verification (config re-read) --------------------------------
// Identifying-field matchers + search thunks for the dual-backend DHCP families.
// Invariants match firewall.ts (PR #374): a failed read is never "absent", every
// poll is bounded, `verified: true` only after an affirmative re-read.

/** Identifying-field matcher for a static mapping/reservation row, tolerant of
 *  both backend conventions (dnsmasq mac/ipaddr vs Kea hw_address/ip_address). */
function mappingMatches(row: Record<string, unknown>, mac: string, ip: string): boolean {
  const rowMac = String(row['mac'] ?? row['hw_address'] ?? '');
  const rowIp = String(row['ipaddr'] ?? row['ip_address'] ?? row['ip'] ?? '');
  return rowMac === String(mac) && rowIp === String(ip);
}

/** Static-mapping search thunk for the active backend. */
function mappingSearch(ctx: ActionContext) {
  return () => dhcp.searchStaticMappings(ctx.client, ctx.dhcpBackend);
}

/** Kea-subnet search thunk. */
function subnetSearch(ctx: ActionContext) {
  return () => dhcp.searchKeaSubnets(ctx.client);
}

/** Kea subnet identifier string, tolerant of id-vs-subnet(CIDR) keying. */
function subnetKey(row: Record<string, unknown>): string {
  return String(row['subnet'] ?? row['id'] ?? '');
}

/** Union of staged static-mapping + (Kea) subnet uuids — the set dhcp.reconfigure
 *  must leave intact. null when either read fails (NOT "empty"). */
async function dhcpStagedUuids(ctx: ActionContext): Promise<string[] | null> {
  const mappings = await dhcp.searchStaticMappings(ctx.client, ctx.dhcpBackend);
  if (!mappings.ok) return null;
  const uuids = snapshotUuids(rowsOf(mappings));
  if (ctx.dhcpBackend === 'kea') {
    const subnets = await dhcp.searchKeaSubnets(ctx.client);
    if (!subnets.ok) return null;
    return [...uuids, ...snapshotUuids(rowsOf(subnets))];
  }
  return uuids;
}

export const dhcpActions: ActionDescriptor[] = [
  {
    id: 'dhcp.staticMapping.add',
    label: 'Add DHCP static mapping/reservation (staged)',
    module: 'DHCP',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: {
      // Required only for the dnsmasq backend — Kea reservations bind to a subnet
      // (resolved from the IP), not an interface. The client enforces it per backend.
      interface: { type: 'string', description: 'Serving interface (dnsmasq backend; ignored by Kea)' },
      mac: { type: 'string', required: true, pattern: '^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$' },
      ip: { type: 'string', required: true },
      hostname: { type: 'string' },
    },
    execute: async (ctx, input) => {
      const iface = typeof input.interface === 'string' && input.interface.trim() !== '' ? input.interface : undefined;
      if (!iface && ctx.dhcpBackend === 'dnsmasq') {
        return { success: false, applied: false, details: { error: 'interface is required for the dnsmasq backend' } };
      }
      const res = await dhcp.addStaticMapping(ctx.client, ctx.dhcpBackend, {
        interface: iface ?? '',
        mac: String(input.mac),
        ip: String(input.ip),
        hostname: typeof input.hostname === 'string' ? input.hostname : undefined,
      });
      const checked = withResultCheck(res);
      if (!checked.success) return checked;
      const wait = await confirmByMatch(mappingSearch(ctx), (row) => mappingMatches(row, String(input.mac), String(input.ip)));
      if (!wait.ok) {
        return { success: false, applied: false, details: { ...checked.details }, error: 'Verification failed — static mapping not confirmed after re-read' };
      }
      return { ...checked, verified: true };
    },
  },
  {
    id: 'dhcp.staticMapping.set',
    label: 'Edit DHCP static mapping/reservation (staged)',
    module: 'DHCP',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: {
      uuid: { type: 'string', required: true, description: 'Reservation/mapping uuid as reported by the dhcpReservations inventory' },
      mac: { type: 'string', required: true, pattern: '^([0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$' },
      ip: { type: 'string', required: true },
      hostname: { type: 'string' },
    },
    execute: async (ctx, input) => {
      const res = await dhcp.setStaticMapping(ctx.client, ctx.dhcpBackend, String(input.uuid), {
        interface: '',
        mac: String(input.mac),
        ip: String(input.ip),
        hostname: typeof input.hostname === 'string' ? input.hostname : undefined,
      });
      const checked = withResultCheck(res);
      if (!checked.success) return checked;
      // Kea updates in place (uuid kept); dnsmasq del+add (uuid changes). Verify by
      // the new identifying fields, which is correct for both.
      const wait = await confirmByMatch(mappingSearch(ctx), (row) => mappingMatches(row, String(input.mac), String(input.ip)));
      if (!wait.ok) {
        return { success: false, applied: false, details: { ...checked.details }, error: 'Verification failed — updated static mapping not confirmed after re-read' };
      }
      return { ...checked, verified: true };
    },
  },
  {
    id: 'dhcp.staticMapping.delete',
    label: 'Delete DHCP static mapping/reservation (staged)',
    module: 'DHCP',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: { uuid: { type: 'string', required: true } },
    execute: async (ctx, input) => {
      const res = await dhcp.deleteStaticMapping(ctx.client, ctx.dhcpBackend, String(input.uuid));
      const checked = withResultCheck(res);
      if (!checked.success) return checked;
      const wait = await confirmAbsent(mappingSearch(ctx), String(input.uuid));
      if (!wait.ok) {
        return { success: false, applied: false, details: { ...checked.details }, error: 'Verification failed — static mapping still present after delete' };
      }
      return { ...checked, verified: true };
    },
  },
  {
    id: 'dhcp.staticMappings.read',
    label: 'Read DHCP static mappings/reservations',
    module: 'DHCP',
    riskLevel: 'read',
    deviceCount: 1,
    inputSchema: {},
    execute: async (ctx) => {
      const res = await dhcp.searchStaticMappings(ctx.client, ctx.dhcpBackend);
      return { success: res.ok, details: dataOf(res) ?? {} };
    },
  },
  {
    id: 'dhcp.network.create',
    label: 'Create DHCP network/range (staged)',
    module: 'DHCP',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: {
      interface: { type: 'string', required: true, description: 'Interface identifier to serve (dnsmasq backend; ignored by Kea)' },
      cidr: { type: 'string', pattern: '^\\d{1,3}(\\.\\d{1,3}){3}/\\d{1,2}$', description: 'Subnet CIDR the range lives in' },
      rangeStart: { type: 'string', required: true, pattern: '^\\d{1,3}(\\.\\d{1,3}){3}$', description: 'First address of the lease range' },
      rangeEnd: { type: 'string', required: true, pattern: '^\\d{1,3}(\\.\\d{1,3}){3}$', description: 'Last address of the lease range' },
    },
    execute: async (ctx, input) => {
      const start = String(input.rangeStart);
      const end = String(input.rangeEnd);
      if (ctx.dhcpBackend === 'dnsmasq') {
        // Same endpoint networkIntents.ts uses for the optional dhcpPool step.
        // No search op exists for dnsmasq ranges, so this branch cannot be re-read
        // — it reports success without `verified` (the plan marks it unverified).
        const res = await post(ctx.client, '/api/dnsmasq/settings/add_range', { item: { interface: String(input.interface), start_addr: start, end_addr: end } });
        return withResultCheck(res);
      }
      // Kea backend — standard Kea subnet shape (subnet + pools). Staged; the plan's
      // dhcp.reconfigure step activates it. Field names follow the OPNsense Kea
      // controller's config blob; a rejected item fails the step with the appliance's error.
      const res = await dhcp.addKeaSubnet(ctx.client, { subnet: String(input.cidr), pools: [{ pool: `${start}-${end}` }] });
      const checked = withResultCheck(res);
      if (!checked.success) return checked;
      const cidr = String(input.cidr);
      const wait = await confirmByMatch(subnetSearch(ctx), (row) => subnetKey(row) === cidr);
      if (!wait.ok) {
        return { success: false, applied: false, details: { ...checked.details }, error: 'Verification failed — Kea subnet not confirmed after re-read' };
      }
      return { ...checked, verified: true };
    },
  },
  {
    id: 'dhcp.network.delete',
    label: 'Delete DHCP network/range (staged)',
    module: 'DHCP',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: {
      refId: { type: 'string', required: true, description: 'Range/subnet uuid as reported by the dhcpNetworks inventory (dnsmasq range uuid or Kea subnet id)' },
    },
    execute: async (ctx, input) => {
      const ref = String(input.refId);
      if (ctx.dhcpBackend === 'dnsmasq') {
        // No search op exists for dnsmasq ranges — this branch cannot be re-read.
        const res = await post(ctx.client, `/api/dnsmasq/settings/del_range/${encodeURIComponent(ref)}`, {});
        return withResultCheck(res);
      }
      const res = await dhcp.deleteKeaSubnet(ctx.client, ref);
      const checked = withResultCheck(res);
      if (!checked.success) return checked;
      const wait = await confirmNoMatch(subnetSearch(ctx), (row) => subnetKey(row) === ref || String(row['id'] ?? '') === ref);
      if (!wait.ok) {
        return { success: false, applied: false, details: { ...checked.details }, error: 'Verification failed — Kea subnet still present after delete' };
      }
      return { ...checked, verified: true };
    },
  },
  {
    id: 'dhcp.reconfigure',
    label: 'Apply staged DHCP changes (active backend)',
    module: 'DHCP',
    riskLevel: 'write',
    deviceCount: 1,
    inputSchema: {},
    execute: async (ctx) => {
      // Apply-class: SOFT verification. Confirm the staged mapping+subnet set is
      // intact across the reconfigure (pre/post uuid-set integrity); a changed set
      // or an unreadable read degrades to verified:false (success preserved).
      const before = await dhcpStagedUuids(ctx);
      const res = await dhcp.reconfigureDhcp(ctx.client, ctx.dhcpBackend);
      const checked = withResultCheck(res);
      const after = await dhcpStagedUuids(ctx);
      const verified = checked.success && before !== null && after !== null && sameUuidSet(before, after);
      return {
        ...checked,
        applied: checked.success,
        verified,
        details: {
          ...checked.details,
          verification: verified ? 'staged DHCP set survived reconfigure' : 'could not confirm staged DHCP set after reconfigure',
        },
      };
    },
  },
];
