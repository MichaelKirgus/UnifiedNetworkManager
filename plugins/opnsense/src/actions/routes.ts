import * as routes from '../client/routes';
import { ActionContext, ActionDescriptor } from './types';
import { confirmAbsent, confirmByMatch, matchesWritten, sameUuidSet, snapshotUuids } from './verify';

/**
 * Routing actions: gateways (routing/settings) + static routes (routes/routes).
 * The SD-LAN/WAN back-route use case is expressed with these: a forward route on
 * firewall A toward the remote subnet via a new gateway, plus a BACK-ROUTE on
 * firewall B toward the origin LAN — both are plain gateway+route steps.
 */

function dataOf(res: { ok: boolean; data: unknown }): Record<string, unknown> | undefined {
  return res.ok && res.data !== null && typeof res.data === 'object' ? (res.data as Record<string, unknown>) : undefined;
}

function rowsOf(res: { ok: boolean; data: unknown }): Record<string, unknown>[] {
  const d = dataOf(res);
  return Array.isArray(d?.['rows']) ? (d!['rows'] as Record<string, unknown>[]) : [];
}

// --- Post-write verification (config re-read) --------------------------------
// Invariants match firewall.ts (PR #374): a failed read is never "absent", every
// poll is bounded, `verified: true` only after an affirmative re-read. Mutate
// misses hard-fail; apply (reconfigure) degrades softly to verified:false.

function gatewaySearch(ctx: ActionContext) {
  return () => routes.searchGateways(ctx.client);
}

function routeSearch(ctx: ActionContext) {
  return () => routes.searchRoutes(ctx.client);
}

async function gatewayUuids(ctx: ActionContext): Promise<string[] | null> {
  const res = await routes.searchGateways(ctx.client);
  return res.ok ? snapshotUuids(rowsOf(res)) : null;
}

async function routeUuids(ctx: ActionContext): Promise<string[] | null> {
  const res = await routes.searchRoutes(ctx.client);
  return res.ok ? snapshotUuids(rowsOf(res)) : null;
}

export const routeActions: ActionDescriptor[] = [
  // --- Reads -----------------------------------------------------------------

  {
    id: 'routes.read',
    label: 'Read static routes',
    module: 'Routing',
    riskLevel: 'read',
    deviceCount: 1,
    inputSchema: {},
    execute: async (ctx) => {
      const res = await routes.searchRoutes(ctx.client);
      return { success: res.ok, details: { rows: rowsOf(res as { ok: boolean; data: unknown }) } };
    },
  },
  {
    id: 'gateways.read',
    label: 'Read gateways',
    module: 'Routing',
    riskLevel: 'read',
    deviceCount: 1,
    inputSchema: {},
    execute: async (ctx) => {
      const res = await routes.searchGateways(ctx.client);
      return { success: res.ok, details: { rows: rowsOf(res as { ok: boolean; data: unknown }) } };
    },
  },

  // --- Gateways ------------------------------------------------------------------

  {
    id: 'gateway.add',
    label: 'Add gateway (staged)',
    module: 'Routing',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: {
      name: { type: 'string', required: true, description: 'Gateway identifier' },
      interface: { type: 'string', required: true, description: 'Interface (e.g. lan, wan)' },
      gatewayIp: { type: 'string', required: true, description: 'Next-hop IP on that interface' },
    },
    execute: async (ctx, input) => {
      const gw: Record<string, unknown> = {
        name: String(input.name),
        interface: String(input.interface),
        gateway: String(input.gatewayIp),
      };
      const res = await routes.addGateway(ctx.client, gw);
      const details = dataOf(res) ?? {};
      if (!res.ok) return { success: false, applied: false, details };
      const wait = await confirmByMatch(gatewaySearch(ctx), (row) => matchesWritten(row, gw));
      if (!wait.ok) {
        return { success: false, applied: false, details, error: 'Verification failed — gateway not confirmed after re-read' };
      }
      return { success: true, applied: false, details, verified: true };
    },
  },
  {
    id: 'gateway.delete',
    label: 'Delete gateway (staged)',
    module: 'Routing',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: { uuid: { type: 'string', required: true } },
    execute: async (ctx, input) => {
      const res = await routes.deleteGateway(ctx.client, String(input.uuid));
      const details = dataOf(res) ?? {};
      if (!res.ok) return { success: false, applied: false, details };
      const wait = await confirmAbsent(gatewaySearch(ctx), String(input.uuid));
      if (!wait.ok) {
        return { success: false, applied: false, details, error: 'Verification failed — gateway still present after delete' };
      }
      return { success: true, applied: false, details, verified: true };
    },
  },
  {
    id: 'gateways.reconfigure',
    label: 'Apply staged gateway changes',
    module: 'Routing',
    riskLevel: 'write',
    deviceCount: 1,
    inputSchema: {},
    execute: async (ctx) => {
      // Apply-class: SOFT verification — confirm the staged gateway set survives.
      const before = await gatewayUuids(ctx);
      const res = await routes.reconfigureGateways(ctx.client);
      const details = dataOf(res) ?? {};
      const after = await gatewayUuids(ctx);
      const verified = res.ok && before !== null && after !== null && sameUuidSet(before, after);
      return {
        success: res.ok,
        applied: res.ok,
        details: { ...details, verification: verified ? 'gateway set survived reconfigure' : 'could not confirm gateway set after reconfigure' },
        verified,
      };
    },
  },

  // --- Static routes -----------------------------------------------------------------

  {
    id: 'route.add',
    label: 'Add static route (staged)',
    module: 'Routing',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: {
      network: { type: 'string', required: true, description: 'Destination CIDR, e.g. 10.255.0.0/24' },
      gatewayName: { type: 'string', required: true, description: 'Gateway to route through (by name)' },
    },
    execute: async (ctx, input) => {
      const r: Record<string, unknown> = {
        network: String(input.network),
        gateway: String(input.gatewayName),
      };
      const res = await routes.addRoute(ctx.client, r);
      const details = dataOf(res) ?? {};
      if (!res.ok) return { success: false, applied: false, details };
      const wait = await confirmByMatch(routeSearch(ctx), (row) => matchesWritten(row, r));
      if (!wait.ok) {
        return { success: false, applied: false, details, error: 'Verification failed — route not confirmed after re-read' };
      }
      return { success: true, applied: false, details, verified: true };
    },
  },
  {
    id: 'route.delete',
    label: 'Delete static route (staged)',
    module: 'Routing',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: { uuid: { type: 'string', required: true } },
    execute: async (ctx, input) => {
      const res = await routes.deleteRoute(ctx.client, String(input.uuid));
      const details = dataOf(res) ?? {};
      if (!res.ok) return { success: false, applied: false, details };
      const wait = await confirmAbsent(routeSearch(ctx), String(input.uuid));
      if (!wait.ok) {
        return { success: false, applied: false, details, error: 'Verification failed — route still present after delete' };
      }
      return { success: true, applied: false, details, verified: true };
    },
  },
  {
    id: 'routes.reconfigure',
    label: 'Apply staged static-route changes',
    module: 'Routing',
    riskLevel: 'write',
    deviceCount: 1,
    inputSchema: {},
    execute: async (ctx) => {
      // Apply-class: SOFT verification — confirm the staged route set survives.
      const before = await routeUuids(ctx);
      const res = await routes.reconfigureRoutes(ctx.client);
      const details = dataOf(res) ?? {};
      const after = await routeUuids(ctx);
      const verified = res.ok && before !== null && after !== null && sameUuidSet(before, after);
      return {
        success: res.ok,
        applied: res.ok,
        details: { ...details, verification: verified ? 'route set survived reconfigure' : 'could not confirm route set after reconfigure' },
        verified,
      };
    },
  },
];
