import * as ovpn from '../client/openvpn';
import { ActionContext, ActionDescriptor } from './types';
import { confirmAbsent, confirmByMatch, rowsOf, sameUuidSet, snapshotUuids } from './verify';

/**
 * OpenVPN actions. Certificate/key material (CA + cert + key PEMs) is
 * provisioned by the secrets provider and arrives in `ctx.credentials` under a
 * namespace named after the plan's secretRef; actions reference it via
 * `input.credentialRef`.
 */

function dataOf(res: { ok: boolean; status: number; data: unknown }): Record<string, unknown> | undefined {
  return res.ok && res.data !== null && typeof res.data === 'object' ? (res.data as Record<string, unknown>) : undefined;
}

// --- Post-write verification (config re-read) --------------------------------
// Invariants match firewall.ts (PR #374). Instances are matched by NAME only —
// the ca/cert/key bundle is secret material and is never compared or echoed.
// Mutate misses hard-fail; apply (reconfigure) degrades softly to verified:false.

function instanceSearch(ctx: ActionContext) {
  return () => ovpn.searchInstances(ctx.client);
}

async function instanceUuids(ctx: ActionContext): Promise<string[] | null> {
  const res = await ovpn.searchInstances(ctx.client);
  return res.ok ? snapshotUuids(rowsOf(res)) : null;
}

export const openvpnActions: ActionDescriptor[] = [
  {
    id: 'openvpn.instances.read',
    label: 'Read OpenVPN instances',
    module: 'OpenVPN',
    riskLevel: 'read',
    deviceCount: 1,
    inputSchema: {},
    execute: async (ctx) => {
      const res = await ovpn.searchInstances(ctx.client);
      return { success: res.ok, details: dataOf(res) ?? {} };
    },
  },
  {
    id: 'openvpn.instance.set',
    label: 'Create/update OpenVPN instance (staged)',
    module: 'OpenVPN',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: {
      name: { type: 'string', required: true },
      mode: { type: 'string', enum: ['server', 'client'], description: 'Instance role' },
      /** Namespace in step credentials holding the profile bundle ({ ca, cert, key }). */
      credentialRef: { type: 'string', default: 'profile' },
    },
    execute: async (ctx, input) => {
      const ref = typeof input.credentialRef === 'string' ? input.credentialRef : 'profile';
      const cred = ctx.credentials[ref] as { ca?: string; cert?: string; key?: string } | undefined;
      if (!cred?.ca || !cred.cert || !cred.key) {
        return { success: false, error: `No OpenVPN profile bundle (ca/cert/key) found under credentials["${ref}"] — the plan must provision one for this step` };
      }
      const instance: Record<string, unknown> = {
        name: String(input.name),
        mode: input.mode !== undefined ? String(input.mode) : 'server',
        ca: cred.ca,
        cert: cred.cert,
        key: cred.key,
      };
      const res = await ovpn.addInstance(ctx.client, instance);
      const details = dataOf(res) ?? {};
      if (!res.ok) return { success: false, applied: false, details };
      const instName = String(instance.name);
      const wait = await confirmByMatch(instanceSearch(ctx), (row) => String(row['name'] ?? '') === instName);
      if (!wait.ok) {
        return { success: false, applied: false, details, error: 'Verification failed — OpenVPN instance not confirmed after re-read' };
      }
      return { success: true, applied: false, details, verified: true };
    },
  },
  {
    id: 'openvpn.instance.delete',
    label: 'Delete OpenVPN instance (staged)',
    module: 'OpenVPN',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: { uuid: { type: 'string', required: true } },
    execute: async (ctx, input) => {
      const res = await ovpn.deleteInstance(ctx.client, String(input.uuid));
      const details = dataOf(res) ?? {};
      if (!res.ok) return { success: false, applied: false, details };
      const wait = await confirmAbsent(instanceSearch(ctx), String(input.uuid));
      if (!wait.ok) {
        return { success: false, applied: false, details, error: 'Verification failed — OpenVPN instance still present after delete' };
      }
      return { success: true, applied: false, details, verified: true };
    },
  },
  {
    id: 'openvpn.service.reconfigure',
    label: 'Apply staged OpenVPN changes (reload service)',
    module: 'OpenVPN',
    riskLevel: 'write',
    deviceCount: 1,
    inputSchema: {},
    execute: async (ctx) => {
      // Apply-class: SOFT verification — confirm the staged instance set survives.
      const before = await instanceUuids(ctx);
      const res = await ovpn.reconfigureService(ctx.client);
      const details = dataOf(res) ?? {};
      const after = await instanceUuids(ctx);
      const verified = res.ok && before !== null && after !== null && sameUuidSet(before, after);
      return {
        success: res.ok,
        applied: res.ok,
        details: { ...details, verification: verified ? 'instance set survived reconfigure' : 'could not confirm instance set after reconfigure' },
        verified,
      };
    },
  },
];
