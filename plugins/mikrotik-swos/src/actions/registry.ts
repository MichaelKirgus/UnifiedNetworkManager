/**
 * The SwOS action registry — single source of truth for everything this plugin
 * can do. Serves three entry points (same contract as the OPNsense plugin):
 *  - /discover → listCatalog() (the catalog the API persists + validates)
 *  - /plan     → buildPlan() fans out single-device actions per device
 *  - /config   → getAction(step.actionId).execute(ctx, input) runs one step
 *
 * Write semantics follow the reference project's proven pattern: GET current
 * state → mutate in memory → POST ONLY writable fields (per-port settings as
 * COMPLETE arrays; PoE arrays truncated to the PoE-capable port count). All
 * changes are applied and persisted immediately by the switch.
 */

import { configBackupFileName, createFileRepoClient, createRegistry, FILE_REPO_PROVIDER_INPUT, isCanonicalIntent, isDestructiveActionId, FileRepoClient, RETENTION_POLICY_INPUT, pollUntil } from '@unm/plugin-sdk';
import { buildPostArray, buildPostData, encodeHexString, encodeIpLe, encodePortMask } from '../swosClient';
import { getField, hasField } from '../swosPlatform';
import { decodeFilePayload, FIRMWARE_MAX_BYTES, rebootSwitch, restoreConfig, runFirmwareUpgrade } from '../firmware';
import { networkIntentActions } from './networkIntents';
import { ActionContext, ActionDescriptor } from './types';

// --- Post-apply state verification -------------------------------------------------------
// UNM marks a plan step "verified" only when the plugin RE-READS device state
// after applying and confirms the write persisted (ActionResult.verified). The
// switch applies POSTs immediately, so one bounded re-GET of the same endpoint
// comparing exactly the fields we sent is sufficient — no long polling needed.

/** Lazily-built shared UNM file-repo client (the SDK's ONE implementation). */
let repoClient: FileRepoClient | null = null;
function fileRepo(): FileRepoClient {
  if (!repoClient) repoClient = createFileRepoClient();
  return repoClient;
}

/** Deep-equal for the wire values we deal with (scalars + flat arrays of scalars). */
function wireEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (Array.isArray(a) && Array.isArray(b)) return a.length === b.length && a.every((x, i) => x === b[i]);
  return false;
}

/** Re-GETs `endpoint` until every field in `expected` matches what we POSTed. */
async function verifyEndpoint(ctx: ActionContext, endpoint: string, expected: Record<string, unknown>): Promise<boolean> {
  if (Object.keys(expected).length === 0) return true;
  const wait = await pollUntil(
    async () => {
      try {
        const data = (await ctx.client.get(endpoint)) as Record<string, unknown>;
        return Object.entries(expected).every(([k, v]) => wireEqual(data[k], v));
      } catch {
        return null; // transient read failure — keep probing until the deadline
      }
    },
    (ok) => ok === true,
    { timeoutMs: 15_000, intervalMs: 1_000 },
  );
  return wait.ok;
}

// --- Small helpers --------------------------------------------------------------------

function str(input: Record<string, unknown>, key: string): string | undefined {
  const v = input[key];
  return typeof v === 'string' && v.length > 0 ? v : undefined;
}

function num(input: Record<string, unknown>, key: string): number | undefined {
  const v = input[key];
  return typeof v === 'number' && Number.isFinite(v) ? Math.floor(v) : undefined;
}

/** Resolves a 1-based port against the switch's actual port count. */
async function resolvePort(ctx: ActionContext, port: number): Promise<number> {
  const max = await ctx.platform.portCount();
  if (!Number.isInteger(port) || port < 1 || (max > 0 && port > max)) {
    throw new Error(`Invalid port ${port} — this switch has ${max || 'an unknown number of'} ports`);
  }
  return port;
}

/** Re-POSTs a parsed object body, dropping fields that were absent in the GET. */
function postObject(ctx: ActionContext, endpoint: string, data: Record<string, unknown>): Promise<string> {
  const fields: Record<string, number | string | (number | string)[]> = {};
  for (const [k, v] of Object.entries(data)) {
    if (v === undefined || v === null) continue;
    if (Array.isArray(v)) fields[k] = v as (number | string)[];
    else if (typeof v === 'number' || typeof v === 'string') fields[k] = v;
  }
  return ctx.client.post(endpoint, buildPostData(fields));
}

/**
 * POSTs only the WRITABLE subset of a parsed body — the protocol requires that
 * read-only fields (status, statistics, calculated values) are never sent back.
 * `writableKeys` names the logical fields allowed on this endpoint.
 */
function postWritable(ctx: ActionContext, endpoint: string, data: Record<string, unknown>, writableKeys: readonly (keyof import('../swosPlatform').FieldMap)[]): Promise<string> {
  const map = ctx.platform.map;
  const fields: Record<string, number | string | (number | string)[]> = {};
  for (const key of writableKeys) {
    if (!hasField(map, key)) continue;
    const id = map[key];
    const v = data[id as string];
    if (v === undefined || v === null) continue;
    if (Array.isArray(v)) fields[id as string] = v as (number | string)[];
    else if (typeof v === 'number' || typeof v === 'string') fields[id as string] = v;
  }
  return ctx.client.post(endpoint, buildPostData(fields));
}

/** Writable sys.b fields (identity + management access). Everything else on the page is read-only. */
const SYS_WRITABLE_KEYS = ['systemIdentity', 'systemAddressAcquisition', 'systemStaticIp', 'systemAllowFromIp', 'systemAllowFromBits', 'systemAllowFromPorts', 'systemAllowFromVlan'] as const;

// --- Read actions -----------------------------------------------------------------------

const systemInfoAction: ActionDescriptor = {
  id: 'swos.system.info',
  label: 'Read system information',
  description: 'Fetches identity, model, firmware version, MAC/serial, uptime and management settings from sys.b.',
  module: 'System',
  riskLevel: 'read',
  deviceCount: 1,
  inputSchema: {},
  async execute(ctx) {
    const map = ctx.platform.map;
    const sys = (await ctx.client.get('sys.b')) as Record<string, unknown>;
    return {
      success: true,
      details: {
        identity: decodeHex(getField(sys, map, 'systemIdentity')),
        model: decodeHex(getField(sys, map, 'systemModel')),
        firmwareVersion: decodeHex(getField(sys, map, 'systemVersion')),
        macAddress: String(getField(sys, map, 'systemMac') ?? ''),
        serialNumber: decodeHex(getField(sys, map, 'systemSerial')),
        uptimeSeconds: typeof getField(sys, map, 'systemUptime') === 'number' ? (getField(sys, map, 'systemUptime') as number) : null,
        currentIp: String(getField(sys, map, 'systemCurrentIp') ?? ''),
      },
    };
  },
};

const backupDownloadAction: ActionDescriptor = {
  id: 'swos.backup.download',
  label: 'Download configuration backup (.swb)',
  description:
    "Downloads the switch's complete binary configuration backup (proprietary .swb format) and stores it in UNM's central file repository — downloadable/archivable from the Files page. Named with the shared convention (<device>__config-backup-<UTC-ts>.swb). Use as a rollback point before risky changes or to clone a config; restore it later via swos.config.restore {repoFileId}. Read-only on the device.",
  module: 'System',
  riskLevel: 'read',
  deviceCount: 1,
  timeoutMs: 60_000,
  inputSchema: {
    // Optional file-repo instance picker (shared SDK fragment — SPREAD, never
    // mutate/ share the reference). Absent/empty = today's default resolution.
    providerId: { ...FILE_REPO_PROVIDER_INPUT },
    // Optional retention-policy picker (same fragment contract). Absent/empty
    // = the system default policy resolution; explicit = assigned as-is.
    retentionPolicyId: { ...RETENTION_POLICY_INPUT },
  },
  async execute(ctx, input) {
    const providerId = typeof input.providerId === 'string' && input.providerId.trim() !== '' ? input.providerId.trim() : undefined;
    const retentionPolicyId = typeof input.retentionPolicyId === 'string' && input.retentionPolicyId.trim() !== '' ? input.retentionPolicyId.trim() : undefined;
    const data = await ctx.client.getRaw('backup.swb');
    if (data.length === 0) throw new Error('Switch returned an empty backup (default configuration — nothing to save)');

    // Store the .swb in UNM's central file repository so it is downloadable /
    // archivable from the Files page — no more base64 blobs buried in step results.
    const fileName = configBackupFileName({ device: ctx.deviceName, host: ctx.host, ext: 'swb' });
    try {
      const entry = await fileRepo().upload(data, { name: fileName, category: 'config-backup', providerId, retentionPolicyId }, 120_000);
      void fileRepo().recordUse(entry.id, { deviceId: ctx.deviceId ?? undefined, note: `config backup of ${ctx.host} (backup.swb)` }).catch(() => undefined);
      return {
        success: true,
        details: {
          sizeBytes: data.length,
          fileName,
          // Reference the stored backup by repo id — restore it with swos.config.restore {repoFileId}.
          repoFileId: entry.id,
          // The ACTUAL file-repo instance hosting the bytes (null = api-local volume).
          repoProviderId: entry.providerId ?? null,
          // The retention policy ACTUALLY assigned to the row (null = no policy → kept forever).
          repoRetentionPolicyId: entry.retentionPolicyId ?? null,
        },
      };
    } catch (e) {
      if (providerId) {
        // An EXPLICIT instance selection must never degrade to success-with-
        // warning — the user picked this provider on purpose; surface the
        // rejection (e.g. the API's 400 for an unknown/dead instance) instead.
        return { success: false, error: `Could not store the backup in file-repo instance "${providerId}": ${e instanceof Error ? e.message : String(e)}` };
      }
      if (retentionPolicyId) {
        // Same contract for an EXPLICIT retention-policy selection: the API
        // hard-400s an unknown policy id — surface it, never warn-and-keep.
        return { success: false, error: `Could not store the backup with retention policy "${retentionPolicyId}": ${e instanceof Error ? e.message : String(e)}` };
      }
      // The repo is a convenience — a failed store must not fail the backup itself.
      return {
        success: true,
        details: {
          sizeBytes: data.length,
          fileName,
          warning: `Backup downloaded but could NOT be stored in the UNM file repository: ${e instanceof Error ? e.message : String(e)}`,
          // Fallback so a restore can still reference the bytes (legacy contract).
          backupBase64: data.toString('base64'),
        },
      };
    }
  },
};

// --- Write actions ------------------------------------------------------------------------

const portConfigAction: ActionDescriptor = {
  id: 'port.config.set',
  label: 'Set port configuration',
  description: 'Renames a port and/or toggles its enabled state and auto-negotiation. GET-modify-POST on link.b (all ports sent as complete arrays).',
  module: 'Ports',
  riskLevel: 'write',
  deviceCount: 1,
  timeoutMs: 30_000,
  inputSchema: {
    port: { type: 'number', required: true, min: 1, max: 64, label: 'Port number (1-based)' },
    name: { type: 'string', maxLength: 32, pattern: '^[ -~]{0,32}$', description: 'New port name' },
    enabled: { type: 'boolean', description: 'Enable/disable the port' },
    autoNegotiation: { type: 'boolean', description: 'Auto-negotiation on/off' },
  },
  async execute(ctx, input) {
    const map = ctx.platform.map;
    const port = await resolvePort(ctx, num(input, 'port')!);
    const idx = port - 1;

    const data = (await ctx.client.get('link.b')) as Record<string, unknown>;

    if (str(input, 'name') !== undefined) {
      let names = getField(data, map, 'portNames');
      if (!Array.isArray(names)) throw new Error('Port name table not available on this device');
      const arr = [...(names as string[])];
      arr[idx] = encodeHexString(str(input, 'name')!);
      data[map.portNames] = arr;
    }
    if (typeof input.enabled === 'boolean') {
      const mask = typeof getField(data, map, 'portEnabled') === 'number' ? (getField(data, map, 'portEnabled') as number) : 0;
      data[map.portEnabled] = input.enabled ? mask | (1 << idx) : mask & ~(1 << idx);
    }
    if (typeof input.autoNegotiation === 'boolean') {
      const mask = typeof getField(data, map, 'portAutoNeg') === 'number' ? (getField(data, map, 'portAutoNeg') as number) : 0;
      data[map.portAutoNeg] = input.autoNegotiation ? mask | (1 << idx) : mask & ~(1 << idx);
    }

    // Writable link.b fields only — mirrors the reference implementation.
    const writable: Record<string, unknown> = {};
    for (const key of ['portEnabled', 'portNames', 'portAutoNeg', 'portSpeed', 'portDuplexConfig', 'portFlowTx', 'portFlowRx'] as const) {
      if (hasField(map, key)) {
        const id = map[key];
        if (data[id] !== undefined) writable[id] = data[id];
      }
    }
    await ctx.client.post('link.b', buildPostData(writable as Record<string, number | string | (number | string)[]>));

    // Verify the switch persisted exactly what we sent.
    const verified = await verifyEndpoint(ctx, 'link.b', writable);
    return { success: true, applied: true, verified, details: { port, name: str(input, 'name') ?? null, enabled: input.enabled ?? null, autoNegotiation: input.autoNegotiation ?? null } };
  },
};

const poeConfigAction: ActionDescriptor = {
  id: 'poe.config.set',
  label: 'Set PoE configuration',
  description: 'Sets PoE mode (off/on/auto), priority, voltage level and LLDP for one port. Arrays are truncated to the PoE-capable port count per the switch protocol.',
  module: 'PoE',
  riskLevel: 'write',
  deviceCount: 1,
  timeoutMs: 30_000,
  inputSchema: {
    port: { type: 'number', required: true, min: 1, max: 64 },
    mode: { type: 'string', enum: ['off', 'on', 'auto'] },
    priority: { type: 'number', min: 1, max: 8, description: 'PoE priority (1-8)' },
    voltageLevel: { type: 'string', enum: ['auto', 'low', 'high'] },
    lldpEnabled: { type: 'boolean' },
  },
  async execute(ctx, input) {
    const map = ctx.platform.map;
    if (!(await ctx.platform.hasPoe())) throw new Error('This device does not support PoE');
    const port = await resolvePort(ctx, num(input, 'port')!);
    const idx = port - 1;

    const data = (await ctx.client.get('poe.b')) as Record<string, unknown>;
    const modesRaw = getField(data, map, 'poeMode');
    if (!Array.isArray(modesRaw)) throw new Error('PoE mode table not available on this device');
    const poePortCount = (modesRaw as unknown[]).length; // PoE-capable ports only

    if (idx >= poePortCount) throw new Error(`Port ${port} is not a PoE port (this switch powers ports 1-${poePortCount})`);

    const modeMap: Record<string, number> = { off: 0x00, on: 0x01, auto: 0x02 };
    const voltMap: Record<string, number> = { auto: 0x00, low: 0x01, high: 0x02 };

    if (str(input, 'mode')) {
      const arr = [...(modesRaw as unknown[])];
      arr[idx] = modeMap[str(input, 'mode')!];
      data[map.poeMode] = arr;
    }
    if (num(input, 'priority') !== undefined) {
      let arr = getField(data, map, 'poePriority');
      if (!Array.isArray(arr)) throw new Error('PoE priority table not available on this device');
      const p = [...(arr as unknown[])];
      p[idx] = (num(input, 'priority') as number) - 1; // wire is 0-based
      data[map.poePriority] = p;
    }
    if (str(input, 'voltageLevel')) {
      let arr = getField(data, map, 'poeVoltage');
      if (!Array.isArray(arr)) throw new Error('PoE voltage table not available on this device');
      const v = [...(arr as unknown[])];
      v[idx] = voltMap[str(input, 'voltageLevel')!];
      data[map.poeVoltage] = v;
    }
    if (typeof input.lldpEnabled === 'boolean') {
      const mask = typeof getField(data, map, 'poeLldp') === 'number' ? (getField(data, map, 'poeLldp') as number) : 0;
      data[map.poeLldp] = input.lldpEnabled ? mask | (1 << idx) : mask & ~(1 << idx);
    }

    // PoE arrays must contain ONLY the first N (PoE-capable) elements.
    const writable: Record<string, unknown> = {};
    for (const key of ['poeMode', 'poePriority', 'poeVoltage'] as const) {
      if (hasField(map, key)) {
        const id = map[key];
        const v = data[id];
        if (Array.isArray(v)) writable[id] = (v as unknown[]).slice(0, poePortCount);
      }
    }
    if (hasField(map, 'poeLldp') && data[map.poeLldp] !== undefined) writable[map.poeLldp] = data[map.poeLldp];

    await ctx.client.post('poe.b', buildPostData(writable as Record<string, number | string | (number | string)[]>));

    // Verify the switch persisted exactly what we sent.
    const verified = await verifyEndpoint(ctx, 'poe.b', writable);
    return { success: true, applied: true, verified, details: { port, mode: str(input, 'mode') ?? null } };
  },
};

const lagConfigAction: ActionDescriptor = {
  id: 'lag.config.set',
  label: 'Set LAG/LACP configuration',
  description: 'Sets the LACP mode (passive/active/static) and LAG group for one port on lacp.b.',
  module: 'LAG',
  riskLevel: 'write',
  deviceCount: 1,
  timeoutMs: 30_000,
  inputSchema: {
    port: { type: 'number', required: true, min: 1, max: 64 },
    mode: { type: 'string', enum: ['passive', 'active', 'static'] },
    group: { type: 'number', min: 0, max: 15, description: 'LAG group (0-15)' },
  },
  async execute(ctx, input) {
    const map = ctx.platform.map;
    if (!(await ctx.platform.hasLacp())) throw new Error('This device does not support LAG/LACP');
    const port = await resolvePort(ctx, num(input, 'port')!);
    const idx = port - 1;

    const data = (await ctx.client.get('lacp.b')) as Record<string, unknown>;
    const modeMap: Record<string, number> = { passive: 0x00, active: 0x01, static: 0x02 };

    if (str(input, 'mode')) {
      let arr = getField(data, map, 'lagMode');
      if (!Array.isArray(arr)) throw new Error('LAG mode table not available on this device');
      const m = [...(arr as unknown[])];
      m[idx] = modeMap[str(input, 'mode')!];
      data[map.lagMode] = m;
    }
    if (num(input, 'group') !== undefined) {
      let arr = getField(data, map, 'lagGroup');
      if (!Array.isArray(arr)) throw new Error('LAG group table not available on this device');
      const g = [...(arr as unknown[])];
      g[idx] = num(input, 'group')!;
      data[map.lagGroup] = g;
    }

    const writable: Record<string, unknown> = {};
    for (const key of ['lagMode', 'lagGroup'] as const) {
      if (hasField(map, key) && data[map[key]] !== undefined) writable[map[key]] = data[map[key]];
    }
    await ctx.client.post('lacp.b', buildPostData(writable as Record<string, number | string | (number | string)[]>));

    // Verify the switch persisted exactly what we sent.
    const verified = await verifyEndpoint(ctx, 'lacp.b', writable);
    return { success: true, applied: true, verified, details: { port, mode: str(input, 'mode') ?? null, group: num(input, 'group') ?? null } };
  },
};

const vlanPortAction: ActionDescriptor = {
  id: 'vlan.port.set',
  label: 'Set per-port VLAN configuration',
  description:
    'Sets the VLAN mode (Disabled/Optional[/Enabled]/Strict — platform-dependent), receive filter, default (untagged) VLAN and force-VLAN flag for one port on fwd.b.',
  module: 'VLANs',
  riskLevel: 'write',
  deviceCount: 1,
  timeoutMs: 30_000,
  inputSchema: {
    port: { type: 'number', required: true, min: 1, max: 64 },
    vlanMode: { type: 'string', enum: ['Disabled', 'Optional', 'Enabled', 'Strict'], description: 'VLAN mode for the port (SwOS Lite has no "Enabled")' },
    receive: { type: 'string', enum: ['Any', 'Only Tagged', 'Only Untagged'] },
    defaultVlanId: { type: 'number', min: 1, max: 4095, description: 'Default (untagged) VLAN ID' },
    forceVlanId: { type: 'boolean', description: 'Force the default VLAN ID on tagged frames' },
  },
  async execute(ctx, input) {
    const map = ctx.platform.map;
    const port = await resolvePort(ctx, num(input, 'port')!);
    const idx = port - 1;

    const data = (await ctx.client.get('fwd.b')) as Record<string, unknown>;

    if (str(input, 'vlanMode')) {
      const modeName = str(input, 'vlanMode')!;
      const code = map.vlanPortModes.indexOf(modeName);
      if (code < 0) throw new Error(`Invalid vlanMode "${modeName}" for ${map.platformName} — valid: ${map.vlanPortModes.join(', ')}`);
      let arr = getField(data, map, 'vlanPortMode');
      if (!Array.isArray(arr)) throw new Error('Per-port VLAN mode table not available on this device');
      const m = [...(arr as unknown[])];
      m[idx] = code;
      data[map.vlanPortMode] = m;
    }
    if (str(input, 'receive')) {
      const recvMap: Record<string, number> = { Any: 0, 'Only Tagged': 1, 'Only Untagged': 2 };
      let arr = getField(data, map, 'vlanPortReceive');
      if (!Array.isArray(arr)) throw new Error('Per-port VLAN receive table not available on this device');
      const r = [...(arr as unknown[])];
      r[idx] = recvMap[str(input, 'receive')!];
      data[map.vlanPortReceive] = r;
    }
    if (num(input, 'defaultVlanId') !== undefined) {
      let arr = getField(data, map, 'vlanPortDefaultId');
      if (!Array.isArray(arr)) throw new Error('Per-port default VLAN table not available on this device');
      const d = [...(arr as unknown[])];
      d[idx] = num(input, 'defaultVlanId')!;
      data[map.vlanPortDefaultId] = d;
    }
    if (typeof input.forceVlanId === 'boolean') {
      const mask = typeof getField(data, map, 'vlanPortForceId') === 'number' ? (getField(data, map, 'vlanPortForceId') as number) : 0;
      data[map.vlanPortForceId] = input.forceVlanId ? mask | (1 << idx) : mask & ~(1 << idx);
    }

    const writable: Record<string, unknown> = {};
    for (const key of ['vlanPortMode', 'vlanPortReceive', 'vlanPortDefaultId', 'vlanPortForceId'] as const) {
      if (hasField(map, key) && data[map[key]] !== undefined) writable[map[key]] = data[map[key]];
    }
    await ctx.client.post('fwd.b', buildPostData(writable as Record<string, number | string | (number | string)[]>));

    // Verify the switch persisted exactly what we sent.
    const verified = await verifyEndpoint(ctx, 'fwd.b', writable);
    return { success: true, applied: true, verified, details: { port, vlanMode: str(input, 'vlanMode') ?? null, defaultVlanId: num(input, 'defaultVlanId') ?? null } };
  },
};

const vlansTableAction: ActionDescriptor = {
  id: 'vlans.table.set',
  label: 'Replace the VLAN table',
  description:
    'Replaces the switch\'s complete VLAN table (vlan.b) with the given list. Each entry: vlan_id, member ports, IGMP snooping; name is a SwOS-only extra (ignored on SwOS Lite). Destructive — every VLAN not listed is removed.',
  module: 'VLANs',
  riskLevel: 'dangerous',
  deviceCount: 1,
  timeoutMs: 30_000,
  inputSchema: {
    vlans: {
      type: 'array',
      required: true,
      items: {
        type: 'object',
        properties: {
          id: { type: 'number', required: true, min: 1, max: 4094 },
          members: { type: 'array', required: true, items: { type: 'number', min: 1, max: 64 } },
          igmpSnooping: { type: 'boolean' },
          name: { type: 'string', description: 'VLAN name (SwOS only — ignored on SwOS Lite)' },
        },
      },
    },
  },
  async execute(ctx, input) {
    const map = ctx.platform.map;
    const portCount = await ctx.platform.portCount();
    const raw = Array.isArray(input.vlans) ? (input.vlans as Record<string, unknown>[]) : [];
    if (raw.length === 0) throw new Error('At least one VLAN is required');

    const vlanArray: Record<string, number | string>[] = [];
    for (const v of raw) {
      const id = num(v, 'id')!;
      if (!Number.isInteger(id) || id < 1 || id > 4094) throw new Error(`Invalid VLAN ID: ${v.id}`);
      const membersRaw = Array.isArray(v.members) ? (v.members as number[]) : [];
      const mask = encodePortMask(membersRaw, portCount > 0 ? portCount : undefined);

      const entry: Record<string, number | string> = {
        [map.vlanId]: id,
        [map.vlanMembers]: mask,
        [map.vlanIgmp]: v.igmpSnooping === true ? 1 : 0,
      };
      // SwOS-only fields — omitted on Lite (the map has no entry for them).
      if (hasField(map, 'vlanName') && str(v, 'name')) entry[map.vlanName!] = encodeHexString(str(v, 'name')!);

      vlanArray.push(entry);
    }

    await ctx.client.post('vlan.b', buildPostArray(vlanArray));

    // Verify the switch persisted the full table (ids + member masks).
    const verified = await pollUntil(
      async () => {
        try {
          const data = (await ctx.client.get('vlan.b')) as Record<string, unknown>[];
          if (!Array.isArray(data) || data.length !== vlanArray.length) return false;
          return vlanArray.every((entry, i) =>
            wireEqual(data[i]?.[map.vlanId], entry[map.vlanId]) &&
            wireEqual(data[i]?.[map.vlanMembers], entry[map.vlanMembers]) &&
            wireEqual(data[i]?.[map.vlanIgmp], entry[map.vlanIgmp]),
          );
        } catch {
          return null;
        }
      },
      (ok) => ok === true,
      { timeoutMs: 15_000, intervalMs: 1_000 },
    ).then((w) => w.ok);
    return { success: true, applied: true, verified, details: { vlans: raw.length, ids: raw.map((v) => num(v, 'id')) } };
  },
};

const snmpConfigAction: ActionDescriptor = {
  id: 'snmp.config.set',
  label: 'Set SNMP configuration',
  description: 'Enables/disables SNMP and sets the community string, contact and location on snmp.b (all four fields are sent).',
  module: 'SNMP',
  riskLevel: 'write',
  deviceCount: 1,
  timeoutMs: 30_000,
  inputSchema: {
    enabled: { type: 'boolean' },
    community: { type: 'string', pattern: '^[ -~]{0,63}$', description: 'SNMP community string (max 63 chars)' },
    contact: { type: 'string', pattern: '^[ -~]{0,63}$' },
    location: { type: 'string', pattern: '^[ -~]{0,63}$' },
  },
  async execute(ctx, input) {
    const map = ctx.platform.map;
    if (!(await ctx.platform.hasSnmp())) throw new Error('This device does not support SNMP');

    const data = (await ctx.client.get('snmp.b')) as Record<string, unknown>;
    if (typeof input.enabled === 'boolean') data[map.snmpEnabled] = input.enabled ? 1 : 0;
    if (str(input, 'community') !== undefined) data[map.snmpCommunity] = encodeHexString(str(input, 'community')!);
    if (str(input, 'contact') !== undefined) data[map.snmpContact] = encodeHexString(str(input, 'contact')!);
    if (str(input, 'location') !== undefined) data[map.snmpLocation] = encodeHexString(str(input, 'location')!);

    await postObject(ctx, 'snmp.b', data);

    // Verify the switch persisted exactly what we sent.
    const expected: Record<string, unknown> = {};
    if (typeof input.enabled === 'boolean') expected[map.snmpEnabled] = input.enabled ? 1 : 0;
    if (str(input, 'community') !== undefined) expected[map.snmpCommunity] = encodeHexString(str(input, 'community')!);
    if (str(input, 'contact') !== undefined) expected[map.snmpContact] = encodeHexString(str(input, 'contact')!);
    if (str(input, 'location') !== undefined) expected[map.snmpLocation] = encodeHexString(str(input, 'location')!);
    const verified = await verifyEndpoint(ctx, 'snmp.b', expected);
    return { success: true, applied: true, verified, details: { enabled: input.enabled ?? null } };
  },
};

const systemIdentityAction: ActionDescriptor = {
  id: 'system.identity.set',
  label: 'Set device identity (name)',
  description: 'Renames the switch (identity field of sys.b). The full system page is re-sent, matching browser behavior.',
  module: 'System',
  riskLevel: 'write',
  deviceCount: 1,
  timeoutMs: 30_000,
  inputSchema: {
    identity: { type: 'string', required: true, pattern: '^[ -~]{1,63}$', description: 'New device name (max 63 chars)' },
  },
  async execute(ctx, input) {
    const map = ctx.platform.map;
    const data = (await ctx.client.get('sys.b')) as Record<string, unknown>;
    data[map.systemIdentity] = encodeHexString(str(input, 'identity')!);
    await postWritable(ctx, 'sys.b', data, SYS_WRITABLE_KEYS);

    // Verify the switch persisted the new identity.
    const verified = await verifyEndpoint(ctx, 'sys.b', { [map.systemIdentity]: encodeHexString(str(input, 'identity')!) });
    return { success: true, applied: true, verified, details: { identity: str(input, 'identity') } };
  },
};

const systemManagementAction: ActionDescriptor = {
  id: 'system.management.set',
  label: 'Set management access (IP / allow-from)',
  description:
    'DANGEROUS — changes the switch\'s own addressing and management ACL (address mode, static IP, allow-from IP/CIDR/ports/VLAN). A wrong value can lock you out of the device. The full system page is re-sent, matching browser behavior.',
  module: 'System',
  riskLevel: 'dangerous',
  deviceCount: 1,
  timeoutMs: 30_000,
  inputSchema: {
    addressAcquisition: { type: 'string', enum: ['DHCP with fallback', 'static', 'DHCP only'] },
    staticIp: { type: 'string', pattern: '^\\d{1,3}(\\.\\d{1,3}){3}$', description: 'Static/fallback IPv4 address' },
    allowFrom: { type: 'string', description: 'Management ACL as IP or CIDR (e.g. 192.168.1.0/24); empty string = no restriction' },
    allowFromPorts: { type: 'array', items: { type: 'number', min: 1, max: 64 }, description: 'Port numbers allowed for management access' },
    allowFromVlan: { type: 'number', min: 1, max: 4095 },
  },
  async execute(ctx, input) {
    const map = ctx.platform.map;
    const data = (await ctx.client.get('sys.b')) as Record<string, unknown>;

    const acqMap: Record<string, number> = { 'DHCP with fallback': 0x00, static: 0x01, 'DHCP only': 0x02 };
    if (str(input, 'addressAcquisition') !== undefined) {
      const mode = str(input, 'addressAcquisition')!;
      if (!(mode in acqMap)) throw new Error(`Invalid addressAcquisition: ${mode}`);
      data[map.systemAddressAcquisition] = acqMap[mode];
    }
    if (str(input, 'staticIp') !== undefined) {
      data[map.systemStaticIp] = encodeIpLe(str(input, 'staticIp')!); // little-endian wire encoding
    }
    if ('allowFrom' in input && typeof input.allowFrom === 'string') {
      const af = (input.allowFrom as string).trim();
      if (af === '') {
        data[map.systemAllowFromIp] = 0;
        data[map.systemAllowFromBits] = 0;
      } else {
        const [ipPart, bitsPart] = af.split('/');
        const bits = bitsPart !== undefined ? Number(bitsPart) : 32;
        if (!Number.isInteger(bits) || bits < 0 || bits > 32) throw new Error(`Invalid CIDR prefix in allowFrom: ${af}`);
        data[map.systemAllowFromIp] = encodeIpLe(ipPart.trim());
        data[map.systemAllowFromBits] = bits;
      }
    }
    if (Array.isArray(input.allowFromPorts)) {
      const portCount = await ctx.platform.portCount();
      data[map.systemAllowFromPorts] = encodePortMask(input.allowFromPorts as number[], portCount > 0 ? portCount : undefined);
    }
    if (num(input, 'allowFromVlan') !== undefined) {
      data[map.systemAllowFromVlan] = num(input, 'allowFromVlan')!;
    }

    await postWritable(ctx, 'sys.b', data, SYS_WRITABLE_KEYS);

    // Verify the switch persisted exactly what we sent.
    const expected: Record<string, unknown> = {};
    if (str(input, 'addressAcquisition') !== undefined) expected[map.systemAddressAcquisition] = acqMap[str(input, 'addressAcquisition')!];
    if (str(input, 'staticIp') !== undefined) expected[map.systemStaticIp] = encodeIpLe(str(input, 'staticIp')!);
    const verified = await verifyEndpoint(ctx, 'sys.b', expected);
    return {
      success: true,
      applied: true,
      verified,
      details: {
        addressAcquisition: str(input, 'addressAcquisition') ?? null,
        staticIp: str(input, 'staticIp') ?? null,
        allowFrom: typeof input.allowFrom === 'string' ? (input.allowFrom as string) : null,
      },
    };
  },
};

// --- Firmware / config-file actions -------------------------------------------------------
// All three take the file as base64 in the step input (a future Files page will
// manage firmware/backup files; until then they ride along in the plan-step
// input — SwOS images are ~70–150 KB, .swb backups a few hundred KB at most).

const firmwareUpdateAction: ActionDescriptor = {
  id: 'firmware.update',
  label: 'Install firmware from file (.bin)',
  description:
    'DANGEROUS — flashes the switch with the given SwOS/SwOS Lite firmware image and reboots it. Runs the switch\'s own upgrade sequence (POST /pboot → multipart POST /upgrade, field "blob" → POST /reboot). The file is passed as base64 in `fileBase64` (a future Files page will manage images; until then download the .bin from MikroTik and paste it here). The switch is unreachable while it flashes — verification is impossible by design.',
  module: 'System',
  riskLevel: 'dangerous',
  deviceCount: 1,
  timeoutMs: 300_000,
  // Flapping guard — a failed firmware flash must never be re-dispatched (it
  // would flash the switch again). The connection drop on success is expected.
  retryOnDispatchFailure: false,
  inputSchema: {
    fileBase64: { type: 'string', required: true, description: 'Firmware image (.bin), base64-encoded' },
    fileName: { type: 'string', pattern: '^\\S{1,255}$', description: 'File name for the upload (e.g. swos-css326-2.19.bin)' },
  },
  async execute(ctx, input) {
    const image = decodeFilePayload(String(input.fileBase64), FIRMWARE_MAX_BYTES);
    const fileName = String(input.fileName ?? '').trim() || 'firmware.bin';
    await runFirmwareUpgrade(ctx.client, image, fileName);
    return {
      success: true,
      applied: true,
      // The switch reboots into the new firmware — it is unreachable while it
      // flashes, so there is nothing to re-read. Unverified-by-design (same
      // convention as TrueNAS system.reboot).
      details: { fileName, sizeBytes: image.length, note: 'Firmware uploaded and reboot initiated — the switch will be back on the new firmware shortly.' },
    };
  },
};

const configRestoreAction: ActionDescriptor = {
  id: 'swos.config.restore',
  label: 'Restore configuration from backup (.swb)',
  description:
    'DANGEROUS — replaces the switch\'s ENTIRE running configuration with the given .swb backup file and reboots it (the switch\'s own "Restore Backup" behavior). Pair with swos.backup.download as a rollback point. Source: a UNM file-repo id in `repoFileId` (preferred) or raw base64 in `fileBase64`. The switch is unreachable while it reboots — verification is impossible by design.',
  module: 'System',
  riskLevel: 'dangerous',
  deviceCount: 1,
  timeoutMs: 300_000,
  // Flapping guard — a failed config restore must never be re-dispatched (it
  // would overwrite the switch's config again and reboot).
  retryOnDispatchFailure: false,
  inputSchema: {
    repoFileId: { type: 'string', required: false, minLength: 1, description: 'UNM file-repo id of a .swb backup (e.g. from swos.backup.download details.repoFileId) — preferred over fileBase64' },
    fileBase64: { type: 'string', required: false, description: 'Configuration backup (.swb), base64-encoded (legacy path; use repoFileId when the file is in the UNM repository)' },
    fileName: { type: 'string', pattern: '^\\S{1,255}$', description: 'File name for the upload (e.g. <identity>_2.19.swb)' },
  },
  async execute(ctx, input) {
    // Preferred source: a backup already in UNM's central file repository.
    const repoFileId = typeof input.repoFileId === 'string' && input.repoFileId !== '' ? input.repoFileId : null;
    let backup: Buffer;
    if (repoFileId) {
      try {
        const meta = await fileRepo().getMeta(repoFileId);
        if (!meta) return { success: false, error: `Unknown file-repo id ${repoFileId}` };
        backup = await fileRepo().get(repoFileId);
      } catch (e) {
        return { success: false, error: `Could not fetch repo file ${repoFileId}: ${e instanceof Error ? e.message : String(e)}` };
      }
    } else {
      const b64 = typeof input.fileBase64 === 'string' ? input.fileBase64 : '';
      if (!b64.trim()) return { success: false, error: 'Either repoFileId or fileBase64 is required' };
      backup = decodeFilePayload(b64, FIRMWARE_MAX_BYTES);
    }
    const fileName = String(input.fileName ?? '').trim() || 'backup.swb';
    await restoreConfig(ctx.client, backup, fileName);
    return {
      success: true,
      applied: true,
      details: { fileName, sizeBytes: backup.length, note: 'Backup restored and reboot initiated — the switch will be back with the restored configuration shortly.' },
    };
  },
};

const systemRebootAction: ActionDescriptor = {
  id: 'system.reboot',
  label: 'Reboot the switch',
  description:
    'DANGEROUS — reboots the switch (POST /reboot, the UI\'s own "Reboot" button). All traffic through the switch is interrupted until it comes back. The connection drops as the device goes down — a transport error after dispatch means the reboot was accepted.',
  module: 'System',
  riskLevel: 'dangerous',
  deviceCount: 1,
  timeoutMs: 60_000,
  // Flapping guard — a failed reboot must never be re-dispatched (it would
  // power-cycle the switch again). The connection drop on success is expected.
  retryOnDispatchFailure: false,
  inputSchema: {},
  async execute(ctx) {
    await rebootSwitch(ctx.client);
    return { success: true, applied: true, details: { note: 'Reboot initiated — the switch will be back shortly.' } };
  },
};

// --- Registry ---------------------------------------------------------------------------

/**
 * Writes promoted from `swos:write` to a per-action permission by the D1
 * audit (security-boundary / credential-scope change). One-line rationale
 * for each lives in docs/README.md.
 */
const SWOS_AUDIT_PROMOTED_WRITES = [
  'snmp.config.set', // sets the SNMP community string — the device's SNMP auth credential — and the enable flag
] as const;

/**
 * Derives the fine-grained RBAC declarations (permission namespace `swos`):
 * reads declare nothing; dangerous actions, destructive-id actions and
 * audit-promoted writes declare their own `swos:<actionId>`; every other
 * write shares `swos:write`. Applied to the actions array before
 * createRegistry — its `permissionPrefix` option then runs the SDK validator
 * at module import, so a declaration violation fails the plugin's startup
 * instead of drifting into the persisted catalog. Final values are pinned by
 * src/permissions.test.ts (derivation and contract cannot drift).
 */
function declareSwosPermissions(
  actions: ActionDescriptor[],
): ActionDescriptor[] {
  return actions.map((a) => {
    if (a.riskLevel === 'read') return a;
    const perAction =
      a.riskLevel === 'dangerous' ||
      isDestructiveActionId(a.id) ||
      (SWOS_AUDIT_PROMOTED_WRITES as readonly string[]).includes(a.id);
    return { ...a, requiredPermission: perAction ? `swos:${a.id}` : 'swos:write' };
  });
}

const ALL_ACTIONS: ActionDescriptor[] = [
  systemInfoAction,
  backupDownloadAction,
  portConfigAction,
  poeConfigAction,
  lagConfigAction,
  vlanPortAction,
  vlansTableAction,
  snmpConfigAction,
  systemIdentityAction,
  systemManagementAction,
  firmwareUpdateAction,
  configRestoreAction,
  systemRebootAction,
  // Canonical fleet intents (network.create / network.delete / l2.topology.read).
  ...networkIntentActions,
];

// One registry serves /discover, /plan and /config — the byId map + listers come
// from @unm/plugin-sdk's createRegistry; `permissionPrefix` runs the SDK's
// validatePermissionDeclarations at module import (fail-fast on any violation).
const registry = createRegistry(declareSwosPermissions(ALL_ACTIONS), { permissionPrefix: 'swos' });

/** Returns the action for an id, or undefined. */
export function getAction(id: string): ActionDescriptor | undefined {
  return registry.getAction(id);
}

/** All actions (the full catalog). */
export function listActions(): ActionDescriptor[] {
  return registry.listActions();
}

/** Distinct module names, for catalog grouping in the webapp. */
export function listModules(): string[] {
  return registry.listModules();
}

/** The full action catalog. Canonical fleet intents FAN OUT across the batch
 * (one step per device) — 'N' tells the API to accept any device count; a
 * numeric 1 would reject legitimate multi-device rollouts. */
export function listCatalog() {
  return registry.listCatalog().map((e) =>
    isCanonicalIntent(e.id) ? { ...e, deviceCount: 'N' as const } : e,
  );
}

// --- Shared decode helper (avoids importing monitoring into the registry) -------------------

function decodeHex(v: unknown): string {
  if (typeof v !== 'string' || !v) return '';
  try {
    return Buffer.from(v, 'hex').toString('latin1');
  } catch {
    return String(v);
  }
}


