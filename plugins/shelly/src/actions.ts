/**
 * Shelly action catalog — plan-executable operations against one device.
 *
 * Five actions ship in v1.1:
 *   shelly.firmware.update  (dangerous) — triggers the vendor update flow:
 *       Gen1  : GET /ota?update=true            (stable track only)
 *       Gen2+ : Shelly.Update {stage, url?}     (classic fw 1.x)
 *               Firmware.Update {stage, url?}   (modern fw 2.x+)
 *     The device reboots mid-flight and is unreachable for ~1–2 min, so the
 *     action reports "update started" immediately rather than blocking; the
 *     plan appends a settle wait + inventory refresh (see src/plan.ts).
 *   shelly.reboot           (write) — Gen1 POST /reboot; Gen2+ Shelly.Reboot
 *     (classic) / Sys.Reboot (modern).
 *   shelly.setRelay         (write) — sets a relay's state (the wall-switch
 *     use case): Gen1 POST /relay/{id}?turn=on|off; Gen2+ (both namespaces)
 *     Switch.Set {id, on} — the Switch component is stable across firmware.
 *   shelly.config.backup    (read) — downloads the device's full configuration
 *     (Gen1 GET /settings; Gen2+ Shelly.GetConfig) into UNM's central file
 *     repository, leaving the device untouched. This is what the nightly
 *     fleet-backup automation calls (see src/index.ts's automationTemplates).
 *   shelly.config.restore   (dangerous) — writes a previously stored backup
 *     back onto the device (Gen1 POST /settings; Gen2+ per-component
 *     <Component>.SetConfig). Take a fresh backup first.
 */

import { ActionResult, ActionDescriptor, createRegistry, configBackupFileName, createFileRepoClient, FILE_REPO_PROVIDER_INPUT, isDestructiveActionId, RETENTION_POLICY_INPUT, type FileRepoClient } from '@unm/plugin-sdk';
import { gen1Get, gen1Post, rpc, type ShellyAuth, type ShellyClientOptions } from './client';
import type { DeviceProfile } from './detect';
import type { Gen1Status } from './monitoring';
import { fetchConfig, restoreConfig } from './configBackup';

/** Executor context bound per device by the plugin's /config route. */
export interface ShellyActionContext {
  client: ShellyClientOptions;
  profile: DeviceProfile;
  auth?: ShellyAuth;
  /** UNM device id — used for the repo-use note. */
  deviceId?: string | null;
  /** Management address — drives the backup file name when no device name is given. */
  managementAddress?: string;
}

let repoClient: FileRepoClient | undefined;

function fileRepo(): FileRepoClient {
  if (!repoClient) repoClient = createFileRepoClient();
  return repoClient;
}

/** Test-only seam — lets unit tests inject a stub file repo. Not used in production. */
export function __setFileRepoForTests(client: FileRepoClient | undefined): void {
  repoClient = client;
}

const str = (input: Record<string, unknown>, key: string): string | undefined => {
  const v = input[key];
  return typeof v === 'string' && v.trim() !== '' ? v.trim() : undefined;
};

/** The firmware update action — the headline feature. */
const firmwareUpdateAction: ActionDescriptor<ShellyActionContext> = {
  id: 'shelly.firmware.update',
  label: 'Update firmware',
  description:
    "DANGEROUS — starts the vendor firmware update on the device (Gen1: GET /ota?update=true; Gen2+: Shelly.Update/Firmware.Update with `stage`). The device reboots mid-flight and is UNREACHABLE for ~1–2 minutes; this action returns as soon as the device accepts the update. Plans append a settle wait + inventory refresh automatically.",
  module: 'Firmware',
  riskLevel: 'dangerous' as const,
  deviceCount: 1 as const,
  timeoutMs: 60_000, // trigger only — the reboot happens asynchronously
  retryOnDispatchFailure: false, // never blindly re-trigger a flash
  inputSchema: {
    stage: { type: 'string', required: false, enum: ['stable', 'beta'], description: "Firmware track (default \"stable\"). Gen1 devices are stable-only." },
    url: { type: 'string', required: false, minLength: 8, description: "Optional custom firmware URL — Gen2+ only (Gen1 has no custom-URL update path)." },
  },
  async execute(ctx: ShellyActionContext, input: Record<string, unknown>): Promise<ActionResult> {
    const stage = str(input, 'stage') ?? 'stable';
    const url = str(input, 'url');

    if (ctx.profile.gen === 1) {
      if (stage !== 'stable') {
        return { success: false, details: { error: `Gen1 devices only support the stable firmware track — got stage "${stage}"` } };
      }
      if (url) {
        return { success: false, details: { error: 'Custom firmware URLs are not supported on Gen1 devices' } };
      }
      const r = await gen1Get(ctx.client, '/ota?update=true', ctx.auth);
      if (!r.ok) {
        return { success: false, details: { error: `Device rejected the update trigger (${r.error ?? `HTTP ${r.status}`})` } };
      }
      return {
        success: true,
        applied: true,
        details: { note: 'Firmware update started — the device will reboot and be unreachable for ~1–2 minutes.' },
      };
    }

    // Gen2+ — method depends on the namespace family detection resolved.
    const method = ctx.profile.ns === 'modern' ? 'Firmware.Update' : 'Shelly.Update';
    const params: Record<string, unknown> = { stage };
    if (url) params.url = url;

    const r = await rpc(ctx.client, [{ method, params }], ctx.auth);
    if (!r.ok) {
      return { success: false, details: { error: `Device rejected the update trigger (${r.error ?? `HTTP ${r.status}`})` } };
    }
    const res = r.results[0];
    if (!res?.ok) {
      return { success: false, details: { error: `${method} failed: ${res?.error?.message ?? 'unknown error'}` } };
    }
    return {
      success: true,
      applied: true,
      details: { note: `Firmware update started (stage: ${stage}) — the device will reboot and be unreachable for ~1–2 minutes.` },
    };
  },
};

/** Reboots the device. Gen2+ supports a SOFT restart (Sys.RestartApplication —
 *  restarts only the app, ~5 s) vs a FULL reboot (Shelly.Reboot/Sys.Reboot).
 *  Gen1 has no soft path and always does a full POST /reboot. */
const rebootAction: ActionDescriptor<ShellyActionContext> = {
  id: 'shelly.reboot',
  label: 'Reboot device',
  description:
    "Restarts the Shelly (Gen1: POST /reboot; Gen2+ full: Shelly.Reboot/Sys.Reboot; Gen2+ soft: Sys.RestartApplication). The device is unreachable for ~30–60 s after a full reboot; a soft restart recovers in ~5 s.",
  module: 'System',
  riskLevel: 'write' as const,
  deviceCount: 1 as const,
  timeoutMs: 30_000,
  retryOnDispatchFailure: false,
  inputSchema: {
    soft: { type: 'boolean', required: false, description: 'Soft restart (application only) on Gen2+ devices. Defaults to a full reboot; ignored on Gen1.' },
  },
  async execute(ctx: ShellyActionContext, input: Record<string, unknown>): Promise<ActionResult> {
    if (ctx.profile.gen === 1) {
      const r = await gen1Post(ctx.client, '/reboot', ctx.auth);
      if (!r.ok) return { success: false, details: { error: `Device rejected the reboot (${r.error ?? `HTTP ${r.status}`})` } };
      return { success: true, applied: true, details: { note: 'Reboot started (Gen1 full reboot) — the device will be back within a minute.' } };
    }
    const soft = input.soft === true;
    const method = soft ? 'Sys.RestartApplication' : ctx.profile.ns === 'modern' ? 'Sys.Reboot' : 'Shelly.Reboot';
    const r = await rpc(ctx.client, [{ method }], ctx.auth);
    if (!r.ok) return { success: false, details: { error: `Device rejected the reboot (${r.error ?? `HTTP ${r.status}`})` } };
    const res = r.results[0];
    if (!res?.ok) return { success: false, details: { error: `${method} failed: ${res?.error?.message ?? 'unknown error'}` } };
    return {
      success: true,
      applied: true,
      details: { note: soft ? 'Soft restart started — the application will be back in ~5 s.' : 'Reboot started — the device will be back within a minute.' },
    };
  },
};

/**
 * Re-read a relay's live state so a set can be VERIFIED, not assumed. Returns
 * the observed `on` value, or `undefined` when the state could not be read
 * (device briefly unreachable, field absent) — callers must never read that as
 * a mismatch. This mirrors the exact parsing src/monitoring.ts already uses for
 * relay metrics, so verification reads state the same way the fleet poller does:
 *   Gen1  : GET /status → `relays` (id-keyed) or `relay` (positional), `.ison`
 *   Gen2+ : Switch.Get {id} → `{ on }` (stable across classic + modern namespaces)
 */
async function readRelayState(ctx: ShellyActionContext, relayId: number): Promise<boolean | undefined> {
  if (ctx.profile.gen === 1) {
    const r = await gen1Get<Gen1Status>(ctx.client, '/status', ctx.auth);
    if (!r.ok || !r.data) return undefined;
    const s = r.data;
    const rec = Array.isArray(s.relays)
      ? s.relays.find((x) => x && x.id === relayId)
      : Array.isArray(s.relay)
        ? s.relay[relayId]
        : undefined;
    return typeof rec?.ison === 'boolean' ? rec.ison : undefined;
  }
  const r = await rpc(ctx.client, [{ method: 'Switch.Get', params: { id: relayId } }], ctx.auth);
  if (!r.ok) return undefined;
  const res = r.results[0];
  if (!res?.ok) return undefined;
  const v = (res.result as Record<string, unknown> | undefined)?.on;
  return typeof v === 'boolean' ? v : undefined;
}

/** Sets a relay's state — the wall-switch / inline-relay use case. */
const setRelayAction: ActionDescriptor<ShellyActionContext> = {
  id: 'shelly.setRelay',
  label: 'Set relay state',
  description:
    "Sets a relay's target state (Gen1: POST /relay/{id}?turn=on|off; Gen2+ both namespaces: Switch.Set {id, on}). Idempotent — safe to re-dispatch. Relay 0 by default; multi-relay models (Shelly 2, Plus 2PM, Pro 4) expose relays 0–3.",
  module: 'Relays',
  riskLevel: 'write' as const,
  deviceCount: 1 as const,
  timeoutMs: 15_000,
  retryOnDispatchFailure: true, // idempotent set — re-dispatching is harmless
  inputSchema: {
    on: { type: 'boolean', required: true, description: 'Target state of the relay.' },
    relayId: { type: 'number', required: false, min: 0, max: 8, description: 'Relay index (default 0).' },
  },
  async execute(ctx: ShellyActionContext, input: Record<string, unknown>): Promise<ActionResult> {
    const on = input.on as boolean; // validated: required boolean
    const relayId = input.relayId === undefined || input.relayId === null ? 0 : (input.relayId as number);

    if (ctx.profile.gen === 1) {
      const r = await gen1Post(ctx.client, `/relay/${relayId}?turn=${on ? 'on' : 'off'}`, ctx.auth);
      if (!r.ok) {
        return { success: false, details: { error: `Device rejected the relay set (${r.error ?? `HTTP ${r.status}`})` } };
      }
    } else {
      // Gen2+ (classic AND modern namespaces): the Switch component is stable
      // across firmware versions — Switch.Set {id, on} works on fw 1.x and 2.x+.
      const r = await rpc(ctx.client, [{ method: 'Switch.Set', params: { id: relayId, on } }], ctx.auth);
      if (!r.ok) {
        return { success: false, details: { error: `Device rejected the relay set (${r.error ?? `HTTP ${r.status}`})` } };
      }
      const res = r.results[0];
      if (!res?.ok) {
        return { success: false, details: { error: `Switch.Set failed: ${res?.error?.message ?? 'unknown error'}` } };
      }
    }
    // Verification read-back: re-read the relay's live state and confirm it
    // matches the requested target. A relay set the device silently drops (or
    // reverts) must NOT report verified — that is the point of read-back.
    const observed = await readRelayState(ctx, relayId);
    if (observed === undefined) {
      // Set dispatched but the state could not be re-read (device briefly
      // unreachable, field absent). Report success WITHOUT claiming
      // verification — the executor marks the step `unverified` rather than
      // fabricating a result or reading an unreadable re-read as a mismatch.
      return { success: true, applied: true, details: { note: `Relay ${relayId} set to ${on ? 'ON' : 'OFF'}; state not re-read (unverified).` } };
    }
    if (observed !== on) {
      return {
        success: false,
        error: `Verification failed — relay ${relayId} reads ${observed ? 'ON' : 'OFF'} after set (expected ${on ? 'ON' : 'OFF'})`,
      };
    }
    return { success: true, applied: true, verified: true, details: { note: `Relay ${relayId} set to ${on ? 'ON' : 'OFF'}.` } };
  },
};

/**
 * Downloads the device's full configuration into UNM's central file repository.
 * Read-only on the device — used by the nightly fleet backup and as the
 * rollback artifact prepended to firmware-update plans.
 */
const configBackupAction: ActionDescriptor<ShellyActionContext> = {
  id: 'shelly.config.backup',
  label: 'Backup configuration',
  description:
    "Reads the device's FULL running configuration (Gen1: GET /settings; Gen2+: Shelly.GetConfig) and stores it in UNM's central file repository (category 'config-backup'), named from the shared convention (<device>__config-backup-<UTC-ts>.json). Read-only on the device — use as the rollback point before risky changes. Stored backups are referenceable via details.repoFileId (restore with shelly.config.restore).",
  module: 'Config',
  riskLevel: 'read' as const,
  deviceCount: 1,
  timeoutMs: 90_000,
  inputSchema: {
    // Optional file-repo instance picker (shared SDK fragment — SPREAD, never
    // mutate/ share the reference). Absent/empty = today's default resolution.
    providerId: { ...FILE_REPO_PROVIDER_INPUT },
    // Optional retention-policy picker (same fragment contract). Absent/empty
    // = the system default policy resolution; explicit = assigned as-is.
    retentionPolicyId: { ...RETENTION_POLICY_INPUT },
  },
  async execute(ctx: ShellyActionContext, input: Record<string, unknown>): Promise<ActionResult> {
    const providerId = typeof input.providerId === 'string' && input.providerId.trim() !== '' ? input.providerId.trim() : undefined;
    const retentionPolicyId = typeof input.retentionPolicyId === 'string' && input.retentionPolicyId.trim() !== '' ? input.retentionPolicyId.trim() : undefined;
    const source = ctx.profile.gen === 1 ? 'gen1-rest-settings' : 'gen2-rpc-shelly-get-config';
    const fetched = await fetchConfig(ctx.client, ctx.auth, ctx.profile);
    if (!fetched.ok) {
      return { success: false, details: { error: `Could not fetch the full configuration (${fetched.error})`, source } };
    }
    const text = JSON.stringify(fetched.config, null, 2);
    const sizeBytes = Buffer.byteLength(text);
    const fileName = configBackupFileName({
      device: ctx.managementAddress?.trim() || null,
      host: ctx.managementAddress?.trim() || null,
      ext: 'json',
    });
    try {
      const entry = await fileRepo().upload(Buffer.from(text, 'utf8'), { name: fileName, category: 'config-backup', providerId, retentionPolicyId }, 120_000);
      void fileRepo().recordUse(entry.id, {
        deviceId: ctx.deviceId ?? undefined,
        note: `config backup of ${ctx.managementAddress ?? 'device'} (${source})`,
      }).catch(() => undefined);
      return {
        success: true,
        applied: true,
        details: {
          fileName,
          repoFileId: entry.id,
          repoProviderId: entry.providerId ?? null,
          repoRetentionPolicyId: entry.retentionPolicyId ?? null,
          sizeBytes,
          source,
          generatedAt: new Date().toISOString(),
          note: `Configuration backup stored in UNM's central file repository as ${fileName}.`,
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
      // The repo is a convenience — a failed store must not fail the backup the
      // way a device error would, but it must be honest: report the failure
      // rather than base64 the config (which holds WiFi/MQTT credentials) into
      // the step result.
      return {
        success: false,
        details: {
          error: `Backup downloaded (${sizeBytes} bytes) but could NOT be stored in the UNM file repository: ${e instanceof Error ? e.message : String(e)}`,
          fileName,
          sizeBytes,
          source,
          generatedAt: new Date().toISOString(),
          note: 'The backup itself is not persisted anywhere — retry the action; the device was not modified.',
        },
      };
    }
  },
};

/**
 * Restores a previously stored backup onto the device. DANGEROUS — overwrites
 * the running configuration (Gen1: POST /settings with the full settings JSON;
 * Gen2+: per-component <Component>.SetConfig).
 */
const configRestoreAction: ActionDescriptor<ShellyActionContext> = {
  id: 'shelly.config.restore',
  label: 'Restore configuration backup',
  description:
    "Restores a configuration backup from UNM's central file repository onto the device (referenced by repoFileId, produced by shelly.config.backup). Gen1: POST /settings with the full settings JSON. Gen2+: per-component <Component>.SetConfig — read-only fields (cfg_rev) are stripped and per-component failures are reported. DANGEROUS — overwrites the entire running configuration. Take a fresh backup first, and never restore a configuration whose WiFi credentials/hostname would leave the device unreachable.",
  module: 'Config',
  riskLevel: 'dangerous' as const,
  deviceCount: 1,
  timeoutMs: 120_000,
  retryOnDispatchFailure: false,
  inputSchema: {
    repoFileId: { type: 'string', required: true, description: 'UNM file-repo id of the backup to restore (from shelly.config.backup).' },
  },
  async execute(ctx: ShellyActionContext, input: Record<string, unknown>): Promise<ActionResult> {
    const repoFileId = typeof input.repoFileId === 'string' ? input.repoFileId.trim() : '';
    if (!repoFileId) {
      return { success: false, details: { error: 'repoFileId is required — the UNM file-repo id of the backup to restore.' } };
    }
    let payload: Buffer;
    let fileName = 'config-backup';
    try {
      const [data, meta] = await Promise.all([fileRepo().get(repoFileId), fileRepo().getMeta(repoFileId)]);
      payload = data;
      if (meta?.name) fileName = meta.name;
    } catch (e) {
      return { success: false, details: { error: `Could not fetch the backup from the repository: ${e instanceof Error ? e.message : String(e)}` } };
    }
    let config: Record<string, unknown>;
    try {
      const parsed = JSON.parse(payload.toString('utf8'));
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error('not a JSON object');
      config = parsed as Record<string, unknown>;
    } catch (e) {
      return { success: false, details: { error: `Refusing to restore: the file is not a well-formed configuration backup (${e instanceof Error ? e.message : String(e)}).` } };
    }

    const outcome = await restoreConfig(ctx.client, ctx.auth, ctx.profile, config);

    if (outcome.ok) {
      void fileRepo().recordUse(repoFileId, {
        deviceId: ctx.deviceId ?? undefined,
        note: `restored on ${ctx.managementAddress ?? 'device'}`,
      }).catch(() => undefined);
      return {
        success: true,
        applied: true,
        details: {
          fileName,
          repoFileId,
          source: ctx.profile.gen === 1 ? 'gen1-rest-settings' : 'gen2-rpc-per-component-set-config',
          componentsRestored: outcome.attempted,
          note: `Configuration restored from ${fileName} (${Object.keys(config).length} component(s)/section(s)).`,
        },
      };
    }

    if (outcome.unverified) {
      // Gen1: the device applied (or may have applied) the write without answering.
      return {
        success: false,
        details: {
          error: outcome.error ?? 'Restore submitted but the device did not answer the write',
          fileName,
          repoFileId,
          unverified: true,
          componentsRestored: [],
          note: 'The Gen1 device applied the write but did not answer HTTP — verify with GET /settings (or a config backup) before trusting the result.',
        },
      };
    }

    return {
      success: false,
      details: {
        error: outcome.error ?? 'Restore failed',
        fileName,
        repoFileId,
        failures: outcome.failures,
        attempted: outcome.attempted,
        note: `${outcome.failures.length} of ${outcome.attempted.length} section(s) failed to restore. See failures for detail — the device configuration is PARTIALLY overwritten; verify with a fresh backup and restore again if needed.`,
      },
    };
  },
};

/**
 * Writes promoted from `shelly:write` to a per-action permission by the D1
 * audit (forced workload termination — a full device reboot). One-line
 * rationale for each lives in docs/README.md.
 */
const SHELLY_AUDIT_PROMOTED_WRITES = [
  'shelly.reboot',
] as const;

/**
 * Derives the fine-grained RBAC declarations (permission namespace `shelly`):
 * reads declare nothing; dangerous actions, destructive-id actions and
 * audit-promoted writes declare their own `shelly:<actionId>`; every other
 * write shares `shelly:write`. Applied to the actions array before
 * createRegistry — its `permissionPrefix` option then runs the SDK validator
 * at module import, so a declaration violation fails the plugin's startup
 * instead of drifting into the persisted catalog. Final values are pinned by
 * src/permissions.test.ts (derivation and contract cannot drift).
 *
 * Note the double-prefix id shape (`shelly:shelly.reboot`): the action ids
 * already carry the `shelly.` prefix and are never renamed, because persisted
 * plans/grants reference them (same shape as nginxproxymanager's
 * `npm:npm.proxyhost.delete`).
 */
function declareShellyPermissions(
  actions: ActionDescriptor<ShellyActionContext>[],
): ActionDescriptor<ShellyActionContext>[] {
  return actions.map((a) => {
    if (a.riskLevel === 'read') return a;
    const perAction =
      a.riskLevel === 'dangerous' ||
      isDestructiveActionId(a.id) ||
      (SHELLY_AUDIT_PROMOTED_WRITES as readonly string[]).includes(a.id);
    return { ...a, requiredPermission: perAction ? `shelly:${a.id}` : 'shelly:write' };
  });
}

/** The full Shelly action registry. */
export const shellyActions = createRegistry<ShellyActionContext>(declareShellyPermissions([firmwareUpdateAction, rebootAction, setRelayAction, configBackupAction, configRestoreAction]), { permissionPrefix: 'shelly' });
