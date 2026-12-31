/**
 * WLED action catalog — plan-executable operations against one controller.
 *
 * Egress invariant: firmware images are downloaded through UNM's web-fetch
 * broker (SDK `webFetchViaApi`), never by this plugin directly. The device hop
 * itself is plain LAN HTTP to the box's own endpoints. Firmware upload =
 * multipart POST to /update (file field "update") — but WLED reads NO PIN from
 * that form (source-verified 16.0.1 + 16.1.0: the official UI form carries
 * only the file part); the settings PIN is unlocked first via the consumed
 * JSON path, POST /json/cfg {"pin": …} (see unlockSettingsPin). After a
 * successful upload the device reboots into the new firmware; we verify by
 * polling /json/info until it reports the target version. WLED 16.1+ CSRF/
 * DNS-rebinding protection keeps headerless non-browser clients trusted —
 * except evidence-gated GET /update?revert, which the revert action covers
 * with an Origin header + response-body verification.
 */

import { ActionResult, ActionDescriptor, compareVersions, configBackupFileName, createFileRepoClient, createRegistry, FILE_REPO_PROVIDER_INPUT, FileRepoClient, isDestructiveActionId, RETENTION_POLICY_INPUT, webFetchViaApi } from '@unm/plugin-sdk';
import { WledClientOptions, getCfg, get, getInfo, postJson, postMultipart } from './client';

/** Hard cap for a firmware image (WLED bins are ~1–2 MB; 20 MB is generous). */
export const FIRMWARE_MAX_BYTES = 20 * 1024 * 1024;

/** How long to wait for the device to come back after it reboots into new firmware.
 *  Env overrides (WLED_REBOOT_WAIT_MS / WLED_REBOOT_POLL_MS) exist as test hooks —
 *  production runs use the defaults below. */
const REBOOT_WAIT_MS = Number(process.env.WLED_REBOOT_WAIT_MS) > 0 ? Math.min(Number(process.env.WLED_REBOOT_WAIT_MS), 3_600_000) : 3 * 60_000;
const REBOOT_POLL_INTERVAL_MS = Number(process.env.WLED_REBOOT_POLL_MS) > 0 ? Math.max(250, Number(process.env.WLED_REBOOT_POLL_MS)) : 10_000;

/**
 * Timeout for the /update multipart POST itself. The device's default poll
 * budget (timeoutMs option, ~5 s) is FAR too short here: WLED writes the whole
 * image to flash WHILE handling the request — a 1–2 MB bin over WiFi takes well
 * beyond that, and the endpoint only answers after the write completes. Using
 * the default made every real update fail with "request timed out after 5000 ms"
 * (observed on an ESP32; the mock smoke test answered instantly so it never
 * caught this). 5 min is generous even for a slow link + large image.
 */
const UPLOAD_TIMEOUT_MS = Number(process.env.WLED_UPLOAD_TIMEOUT_MS) > 0 ? Math.min(Number(process.env.WLED_UPLOAD_TIMEOUT_MS), 600_000) : 300_000;

export interface WledActionContext {
  /** Client options bound to this device (address + effective settings). */
  client: WledClientOptions;
  deviceId?: string;
  /** The optional PIN from the bound apiKey secret (empty when unbound). */
  pin: string;
}

/** Reads a trimmed string input, or undefined. */
function str(input: Record<string, unknown>, key: string): string | undefined {
  const v = input[key];
  return typeof v === 'string' && v.trim() !== '' ? v.trim() : undefined;
}

/**
 * Unlocks the settings PIN before a sensitive operation. WLED never reads a PIN
 * from the /update multipart (source-verified 16.0.1 + 16.1.0 — the official
 * UI form sends only the "update" file part); the consumed path is the JSON
 * `pin` field of POST /json/cfg, which sets the device-wide `correctPIN` flag
 * (~15 min) that the upload/revert gates check. CAVEAT (source-verified):
 * while WLED's brute-force cooldown is active it answers this request
 * success even for a WRONG PIN, so the operation's own 401 stays the real
 * verdict — never treat a 200 here as PIN validation.
 */
async function unlockSettingsPin(client: WledClientOptions, pin: string) {
  return postJson(client, '/json/cfg', { pin });
}

/**
 * Polls /json/info until the device is reachable AND reports `targetVersion` —
 * or gives up after REBOOT_WAIT_MS. Returns the final info (or null when it
 * never came back). The first few polls are expected to fail: the box is down
 * while it flashes + reboots.
 */
async function waitForRebooted(client: WledClientOptions, targetVersion?: string): Promise<{ ver?: string } | null> {
  const deadline = Date.now() + REBOOT_WAIT_MS;
  let lastInfo: { ver?: string } | null = null;
  while (Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, REBOOT_POLL_INTERVAL_MS));
    const res = await getInfo(client);
    if (!res.ok || !res.data || typeof res.data === 'string') continue; // still down / non-JSON
    lastInfo = res.data as { ver?: string };
    if (targetVersion && compareVersions(String(lastInfo.ver ?? ''), targetVersion) >= 0) return lastInfo;
  }
  return lastInfo;
}

/** The firmware update action — the headline feature. */
const firmwareUpdateAction: ActionDescriptor<WledActionContext> = {
  id: 'wled.firmware.update',
  label: 'Update firmware',
  description:
    "DANGEROUS — flashes a new WLED firmware onto the device (the same flow as its official web UI): downloads the .bin from `url` through UNM's web-fetch broker, unlocks the settings PIN via POST /json/cfg when one is set (WLED reads no PIN from the upload form itself), uploads the image to the device's /update endpoint (multipart field \"update\"), and waits for the reboot. The device is unreachable while flashing (~1–3 min). Pass `pin` when the controller has a settings PIN (or bind an apiKey secret carrying it).",
  module: 'Firmware',
  riskLevel: 'dangerous' as const,
  deviceCount: 1 as const,
  timeoutMs: 600_000, // download + flash + reboot wait must fit inside the plan step budget
  retryOnDispatchFailure: false, // a failed flash must never be re-dispatched blindly
  inputSchema: {
    url: { type: 'string', required: true, minLength: 8, description: "Absolute https:// URL of the .bin to install (e.g. https://download.wled.me/WLED_16.0.1_ESP32.bin) — prefilled by the Updates page" },
    fileName: { type: 'string', required: false, maxLength: 200, description: "Original file name (used for the multipart part; defaults to update.bin)" },
    pin: { type: 'string', required: false, minLength: 1, maxLength: 64, description: "WLED settings PIN when one is set — overrides the bound apiKey secret" },
  },
  async execute(ctx: WledActionContext, input: Record<string, unknown>): Promise<ActionResult> {
    const url = str(input, 'url');
    if (!url) return { success: false, details: { error: 'Missing required input "url"' } };

    // Current version — best-effort (the idempotency guard below is optional).
    let current: string | undefined;
    try {
      const before = await getInfo(ctx.client);
      if (before.ok && before.data && typeof before.data !== 'string') current = String((before.data as { ver?: unknown }).ver ?? '');
    } catch { /* device may be slow — the upload will surface a real error */ }

    // Idempotency guard: already at/above the target version named in the file.
    const fileName = str(input, 'fileName') ?? url.split('/').pop() ?? '';
    const m = fileName.match(/(\d+\.\d+(?:\.\d+)?)/);
    if (current && m && compareVersions(current, m[1]) >= 0) {
      return { success: true, applied: false, verified: true, details: { note: `Already on ${current} — the file targets ${m[1]} (or older), nothing to do.` } };
    }

    // Download through the web-fetch broker — this plugin never touches the internet.
    let image: Buffer;
    try {
      const dl = await webFetchViaApi({ url, timeoutMs: 300_000, maxBytes: FIRMWARE_MAX_BYTES });
      image = dl.bytes;
    } catch (e) {
      return { success: false, details: { error: `Firmware download failed: ${(e as Error).message}`, hint: 'Check that a web-fetch plugin is online and the URL is reachable from it.' } };
    }
    if (image.length === 0) return { success: false, details: { error: 'Downloaded firmware image is empty' } };

    // Settings-PIN unlock FIRST: WLED gates /update behind the device-wide
    // correctPIN flag, which is only settable via the JSON pin field of
    // POST /json/cfg — the /update multipart carries no PIN at all (WLED
    // ignores one; the official UI form sends only the file part).
    const pin = str(input, 'pin') ?? ctx.pin;
    if (pin) {
      const unlock = await unlockSettingsPin(ctx.client, pin);
      if (!unlock.ok) {
        return { success: false, details: { error: `Settings-PIN unlock rejected (${unlock.error})`, hint: 'Check the PIN (input "pin" / the bound apiKey secret). A wrong PIN is answered with success while WLED\'s brute-force cooldown is active, so this rejection (or a 401 on the upload below) means the PIN did not stick.' } };
      }
    }

    // Upload to the device — multipart field "update", no PIN param (WLED
    // never reads one from this form). The upload gets its OWN generous
    // timeout (see UPLOAD_TIMEOUT_MS): WLED flashes while serving the request,
    // so the default poll budget is not a valid bound here.
    const res = await postMultipart(ctx.client, '/update', {}, { name: 'update', filename: fileName || 'update.bin', contentType: 'application/octet-stream', data: image }, UPLOAD_TIMEOUT_MS);

    if (!res.ok) {
      // WLED's distinct failure modes (source-verified 16.1.0 gate order):
      // 401 = correctPIN not set (wrong PIN / cooldown swallowed the unlock)
      // or the OTA lock (wsec.json) is engaged; 403 = the CSRF gate (a
      // browser-shaped request from a public origin — not this plugin's
      // path). Surface verbatim.
      return { success: false, details: { error: `Device rejected the firmware upload (${res.error})`, hint: res.status === 401 ? 'The settings PIN did not stick — wrong PIN, or WLED\'s brute-force cooldown swallowed the unlock attempt (this 401 is the real verdict); alternatively the device OTA lock (wsec.json) is engaged.' : /timed out/i.test(res.error ?? '') ? 'The device did not answer within the upload window — check its WiFi link quality (weak RSSI makes flashing very slow) and retry.' : undefined } };
    }

    // The device reboots now. Verify it comes back on the target version.
    const after = await waitForRebooted(ctx.client, m?.[1]);
    if (!after) {
      return { success: true, applied: true, details: { note: 'Firmware accepted — the device has not come back yet (it may take a few minutes). Check its health on the next poll.', from: current ?? null } };
    }
    const to = String(after.ver ?? '');
    if (m && compareVersions(to, m[1]) < 0) {
      return { success: false, details: { error: `Device is back but reports ${to}, expected ${m[1]} — the update may have failed on the device side.` } };
    }
    return { success: true, applied: true, verified: true, details: { from: current ?? null, to, note: 'Firmware updated and verified after reboot.' } };
  },
};

/** ESP32-only revert to the previous firmware (GET /update?revert). */
const firmwareRevertAction: ActionDescriptor<WledActionContext> = {
  id: 'wled.firmware.revert',
  label: 'Revert firmware (ESP32)',
  description:
    "Restores the PREVIOUS firmware — ESP32 devices ONLY: WLED's rollback (Update.rollBack(), compiled under ARDUINO_ARCH_ESP32) does not exist on ESP8266 builds, which ignore the revert parameter. Needs a rollback image, which an OTA update leaves behind (single-use). WLED 16.1+ guards this GET with same-origin evidence (CSRF/DNS-rebinding protection): the plugin sends Origin, trusted for IP/local-hostname controllers; a controller reached via a PUBLIC domain refuses it by design and the action then fails with an explicit error instead of a silent success. The device reboots.",
  module: 'Firmware',
  riskLevel: 'write' as const,
  deviceCount: 1 as const,
  timeoutMs: 60_000,
  inputSchema: {},
  async execute(ctx: WledActionContext): Promise<ActionResult> {
    const info = await getInfo(ctx.client);
    if (!info.ok || !info.data || typeof info.data === 'string') {
      return { success: false, details: { error: `Device not reachable: ${info.error}` } };
    }
    // WLED reports arch "esp32" (classic) or the chip model (ESP32-S3,
    // ESP32-C3 …) on ESP32 builds, "esp8266" otherwise (json.cpp) — rollback
    // is ESP32-only (ARDUINO_ARCH_ESP32).
    const arch = String((info.data as { arch?: unknown }).arch ?? '').toLowerCase();
    if (!arch.startsWith('esp32')) {
      return { success: false, details: { error: `Revert is only supported on ESP32 devices (WLED's rollback is ESP32-only) — this one reports arch "${arch || 'unknown'}". Flash an older .bin via wled.firmware.update instead.` } };
    }
    // PIN-protected controllers answer the revert GET with the PIN page (401)
    // until the settings PIN is unlocked — same consumed JSON path as the
    // firmware update (see unlockSettingsPin).
    if (ctx.pin) {
      const unlock = await unlockSettingsPin(ctx.client, ctx.pin);
      if (!unlock.ok) {
        return { success: false, details: { error: `Settings-PIN unlock rejected (${unlock.error})` } };
      }
    }
    // WLED 16.1.0: GET /update?revert requires same-origin EVIDENCE — a
    // headerless GET is untrusted and the device answers 200 with its update
    // page WITHOUT reverting (a silent no-op). Send Origin (trusted for IP /
    // local host names) and verify the response BODY — a 200 alone proves
    // nothing (the skipped branch and a genuine refusal both can answer 200;
    // serveMessage sends the confirmation as an HTML page).
    const res = await get(ctx.client, '/update?revert', true);
    const bodyText = typeof res.data === 'string' ? res.data : JSON.stringify(res.data ?? '');
    if (!res.ok) return { success: false, details: { error: `Revert rejected (${res.error})` } };
    if (/reverted to previous version/i.test(bodyText)) {
      return { success: true, applied: true, details: { note: 'Revert accepted — the device is rebooting into the previous firmware.' } };
    }
    if (/rollback failed/i.test(bodyText)) {
      return { success: false, details: { error: 'The device refused the rollback (its OTA reported "Rollback failed").' } };
    }
    return {
      success: false,
      details: {
        error: 'The device did not perform the revert — it answered with its update page instead of the revert confirmation.',
        hint: 'Either no rollback image exists (revert works once, right after an OTA update), or the controller is reached via a public domain — WLED 16.1+ refuses evidence-gated operations for public host names (DNS-rebinding protection); address the device by IP or local host name (.local etc.) instead.',
      },
    };
  },
};

/** Lazily-built shared UNM file-repo client (the SDK's ONE implementation). */
let repoClient: FileRepoClient | null = null;
function fileRepo(): FileRepoClient {
  if (!repoClient) repoClient = createFileRepoClient();
  return repoClient;
}

/**
 * Backs up the full configuration — GET /json/cfg is PIN-free for READS
 * (source-verified: WLED's JSON handler only gates POSTs behind the settings
 * PIN). The snapshot lands in the step result as base64 so it survives in the
 * plan audit trail. Caveat (also source-verified): WiFi passwords are NOT part
 * of /json/cfg — WLED keeps them in a separate wsec.json that it deliberately
 * never serves over HTTP; `pskl` is only their length.
 */
const configBackupAction: ActionDescriptor<WledActionContext> = {
  id: 'wled.config.backup',
  label: 'Back up configuration',
  description:
    "Reads the controller's FULL configuration (GET /json/cfg — PIN-free) and stores it in UNM's central file repository — optionally on a specific file-repo instance (providerId); the step result carries repoFileId + repoProviderId + sizeBytes + fileName. With no explicit selection the default instance resolves; if the store fails the bytes fall back to base64 in the step result (details.backupBase64). Run before risky operations or on a schedule; restore by uploading the decoded JSON as cfg.json through WLED's own web editor. Note: WiFi passwords are excluded — WLED keeps them in wsec.json, which it never serves over HTTP.",
  module: 'Config',
  riskLevel: 'read' as const,
  deviceCount: 1 as const,
  timeoutMs: 30_000,
  inputSchema: {
    // Optional file-repo instance picker (shared SDK fragment — SPREAD, never
    // mutate/ share the reference). Absent/empty = today's default resolution.
    providerId: { ...FILE_REPO_PROVIDER_INPUT },
    // Optional retention-policy picker (same fragment contract). Absent/empty
    // = the system default policy resolution; explicit = assigned as-is.
    retentionPolicyId: { ...RETENTION_POLICY_INPUT },
  },
  async execute(ctx: WledActionContext, input: Record<string, unknown>): Promise<ActionResult> {
    const providerId = typeof input.providerId === 'string' && input.providerId.trim() !== '' ? input.providerId.trim() : undefined;
    const retentionPolicyId = typeof input.retentionPolicyId === 'string' && input.retentionPolicyId.trim() !== '' ? input.retentionPolicyId.trim() : undefined;
    const res = await getCfg(ctx.client);
    if (!res.ok || !res.data || typeof res.data === 'string') {
      return { success: false, details: { error: `Config read failed (${res.error ?? 'no response'})` } };
    }
    const json = JSON.stringify(res.data);
    const data = Buffer.from(json, 'utf8');
    // Store the backup in UNM's central file repository so it is downloadable /
    // archivable from the Files page — no more base64 blobs buried in step results.
    // Named with the shared SDK convention (<device>__config-backup-<UTC-ts>.json).
    const fileName = configBackupFileName({ host: ctx.client.address, ext: 'json' });
    let repoFileId: string | null = null;
    let repoProviderId: string | null = null;
    let repoRetentionPolicyId: string | null = null;
    try {
      const entry = await fileRepo().upload(data, { name: fileName, category: 'config-backup', providerId, retentionPolicyId }, 120_000);
      repoFileId = entry.id;
      repoProviderId = entry.providerId ?? null;
      // The policy ACTUALLY assigned to the row (null = no policy → kept forever).
      repoRetentionPolicyId = entry.retentionPolicyId ?? null;
      void fileRepo().recordUse(entry.id, { deviceId: ctx.deviceId ?? undefined, note: `config backup of ${ctx.client.address} (/json/cfg)` }).catch(() => undefined);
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
        applied: false,
        verified: true,
        details: {
          sizeBytes: data.length,
          fileName,
          warning: `Backup read but could NOT be stored in the UNM file repository: ${e instanceof Error ? e.message : String(e)}`,
          // Fallback so the bytes are still available (legacy contract).
          backupBase64: data.toString('base64'),
          note: 'Full /json/cfg snapshot (WiFi passwords excluded — WLED keeps them in wsec.json).',
        },
      };
    }
    return {
      success: true,
      applied: false,
      verified: true,
      details: {
        sizeBytes: data.length,
        fileName,
        // Reference the stored backup by repo id — download it from the Files page.
        repoFileId,
        // The ACTUAL file-repo instance hosting the bytes (null = api-local volume).
        repoProviderId,
        // The retention policy ACTUALLY assigned to the row (null = no policy → kept forever).
        repoRetentionPolicyId,
        note: 'Full /json/cfg snapshot (WiFi passwords excluded — WLED keeps them in wsec.json).',
      },
    };
  },
};

/** Renames the controller (POST /json/cfg {"id":{"name":…}}), verified by re-read. */
const renameAction: ActionDescriptor<WledActionContext> = {
  id: 'wled.rename',
  label: 'Rename device',
  description: "Changes the WLED instance name shown in its own UI and reported as hostname (POST /json/cfg). PIN-gated when a settings PIN is set.",
  module: 'Settings',
  riskLevel: 'write' as const,
  deviceCount: 1 as const,
  timeoutMs: 30_000,
  inputSchema: {
    name: { type: 'string', required: true, minLength: 1, maxLength: 64, description: "New instance name (e.g. \"Living Room\")" },
    pin: { type: 'string', required: false, minLength: 1, maxLength: 64, description: "WLED settings PIN when one is set — overrides the bound apiKey secret" },
  },
  async execute(ctx: WledActionContext, input: Record<string, unknown>): Promise<ActionResult> {
    const name = str(input, 'name');
    if (!name) return { success: false, details: { error: 'Missing required input "name"' } };

    const pin = str(input, 'pin') ?? ctx.pin;
    // /json/cfg is PIN-gated when a PIN is set — send it as the `pin` field.
    const res = await postJson(ctx.client, '/json/cfg', { id: { name }, ...(pin ? { pin } : {}) });
    if (!res.ok) return { success: false, details: { error: `Rename rejected (${res.error})`, hint: res.status === 401 ? 'The controller has a settings PIN — pass it via "pin" or bind an apiKey secret carrying it.' : undefined } };

    // Verify by re-reading /json/info.
    const after = await getInfo(ctx.client);
    if (after.ok && after.data && typeof after.data !== 'string' && String((after.data as { name?: unknown }).name ?? '') === name) {
      return { success: true, applied: true, verified: true, details: { note: `Renamed to "${name}".` } };
    }
    return { success: true, applied: true, details: { note: 'Rename accepted — could not verify the new name by re-read (device slow?).', name } };
  },
};

/** Sets basic light state (on/off + brightness) via POST /json — no auth needed. */
const setStateAction: ActionDescriptor<WledActionContext> = {
  id: 'wled.state.set',
  label: 'Set on/brightness',
  description: "Turns the lights on/off and/or sets brightness (POST /json state). No PIN required for state changes.",
  module: 'Settings',
  riskLevel: 'write' as const,
  deviceCount: 1 as const,
  timeoutMs: 30_000,
  inputSchema: {
    on: { type: 'boolean', required: false, description: "Power state (true = lights on)" },
    bri: { type: 'number', required: false, min: 0, max: 255, description: "Brightness 0–255" },
  },
  async execute(ctx: WledActionContext, input: Record<string, unknown>): Promise<ActionResult> {
    const state: Record<string, unknown> = {};
    if (input['on'] === true || input['on'] === false) state.on = input['on'];
    if (typeof input['bri'] === 'number' && Number.isFinite(input['bri'])) state.bri = Math.max(0, Math.min(255, Math.round(input['bri'] as number)));
    if (Object.keys(state).length === 0) return { success: false, details: { error: 'Nothing to set — provide "on" and/or "bri"' } };

    const res = await postJson(ctx.client, '/json', { state });
    if (!res.ok) return { success: false, details: { error: `State change rejected (${res.error})` } };

    // Verify by re-reading /json/state — confirm the controller actually reports
    // the on/bri we just set. Soft, matching wled.rename: a device that is slow
    // to answer, mid crossfade-transition, or clamping brightness (WLED never
    // reports bri 0 — it keeps the last non-zero value) yields an unverified
    // success rather than failing a change the device already accepted.
    const wantOn = typeof state.on === 'boolean' ? state.on : undefined;
    const wantBri = typeof state.bri === 'number' ? state.bri : undefined;
    const after = await get(ctx.client, '/json/state');
    if (after.ok && after.data && typeof after.data === 'object') {
      const st = after.data as { on?: unknown; bri?: unknown };
      const onOk = wantOn === undefined || st.on === wantOn;
      const briOk = wantBri === undefined || st.bri === wantBri;
      if (onOk && briOk) {
        return { success: true, applied: true, verified: true, details: { note: `State set: ${JSON.stringify(state)}.` } };
      }
    }
    return { success: true, applied: true, details: { note: `State set: ${JSON.stringify(state)}. Could not confirm on re-read (device slow, mid-transition, or brightness clamped).` } };
  },
};

/**
 * Writes promoted from `wled:write` to a per-action permission by the D1
 * audit (irrecoverable software replacement / forced device reboot).
 * One-line rationale for each lives in docs/README.md.
 */
const WLED_AUDIT_PROMOTED_WRITES = [
  'wled.firmware.revert',
] as const;

/**
 * Derives the fine-grained RBAC declarations (permission namespace `wled`):
 * reads declare nothing; dangerous actions, destructive-id actions and
 * audit-promoted writes declare their own `wled:<actionId>`; every other
 * write shares `wled:write`. Applied to the actions array before
 * createRegistry — its `permissionPrefix` option then runs the SDK validator
 * at module import, so a declaration violation fails the plugin's startup
 * instead of drifting into the persisted catalog. Final values are pinned by
 * src/permissions.test.ts (derivation and contract cannot drift).
 */
function declareWledPermissions(
  actions: ActionDescriptor<WledActionContext>[],
): ActionDescriptor<WledActionContext>[] {
  return actions.map((a) => {
    if (a.riskLevel === 'read') return a;
    const perAction =
      a.riskLevel === 'dangerous' ||
      isDestructiveActionId(a.id) ||
      (WLED_AUDIT_PROMOTED_WRITES as readonly string[]).includes(a.id);
    return { ...a, requiredPermission: perAction ? `wled:${a.id}` : 'wled:write' };
  });
}

/** The full WLED action registry. */
export const wledActions = createRegistry<WledActionContext>(declareWledPermissions([firmwareUpdateAction, firmwareRevertAction, configBackupAction, renameAction, setStateAction]), { permissionPrefix: 'wled' });
