/**
 * Runtime device detection — figure out which Shelly generation (and, for
 * Gen2+, which JSON-RPC namespace family) a device is, with NO per-device
 * configuration.
 *
 * Probe chain (cheapest/most specific first):
 *   1. GET /shelly            → 200 with `type` ⇒ Gen1 (legacy REST).
 *                               Auth-free on real devices even when local login
 *                               is enabled (it exposes no secrets).
 *   2. POST /rpc Shelly.GetDeviceInfo  ⇒ success ⇒ Gen2+, CLASSIC namespaces
 *                               (fw 1.x: Plus/Pro/Wave — Shelly.*, WiFi.*, Firmware.*).
 *   3. POST /rpc Sys.GetDeviceInfo     ⇒ success ⇒ Gen2+, MODERN namespaces
 *                               (fw 2.x+: Gen3/Gen4 — Sys.*, Wifi.*).
 *   4. GET /shelly (step 1)    → 200 with `gen` ≥ 2 and no usable /rpc result ⇒
 *                               Gen2+ identified from /shelly alone, namespace
 *                               inferred from the firmware major version. Covers
 *                               devices that serve /shelly but not POST /rpc
 *                               (e.g. Shelly Wall Display closes the RPC socket).
 *   5. nothing answered        → DetectionError with the last failure reason.
 *
 * What answered is remembered per device+address in a TtlCache for 15 minutes,
 * so the probe chain runs at most once per inventory window — steady-state
 * polling never re-probes. FAILED detections are negative-cached briefly too
 * (DETECT_FAIL_TTL_MS), so an unreachable device doesn't pay the full
 * multi-timeout probe-chain cost on every poll; combined with the API's
 * failure backoff this bounds a dead device to a handful of cheap liveness
 * probes per hour instead of one full chain per metrics window forever.
 */

import { TtlCache } from '@unm/plugin-sdk';
import { gen1Get, rpc, type ShellyAuth, type ShellyClientOptions } from './client';

/** One detected device profile. */
export interface DeviceProfile {
  /** 1 = legacy REST (ESP8266); 2 = JSON-RPC (Plus/Pro/Wave/Gen3/Gen4). */
  gen: 1 | 2;
  /** Gen2+ namespace family — undefined for Gen1. */
  ns?: 'classic' | 'modern';
  /** Model code, e.g. `SHPLG-1` (Gen1 `type`) or `SWN-1PM` (Gen2 `id`). */
  model?: string;
  /** Human name as configured on the device. */
  name?: string;
  /** MAC address (hex, no separators). */
  mac?: string;
  /** Firmware version reported at detection time. */
  fw?: string;
}

/** Thrown when no probe answered — message carries the last failure reason.
 *  `kind` (additive, device-health-catalog) classifies the failure so the
 *  /monitoring handler can emit the right health-check id: 'auth-rejected'
 *  when a probe got a transport-level 401/403, 'unreachable' otherwise. */
export class DetectionError extends Error {
  constructor(message: string, public readonly kind: 'auth-rejected' | 'unreachable' = 'unreachable') {
    super(message);
  }
}

/** Profiles are good for one inventory window (device generation never changes). */
export const DETECT_TTL_MS = 15 * 60_000;

const profiles = new TtlCache<DeviceProfile>({ isFresh: (v) => Boolean(v) });

/** Failed detections are cached too, but only briefly — long enough to skip the
 *  probe chain on the next poll or two, short enough that a recovering device
 *  is re-probed within minutes. The stored value is the DetectionError message
 *  plus its kind, so a negative-cache hit re-throws with the same classification
 *  (and therefore the same health-check id) as a fresh failure. */
export const DETECT_FAIL_TTL_MS = 2 * 60_000;

interface FailureEntry {
  message: string;
  kind: 'auth-rejected' | 'unreachable';
}

const failures = new TtlCache<FailureEntry>({ isFresh: (v) => typeof v === 'object' && v !== null && typeof (v as FailureEntry).message === 'string' && (v as FailureEntry).message.length > 0 });

/** Cache key — stable per assignment address + bound user. */
export function detectKey(address: string, username?: string): string {
  return `${address}|${username ?? ''}`;
}

function asRecord(v: unknown): Record<string, unknown> | null {
  return v && typeof v === 'object' && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
}

/** Non-empty string or undefined — for optional /shelly fields. */
function strOrUndef(v: unknown): string | undefined {
  return typeof v === 'string' && v.length > 0 ? v : undefined;
}

/** Version core from a Shelly `fw_id` like "20260803-150127/2.7.4-b7b6bc07" → "2.7.4". */
function firmwareVersionFromId(fwId: string | undefined): string | undefined {
  if (!fwId) return undefined;
  const seg = fwId.split('/').pop() ?? '';
  const core = seg.split('-')[0];
  return core && core.includes('.') ? core : seg || undefined;
}

/** Gen2+ namespace family from the firmware major version: fw 1.x → classic
 *  (Shelly.*, WiFi.*), fw 2.x+ → modern (Sys.*, Wifi.*). */
function inferNamespace(fwId: unknown, ver: unknown): 'classic' | 'modern' {
  const raw = strOrUndef(ver) ?? firmwareVersionFromId(strOrUndef(fwId));
  const major = Number.parseInt(raw ?? '', 10);
  return Number.isFinite(major) && major >= 2 ? 'modern' : 'classic';
}

/**
 * Detects the device profile. Cached per address+user for DETECT_TTL_MS.
 * Throws DetectionError when the device answers none of the probes.
 */
export async function detectDevice(
  opts: ShellyClientOptions,
  auth?: ShellyAuth,
  keyOverride?: string,
): Promise<DeviceProfile> {
  const key = keyOverride ?? opts.address;

  const cached = profiles.get(key, DETECT_TTL_MS);
  if (cached) return cached;

  // Negative cache hit — this address failed recently and the TTL hasn't
  // expired: re-throw the remembered error WITHOUT paying for another full
  // probe chain (3× multi-second timeouts on an unreachable device).
  const cachedFail = failures.get(key, DETECT_FAIL_TTL_MS);
  if (cachedFail !== undefined) throw new DetectionError(cachedFail.message, cachedFail.kind);

  // 1. Gen1 probe — GET /shelly is the auth-free fingerprint of an ESP8266 device.
  const shelly = await gen1Get<Record<string, unknown>>(opts, '/shelly', auth);
  const shellyData = asRecord(shelly.data);
  if (shelly.ok && typeof shellyData?.type === 'string') {
    const profile: DeviceProfile = {
      gen: 1,
      model: shellyData.type as string,
      name: typeof shellyData.name === 'string' ? shellyData.name : undefined,
      mac: typeof shellyData.mac === 'string' ? shellyData.mac : undefined,
      fw: typeof shellyData.fw === 'string' ? shellyData.fw : undefined,
    };
    profiles.set(key, profile);
    return profile;
  }

  // 2. Gen2+ classic namespace (fw 1.x).
  const classic = await rpc(opts, [{ method: 'Shelly.GetDeviceInfo' }], auth);
  const classicData = asRecord(classic.results[0]?.result);
  if (classic.ok && classic.results[0]?.ok && classicData) {
    const profile: DeviceProfile = {
      gen: 2,
      ns: 'classic',
      model: typeof classicData.id === 'string' ? classicData.id : undefined,
      name: typeof classicData.name === 'string' ? classicData.name : undefined,
      mac: typeof classicData.mac === 'string' ? classicData.mac : undefined,
      fw: strOrUndef(classicData.fw_version) ?? strOrUndef(classicData.ver) ?? firmwareVersionFromId(strOrUndef(classicData.fw_id)),
    };
    profiles.set(key, profile);
    return profile;
  }

  // 3. Gen2+ modern namespace (fw 2.x+).
  const modern = await rpc(opts, [{ method: 'Sys.GetDeviceInfo' }], auth);
  const modernData = asRecord(modern.results[0]?.result);
  if (modern.ok && modern.results[0]?.ok && modernData) {
    const profile: DeviceProfile = {
      gen: 2,
      ns: 'modern',
      model: typeof modernData.id === 'string' ? modernData.id : undefined,
      name: typeof modernData.name === 'string' ? modernData.name : undefined,
      mac: typeof modernData.mac === 'string' ? modernData.mac : undefined,
      fw: strOrUndef(modernData.fw_version) ?? strOrUndef(modernData.ver) ?? firmwareVersionFromId(strOrUndef(modernData.fw_id)),
    };
    profiles.set(key, profile);
    return profile;
  }

  // 4. Gen2+ fallback — /shelly is the auth-free identification endpoint of EVERY
  //    Gen2+ device (it returns `gen`, `model`, `fw_id`/`ver`) and answers even when
  //    POST /rpc does not (e.g. Shelly Wall Display closes the RPC socket, so both
  //    probes above return no result). Identify from it and infer the namespace
  //    family from the firmware major version.
  if (shelly.ok && typeof shellyData?.gen === 'number' && (shellyData.gen as number) >= 2) {
    const profile: DeviceProfile = {
      gen: 2,
      ns: inferNamespace(shellyData.fw_id, shellyData.ver),
      model: strOrUndef(shellyData.model) ?? strOrUndef(shellyData.id),
      name: strOrUndef(shellyData.name),
      mac: strOrUndef(shellyData.mac),
      fw: strOrUndef(shellyData.ver) ?? firmwareVersionFromId(strOrUndef(shellyData.fw_id)),
    };
    profiles.set(key, profile);
    return profile;
  }

  // 5. Nothing answered — surface the most informative failure we saw. A Gen2 device
  //    with local login enabled answers /shelly with 404 and both RPC probes with a
  //    transport-level 401 — surface the auth rejection instead of the misleading
  //    "device answered HTTP 404" from the first probe. The per-method errors are only
  //    set when the device returned a well-formed batch; on a transport-level failure
  //    (e.g. connection closed with no response) the real reason lives in the top-level
  //    `.error`, so include those too — that is what previously surfaced as the useless
  //    "last failure: undefined".
  const rejectedStatus = [shelly, classic, modern].find((r) => r.errorKind === 'auth-rejected')?.status;
  const kind: 'auth-rejected' | 'unreachable' = rejectedStatus !== undefined ? 'auth-rejected' : 'unreachable';
  const reason =
    rejectedStatus !== undefined
      ? `authentication rejected by device (HTTP ${rejectedStatus}) — check the bound credentials`
      : classic.results[0]?.error?.message ?? modern.results[0]?.error?.message
        ?? classic.error ?? modern.error ?? shelly.error ?? 'no probe produced a response';
  const message = `could not detect Shelly generation (last failure: ${reason})`;
  // Negative-cache the outcome so the next poll within DETECT_FAIL_TTL_MS skips
  // straight to this error instead of re-running every probe.
  failures.set(key, { message, kind });
  throw new DetectionError(message, kind);
}

/** Test hook — drop the detection cache (successes and negative entries). */
export function clearDetectCache(): void {
  profiles.clear();
  failures.clear();
}
