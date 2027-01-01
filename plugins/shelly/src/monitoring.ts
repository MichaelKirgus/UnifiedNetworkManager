/**
 * Monitoring collectors — one per Shelly generation, both returning the same
 * metric model so the API/webapp see one plugin regardless of device age.
 *
 * Gen1 (legacy REST): a single GET /status carries everything we need
 * (wifi_sta, update, uptime, ram, fs + model-specific extras like relays and
 * power meters). Detection already fetched /shelly, so model/name/mac/fw come
 * from the cached profile.
 *
 * Gen2+ (JSON-RPC): ONE batched POST /rpc per poll — [GetDeviceInfo,
 * GetStatus, WiFi/Wifi.GetStatus, Firmware.GetStatus] in a single round-trip,
 * using whichever namespace family detection resolved (classic fw 1.x vs
 * modern fw 2.x+). Per-method RPC errors degrade gracefully (that component's
 * metrics are omitted). A transport-level failure is normally critical, EXCEPT
 * for devices that serve /shelly but not POST /rpc (e.g. Shelly Wall Display
 * closes the RPC socket): those fall back to a /shelly-only poll — partial
 * telemetry, health = warning. An auth rejection always stays critical so a
 * credential problem is surfaced, not masked by degraded data.
 *
 * Canonical contract: `system.swVersion` (running firmware) and `hostname`
 * are emitted every poll when the device reports them.
 */

import type { Health } from '@unm/plugin-sdk';
import { gen1Get, rpc, type ShellyAuth, type ShellyClientOptions, type ShellyErrorKind } from './client';
import type { DeviceProfile } from './detect';

/** Outcome of one monitoring poll for one device. */
export interface CollectResult {
  metrics: Record<string, string | number>;
  health: Health;
  /** Human-readable reasons for a non-ok health (empty when healthy). */
  warnings: string[];
  /** Set when the poll failed at transport level (health = critical). */
  error?: string;
  /** Additive classification of `error` (device-health-catalog) — drives the
   *  health-check id: 'auth-rejected' → auth-failed, 'unreachable' →
   *  device-unreachable, undefined (non-auth HTTP error) → collection-failed.
   *  Old APIs ignore it; only set on failure paths. */
  errorKind?: ShellyErrorKind;
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

function isNum(v: unknown): v is number {
  return typeof v === 'number' && Number.isFinite(v);
}

function isStr(v: unknown): v is string {
  return typeof v === 'string' && v.length > 0;
}

/** Used percentage from a (free, total) pair — rounded to 1 decimal. Undefined when either value is missing or total <= 0. */
function usedPct(free: number | undefined, total: number | undefined): number | undefined {
  if (!isNum(free) || !isNum(total) || total <= 0) return undefined;
  return Math.round(((total - free) / total) * 1000) / 10;
}

/** Health for a transport-level failure — unreachable vs auth-rejected. The
 *  errorKind rides along (additive) so index.ts can map the failure to a
 *  health-check id without re-deriving it from the message. */
export function failureHealth(r: { ok: boolean; status: number; errorKind?: ShellyErrorKind; error?: string }): Pick<CollectResult, 'health' | 'error' | 'errorKind'> {
  if (r.errorKind === 'auth-rejected') {
    return { health: 'critical', error: `authentication rejected by device (HTTP ${r.status}) — check the bound credentials`, errorKind: 'auth-rejected' };
  }
  return { health: 'critical', error: r.error ?? `device answered HTTP ${r.status}`, errorKind: r.errorKind };
}

/** WLAN RSSI warning threshold (dBm). */
export const WEAK_RSSI_DBM = -85;
/** Gen2+ overtemperature warning threshold (°C). */
export const OVERTEMP_C = 70;
/** Flash-usage warning threshold (Gen1 fs). */
export const FLASH_FULL_PCT = 90;

function addWifiMetrics(metrics: Record<string, string | number>, sta: Record<string, unknown> | null | undefined, warnings: string[]): void {
  if (!sta) return;
  if (isNum(sta.rssi)) {
    metrics['shelly.wifiRssiDbm'] = sta.rssi;
    if (sta.rssi <= WEAK_RSSI_DBM) warnings.push(`weak WLAN RSSI (${sta.rssi} dBm)`);
  }
  if (isStr(sta.ssid)) metrics['shelly.wifiSsid'] = sta.ssid;
  // Gen1 reports the station IP as `ip`, Gen2+ as `sta_ip`.
  const ip = sta.ip ?? sta.sta_ip;
  if (isStr(ip)) metrics['shelly.wifiStaIp'] = ip;
}

function addRelayMetrics(metrics: Record<string, string | number>, relays: unknown): void {
  if (!Array.isArray(relays)) return;
  let n = 0;
  for (const r of relays) {
    const rec = r as Record<string, unknown> | null;
    if (!rec || typeof rec !== 'object') continue;
    // Component id when present (Gen2+), positional index otherwise (Gen1).
    const idx = isNum(rec.id) ? rec.id : n;
    metrics[`shelly.relay${idx}On`] = rec.ison === true ? 1 : 0;
    n += 1;
  }
}

function addPowerMeterMetrics(metrics: Record<string, string | number>, meters: unknown): void {
  if (!Array.isArray(meters) || !meters.length) return;
  const m = (meters[0] ?? null) as Record<string, unknown> | null;
  if (!m || typeof m !== 'object') return;
  if (isNum(m.power)) metrics['shelly.powerW'] = m.power;
  // Gen1 reports `total` in kWh directly; Gen2+ nests it under energy.total.
  const kwh = isNum(m.total) ? m.total : isNum((m.energy as Record<string, unknown> | undefined)?.total) ? ((m.energy as Record<string, unknown>).total as number) : undefined;
  if (kwh !== undefined) metrics['shelly.energyWh'] = Math.round(kwh * 1000);
}

// ---------------------------------------------------------------------------
// Gen1 — legacy REST
// ---------------------------------------------------------------------------

/** Shape of GET /status on a Gen1 device (best-effort, model-dependent parts optional). */
export interface Gen1Status {
  wifi_sta?: { connected?: boolean; ssid?: string; ip?: string; rssi?: number } | null;
  update?: { has_update?: boolean; new_version?: string; old_version?: string } | null;
  /** Seconds elapsed since boot (official Gen1 docs). */
  uptime?: number;
  /** Top-level on real hardware — NOT a nested object. */
  ram_total?: number;
  ram_free?: number;
  /** Device low-RAM watermark in bytes (the device's own threshold). */
  ram_lwm?: number;
  fs_size?: number;
  fs_free?: number;
  relay?: Array<{ ison?: boolean }>;
  relays?: Array<{ id?: number; ison?: boolean }>;
  meters?: Array<{ voltage?: number; current?: number; power?: number; total?: number }>;
}

/** Collects one Gen1 poll: GET /status + GET /shelly in parallel (the latter
 *  carries the running firmware version, which /status does not report). */
export async function collectGen1(
  opts: ShellyClientOptions,
  profile: DeviceProfile,
  auth?: ShellyAuth,
): Promise<CollectResult> {
  const [r, shelly] = await Promise.all([
    gen1Get<Gen1Status>(opts, '/status', auth),
    gen1Get<{ fw?: string }>(opts, '/shelly', auth),
  ]);
  if (!r.ok) return { metrics: {}, warnings: [], ...failureHealth(r) };

  const s = r.data ?? {};
  const metrics: Record<string, string | number> = {};
  const warnings: string[] = [];

  // Canonical — running firmware version every poll. The live /shelly probe wins
  // so the version stays fresh immediately after a firmware update (the detection
  // cache may still hold the pre-update value for up to its TTL).
  if (isStr(shelly.data?.fw)) metrics['system.swVersion'] = shelly.data.fw;
  else if (isStr(s.update?.old_version)) metrics['system.swVersion'] = s.update.old_version;
  else if (isStr(profile.fw)) metrics['system.swVersion'] = profile.fw;

  if (isStr(profile.name)) metrics['hostname'] = profile.name;
  if (isStr(profile.model)) metrics['shelly.model'] = profile.model;
  if (isStr(profile.mac)) metrics['shelly.mac'] = profile.mac;

  if (isNum(s.uptime)) metrics['shelly.uptimeSeconds'] = s.uptime;

  if (isNum(s.ram_free) && isNum(s.ram_total)) {
    metrics['shelly.ramFreeBytes'] = s.ram_free;
    metrics['shelly.ramTotalBytes'] = s.ram_total;
    const ramPct = usedPct(s.ram_free, s.ram_total);
    if (ramPct !== undefined) metrics['shelly.ramUsedPct'] = ramPct;
    // The device ships its own low-RAM threshold — use it when present.
    const threshold = isNum(s.ram_lwm) ? s.ram_lwm : 4096;
    if (s.ram_free <= threshold) warnings.push(`RAM low (${s.ram_free} B free, threshold ${threshold} B)`);
  }

  if (isNum(s.fs_free) && isNum(s.fs_size)) {
    metrics['shelly.fsFreeBytes'] = s.fs_free;
    const fsUsed = usedPct(s.fs_free, s.fs_size);
    if (fsUsed !== undefined) metrics['shelly.fsUsedPct'] = fsUsed;
    if ((fsUsed ?? 0) >= FLASH_FULL_PCT) warnings.push(`flash nearly full (${(fsUsed ?? 0).toFixed(1)}% used)`);
  }

  addWifiMetrics(metrics, s.wifi_sta ?? null, warnings);

  if (typeof s.update?.has_update === 'boolean') {
    metrics['shelly.fwUpdateAvailable'] = s.update.has_update ? 1 : 0;
  }

  // Model-specific extras — best effort across models.
  addRelayMetrics(metrics, s.relay ?? s.relays);
  addPowerMeterMetrics(metrics, s.meters);

  return { metrics, health: warnings.length ? 'warning' : 'ok', warnings };
}

// ---------------------------------------------------------------------------
// Gen2+ — JSON-RPC (batched)
// ---------------------------------------------------------------------------

/** The four methods polled in one batched round-trip, per namespace family. */
export function gen2PollMethods(ns: 'classic' | 'modern'): string[] {
  return ns === 'classic'
    ? ['Shelly.GetDeviceInfo', 'Shelly.GetStatus', 'WiFi.GetStatus', 'Firmware.GetStatus']
    : ['Sys.GetDeviceInfo', 'Sys.GetStatus', 'Wifi.GetStatus', 'Firmware.GetStatus'];
}

/** Collects one Gen2+ poll: ONE batched POST /rpc (four methods, one round-trip). */
export async function collectGen2(
  opts: ShellyClientOptions,
  profile: DeviceProfile,
  auth?: ShellyAuth,
): Promise<CollectResult> {
  const ns = profile.ns ?? 'classic';
  const r = await rpc(opts, gen2PollMethods(ns).map((method) => ({ method })), auth);
  if (!r.ok) {
    // An auth rejection stays a hard critical — surface the credential problem
    // rather than masking it with degraded data.
    if (r.errorKind === 'auth-rejected') return { metrics: {}, warnings: [], ...failureHealth(r) };
    // Transport failure on a device that serves /shelly but not POST /rpc (e.g.
    // Shelly Wall Display closes the RPC socket): fall back to a /shelly-only poll
    // so the device stays recognized with partial telemetry instead of going
    // critical "unreachable" on every poll.
    return collectGen2FromShelly(opts, profile, auth, r);
  }

  const [devRes, statusRes, wifiRes, fwRes] = r.results;
  const devInfo = (devRes?.result ?? null) as Record<string, unknown> | null;
  const status = (statusRes?.result ?? null) as Record<string, unknown> | null;
  const wifi = (wifiRes?.result ?? null) as Record<string, unknown> | null;
  const fw = (fwRes?.result ?? null) as Record<string, unknown> | null;

  const metrics: Record<string, string | number> = {};
  const warnings: string[] = [];

  // Canonical — running firmware version every poll.
  if (isStr(fw?.old_version)) metrics['system.swVersion'] = fw.old_version;
  else if (isStr(devInfo?.fw_version)) metrics['system.swVersion'] = devInfo.fw_version;
  else if (isStr(devInfo?.ver)) metrics['system.swVersion'] = devInfo.ver;
  else if (isStr(profile.fw)) metrics['system.swVersion'] = profile.fw;

  if (isStr(devInfo?.name)) metrics['hostname'] = devInfo.name;
  else if (isStr(profile.name)) metrics['hostname'] = profile.name;
  if (isStr(devInfo?.id)) metrics['shelly.model'] = devInfo.id;
  else if (isStr(profile.model)) metrics['shelly.model'] = profile.model;
  if (isStr(devInfo?.mac)) metrics['shelly.mac'] = devInfo.mac;
  else if (isStr(profile.mac)) metrics['shelly.mac'] = profile.mac;

  // Gen2+ status is normally { sys: {...} }; the Wall Display's modern
  // Sys.GetStatus is FLAT (uptime/ram at top level), so when there is no
  // nested `sys`, treat the whole status object as the sys container.
  const nestedSys = (status?.sys ?? null) as Record<string, unknown> | null;
  const sys =
    nestedSys && typeof nestedSys === 'object'
      ? nestedSys
      : status && typeof status === 'object'
        ? (status as Record<string, unknown>)
        : null;
  if (isNum(sys?.uptime)) metrics['shelly.uptimeSeconds'] = sys.uptime;
  if (sys && isNum(sys.temperature_c) && sys.temperature_c >= OVERTEMP_C) {
    warnings.push(`overtemperature (${sys.temperature_c} °C)`);
  }

  // RAM when the firmware reports it (not all generations do). Field names
  // per the official Gen2+ Sys.GetStatus docs: ram_free / ram_size (bytes).
  if (sys) {
    const rf = isNum(sys.ram_free) ? sys.ram_free : undefined;
    const rs = isNum(sys.ram_size) ? sys.ram_size : undefined;
    if (rf !== undefined) metrics['shelly.ramFreeBytes'] = rf;
    if (rs !== undefined) metrics['shelly.ramTotalBytes'] = rs;
    const ramPct = usedPct(rf, rs);
    if (ramPct !== undefined) metrics['shelly.ramUsedPct'] = ramPct;

    // Flash — modern Sys.GetStatus reports fs_free / fs_size flat; classic nests
    // them under sys. The shape-tolerant `sys` above covers both layouts.
    const ff = isNum(sys.fs_free) ? sys.fs_free : undefined;
    const fsz = isNum(sys.fs_size) ? sys.fs_size : undefined;
    if (ff !== undefined) metrics['shelly.fsFreeBytes'] = ff;
    const flashPct = usedPct(ff, fsz);
    if (flashPct !== undefined) metrics['shelly.fsUsedPct'] = flashPct;
  }

  // WLAN — first-class: RSSI gauge + SSID/channel/BSSID/station IP.
  addWifiMetrics(metrics, wifi ?? null, warnings);
  if (wifi && isNum(wifi.channel)) metrics['shelly.wifiChannel'] = wifi.channel;
  if (wifi && isStr(wifi.bssid)) metrics['shelly.wifiBssid'] = wifi.bssid;

  if (typeof fw?.has_update === 'boolean') {
    metrics['shelly.fwUpdateAvailable'] = fw.has_update ? 1 : 0;
  }

  // Component state from the (all-components) status object.
  addRelayMetrics(metrics, status?.relay);
  addPowerMeterMetrics(metrics, status?.powermeter);

  return { metrics, health: warnings.length ? 'warning' : 'ok', warnings };
}

/** /shelly-only fallback poll for Gen2+ devices whose JSON-RPC endpoint is
 *  unavailable (e.g. Shelly Wall Display closes the RPC socket). Emits the metrics
 *  /shelly carries and reports a warning — degraded, but the device stays recognized
 *  instead of going critical "unreachable" on every poll. */
async function collectGen2FromShelly(
  opts: ShellyClientOptions,
  profile: DeviceProfile,
  auth: ShellyAuth | undefined,
  rpcFailure: { status: number; error?: string },
): Promise<CollectResult> {
  const s = await gen1Get<Record<string, unknown>>(opts, '/shelly', auth);
  if (!s.ok) return { metrics: {}, warnings: [], ...failureHealth(s) };

  const d = s.data ?? {};
  const metrics: Record<string, string | number> = {};
  const warnings: string[] = [
    `JSON-RPC endpoint unavailable (${rpcFailure.error ?? `HTTP ${rpcFailure.status}`}) — limited telemetry via /shelly`,
  ];

  if (isStr(d.ver)) metrics['system.swVersion'] = d.ver;
  else if (isStr(profile.fw)) metrics['system.swVersion'] = profile.fw;
  if (isStr(profile.name)) metrics['hostname'] = profile.name;
  if (isStr(d.model)) metrics['shelly.model'] = d.model;
  else if (isStr(profile.model)) metrics['shelly.model'] = profile.model;
  if (isStr(d.mac)) metrics['shelly.mac'] = d.mac;
  else if (isStr(profile.mac)) metrics['shelly.mac'] = profile.mac;

  if (isNum(d.uptime)) metrics['shelly.uptimeSeconds'] = d.uptime;
  const rf = isNum(d.ram_free) ? d.ram_free : undefined;
  const rs = isNum(d.ram_size) ? d.ram_size : undefined;
  if (rf !== undefined) metrics['shelly.ramFreeBytes'] = rf;
  if (rs !== undefined) metrics['shelly.ramTotalBytes'] = rs;
  const ramPct = usedPct(rf, rs);
  if (ramPct !== undefined) metrics['shelly.ramUsedPct'] = ramPct;
  if (isNum(d.fs_free) && isNum(d.fs_size)) {
    metrics['shelly.fsFreeBytes'] = d.fs_free;
    const fsUsed = usedPct(d.fs_free, d.fs_size);
    if (fsUsed !== undefined) metrics['shelly.fsUsedPct'] = fsUsed;
    if ((fsUsed ?? 0) >= FLASH_FULL_PCT) warnings.push(`flash nearly full (${(fsUsed ?? 0).toFixed(1)}% used)`);
  }

  return { metrics, health: 'warning', warnings };
}
