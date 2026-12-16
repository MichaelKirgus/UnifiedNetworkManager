/**
 * Config backup/restore for Shelly devices — the read-only archive half of the
 * nightly fleet backup and the dangerous-but-deliberate restore half.
 *
 * Backup (read-only on the device):
 *   - Gen1 (ESP8266, legacy REST): GET /settings — the full settings JSON document.
 *   - Gen2+ (JSON-RPC 2.0): Shelly.GetConfig — the configuration objects of all
 *     components in one call (no parameters, documented for both the fw 1.x
 *     classic and the fw 2.x+ modern namespaces).
 *
 * The backup is stored in UNM's central file repository (category:
 * 'config-backup', shared naming convention) — the same idiom WLED/LCOS/
 * mikrotik-routeros/TrueNAS use — so every night's snapshots stay
 * downloadable/archivable from the Files page and are referenceable via
 * details.repoFileId.
 *
 * Restore (overwrites the device config — DANGEROUS):
 *   - Gen1: POST /settings with the full settings JSON body. Note: real
 *     Gen1 devices apply the write but do not answer the HTTP response in
 *     some firmware versions — a transport timeout is tolerated and reported
 *     honestly rather than as success or failure.
 *   - Gen2+: per-component <Component>.SetConfig — the documented restore
 *     contract for both doing namespaces (classic 0.14 docs, modern docs).
 *     Read-only keys (cfg_rev) are stripped before writing; failures are
 *     reported per component and never swallowed.
 *
 * Both halves are generation-aware via the already-detected DeviceProfile
 * (gen + namespace family), so nothing is guessed at call time.
 */

import { gen1Get, gen1Post, rpc } from './client';
import type { ShellyClientOptions, ShellyAuth } from './client';
import type { DeviceProfile } from './detect';

/** Read-only fields that must not be passed back to SetConfig (documented). */
const READ_ONLY_KEYS = new Set(['cfg_rev']);

/** Strips read-only keys from one per-component config section. */
function stripReadOnly(section: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(section)) {
    if (READ_ONLY_KEYS.has(k)) continue;
    out[k] = v;
  }
  return out;
}

/** Numeric-keyed objects represent multi-instance components ({0:{...}, 1:{...}}). */
function isNumericKeyed(section: unknown): boolean {
  if (!section || typeof section !== 'object' || Array.isArray(section)) return false;
  const keys = Object.keys(section as Record<string, unknown>);
  return keys.length > 0 && keys.every((k) => /^\d+$/.test(k));
}

/**
 * Maps a Shelly.GetConfig response key (component name, optionally `:id`-suffixed
 * for multi-instance components) onto the RPC method's component namespace.
 * Known components are mapped explicitly because the casing genuinely differs
 * between the classic (fw 1.x) and modern (fw 2.x+) namespaces; anything else
 * falls back to PascalCase, which the device will reject loudly if wrong.
 */
export function componentNameFor(componentKey: string, ns: 'classic' | 'modern' | undefined): string {
  const key = componentKey.split(':')[0].toLowerCase();
  const known: Record<string, { classic: string; modern: string }> = {
    sys: { classic: 'Sys', modern: 'Sys' },
    shelly: { classic: 'Shelly', modern: 'Sys' },
    wifi: { classic: 'WiFi', modern: 'Wifi' },
    firmware: { classic: 'Firmware', modern: 'Firmware' },
    switch: { classic: 'Switch', modern: 'Switch' },
    relay: { classic: 'Switch', modern: 'Switch' },
    light: { classic: 'Light', modern: 'Light' },
    dimmer: { classic: 'Dimmer', modern: 'Dimmer' },
    mqtt: { classic: 'Mqtt', modern: 'Mqtt' },
    webhook: { classic: 'Webhook', modern: 'Webhook' },
    schedule: { classic: 'Schedule', modern: 'Schedule' },
    adc: { classic: 'Adc', modern: 'Adc' },
    button: { classic: 'Button', modern: 'Button' },
    template: { classic: 'Template', modern: 'Template' },
    hwinfo: { classic: 'Hwinfo', modern: 'Hwinfo' },
    thermostat: { classic: 'Thermostat', modern: 'Thermostat' },
    tswitch: { classic: 'TSwitch', modern: 'TSwitch' },
    carbon: { classic: 'Carbon', modern: 'Carbon' },
    channel: { classic: 'Channel', modern: 'Channel' },
    panel: { classic: 'Panel', modern: 'Panel' },
  };
  const m = known[key];
  if (m) return ns === 'classic' ? m.classic : m.modern;
  return key.charAt(0).toUpperCase() + key.slice(1);
}

/** Splits a multi-instance component key ("switch:0" → base + id). */
export function parseComponentKey(key: string): { componentKey: string; id?: number } {
  const parts = key.split(':');
  if (parts.length === 1) return { componentKey: parts[0] };
  const id = Number(parts[1]);
  return { componentKey: parts[0], id: Number.isInteger(id) && id >= 0 ? id : undefined };
}

/** Normalizes the Gen1 /settings response — some envelopes wrap the settings document. */
export function extractGen1Settings(data: unknown): Record<string, unknown> {
  if (data && typeof data === 'object' && !Array.isArray(data)) {
    const envelope = data as Record<string, unknown>;
    // {success: true, settings: {...}} — use the inner document.
    if (envelope.settings && typeof envelope.settings === 'object' && !Array.isArray(envelope.settings)) {
      return envelope.settings as Record<string, unknown>;
    }
    return envelope;
  }
  return {};
}

/** Depth-strips read-only keys from a whole config object, including multi-instance sections. */
export function stripReadOnlyDeep(config: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(config)) {
    if (READ_ONLY_KEYS.has(key)) continue;
    if (Array.isArray(value)) {
      out[key] = value.map((v) =>
        v && typeof v === 'object' && !Array.isArray(v) ? stripReadOnlyDeep(v as Record<string, unknown>) : v
      );
      continue;
    }
    if (isNumericKeyed(value)) {
      const indexed: Record<string, unknown> = {};
      for (const [idx, v] of Object.entries(value as Record<string, unknown>)) {
        indexed[idx] = v && typeof v === 'object' && !Array.isArray(v) ? stripReadOnlyDeep(v as Record<string, unknown>) : v;
      }
      out[key] = indexed;
      continue;
    }
    if (value && typeof value === 'object') {
      out[key] = stripReadOnlyDeep(value as Record<string, unknown>);
      continue;
    }
    out[key] = value;
  }
  return out;
}

export type FetchConfigResult =
  | { ok: true; config: Record<string, unknown> }
  | { ok: false; error: string; httpStatus: number; unreachable?: boolean };

/**
 * Fetches the device's full configuration document.
 *
 * Gen1: GET /settings (normalized — envelope handled). Gen2+: Shelly.GetConfig
 * (no params) — the response is a map of component name → its config object.
 */
export async function fetchConfig(
  client: ShellyClientOptions,
  session: ShellyAuth | undefined,
  profile: DeviceProfile,
): Promise<FetchConfigResult> {
  if (profile.gen === 1) {
    const r = await gen1Get<unknown>(client, '/settings', session);
    if (!r.ok) {
      const unreachable = r.errorKind === 'unreachable';
      return { ok: false, error: r.error ?? `GET /settings failed (HTTP ${r.status})`, httpStatus: r.status, unreachable };
    }
    const settings = extractGen1Settings(r.data);
    if (Object.keys(settings).length === 0) {
      return { ok: false, error: 'GET /settings returned an empty document', httpStatus: r.status };
    }
    return { ok: true, config: settings };
  }

  const r = await rpc(client, [{ method: 'Shelly.GetConfig', params: {} }], session);
  if (!r.ok) {
    const unreachable = r.errorKind === 'unreachable';
    return { ok: false, error: unreachable ? `Shelly.GetConfig unreachable (${r.error ?? 'no response'})` : r.error ?? 'Shelly.GetConfig failed', httpStatus: r.status, unreachable };
  }
  const res = r.results?.[0];
  if (!res?.ok) {
    return { ok: false, error: res?.error?.message ? `Shelly.GetConfig failed: ${res.error.message}` : 'Shelly.GetConfig failed', httpStatus: r.status };
  }
  if (!res.result || typeof res.result !== 'object' || Array.isArray(res.result)) {
    return { ok: false, error: 'Shelly.GetConfig returned no config object', httpStatus: r.status };
  }
  const config = stripReadOnlyDeep(res.result as Record<string, unknown>);
  if (Object.keys(config).length === 0) {
    return { ok: false, error: 'Shelly.GetConfig returned an empty document', httpStatus: r.status };
  }
  return { ok: true, config };
}

/** Per-component restore outcome — always reported, whatever the result. */
export interface RestoreFailure {
  component: string;
  error: string;
}

export interface RestoreOutcome {
  ok: boolean;
  failures: RestoreFailure[];
  attempted: string[];
  /** True when the write may have been applied but the device did not answer. */
  unverified?: boolean;
  error?: string;
}

/**
 * Applies a backup to the device (dangerous — overwrites the running config).
 *
 * Gen1: POST /settings with the settings body. The device applies the write but
 * may not answer the HTTP response — transport failure is reported as such,
 * NOT as success.
 *
 * Gen2+: per-component <Component>.SetConfig. Multi-instance components (array
 * or numeric-keyed sections) are written per index. Read-only keys are stripped
 * defensively. Never throws: failures are data.
 */
export async function restoreConfig(
  client: ShellyClientOptions,
  session: ShellyAuth | undefined,
  profile: DeviceProfile,
  config: Record<string, unknown>,
): Promise<RestoreOutcome> {
  if (profile.gen === 1) {
    const r = await gen1Post<unknown>(client, '/settings', session, stripReadOnlyDeep(config));
    if (r.ok) {
      return { ok: true, failures: [], attempted: ['settings'] };
    }
    const unreachable = r.errorKind === 'unreachable';
    return {
      ok: false,
      failures: [
        {
          component: 'settings',
          error: unreachable
            ? `Device did not answer the POST /settings (the write may have been applied — verify with GET /settings): ${r.error ?? 'transport failure'}`
            : (r.error ?? `POST /settings answered HTTP ${r.status}`),
        },
      ],
      attempted: ['settings'],
      unverified: unreachable,
      error: unreachable ? 'settings-written-unverified' : `POST /settings failed (HTTP ${r.status})`,
    };
  }

  const failures: RestoreFailure[] = [];
  const attempted: string[] = [];
  const ns = profile.gen === 2 ? profile.ns : undefined;

  for (const [key, rawSection] of Object.entries(config)) {
    const { componentKey, id } = parseComponentKey(key);
    const component = componentNameFor(componentKey, ns);

    // Normalize the section into {id?, section} entries.
    const sections: Array<{ id?: number; section: Record<string, unknown> }> = [];
    if (Array.isArray(rawSection)) {
      rawSection.forEach((entry, idx) => {
        if (entry && typeof entry === 'object' && !Array.isArray(entry)) {
          sections.push({ id: idx, section: entry as Record<string, unknown> });
        }
      });
    } else if (isNumericKeyed(rawSection)) {
      for (const [idx, entry] of Object.entries(rawSection as Record<string, unknown>)) {
        if (entry && typeof entry === 'object' && !Array.isArray(entry)) {
          sections.push({ id: Number(idx), section: entry as Record<string, unknown> });
        }
      }
    } else if (rawSection && typeof rawSection === 'object') {
      sections.push({ id, section: rawSection as Record<string, unknown> });
    } else {
      failures.push({ component: key, error: 'configuration section is not an object — skipped' });
      attempted.push(key);
      continue;
    }

    for (const { id: sectionId, section } of sections) {
      const label = sectionId !== undefined ? `${key}[${sectionId}]` : key;
      attempted.push(label);
      const params: Record<string, unknown> = { config: stripReadOnly(section) };
      const effectiveId = sectionId ?? id;
      if (effectiveId !== undefined) params.id = effectiveId;

      const r = await rpc(client, [{ method: `${component}.SetConfig`, params }], session);
      const res = r.results?.[0];
      if (r.ok && res?.ok) continue; // success — nothing to report
      const errMsg = res?.error?.message ?? (!r.ok ? r.error ?? `RPC failed (HTTP ${r.status})` : 'SetConfig failed');
      failures.push({ component: label, error: errMsg });
    }
  }

  return {
    ok: failures.length === 0,
    failures,
    attempted,
    error: failures.length > 0 ? 'some components failed to restore' : undefined,
  };
}
