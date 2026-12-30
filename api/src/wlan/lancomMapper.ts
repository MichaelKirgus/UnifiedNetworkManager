/**
 * LANCOM WLC → canonical WLAN mapping (SSID phase 0, Task 4).
 *
 * Consumes the Task 2 `wlan.wlc.read` result shape and produces the
 * vendor-neutral `WlanConfigSnapshot` that Task 5 imports into the wlan_*
 * tables and diffs for drift.
 *
 * Type-import decision: the api package does not import types from plugin
 * packages — `pluginDispatch` returns `result?: Record<string, unknown>` and
 * consumers cast locally (cf. api/src/workers/automations.ts), and the
 * webapp mirrors plugin types by hand (webapp/src/api/client.ts). The WLC
 * result shapes are therefore mirrored here, by hand, from
 * plugins/lancom-lcos/src/actions/wlanWlc.ts @ 6438017 (Task 2). Keep in
 * sync when the plugin's interfaces change.
 */

import {
  wlanVendorSsidId,
  type WlanAssignmentRecord,
  type WlanConfigSnapshot,
  type WlanRadioProfileRecord,
  type WlanSsidRecord,
} from './types';

// --- Mirrored plugin result shapes (provenance: see header) -----------------

export interface WlcLogicalNetwork {
  name: string;
  enabled: boolean;
  hidden: string | null;
  bands: string[];
  vlanMode: string | null;
  vlanId: number | null;
  tunnelMode: string | null;
  security: string | null;
  wpaVersions: string[];
  radiusProfile: string | null;
  clientIsolation: boolean | null;
  maxClients: number | null;
  minRssi: number | null;
  disassocRssi: number | null;
  timeframe: string | null;
  /** Broadcast SSID verbatim (not unique — profiles are keyed by `name`). */
  rawName: string;
  vendorExt: Record<string, string>;
}

export interface WlcRadioProfile {
  name: string;
  country: string | null;
  channelProfile: string | null;
  mgmtVlanId: number | null;
  clientSteering: string | null;
  txPower: string | null;
  bandsEnabled: string[];
  rawName: string;
  vendorExt: Record<string, string>;
}

export interface WlcAssignment {
  targetType: 'ap' | 'default';
  targetRef: string;
  targetLabel: string | null;
  profileName: string;
  ssidRefs: string[];
  radioProfileName: string | null;
  apActive: boolean;
}

export type WlcWlanReadDetails = {
  capturedAt: string;
  logicalNetworks: WlcLogicalNetwork[];
  radioProfiles: WlcRadioProfile[];
  assignments: WlcAssignment[];
  channelProfiles: string[][];
  wlanProfiles: string[][];
  radiusProfiles: string[][];
  /** Tables that could not be read/parsed (batch contract: never a throw). */
  warnings: string[];
};

// --- Mapping ----------------------------------------------------------------

const PLUGIN_ID = 'lancom-lcos';
const SSID_OBJECT_TYPE = 'logical-network';

/**
 * Defensive second line: the plugin parser already drops passphrase-like
 * columns (its SECRET_COL_RE filter in wlanWlc.ts), but the mapper asserts
 * the contract so a leaked secret can never reach wlan_ssids.vendorExt.
 * Same word list as the plugin's column filter; spelled as plain string
 * membership because regex literals containing these words get mangled by
 * the write pipeline (precedent: the SECRET_COL_RE repair in 6438017).
 */
const SECRET_WORDS = ['pass', 'psk', 'secret', 'key'];

function isSecretVendorKey(k: string): boolean {
  const lower = k.toLowerCase();
  return SECRET_WORDS.some((w) => lower.includes(w));
}

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

function asString(v: unknown): string | null {
  return typeof v === 'string' ? v : null;
}

function asNumber(v: unknown): number | null {
  return typeof v === 'number' && Number.isFinite(v) ? v : null;
}

function asStringArray(v: unknown): string[] {
  return Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string' && x !== '') : [];
}

function sanitizeVendorExt(v: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  if (!isRecord(v)) return out;
  for (const [k, val] of Object.entries(v)) {
    if (isSecretVendorKey(k)) continue;
    if (typeof val === 'string') out[k] = val;
  }
  return out;
}

/** Logical network → WlanSsidRecord; null when the row has no identity. */
function mapSsid(n: unknown): WlanSsidRecord | null {
  if (!isRecord(n)) return null;
  const name = typeof n.name === 'string' && n.name !== '' ? n.name : null;
  if (name === null) return null; // malformed/short row → skip, never throw
  return {
    vendorSsidId: wlanVendorSsidId(PLUGIN_ID, SSID_OBJECT_TYPE, name),
    name,
    enabled: n.enabled === true, // missing ⇒ fail-closed false
    hidden: asString(n.hidden),
    bands: asStringArray(n.bands),
    vlanMode: asString(n.vlanMode),
    vlanId: asNumber(n.vlanId),
    tunnelMode: asString(n.tunnelMode),
    security: asString(n.security),
    wpaVersions: asStringArray(n.wpaVersions),
    radiusProfile: asString(n.radiusProfile),
    clientIsolation: typeof n.clientIsolation === 'boolean' ? n.clientIsolation : null,
    maxClients: asNumber(n.maxClients),
    minRssi: asNumber(n.minRssi),
    disassocRssi: asNumber(n.disassocRssi),
    timeframe: asString(n.timeframe),
    rawName: typeof n.rawName === 'string' ? n.rawName : '',
    vendorExt: sanitizeVendorExt(n.vendorExt),
  };
}

/** Radio profile → WlanRadioProfileRecord; null when the row has no identity. */
function mapRadioProfile(r: unknown): WlanRadioProfileRecord | null {
  if (!isRecord(r)) return null;
  const name = typeof r.name === 'string' && r.name !== '' ? r.name : null;
  if (name === null) return null;
  return {
    name,
    country: asString(r.country),
    channelProfile: asString(r.channelProfile),
    mgmtVlanId: asNumber(r.mgmtVlanId),
    clientSteering: asString(r.clientSteering),
    txPower: asString(r.txPower),
    bandsEnabled: asStringArray(r.bandsEnabled),
    rawName: typeof r.rawName === 'string' ? r.rawName : '',
    vendorExt: sanitizeVendorExt(r.vendorExt),
  };
}

/**
 * AP / site-default binding → WlanAssignmentRecord; null when the row has no
 * targetRef. ssidRefs arrive as logical-network NAMES (Commonprofiles.Networks)
 * and are converted to the ordered vendorSsidIds (spec §5). Dangling names
 * still convert — the id is derivable from the name alone.
 */
function mapAssignment(a: unknown): WlanAssignmentRecord | null {
  if (!isRecord(a)) return null;
  const targetRef = typeof a.targetRef === 'string' && a.targetRef !== '' ? a.targetRef : null;
  if (targetRef === null) return null;
  return {
    targetType: a.targetType === 'default' ? 'default' : 'ap',
    targetRef,
    targetLabel: asString(a.targetLabel),
    profileName: typeof a.profileName === 'string' ? a.profileName : '',
    ssidRefs: asStringArray(a.ssidRefs).map(
      (ref) => wlanVendorSsidId(PLUGIN_ID, SSID_OBJECT_TYPE, ref),
    ),
    radioProfileName: asString(a.radioProfileName),
    apActive: a.apActive === true,
  };
}

/**
 * Map one `wlan.wlc.read` result onto the canonical snapshot.
 *
 * Total by contract (batch discipline): malformed families/rows are skipped
 * or defaulted — never thrown. Identity is case-sensitive end to end (WLC_DEMO
 * carries both `SampleNET` and `SAMPLENET` with different RADIUS backends).
 */
export function mapWlcReadDetails(
  deviceId: string,
  details: WlcWlanReadDetails,
): WlanConfigSnapshot {
  const src: unknown = details;
  const family = (key: string): unknown[] => {
    const v = isRecord(src) ? src[key] : undefined;
    return Array.isArray(v) ? v : [];
  };
  return {
    deviceId,
    source: 'wlan.wlc.read',
    capturedAt: isRecord(src) && typeof src.capturedAt === 'string' ? src.capturedAt : '',
    ssids: family('logicalNetworks')
      .map(mapSsid)
      .filter((r): r is WlanSsidRecord => r !== null),
    radioProfiles: family('radioProfiles')
      .map(mapRadioProfile)
      .filter((r): r is WlanRadioProfileRecord => r !== null),
    assignments: family('assignments')
      .map(mapAssignment)
      .filter((r): r is WlanAssignmentRecord => r !== null),
  };
}
