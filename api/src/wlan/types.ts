/**
 * Canonical WLAN domain types (SSID phase 0) — vendor-neutral.
 *
 * Field sets mirror the wlan_* schema columns (api/src/db/schema.ts, Task 3)
 * minus id/deviceId/timestamps. The identity convention is spec §5
 * (docs/superpowers/specs/2026-12-18-wlan-ssid-surface-design.md):
 * the id a read emits is the id a future write path would parse.
 */

/** One logical WLAN network (SSID profile) — canonical, vendor-neutral. */
export interface WlanSsidRecord {
  /** Vendor-stable id: `wlan:<plugin>:<objectType>:<vendorName>` (spec §5). */
  vendorSsidId: string;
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
  /** Name as it appears in the vendor config (pre-normalization). */
  rawName: string;
  /** Unmapped vendor columns; passphrase-like keys never land here. */
  vendorExt: Record<string, string>;
}

/** One physical WLAN parameter set (radio profile) — canonical. */
export interface WlanRadioProfileRecord {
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

/** One AP (or site default) → WLAN profile binding — canonical. */
export interface WlanAssignmentRecord {
  /** 'ap' = one Accesspoints row; 'default' = site-wide default. */
  targetType: 'ap' | 'default';
  /** AP MAC address, or the assignment-group name for 'default' rows. */
  targetRef: string;
  targetLabel: string | null;
  profileName: string;
  /** Ordered logical-network vendorSsidIds referenced by the WLAN profile. */
  ssidRefs: string[];
  radioProfileName: string | null;
  apActive: boolean;
}

/** Full canonical payload of one import — the drift baseline (wlan_imports.snapshot). */
export interface WlanConfigSnapshot {
  deviceId: string;
  source: 'wlan.wlc.read';
  capturedAt: string;
  ssids: WlanSsidRecord[];
  radioProfiles: WlanRadioProfileRecord[];
  assignments: WlanAssignmentRecord[];
}

/** Drift-engine vocabulary (Task 5): an object present in one snapshot but not the other. */
export interface WlanDriftItem {
  id: string;
  name: string;
}

/** A single field-level change on an object present in both snapshots. */
export interface WlanDriftFieldChange {
  objectType: 'ssid' | 'radioProfile' | 'assignment';
  objectName: string;
  field: string;
  before: string | null;
  after: string | null;
}

/** Result of diffing two snapshots (consumed by Task 5's drift engine). */
export interface WlanDriftDiff {
  added: WlanDriftItem[];
  removed: WlanDriftItem[];
  changed: WlanDriftFieldChange[];
  total: number;
}

/**
 * Identity convention (spec §5): `wlan:<plugin>:<objectType>:<vendorName>`.
 * Read-emitted id == the id a future write path would parse. Case-sensitive —
 * vendor names are never normalized (WLC_DEMO carries both `SampleNET` and
 * `SAMPLENET` as distinct SSIDs with different RADIUS backends).
 */
export function wlanVendorSsidId(plugin: string, objectType: string, vendorName: string): string {
  return `wlan:${plugin}:${objectType}:${vendorName}`;
}