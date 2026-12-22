/**
 * wlan.wlc.read — read-only WLC WLAN *configuration* tables (SSID phase 0).
 *
 * CONFIG plane, not STATUS plane: the existing wlan.networks.read /
 * wlan.radios.read actions read the live SNMP status MIB (current channel,
 * power, client counts). This action reads the provisioned WLAN *definitions*
 * — the eight /Setup/WLAN-Management tables — over the interactive SSH CLI
 * (`cd /Setup/<table>` + `dir -a`), batched into ONE PTY session (the
 * cliTableRows transport contract; see networkIntents.ts).
 *
 * Parsing: LCOS `dir -a` prints a 4-line chrome (OID banner, column header,
 * `[N]` legend, separator) then fixed-width rows. Column order/count come
 * from the `[N]` legend's DISPLAY positions (gapReads rule — LCOS shuffles
 * the numeric ids and emits stray ones like [248]); cells are sliced at the
 * legend's character offsets, the only reliable way to keep empty interior
 * columns (Key, *Secret*) aligned. Rows are never reflowed or merged (the
 * fixtures are single-line at owner console width; the session requests a
 * 2000-column PTY so rows stay whole).
 *
 * Secrets: passphrase-like columns (LCOS `Key`, anything matching
 * /pass|psk|secret|key/i that is not a profile reference) are dropped by the
 * parsers and never appear in `vendorExt` or the raw matrices.
 */

import { runLcosCliCommands, stripCommandEcho } from '../lcosCli';
import { sshCreds } from './networkIntents';
import type { ActionContext, ActionDescriptor, ActionResult } from './types';

// --- Pinned result shapes (the core mapper — plan Task 5 — consumes these) ---------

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
}

/** One parsed `dir -a` table: column names in legend display order + rows. */
export interface LcosDirATable {
  cols: string[];
  rows: string[][];
}

/** Copy of gapReads.ts (each CLI module carries its own copy — house style). */
export const NO_SSH_SLOT_ERROR =
  'No `ssh` credential slot bound — bind a usernamePassword or sshKeyPair secret to the assignment\'s "ssh" slot for CLI actions.';

/**
 * The eight WLC WLAN configuration tables, relative to /Setup — exactly the
 * paths cliTableRows uses (CAPTURE-NOTES.md). Key order = read order.
 */
export const WLC_TABLE_PATHS = {
  networkProfiles: 'WLAN-Management/AP-Configuration/Network-Profiles',
  radioProfiles: 'WLAN-Management/AP-Configuration/Radioprofiles',
  channelProfiles: 'WLAN-Management/AP-Configuration/Channel-Profiles',
  commonprofiles: 'WLAN-Management/AP-Configuration/Commonprofiles',
  accesspoints: 'WLAN-Management/AP-Configuration/Accesspoints',
  encryptionProfiles: 'WLAN-Management/AP-Configuration/Encryption-Profiles',
  configAssignmentGroups: 'WLAN-Management/AP-Configuration/Config-Assignment-Groups',
  radiusServerProfiles: 'WLAN-Management/RADIUS-Server-Profiles',
};

/**
 * LCOS wraps rows at the PTY width — the widest table (Accesspoints) is 1967
 * characters on one line, so request a wide geometry to keep rows whole.
 */
const WLC_PTY_COLS = 2000;

/**
 * Passphrase-like columns are dropped, never parsed into the payload. In these
 * tables that means Network-Profiles `Key` and RADIUS-Server-Profiles
 * `Access-Secret`/`Account-Secret` (the device already masks them as `*`).
 */
const SECRET_COL_RE = /pass|psk|secret|key/i;

const EMPTY_TABLE: LcosDirATable = { cols: [], rows: [] };

// --- Low-level `dir -a` table parsing (pure) -----------------------------------------

const OID_BANNER_RE = /^\[\d+\.\d+\./;
const PAGE_BREAK_RE = /^-{3,}\s+page break\s+-{3,}$/;
const SEPARATOR_RE = /^[=|-]+$/;
const LEGEND_RE = /^\s*\[\d+\]/;
const MORE_RE = /^MORE\s+\[Q\(uit\)\]/i;

/** True when the CLI's cwd is the requested table (same check cliTableRows uses). */
function cdReached(raw: string, tablePath: string): boolean {
  const target = `/Setup/${tablePath}`;
  if (raw.includes(`${target}\u0007`)) return true; // OSC title escape carries the cwd
  const esc = target.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return new RegExp(`${esc}\\s*\\r?\\n>\\s*$`).test(raw);
}

/**
 * Parses raw `dir -a` output into typed columns + rows. Column order/count are
 * derived from the `[N]` legend's display positions, not assumed; cells are
 * sliced at those offsets (empty interior columns stay aligned). Throws when
 * the input is not a dir -a dump (no OID banner / no separator / no legend).
 */
export function parseLcosDirATable(raw: string): LcosDirATable {
  const lines = raw.split('\n').map((l) => l.replace(/\r/g, '').trimEnd());
  let banner = -1;
  for (let i = 0; i < lines.length; i++) {
    if (OID_BANNER_RE.test(lines[i].trim())) { banner = i; break; }
  }
  if (banner < 0) throw new Error('no OID banner line — not dir -a output');
  // Chrome: header + legend before the separator; LCOS re-emits banner/header/
  // legend on every pager page — skip repeats, keep the FIRST legend (offsets).
  let header = '';
  let legend = '';
  let sep = -1;
  for (let i = banner + 1; i < lines.length; i++) {
    const t = lines[i].trim();
    if (t.length === 0) continue;
    if (PAGE_BREAK_RE.test(t) || OID_BANNER_RE.test(t)) continue;
    if (SEPARATOR_RE.test(t) && t.length >= 50) { sep = i; break; }
    if (LEGEND_RE.test(lines[i])) { if (!legend) legend = lines[i]; continue; }
    if (!header) header = lines[i];
  }
  if (sep < 0) throw new Error('no header separator line — truncated dir -a output?');
  if (!legend) throw new Error('no [N] column legend — cannot derive column layout');
  const marks = [...legend.matchAll(/\[\d+\]/g)];
  if (marks.length === 0) throw new Error('[N] legend has no column markers');
  const offsets = marks.map((m) => m.index ?? 0);
  const cols = offsets.map((start, i) => {
    const end = i + 1 < offsets.length ? offsets[i + 1] : header.length;
    return header.slice(start, end).trim();
  });
  const rows: string[][] = [];
  for (let i = sep + 1; i < lines.length; i++) {
    const line = lines[i];
    const t = line.trim();
    if (t.length === 0) continue;
    if (PAGE_BREAK_RE.test(t) || OID_BANNER_RE.test(t)) continue;
    if (SEPARATOR_RE.test(t) && t.length >= 50) continue;
    if (t.startsWith('@') || t.startsWith('>') || MORE_RE.test(t)) continue; // prompt/echo/MORE
    if (/^\s/.test(line)) continue; // indented: echo/continuation artifact — offsets forbid merging
    const cells = offsets.map((start, ci) => {
      const end = ci + 1 < offsets.length ? offsets[ci + 1] : line.length;
      return line.slice(start, end).trim();
    });
    if (!cells[0]) continue; // artifact without a name cell
    rows.push(cells);
  }
  return { cols, rows };
}

// --- Shared cell helpers (tolerant of missing columns — synthetic tables degrade) ----

function cellAt(row: string[], i: number): string {
  return i >= 0 ? (row[i] ?? '') : '';
}

function nullIfEmpty(s: string): string | null {
  return s === '' ? null : s;
}

function intOrNull(s: string): number | null {
  return /^-?\d+$/.test(s) ? Number(s) : null;
}

function splitRefs(s: string): string[] {
  return s === '' ? [] : s.split(/,\s*/).filter((r) => r !== '');
}

// --- Family parsers (rows-in → typed-out, parseFirewallRuleRows shape) ----------------

/** Columns mapped onto WlcLogicalNetwork fields (the rest, minus secrets, go to vendorExt). */
const NETWORK_MAPPED_COLS = new Set([
  'Name', 'SSID', 'Operating', 'VLAN-Mode', 'VLAN-Id', 'Encryption-Profile', 'Radio-Band',
  'SSID-Broadcast', 'Max-Stations', 'Connect-SSID-to', 'Inter-Station-Traffic',
  'RADIUS-Profile', 'Min-Client-Strength', 'Min-Client-Disassoc-Strength', 'Timeframe',
]);

function securityFrom(encryption: string): string | null {
  switch (encryption) {
    case '': return null;
    case 'Open':
    case 'Enhanced-Open':
    case 'Enhanced-Open-Transitional': return 'open';
    case 'WEP':
    case 'Shared-Key': return 'wep';
    case '802.11i-WPA-PSK': return 'psk';
    case '802.11i-WPA-802.1x': return 'enterprise';
    default: return null; // unknown mode — never guess
  }
}

function wpaVersionsFrom(wpaVersion: string): string[] {
  const v = wpaVersion.toLowerCase();
  const has2 = v.includes('wpa2');
  // Device mixed-mode label is `WPA2/3` (see encryption-profiles.txt), which
  // contains no literal `wpa3` substring — match the slash form explicitly.
  const has3 = v.includes('wpa3') || /wpa2\s*\/\s*3\b/.test(v);
  if (has2 && has3) return ['wpa2', 'wpa3'];
  if (has3) return ['wpa3'];
  if (has2) return ['wpa2'];
  return [];
}

function tunnelModeFrom(connect: string): string | null {
  switch (connect) {
    case 'LAN': return 'local';
    case 'WLC-Tunnel': return 'controller-tunnel';
    case 'L2TP-ETHERNET': return 'l2tp';
    default: return null;
  }
}

function bandsFrom(radioBand: string): string[] {
  const m = radioBand.match(/^(\d+(?:\.\d+)?)GHz$/i);
  return m ? [m[1]] : []; // '2.4GHz' → ['2.4'], '5GHz' → ['5'], '6GHz' → ['6']
}

/**
 * Network-Profiles → WlcLogicalNetwork, joined by name against Encryption-Profiles
 * (`Network-Profiles.Encryption-Profile` → `Encryption-Profiles.Name`). A dangling
 * encryption reference degrades to null/[] — the mapper reports the gap.
 */
export function parseWlcLogicalNetworks(networks: LcosDirATable, encryption: LcosDirATable): WlcLogicalNetwork[] {
  const enc = new Map<string, { encryption: string; wpa: string }>();
  const eName = encryption.cols.indexOf('Name');
  const eEnc = encryption.cols.indexOf('Encryption');
  const eWpa = encryption.cols.indexOf('WPA-Version');
  for (const row of encryption.rows) {
    const name = cellAt(row, eName);
    if (name) enc.set(name, { encryption: cellAt(row, eEnc), wpa: cellAt(row, eWpa) });
  }
  return networks.rows.map((row) => {
    const get = (c: string) => cellAt(row, networks.cols.indexOf(c));
    const vendorExt: Record<string, string> = {};
    networks.cols.forEach((c, i) => {
      if (NETWORK_MAPPED_COLS.has(c) || SECRET_COL_RE.test(c)) return;
      vendorExt[c] = cellAt(row, i);
    });
    const encProfile = enc.get(get('Encryption-Profile'));
    const interStation = get('Inter-Station-Traffic');
    const broadcast = get('SSID-Broadcast');
    return {
      name: get('Name'),
      enabled: get('Operating') === 'Yes',
      hidden: broadcast === 'No' ? 'yes' : broadcast === 'Yes' ? 'no' : null,
      bands: bandsFrom(get('Radio-Band')),
      vlanMode: nullIfEmpty(get('VLAN-Mode')),
      vlanId: intOrNull(get('VLAN-Id')),
      tunnelMode: tunnelModeFrom(get('Connect-SSID-to')),
      security: encProfile ? securityFrom(encProfile.encryption) : null,
      wpaVersions: encProfile ? wpaVersionsFrom(encProfile.wpa) : [],
      radiusProfile: nullIfEmpty(get('RADIUS-Profile')),
      clientIsolation: interStation === 'No' ? true : interStation === 'Yes' ? false : null,
      maxClients: intOrNull(get('Max-Stations')),
      minRssi: intOrNull(get('Min-Client-Strength')),
      disassocRssi: intOrNull(get('Min-Client-Disassoc-Strength')),
      timeframe: nullIfEmpty(get('Timeframe')),
      rawName: get('SSID'),
      vendorExt,
    };
  });
}

/** Columns mapped onto WlcRadioProfile fields (26 − 11 = 15 vendor entries). */
const RADIO_MAPPED_COLS = new Set([
  'Name', 'Country', 'Channel-Profile', '2.4GHz-Mode', '5GHz-Mode', '6GHz-Mode',
  'Mgmt-VLAN-Id', 'Client-Steering',
  'Module-1-Target-EIRP', 'Module-2-Target-EIRP', 'Module-3-Target-EIRP',
]);

/** Radioprofiles → WlcRadioProfile. Empty Module-*-Target-EIRP ⇒ txPower 'auto'. */
export function parseWlcRadioProfiles(radios: LcosDirATable): WlcRadioProfile[] {
  return radios.rows.map((row) => {
    const get = (c: string) => cellAt(row, radios.cols.indexOf(c));
    const eirp = [get('Module-1-Target-EIRP'), get('Module-2-Target-EIRP'), get('Module-3-Target-EIRP')]
      .find((v) => v !== '');
    const bandsEnabled: string[] = [];
    for (const band of ['2.4', '5', '6']) {
      const mode = get(`${band}GHz-Mode`);
      if (mode !== '' && mode !== 'No') bandsEnabled.push(band);
    }
    const vendorExt: Record<string, string> = {};
    radios.cols.forEach((c, i) => {
      if (RADIO_MAPPED_COLS.has(c) || SECRET_COL_RE.test(c)) return;
      vendorExt[c] = cellAt(row, i);
    });
    return {
      name: get('Name'),
      country: nullIfEmpty(get('Country')),
      channelProfile: nullIfEmpty(get('Channel-Profile')),
      mgmtVlanId: intOrNull(get('Mgmt-VLAN-Id')),
      clientSteering: nullIfEmpty(get('Client-Steering')),
      txPower: eirp ?? 'auto',
      bandsEnabled,
      rawName: get('Name'),
      vendorExt,
    };
  });
}

/**
 * Accesspoints + Commonprofiles + Config-Assignment-Groups → WlcAssignment.
 * One 'ap' entry per Accesspoints row (ssidRefs via Commonprofiles.Networks,
 * radioProfileName via Commonprofiles.AP-Parameters); one 'default' entry per
 * Config-Assignment-Groups row (site-wide defaults — apActive pinned true).
 */
export function parseWlcAssignments(
  accesspoints: LcosDirATable,
  common: LcosDirATable,
  groups: LcosDirATable,
): WlcAssignment[] {
  const commonByName = new Map<string, { networks: string; apParams: string }>();
  const cName = common.cols.indexOf('Name');
  const cNet = common.cols.indexOf('Networks');
  const cAp = common.cols.indexOf('AP-Parameters');
  for (const row of common.rows) {
    const name = cellAt(row, cName);
    if (name) commonByName.set(name, { networks: cellAt(row, cNet), apParams: cellAt(row, cAp) });
  }
  const out: WlcAssignment[] = [];
  const aMac = accesspoints.cols.indexOf('MAC-Address');
  const aName = accesspoints.cols.indexOf('Name');
  const aOp = accesspoints.cols.indexOf('Operating');
  const aProfile = accesspoints.cols.indexOf('Profile');
  for (const row of accesspoints.rows) {
    const mac = cellAt(row, aMac);
    if (!mac) continue;
    const profile = cellAt(row, aProfile);
    const cp = commonByName.get(profile);
    out.push({
      targetType: 'ap',
      targetRef: mac,
      targetLabel: nullIfEmpty(cellAt(row, aName)),
      profileName: profile,
      ssidRefs: splitRefs(cp?.networks ?? ''),
      radioProfileName: cp ? nullIfEmpty(cp.apParams) : null,
      apActive: cellAt(row, aOp) === 'Yes',
    });
  }
  const gName = groups.cols.indexOf('Name');
  const gProfile = groups.cols.indexOf('Profile');
  for (const row of groups.rows) {
    const gname = cellAt(row, gName);
    if (!gname) continue;
    const gprofile = cellAt(row, gProfile);
    const cp = commonByName.get(gprofile);
    out.push({
      targetType: 'default',
      targetRef: gname,
      targetLabel: null,
      profileName: gprofile,
      ssidRefs: splitRefs(cp?.networks ?? ''),
      radioProfileName: cp ? nullIfEmpty(cp.apParams) : null,
      apActive: true, // site-wide default — not bound to a powered AP row
    });
  }
  return out;
}

/** [header, ...rows] with passphrase-like columns dropped; [] when unreadable. */
function rawMatrix(table: LcosDirATable | null): string[][] {
  if (!table) return [];
  const keep = table.cols.map((_, i) => i).filter((i) => !SECRET_COL_RE.test(table.cols[i]));
  return [
    keep.map((i) => table.cols[i]),
    ...table.rows.map((r) => keep.map((i) => r[i] ?? '')),
  ];
}

function buildDetails(
  tables: Record<keyof typeof WLC_TABLE_PATHS, LcosDirATable | null>,
  warnings: string[],
): WlcWlanReadDetails {
  return {
    capturedAt: new Date().toISOString(),
    logicalNetworks: tables.networkProfiles
      ? parseWlcLogicalNetworks(tables.networkProfiles, tables.encryptionProfiles ?? EMPTY_TABLE)
      : [],
    radioProfiles: tables.radioProfiles ? parseWlcRadioProfiles(tables.radioProfiles) : [],
    assignments: parseWlcAssignments(
      tables.accesspoints ?? EMPTY_TABLE,
      tables.commonprofiles ?? EMPTY_TABLE,
      tables.configAssignmentGroups ?? EMPTY_TABLE,
    ),
    channelProfiles: rawMatrix(tables.channelProfiles),
    wlanProfiles: rawMatrix(tables.commonprofiles),
    radiusProfiles: rawMatrix(tables.radiusServerProfiles),
    warnings,
  };
}

// --- The action -----------------------------------------------------------------------

/**
 * Reads the eight WLC WLAN configuration tables in ONE batched CLI session and
 * returns the typed payload the core SSID import mapper consumes.
 *
 * Distinguishes itself from the status-plane reads: wlan.networks.read and
 * wlan.radios.read walk the live SNMP status MIB (what is running NOW); this
 * action returns the provisioned configuration definitions (what SHOULD run),
 * via the same `cd /Setup/<table>` + `dir -a` PTY transport the gap reads use.
 *
 * Batch contract: an unreadable/unparseable table yields [] for its families
 * plus an entry in `warnings` — never a throw. Missing ssh slot → NO_SSH_SLOT_ERROR.
 */
export const wlanWlcRead: ActionDescriptor = {
  id: 'wlan.wlc.read',
  label: 'Read WLC WLAN configuration tables',
  description:
    'Reads the provisioned WLC WLAN configuration (Network/Radio/Channel/Common/' +
    'Encryption/RADIUS profiles, Accesspoints, Config-Assignment-Groups) over one ' +
    'batched SSH CLI session. Config plane — unlike wlan.networks.read / ' +
    'wlan.radios.read, which read the live SNMP status MIB.',
  module: 'Wireless',
  riskLevel: 'read',
  deviceCount: 1,
  timeoutMs: 120_000,
  inputSchema: {},
  async execute(ctx: ActionContext): Promise<ActionResult> {
    const creds = sshCreds(ctx);
    if (!creds) return { success: false, error: NO_SSH_SLOT_ERROR };
    const warnings: string[] = [];
    const keys = Object.keys(WLC_TABLE_PATHS) as (keyof typeof WLC_TABLE_PATHS)[];
    const commands: string[] = [];
    for (const k of keys) commands.push(`cd /Setup/${WLC_TABLE_PATHS[k]}`, 'dir -a');
    const tables = {} as Record<keyof typeof WLC_TABLE_PATHS, LcosDirATable | null>;
    for (const k of keys) tables[k] = null;
    try {
      const results = await runLcosCliCommands(
        ctx.terminalPool,
        { host: ctx.address, port: ctx.sshPort ?? 22, cols: WLC_PTY_COLS, creds },
        commands,
      );
      keys.forEach((k, i) => {
        const path = WLC_TABLE_PATHS[k];
        const cd = results[2 * i];
        const dir = results[2 * i + 1];
        if (!cd?.completed || !cdReached(cd.raw, path)) {
          warnings.push(`table ${path}: unreadable (cd not reached)`);
          return;
        }
        if (!dir?.completed) {
          warnings.push(`table ${path}: unreadable (dir -a failed)`);
          return;
        }
        try {
          tables[k] = parseLcosDirATable(stripCommandEcho(dir.raw, 'dir -a'));
        } catch (e) {
          warnings.push(`table ${path}: parse failed (${e instanceof Error ? e.message : String(e)})`);
        }
      });
    } catch (e) {
      // Dead session / unreachable device: every table stays null → empty
      // families + warnings (batch contract), still success: true.
      warnings.push(`LCOS CLI batch read failed: ${e instanceof Error ? e.message : String(e)}`);
    }
    return { success: true, details: buildDetails(tables, warnings) };
  },
};

export const WLC_WLAN_ACTIONS: ActionDescriptor[] = [wlanWlcRead];