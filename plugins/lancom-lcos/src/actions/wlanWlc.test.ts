/**
 * wlan.wlc.read — RED→GREEN suite for the WLC WLAN configuration tables (phase 0).
 *
 * Provenance: every parser golden below is derived from the REAL device captures
 * committed under test/fixtures/wlc/ (WLC_DEMO @ 10.99.0.20, LCOS 10.99.0000DEMO,
 * captured 2026-12-18 — see CAPTURE-NOTES.md). Never hand-write fixture content
 * from the manual; if a golden here disagrees with the fixture file, the fixture
 * wins and the golden must be regenerated.
 *
 * Layers under test:
 *   1. WLC_TABLE_PATHS — must equal the cliTableRows-relative paths in CAPTURE-NOTES.
 *   2. parseLcosDirATable — 4-line chrome + `[N]` offset slicing + the documented
 *      quirks (stray [248] marker, short trailing rows, valid empty table, the
 *      LCOS "5Ghz-Channels" spelling).
 *   3. The three family parsers — goldens straight off the fixtures, including the
 *      Encryption-Profiles join, vendorExt capture and the secret-column drop.
 *   4. The handler end-to-end with the CLI transport mocked (fixture-backed
 *      CliResults): full payload, security assertions, and the error branches
 *      (missing ssh slot, dead session, unreachable/garbage table).
 */
/// <reference types="jest" />
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { runLcosCliCommands } from '../lcosCli';
import type { CliResult } from '../lcosCli';
import type { ActionContext } from './types';
import {
  NO_SSH_SLOT_ERROR,
  WLC_TABLE_PATHS,
  WLC_WLAN_ACTIONS,
  parseLcosDirATable,
  parseWlcAssignments,
  parseWlcLogicalNetworks,
  parseWlcRadioProfiles,
  wlanWlcRead,
} from './wlanWlc';
import type { LcosDirATable, WlcWlanReadDetails } from './wlanWlc';

// The CLI transport is the only impure edge in this module: mock it and serve the
// real fixture text back as `dir -a` output (stripCommandEcho is a passthrough —
// the committed fixtures are already chrome-stripped console captures).
jest.mock('../lcosCli', () => ({
  runLcosCliCommands: jest.fn(),
  stripCommandEcho: (raw: string) => raw,
}));
const mockRun = runLcosCliCommands as unknown as jest.Mock;

const FIXTURE_DIR = join(__dirname, '..', '..', 'test', 'fixtures', 'wlc');
const fixture = (name: string): string => readFileSync(join(FIXTURE_DIR, name), 'utf8');

// --- parsed fixtures (the module-level source of every golden) ----------------------
const netTable = parseLcosDirATable(fixture('network-profiles.txt'));
const encTable = parseLcosDirATable(fixture('encryption-profiles.txt'));
const radioTable = parseLcosDirATable(fixture('radioprofiles.txt'));
const chanTable = parseLcosDirATable(fixture('channel-profiles.txt'));
const commonTable = parseLcosDirATable(fixture('commonprofiles.txt'));
const apTable = parseLcosDirATable(fixture('accesspoints.txt'));
const radTable = parseLcosDirATable(fixture('radius-server-profiles.txt'));
const grpTable = parseLcosDirATable(fixture('config-assignment-groups.txt'));

const networks = parseWlcLogicalNetworks(netTable, encTable);
const radios = parseWlcRadioProfiles(radioTable);
const assignments = parseWlcAssignments(apTable, commonTable, grpTable);

// --- 1. table paths ----------------------------------------------------------------
describe('WLC_TABLE_PATHS', () => {
  it('equals the cliTableRows-relative paths from CAPTURE-NOTES.md exactly', () => {
    expect(WLC_TABLE_PATHS).toEqual({
      networkProfiles: 'WLAN-Management/AP-Configuration/Network-Profiles',
      radioProfiles: 'WLAN-Management/AP-Configuration/Radioprofiles',
      channelProfiles: 'WLAN-Management/AP-Configuration/Channel-Profiles',
      commonprofiles: 'WLAN-Management/AP-Configuration/Commonprofiles',
      accesspoints: 'WLAN-Management/AP-Configuration/Accesspoints',
      encryptionProfiles: 'WLAN-Management/AP-Configuration/Encryption-Profiles',
      configAssignmentGroups: 'WLAN-Management/AP-Configuration/Config-Assignment-Groups',
      radiusServerProfiles: 'WLAN-Management/RADIUS-Server-Profiles',
    });
  });
});

// --- 2. low-level dir -a table parsing ---------------------------------------------
describe('parseLcosDirATable — [N] header derivation + fixture quirks', () => {
  it('derives 46 columns from the Network-Profiles [N] legend, not an assumption', () => {
    expect(netTable.cols).toHaveLength(46);
    expect(netTable.cols[0]).toBe('Name');
    expect(netTable.cols[1]).toBe('SSID');
    expect(netTable.cols[45]).toBe('Management-Rate');
  });

  it('returns exactly the 12 data rows — chrome lines never leak in as rows', () => {
    expect(netTable.rows).toHaveLength(12);
    for (const r of netTable.rows) {
      expect(r[0]).not.toBe('Name'); // header row not returned as data
      expect(r[0]).not.toMatch(/^\[\d+\.\d+\./); // OID banner not returned as data
      expect(r[0]).not.toMatch(/^\[\d+\]$/); // legend row not returned as data
    }
  });

  it('handles the stray [248] legend marker in Commonprofiles (14 columns, display order)', () => {
    expect(commonTable.cols).toHaveLength(14);
    // The [248] marker sits between [10] and [11] — it labels Wireless-IDS-Profile.
    expect(commonTable.cols[9]).toBe('Wireless-IDS-Profile');
    expect(commonTable.cols[10]).toBe('Event-Timeout');
  });

  it('preserves the LCOS "5Ghz-Channels" spelling verbatim (quirk, no normalization)', () => {
    expect(chanTable.cols).toEqual(['Name', '2.4GHz-Channels', '5Ghz-Channels', '6Ghz-Channels']);
  });

  it('slices the short trailing row of RADIUS-Server-Profiles (284 of 314 chars)', () => {
    expect(radTable.rows).toHaveLength(5);
    expect(radTable.rows[4][0]).toBe('RADIUS_CAMPUS');
    expect(radTable.rows[4][10]).toBe('RADIUS'); // Account-Protocol survives the short row
    expect(radTable.rows[4][11]).toBe(''); // Backup column past end of line → ''
  });

  it('slices the short trailing row of Radioprofiles (508 of 600 chars)', () => {
    expect(radioTable.rows).toHaveLength(1);
    expect(radioTable.rows[0][16]).toBe('2'); // Mgmt-VLAN-Id
    expect(radioTable.rows[0][25]).toBe(''); // Module-3-Target-EIRP past end of line
  });

  it('accepts a valid empty table (banner+header+legend+separator, 0 rows)', () => {
    expect(grpTable.cols).toHaveLength(7);
    expect(grpTable.rows).toHaveLength(0);
    expect(grpTable.cols[0]).toBe('Name');
  });

  it('throws on input that is not dir -a output (no OID banner)', () => {
    expect(() => parseLcosDirATable('garbage\nnot a table')).toThrow(/OID banner/);
  });
});

// --- 3a. logical networks ------------------------------------------------------------
describe('parseWlcLogicalNetworks', () => {
  it('parses 12 networks keyed by profile Name (unique) with rawName = SSID', () => {
    expect(networks).toHaveLength(12);
    expect(networks.map((n) => n.name)).toEqual([
      'CORPNETS_24GHZ', 'CORPNETS_5GHZ_WPA2', 'CORPNETS_5GHZ_WPA3', 'CORPNETS_6GHZ',
      'PRINTSRV_24GHZ', 'DEV_24GHZ', 'MEDIAFLOW_5GHZ', 'CALL_5GHZ',
      'BRANCH_6GHZ', 'BRANCH_5GHZ', 'VISIT_5GHZ', 'CIVICNET_24GHZ',
    ]);
    // SSIDs are NOT unique (SampleNET appears on two profiles) — hence the
    // name=Name / rawName=SSID split pinned in the task brief.
    expect(networks.filter((n) => n.rawName === 'SampleNET').map((n) => n.name))
      .toEqual(['CORPNETS_24GHZ', 'CORPNETS_5GHZ_WPA2']);
    expect(networks.filter((n) => n.rawName === 'SampleNET_Office')).toHaveLength(2);
  });

  it('golden: CORPNETS_24GHZ full row', () => {
    const n = networks.find((x) => x.name === 'CORPNETS_24GHZ')!;
    expect(n).toMatchObject({
      name: 'CORPNETS_24GHZ',
      enabled: true, // Operating=Yes
      hidden: 'no', // SSID-Broadcast=Yes ⇒ not hidden
      bands: ['2.4'], // Radio-Band=2.4GHz
      vlanMode: 'tagged',
      vlanId: 20,
      tunnelMode: 'local', // Connect-SSID-to=LAN
      security: 'enterprise', // Encryption-Profiles.CORPNETS_24GHZ = 802.11i-WPA-802.1x
      wpaVersions: ['wpa3'],
      radiusProfile: 'RADIUS_CAMPUS',
      clientIsolation: false, // Inter-Station-Traffic=Yes ⇒ stations may talk
      maxClients: 0, // LCOS reports 0 for "no limit" — passed through faithfully
      minRssi: 0,
      disassocRssi: 0,
      timeframe: null, // Timeframe='' ⇒ null
      rawName: 'SampleNET',
    });
  });

  it('golden: CALL_5GHZ is disabled (Operating=No)', () => {
    const n = networks.find((x) => x.name === 'CALL_5GHZ')!;
    expect(n.enabled).toBe(false);
    expect(n.security).toBe('enterprise');
    expect(n.wpaVersions).toEqual(['wpa2']);
    expect(n.vlanId).toBe(35);
  });

  it('golden: VISIT_5GHZ is open via Enhanced-Open-Transitional and isolated', () => {
    const n = networks.find((x) => x.name === 'VISIT_5GHZ')!;
    expect(n.security).toBe('open');
    expect(n.wpaVersions).toEqual(['wpa2']); // the open profile still carries WPA2
    expect(n.clientIsolation).toBe(true); // Inter-Station-Traffic=No
    expect(n.rawName).toBe('SampleNET_Gast');
  });

  it('golden: combo WPA2/3 normalizes to [wpa2, wpa3] (CORPNETS_5GHZ_WPA2)', () => {
    const n = networks.find((x) => x.name === 'CORPNETS_5GHZ_WPA2')!;
    expect(n.wpaVersions).toEqual(['wpa2', 'wpa3']);
  });

  it('golden: CIVICNET_24GHZ keeps the case-sensitive public SSID verbatim', () => {
    const n = networks.find((x) => x.name === 'CIVICNET_24GHZ')!;
    expect(n.rawName).toBe('mustertown.example.net');
    expect(n.vlanId).toBe(55);
    expect(n.security).toBe('open');
  });

  it('vendorExt captures every unmapped column and never the secret Key', () => {
    for (const n of networks) {
      expect(n.vendorExt).not.toHaveProperty('Key');
      expect(n.vendorExt).not.toHaveProperty('Name');
      expect(n.vendorExt).not.toHaveProperty('SSID');
      expect(n.vendorExt).not.toHaveProperty('Encryption-Profile');
    }
    // 46 columns − 15 canonically mapped − Key (secret) = 30 vendor entries.
    const n = networks.find((x) => x.name === 'CORPNETS_24GHZ')!;
    expect(Object.keys(n.vendorExt)).toHaveLength(30);
    expect(n.vendorExt['STBC-activated']).toBe('Yes');
    expect(n.vendorExt['LDPC-activated']).toBe('Yes');
    expect(n.vendorExt['IEEE802.11u-Network-Profile']).toBe('SAMPLE_PRIVATE');
    expect(n.vendorExt['Convert-to-Unicast']).toBe('DHCP,Multicast');
    expect(n.vendorExt['MLO-Mode']).toBe('Auto');
  });

  it('a dangling Encryption-Profile reference degrades to null/[] (no throw)', () => {
    const net: LcosDirATable = {
      cols: ['Name', 'SSID', 'Operating', 'Encryption-Profile'],
      rows: [['DANGLING', 'SomeSSID', 'Yes', 'NO_SUCH_PROFILE']],
    };
    const [n] = parseWlcLogicalNetworks(net, { cols: [], rows: [] });
    expect(n.name).toBe('DANGLING');
    expect(n.security).toBeNull();
    expect(n.wpaVersions).toEqual([]);
  });
});

// --- 3b. radio profiles ---------------------------------------------------------------
describe('parseWlcRadioProfiles', () => {
  it('golden: the single PHY_WIFI6 profile', () => {
    expect(radios).toHaveLength(1);
    expect(radios[0]).toMatchObject({
      name: 'PHY_WIFI6',
      country: 'Germany',
      channelProfile: 'WIFI_OPTIMAL_CH',
      mgmtVlanId: 2,
      clientSteering: 'Client-Management', // passed through — canonical vocabulary is the mapper's job
      txPower: 'auto', // all Module-*-Target-EIRP empty ⇒ device default
      bandsEnabled: ['2.4', '5', '6'], // 11gnax-mixed / Auto / Auto
      rawName: 'PHY_WIFI6',
    });
  });

  it('radio vendorExt holds the 15 unmapped columns (no Mode/EIRP/Steering leakage)', () => {
    const v = radios[0].vendorExt;
    expect(Object.keys(v)).toHaveLength(15);
    expect(v['Subbands']).toBe('Band-1+2');
    expect(v['Subbands-6GHz']).toBe('Band-5');
    expect(v['DTIM-Period']).toBe('1');
    expect(v['Preferred-Band']).toBe('5GHz');
    expect(v['Adaptive-RF-Optimization']).toBe('No');
    expect(v).not.toHaveProperty('Module-1-Target-EIRP');
    expect(v).not.toHaveProperty('2.4GHz-Mode');
    expect(v).not.toHaveProperty('Client-Steering');
    expect(v).not.toHaveProperty('Mgmt-VLAN-Id');
  });
});

// --- 3c. assignments --------------------------------------------------------------------
describe('parseWlcAssignments', () => {
  it('emits one "ap" assignment per Accesspoints row and NO "default" entries while Config-Assignment-Groups is empty (pinned)', () => {
    expect(assignments).toHaveLength(5);
    expect(assignments.every((a) => a.targetType === 'ap')).toBe(true);
  });

  it('golden: AP_Wohnzimmer joins through SAMPLE_WLAN_24_5_6GHZ (11 SSID refs)', () => {
    const a = assignments.find((x) => x.targetLabel === 'AP_Wohnzimmer')!;
    expect(a.targetRef).toBe('001122334455');
    expect(a.profileName).toBe('SAMPLE_WLAN_24_5_6GHZ');
    expect(a.radioProfileName).toBe('PHY_WIFI6');
    expect(a.apActive).toBe(true);
    expect(a.ssidRefs).toEqual([
      'CORPNETS_24GHZ', 'CORPNETS_5GHZ_WPA2', 'CORPNETS_5GHZ_WPA3', 'CORPNETS_6GHZ',
      'DEV_24GHZ', 'MEDIAFLOW_5GHZ', 'CALL_5GHZ', 'BRANCH_6GHZ', 'BRANCH_5GHZ',
      'VISIT_5GHZ', 'CIVICNET_24GHZ',
    ]);
  });

  it('splits the comma-space Networks list (NOGUEST profile ⇒ 8 refs, no GUEST)', () => {
    const a = assignments.find((x) => x.targetLabel === 'AP_Alex')!;
    expect(a.profileName).toBe('SAMPLE_WLAN_24_5GHZ_NOGUEST');
    expect(a.ssidRefs).toHaveLength(8);
    expect(a.ssidRefs).not.toContain('VISIT_5GHZ');
    expect(a.ssidRefs).not.toContain('CIVICNET_24GHZ');
  });

  it('every AP row resolves through Commonprofiles to PHY_WIFI6 and is active', () => {
    for (const a of assignments) {
      expect(a.radioProfileName).toBe('PHY_WIFI6');
      expect(a.apActive).toBe(true);
    }
  });

  it('a populated Config-Assignment-Groups table yields "default" entries', () => {
    const common: LcosDirATable = {
      cols: ['Name', 'Networks', 'AP-Parameters'],
      rows: [['GRP1', 'A, B', 'PHY_X']],
    };
    const groups: LcosDirATable = {
      cols: ['Name', 'Profile'],
      rows: [['DEFAULTGRP', 'GRP1']],
    };
    const out = parseWlcAssignments(
      { cols: ['MAC-Address', 'Name', 'Profile', 'Operating'], rows: [] },
      common,
      groups,
    );
    expect(out).toHaveLength(1);
    expect(out[0]).toMatchObject({
      targetType: 'default',
      targetRef: 'DEFAULTGRP',
      profileName: 'GRP1',
      ssidRefs: ['A', 'B'],
      radioProfileName: 'PHY_X',
      apActive: true,
    });
  });
});

// --- 4. handler end-to-end (mocked CLI, fixture-backed) --------------------------------
const TABLE_FILES: [keyof typeof WLC_TABLE_PATHS, string][] = [
  ['networkProfiles', 'network-profiles.txt'],
  ['radioProfiles', 'radioprofiles.txt'],
  ['channelProfiles', 'channel-profiles.txt'],
  ['commonprofiles', 'commonprofiles.txt'],
  ['accesspoints', 'accesspoints.txt'],
  ['encryptionProfiles', 'encryption-profiles.txt'],
  ['configAssignmentGroups', 'config-assignment-groups.txt'],
  ['radiusServerProfiles', 'radius-server-profiles.txt'],
];

function ctxWithSsh(): ActionContext {
  const sshCreds = { username: 'root', password: 'fixture-test' };
  const creds = { slots: { ssh: sshCreds } };
  return {
    address: '10.99.0.20',
    sshPort: 22,
    credentials: creds,
    terminalPool: {},
  } as unknown as ActionContext;
}

/** Runs the handler against all eight fixture tables; returns the payload. */
async function runHappyPath(): Promise<WlcWlanReadDetails> {
  const results: CliResult[] = [];
  for (const [key, file] of TABLE_FILES) {
    // cd raw must satisfy cdReached(): "/Setup/<path>" followed by the prompt.
    results.push({ raw: `cd /Setup/${WLC_TABLE_PATHS[key]}\r\n>`, completed: true });
    results.push({ raw: fixture(file), completed: true });
  }
  mockRun.mockResolvedValue(results);
  const result = await wlanWlcRead.execute(ctxWithSsh(), {});
  expect(result.success).toBe(true);
  return result.details as WlcWlanReadDetails;
}

beforeEach(() => {
  mockRun.mockReset();
});

describe('wlan.wlc.read — handler', () => {
  it('happy path: full WlcWlanReadDetails from the eight fixture tables, no warnings', async () => {
    const details = await runHappyPath();
    expect(details.warnings).toEqual([]);
    expect(details.capturedAt).toMatch(/^\d{4}-\d{2}-\d{2}T/);
    expect(details.logicalNetworks).toHaveLength(12);
    expect(details.radioProfiles).toHaveLength(1);
    expect(details.assignments).toHaveLength(5);

    // Raw matrices: [header, ...data rows], secret columns dropped.
    expect(details.channelProfiles).toHaveLength(3);
    expect(details.channelProfiles[0]).toEqual(['Name', '2.4GHz-Channels', '5Ghz-Channels', '6Ghz-Channels']);
    expect(details.channelProfiles[2]).toEqual([
      'WIFI_OPTIMAL_CH', '1,5,9,13', '36,40,44,48,52,56,60,64,100,104,108,112', '15',
    ]);
    expect(details.wlanProfiles).toHaveLength(6);
    expect(details.wlanProfiles[0]).toHaveLength(14);
    expect(details.wlanProfiles[0][9]).toBe('Wireless-IDS-Profile'); // the [248] column
    expect(details.radiusProfiles).toHaveLength(6);
    expect(details.radiusProfiles[0]).toEqual([
      'Name', 'Access-IP', 'Access-Port', 'Access-Loopback', 'Access-Protocol',
      'Account-IP', 'Account-Port', 'Account-Loopback', 'Account-Protocol', 'Backup',
    ]);
    expect(details.radiusProfiles[1]).toEqual([
      'RADIUS_DC', '10.99.0.15', '1812', 'NET_MANAGEMENT', 'RADIUS',
      '0.0.0.0', '1813', '', 'RADIUS', 'RADIUS_DC_ALEX',
    ]);
    // Encryption join reached through the handler too.
    expect(details.logicalNetworks[0].security).toBe('enterprise');
  });

  it('batches all eight tables in ONE CLI session (16 commands, cd+dir pairs)', async () => {
    await runHappyPath();
    expect(mockRun).toHaveBeenCalledTimes(1);
    const [pool, opts, commands] = mockRun.mock.calls[0] as [unknown, Record<string, unknown>, string[]];
    expect(commands).toHaveLength(16);
    expect(commands[0]).toBe('cd /Setup/WLAN-Management/AP-Configuration/Network-Profiles');
    expect(commands[1]).toBe('dir -a');
    expect(commands[14]).toBe('cd /Setup/WLAN-Management/RADIUS-Server-Profiles');
    expect(commands[15]).toBe('dir -a');
    expect(opts).toMatchObject({ host: '10.99.0.20', port: 22 });
    // Wide PTY: the widest table (Accesspoints) is 1967 chars on one line in the
    // fixtures — the session must request enough width to keep rows un-wrapped.
    expect(opts.cols as number).toBeGreaterThanOrEqual(1967);
  });

  it('security: no passphrase sentinel, no Key column, no masked-secret values in the payload', async () => {
    const details = await runHappyPath();
    const json = JSON.stringify(details);
    expect(json).not.toMatch(/REDACTED-PSK|passphrase/i);
    expect(json).not.toContain('"Key"'); // never a vendorExt key or matrix header cell
    expect(json).not.toContain('Access-Secret');
    expect(json).not.toContain('Account-Secret');
    for (const n of details.logicalNetworks) {
      expect(n.vendorExt).not.toHaveProperty('Key');
    }
    // The device-masked "*" secrets are gone with their dropped columns.
    expect(JSON.stringify(details.radiusProfiles)).not.toContain('*');
  });

  it('drops a synthetic unmasked Key value (canary never reaches the payload)', () => {
    const net: LcosDirATable = {
      cols: ['Name', 'SSID', 'Operating', 'Encryption-Profile', 'Key'],
      rows: [['CANARY_NET', 'CanarySSID', 'Yes', 'CANARY_ENC', 'REDACTED-PSK-CANARY']],
    };
    const [n] = parseWlcLogicalNetworks(net, { cols: [], rows: [] });
    expect(n.name).toBe('CANARY_NET');
    expect(n.vendorExt).not.toHaveProperty('Key');
    expect(JSON.stringify(n)).not.toMatch(/REDACTED-PSK-CANARY/);
  });

  it('missing ssh slot → NO_SSH_SLOT_ERROR, no CLI call', async () => {
    const ctx = { address: '10.99.0.20', credentials: {} } as unknown as ActionContext;
    const result = await wlanWlcRead.execute(ctx, {});
    expect(result.success).toBe(false);
    expect(result.error).toBe(NO_SSH_SLOT_ERROR);
    expect(mockRun).not.toHaveBeenCalled();
  });

  it('dead CLI session → success with all families empty + warnings (batch contract, no throw)', async () => {
    mockRun.mockRejectedValue(new Error('connect EHOSTUNREACH'));
    const result = await wlanWlcRead.execute(ctxWithSsh(), {});
    expect(result.success).toBe(true);
    const details = result.details as WlcWlanReadDetails;
    expect(details.logicalNetworks).toEqual([]);
    expect(details.radioProfiles).toEqual([]);
    expect(details.assignments).toEqual([]);
    expect(details.channelProfiles).toEqual([]);
    expect(details.wlanProfiles).toEqual([]);
    expect(details.radiusProfiles).toEqual([]);
    expect(details.warnings.length).toBeGreaterThan(0);
    expect(details.warnings.join(' ')).toMatch(/EHOSTUNREACH/);
  });

  it('one unreachable table → [] for its families + a warning naming the table path; others intact', async () => {
    const results: CliResult[] = [];
    for (const [key, file] of TABLE_FILES) {
      if (key === 'encryptionProfiles') {
        // cd target does not match the requested table → cdReached() fails.
        results.push({ raw: 'cd /Setup/WLAN-Management/Nonexistent\r\n>', completed: true });
        results.push({ raw: '', completed: true });
      } else {
        results.push({ raw: `cd /Setup/${WLC_TABLE_PATHS[key]}\r\n>`, completed: true });
        results.push({ raw: fixture(file), completed: true });
      }
    }
    mockRun.mockResolvedValue(results);
    const result = await wlanWlcRead.execute(ctxWithSsh(), {});
    expect(result.success).toBe(true);
    const details = result.details as WlcWlanReadDetails;
    expect(details.warnings).toHaveLength(1);
    expect(details.warnings[0]).toContain('Encryption-Profiles');
    expect(details.logicalNetworks).toHaveLength(12); // networks still parse…
    expect(details.logicalNetworks[0].security).toBeNull(); // …but the encryption join is empty
    expect(details.radioProfiles).toHaveLength(1);
  });

  it('garbage table output → parse failure degrades to [] + warning (no throw)', async () => {
    const results: CliResult[] = [];
    for (const [key, file] of TABLE_FILES) {
      results.push({ raw: `cd /Setup/${WLC_TABLE_PATHS[key]}\r\n>`, completed: true });
      results.push({
        raw: key === 'channelProfiles' ? 'Sorry, no such directory' : fixture(file),
        completed: true,
      });
    }
    mockRun.mockResolvedValue(results);
    const result = await wlanWlcRead.execute(ctxWithSsh(), {});
    expect(result.success).toBe(true);
    const details = result.details as WlcWlanReadDetails;
    expect(details.channelProfiles).toEqual([]);
    expect(details.warnings).toHaveLength(1);
    expect(details.warnings[0]).toContain('Channel-Profiles');
    expect(details.logicalNetworks).toHaveLength(12);
  });
});

// --- 5. descriptor + registration --------------------------------------------------------
describe('action descriptor', () => {
  it('wlan.wlc.read — Wireless module, read risk, 120 s timeout, empty inputSchema', () => {
    expect(wlanWlcRead.id).toBe('wlan.wlc.read');
    expect(wlanWlcRead.module).toBe('Wireless');
    expect(wlanWlcRead.riskLevel).toBe('read');
    expect(wlanWlcRead.deviceCount).toBe(1);
    expect(wlanWlcRead.timeoutMs).toBe(120_000);
    expect(wlanWlcRead.inputSchema).toEqual({});
    expect(WLC_WLAN_ACTIONS).toContain(wlanWlcRead);
  });

  it('is registered in ALL_ACTIONS (registry)', () => {
    // registry.ts pulls the whole plugin — require() inside the test so an import-
    // chain failure fails this test only, not the whole file.
    const { getAction } = require('./registry') as {
      getAction: (id: string) => { id: string; module: string; riskLevel: string } | undefined;
    };
    const action = getAction('wlan.wlc.read');
    expect(action?.id).toBe('wlan.wlc.read');
    expect(action?.module).toBe('Wireless');
    expect(action?.riskLevel).toBe('read');
  });
});