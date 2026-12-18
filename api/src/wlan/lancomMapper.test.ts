/**
 * LANCOM WLC mapper tests (SSID phase 0, Task 4).
 *
 * Row samples are inline minimal literals DERIVED FROM the WLC01 captures
 * 2026-12-18; canonical fixtures live at
 * plugins/lancom-lcos/test/fixtures/wlc/ (kept out of the api package to
 * avoid cross-package coupling). Values reflect what the Task 2 parser
 * (plugins/lancom-lcos/src/actions/wlanWlc.ts) emits for those fixture rows.
 */

import {
  mapWlcReadDetails,
  type WlcAssignment,
  type WlcLogicalNetwork,
  type WlcRadioProfile,
  type WlcWlanReadDetails,
} from './lancomMapper';
import { wlanVendorSsidId, type WlanConfigSnapshot } from './types';

const DEVICE_ID = 'dev-wlc01';
const CAPTURED_AT = '2026-12-18T13:42:00.000Z'; // WLC01 capture session, 2026-12-18

// --- Samples derived from the WLC01 captures -------------------------------
// Network-Profiles rows INTRANET_24GHZ / INTRANET_5GHZ_WPA2 / INTRANET_5GHZ_WPA3,
// joined against Encryption-Profiles (802.11i-WPA-802.1x; WPA3 / WPA2/3 labels).

const NET_24: WlcLogicalNetwork = {
  name: 'INTRANET_24GHZ',
  enabled: true, // Operating 'Yes'
  hidden: 'no', // SSID-Broadcast 'Yes'
  bands: ['2.4'], // Radio-Band '2.4GHz'
  vlanMode: 'tagged',
  vlanId: 20,
  tunnelMode: 'local', // Connect-SSID-to 'LAN'
  security: 'enterprise', // Encryption-Profile INTRANET_24GHZ → 802.11i-WPA-802.1x
  wpaVersions: ['wpa3'], // WPA-Version 'WPA3'
  radiusProfile: 'RADIUS_UNM_HQ',
  clientIsolation: false, // Inter-Station-Traffic 'Yes'
  maxClients: 0, // Max-Stations '0'
  minRssi: 0, // Min-Client-Strength '0'
  disassocRssi: 0, // Min-Client-Disassoc-Strength '0'
  timeframe: null, // Timeframe empty in capture
  rawName: 'KirgusNET', // SSID column — broadcast name, NOT unique
  // Subset of the unmapped vendor columns of the capture row.
  vendorExt: { 'Continuation-Time': '9999', 'Min-Tx-Rate': 'Auto' },
};

const NET_WPA2: WlcLogicalNetwork = {
  ...NET_24,
  name: 'INTRANET_5GHZ_WPA2',
  bands: ['5'],
  wpaVersions: ['wpa2', 'wpa3'], // device label 'WPA2/3' (slash form)
  // radiusProfile stays 'RADIUS_UNM_HQ' — same backend as NET_24.
};

const NET_WPA3: WlcLogicalNetwork = {
  ...NET_24,
  name: 'INTRANET_5GHZ_WPA3',
  bands: ['5'],
  radiusProfile: 'RADIUS_HQ', // different RADIUS backend — case-distinct anchor
  rawName: 'KIRGUSNET', // case-distinct broadcast spelling
};

const RADIO: WlcRadioProfile = {
  name: 'PHY_WIFI6',
  country: 'Germany',
  channelProfile: 'WIFI_OPTIMAL_CH',
  mgmtVlanId: 2,
  clientSteering: 'Client-Management',
  txPower: 'auto', // no Module-*-Target-EIRP columns in the capture
  bandsEnabled: ['2.4', '5', '6'], // 11gnax-mixed / Auto / Auto
  rawName: 'PHY_WIFI6',
  // Subset of the unmapped vendor columns of the capture row.
  vendorExt: { Subbands: 'Band-1+2', QoS: 'Yes', 'Mgmt-VLAN-Mode': 'untagged' },
};

// Commonprofiles KIRGUS_WLAN_24_5_6GHZ — Networks lists 11 logical-network
// NAMES in the capture; truncated here to the first three. AP-Parameters →
// radioProfileName.
const KIRGUS_SSID_REFS = ['INTRANET_24GHZ', 'INTRANET_5GHZ_WPA2', 'INTRANET_5GHZ_WPA3'];

const ASSIGN_AP: WlcAssignment = {
  targetType: 'ap',
  targetRef: '00a0577f7e51', // Accesspoints MAC-Address
  targetLabel: 'AP_Wohnzimmer', // Accesspoints Name
  profileName: 'KIRGUS_WLAN_24_5_6GHZ', // Accesspoints Profile
  ssidRefs: [...KIRGUS_SSID_REFS],
  radioProfileName: 'PHY_WIFI6',
  apActive: true, // Operating 'Yes'
};

// Config-Assignment-Groups is EMPTY in the WLC01 capture (valid empty table);
// this row exercises the parser's documented 'default' shape (one entry per
// group row, apActive pinned true).
const ASSIGN_DEFAULT: WlcAssignment = {
  targetType: 'default',
  targetRef: 'DEFAULT',
  targetLabel: null,
  profileName: 'KIRGUS_WLAN_24_5_6GHZ',
  ssidRefs: [...KIRGUS_SSID_REFS],
  radioProfileName: 'PHY_WIFI6',
  apActive: true,
};

function details(over: Partial<WlcWlanReadDetails> = {}): WlcWlanReadDetails {
  return {
    capturedAt: CAPTURED_AT,
    logicalNetworks: [NET_24, NET_WPA2, NET_WPA3],
    radioProfiles: [RADIO],
    assignments: [ASSIGN_AP, ASSIGN_DEFAULT],
    // Raw matrices pass through untouched — the mapper ignores them.
    // (CAPTURE-NOTES: device column spelling is '5Ghz', lowercase h.)
    channelProfiles: [
      ['Name', '2.4GHz-Channels', '5Ghz-Channels', '6Ghz-Channels'],
      ['DEFAULT', '', '', ''],
    ],
    wlanProfiles: [],
    radiusProfiles: [],
    warnings: [],
    ...over,
  };
}

describe('mapWlcReadDetails', () => {
  it('maps every family onto the canonical snapshot (happy path)', () => {
    const snap = mapWlcReadDetails(DEVICE_ID, details());

    expect(snap.deviceId).toBe(DEVICE_ID);
    expect(snap.source).toBe('wlan.wlc.read');
    expect(snap.capturedAt).toBe(CAPTURED_AT);

    // Field-for-field record equality — WlanSsidRecord mirrors the Task 3
    // wlan_ssids columns (minus id/deviceId/timestamps).
    expect(snap.ssids[0]).toEqual({
      vendorSsidId: 'wlan:lancom-lcos:logical-network:INTRANET_24GHZ',
      name: 'INTRANET_24GHZ',
      enabled: true,
      hidden: 'no',
      bands: ['2.4'],
      vlanMode: 'tagged',
      vlanId: 20,
      tunnelMode: 'local',
      security: 'enterprise',
      wpaVersions: ['wpa3'],
      radiusProfile: 'RADIUS_UNM_HQ',
      clientIsolation: false,
      maxClients: 0,
      minRssi: 0,
      disassocRssi: 0,
      timeframe: null,
      rawName: 'KirgusNET',
      vendorExt: { 'Continuation-Time': '9999', 'Min-Tx-Rate': 'Auto' },
    });

    expect(snap.ssids.map((s) => s.vendorSsidId)).toEqual([
      'wlan:lancom-lcos:logical-network:INTRANET_24GHZ',
      'wlan:lancom-lcos:logical-network:INTRANET_5GHZ_WPA2',
      'wlan:lancom-lcos:logical-network:INTRANET_5GHZ_WPA3',
    ]);

    expect(snap.radioProfiles).toHaveLength(1);
    expect(snap.radioProfiles[0]).toEqual({
      name: 'PHY_WIFI6',
      country: 'Germany',
      channelProfile: 'WIFI_OPTIMAL_CH',
      mgmtVlanId: 2,
      clientSteering: 'Client-Management',
      txPower: 'auto',
      bandsEnabled: ['2.4', '5', '6'],
      rawName: 'PHY_WIFI6',
      vendorExt: { Subbands: 'Band-1+2', QoS: 'Yes', 'Mgmt-VLAN-Mode': 'untagged' },
    });

    // AP assignment — ssidRefs converted from logical-network NAMES to
    // ordered vendorSsidIds (spec §5 identity convention).
    expect(snap.assignments[0]).toEqual({
      targetType: 'ap',
      targetRef: '00a0577f7e51',
      targetLabel: 'AP_Wohnzimmer',
      profileName: 'KIRGUS_WLAN_24_5_6GHZ',
      ssidRefs: [
        'wlan:lancom-lcos:logical-network:INTRANET_24GHZ',
        'wlan:lancom-lcos:logical-network:INTRANET_5GHZ_WPA2',
        'wlan:lancom-lcos:logical-network:INTRANET_5GHZ_WPA3',
      ],
      radioProfileName: 'PHY_WIFI6',
      apActive: true,
    });

    // Site-default row (Config-Assignment-Groups semantics) passes through.
    expect(snap.assignments[1]).toEqual({
      targetType: 'default',
      targetRef: 'DEFAULT',
      targetLabel: null,
      profileName: 'KIRGUS_WLAN_24_5_6GHZ',
      ssidRefs: [
        'wlan:lancom-lcos:logical-network:INTRANET_24GHZ',
        'wlan:lancom-lcos:logical-network:INTRANET_5GHZ_WPA2',
        'wlan:lancom-lcos:logical-network:INTRANET_5GHZ_WPA3',
      ],
      radioProfileName: 'PHY_WIFI6',
      apActive: true,
    });
  });

  it('keeps vendorSsidIds stable for identical input and distinct on rename (delete+add, not update)', () => {
    const first = mapWlcReadDetails(DEVICE_ID, details());
    const second = mapWlcReadDetails(DEVICE_ID, details());
    expect(second.ssids.map((s) => s.vendorSsidId)).toEqual(
      first.ssids.map((s) => s.vendorSsidId),
    );
    expect(second.assignments).toEqual(first.assignments);

    // A renamed network gets a new id — drift sees remove+add, never an
    // in-place "update" of the old identity.
    const renamed = mapWlcReadDetails(
      DEVICE_ID,
      details({ logicalNetworks: [{ ...NET_WPA2, name: 'INTRANET_5GHZ_WPA2_V2' }] }),
    );
    expect(renamed.ssids[0].vendorSsidId).toBe(
      'wlan:lancom-lcos:logical-network:INTRANET_5GHZ_WPA2_V2',
    );
    expect(renamed.ssids[0].vendorSsidId).not.toBe(
      'wlan:lancom-lcos:logical-network:INTRANET_5GHZ_WPA2',
    );
  });

  it('GOLDEN: KirgusNET and KIRGUSNET stay case-distinct records with distinct vendorSsidIds', () => {
    // Real WLC01 data carries BOTH spellings on different profiles with
    // different RADIUS backends (CAPTURE-NOTES.md: SSID names are
    // case-sensitive in production). Identity must never case-fold.
    const snap = mapWlcReadDetails(DEVICE_ID, details());

    const wpa2 = snap.ssids.find((s) => s.name === 'INTRANET_5GHZ_WPA2');
    const wpa3 = snap.ssids.find((s) => s.name === 'INTRANET_5GHZ_WPA3');
    expect(wpa2).toBeDefined();
    expect(wpa3).toBeDefined();
    expect(wpa2!.rawName).toBe('KirgusNET');
    expect(wpa3!.rawName).toBe('KIRGUSNET');
    expect(wpa2!.vendorSsidId).not.toBe(wpa3!.vendorSsidId);
    expect(wpa2!.radiusProfile).toBe('RADIUS_UNM_HQ');
    expect(wpa3!.radiusProfile).toBe('RADIUS_HQ');

    // Broadcast name is NOT the key: INTRANET_24GHZ shares rawName
    // 'KirgusNET' with INTRANET_5GHZ_WPA2 yet remains a distinct record.
    const net24 = snap.ssids.find((s) => s.name === 'INTRANET_24GHZ');
    expect(net24!.rawName).toBe('KirgusNET');
    expect(net24!.vendorSsidId).not.toBe(wpa2!.vendorSsidId);

    // Direct derivation check — no case folding at the id layer either.
    expect(wlanVendorSsidId('lancom-lcos', 'logical-network', 'KirgusNET')).toBe(
      'wlan:lancom-lcos:logical-network:KirgusNET',
    );
    expect(wlanVendorSsidId('lancom-lcos', 'logical-network', 'KirgusNET')).not.toBe(
      wlanVendorSsidId('lancom-lcos', 'logical-network', 'KIRGUSNET'),
    );
  });

  it('drops passphrase-like vendorExt keys defensively (parser strips; mapper asserts)', () => {
    const LEAK = 'DO-NOT-LEAK-42';
    const snap = mapWlcReadDetails(
      DEVICE_ID,
      details({
        logicalNetworks: [
          {
            ...NET_WPA2,
            vendorExt: {
              'Min-Tx-Rate': 'Auto',
              Key: LEAK,
              'Pre-Shared-Key': LEAK,
              'Access-Secret': LEAK,
            },
          },
        ],
      }),
    );

    expect(snap.ssids[0].vendorExt).toEqual({ 'Min-Tx-Rate': 'Auto' });
    expect(JSON.stringify(snap)).not.toContain(LEAK);
  });

  it('tolerates malformed/short rows — skips identity-less entries, never throws', () => {
    const junk = {
      capturedAt: CAPTURED_AT,
      logicalNetworks: [
        null,
        'garbage',
        { name: '' }, // no identity → skip
        { name: 'IOT_24GHZ', bands: 'not-an-array' }, // short but identified → defaults
        NET_WPA2,
      ],
      radioProfiles: [null, RADIO],
      assignments: [
        null,
        { targetType: 'ap', targetRef: '', profileName: 'X' }, // no targetRef → skip
        {
          targetType: 'ap',
          targetRef: '00a0577f7e51',
          profileName: 'KIRGUS_WLAN_24_5_6GHZ',
          ssidRefs: ['GHOST_NET', '', 42], // dangling name converts; junk refs drop
        },
      ],
      channelProfiles: [],
      wlanProfiles: [],
      radiusProfiles: [],
      warnings: [],
    } as unknown as WlcWlanReadDetails;

    let snap: WlanConfigSnapshot | undefined;
    expect(() => {
      snap = mapWlcReadDetails(DEVICE_ID, junk);
    }).not.toThrow();

    expect(snap!.ssids.map((s) => s.name)).toEqual(['IOT_24GHZ', 'INTRANET_5GHZ_WPA2']);
    // Short row: identity present, fields missing → fail-closed defaults.
    expect(snap!.ssids[0]).toMatchObject({
      name: 'IOT_24GHZ',
      vendorSsidId: 'wlan:lancom-lcos:logical-network:IOT_24GHZ',
      enabled: false,
      bands: [],
      rawName: '',
      vendorExt: {},
    });
    expect(snap!.radioProfiles).toHaveLength(1);
    expect(snap!.assignments).toHaveLength(1);
    expect(snap!.assignments[0].ssidRefs).toEqual([
      'wlan:lancom-lcos:logical-network:GHOST_NET',
    ]);
  });

  it('maps empty (and missing) families to empty arrays, never undefined', () => {
    const empty = mapWlcReadDetails(
      DEVICE_ID,
      details({ logicalNetworks: [], radioProfiles: [], assignments: [] }),
    );
    expect(empty.ssids).toEqual([]);
    expect(empty.radioProfiles).toEqual([]);
    expect(empty.assignments).toEqual([]);

    // Defensive: dispatch results are cast, not parsed — families can be absent.
    const missing = mapWlcReadDetails(DEVICE_ID, {
      capturedAt: CAPTURED_AT,
    } as unknown as WlcWlanReadDetails);
    expect(missing.ssids).toEqual([]);
    expect(missing.radioProfiles).toEqual([]);
    expect(missing.assignments).toEqual([]);
  });
});
