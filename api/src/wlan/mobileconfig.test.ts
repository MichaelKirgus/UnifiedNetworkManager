/**
 * Unit tests for SSID registry detection + rawName grouping (Task 2 — plan
 * 2026-12-18-wifi-mobileconfig).
 *
 * House style (cf. import.test.ts): jest.mock the db; fixture rows mirror the
 * STORED wlanSsids vocabulary of the committed WLC01 captures (LCOS 10.94) —
 * the values parseWlcLogicalNetworks + mapSsid actually write, NOT the raw CLI
 * text. No real DB, no network.
 *
 * ── Pinned vocabulary ───────────────────────────────────────────────────────
 * Source fixtures: plugins/lancom-lcos/test/fixtures/wlc/ (network-profiles.txt,
 * encryption-profiles.txt, radius-server-profiles.txt, CAPTURE-NOTES.md). The
 * stored shapes below were verified by running the plugin's own parser logic
 * (parseLcosDirATable + parseWlcLogicalNetworks + securityFrom +
 * wpaVersionsFrom) over the fixtures — see task-2-report.md.
 *
 *   stored `security`      ∈ {'open', 'wep', 'psk', 'enterprise', null}
 *                           (securityFrom: 802.11i-WPA-802.1x→'enterprise',
 *                            802.11i-WPA-PSK→'psk', Enhanced-Open[-Transitional]
 *                            →'open'; unknown/empty→null)
 *   stored `wpaVersions`   lowercase subsets of ['wpa2', 'wpa3']
 *                           (wpaVersionsFrom: device 'WPA2/3' → ['wpa2','wpa3'])
 *   stored `hidden`        ∈ {'yes', 'no', null} — INVERTED from the device's
 *                           SSID-Broadcast column (Broadcast=No ⇒ hidden 'yes')
 *   stored `radiusProfile` device RADIUS-Server-Profiles name or null
 *
 *   WLC01 network rows relevant here (name | rawName | security | wpaVersions
 *   | radiusProfile — all hidden 'no', SSID-Broadcast=Yes):
 *     INTRANET_24GHZ     | KirgusNET | 'enterprise' | ['wpa3']       | 'RADIUS_UNM_HQ'
 *     INTRANET_5GHZ_WPA2 | KirgusNET | 'enterprise' | ['wpa2','wpa3'] | 'RADIUS_UNM_HQ'
 *     INTRANET_5GHZ_WPA3 | KIRGUSNET | 'enterprise' | ['wpa3']       | 'RADIUS_HQ'
 *     INTRANET_6GHZ      | KIRGUSNET | 'enterprise' | ['wpa3']       | 'RADIUS_HQ'
 *     PRINTING_24GHZ     | KirgusNET_Printing | 'psk' | ['wpa2'] | 'RADIUS_HQ'
 *       ↑ 802.11i-WPA-PSK with Key masked '*' — the RADIUS_HQ entry is
 *         VESTIGIAL (LCOS consults RADIUS only for 802.1X networks).
 *     GUEST_5GHZ         | KirgusNET_Gast | 'open' | ['wpa2'] | 'RADIUS_HQ'
 *       ↑ Enhanced-Open-Transitional — the open profile still carries WPA2
 *         (pinned by the plugin's own wlanWlc.test.ts golden).
 *
 *   KIRGUSNET (all caps) uses RADIUS_HQ — network-profiles.txt is the source
 *   of truth; RADIUS_HQ_RALF appears only as RADIUS_HQ's Backup column in
 *   radius-server-profiles.txt (resolves the ledger's RADIUS_HQ vs
 *   RADIUS_HQ_RALF inconsistency).
 *
 * isUnmRadiusProfile pin: UNM's config provides NO authoritative WLC-profile-name
 * marker (searched api/src/radius/*, api/src/ca/serverCert*.ts — the only
 * UNM-RADIUS identity is the sidecar cert CN 'unm-radius', which is not a WLC
 * profile name). The fixture name RADIUS_UNM_HQ (10.37.1.31,
 * radius-server-profiles.txt) is therefore pinned as UNM's own RADIUS; every
 * other/unknown profile → false → eap-peap (safe default), per spec open
 * question #7.
 */

jest.mock('../db', () => {
  const findMany = jest.fn();
  return { db: { query: { wlanSsids: { findMany } } }, __mockFindMany: findMany };
});

import { detectSsidGroups, isUnmRadiusProfile } from './mobileconfig';

const { __mockFindMany: mockFindMany } = jest.requireMock('../db') as {
  __mockFindMany: jest.Mock;
};

// --- Fixture-shaped rows (stored wlanSsids shape; see header vocabulary) ----

interface Row {
  name: string;
  rawName: string | null;
  hidden: string | null;
  security: string | null;
  wpaVersions: string[] | null;
  radiusProfile: string | null;
}

const row = (over: Partial<Row> & Pick<Row, 'name'>): Row => ({
  rawName: 'TestNet',
  hidden: 'no',
  security: null,
  wpaVersions: [],
  radiusProfile: null,
  ...over,
});

// WLC01 capture rows, stored shape (header table above).
const NET_24: Row = row({
  name: 'INTRANET_24GHZ', rawName: 'KirgusNET',
  security: 'enterprise', wpaVersions: ['wpa3'], radiusProfile: 'RADIUS_UNM_HQ',
});
const NET_5GHZ_WPA2: Row = row({
  name: 'INTRANET_5GHZ_WPA2', rawName: 'KirgusNET',
  security: 'enterprise', wpaVersions: ['wpa2', 'wpa3'], radiusProfile: 'RADIUS_UNM_HQ',
});
const NET_5GHZ_WPA3: Row = row({
  name: 'INTRANET_5GHZ_WPA3', rawName: 'KIRGUSNET',
  security: 'enterprise', wpaVersions: ['wpa3'], radiusProfile: 'RADIUS_HQ',
});
const NET_6GHZ: Row = row({
  name: 'INTRANET_6GHZ', rawName: 'KIRGUSNET',
  security: 'enterprise', wpaVersions: ['wpa3'], radiusProfile: 'RADIUS_HQ',
});
const PRINTING: Row = row({
  name: 'PRINTING_24GHZ', rawName: 'KirgusNET_Printing',
  security: 'psk', wpaVersions: ['wpa2'], radiusProfile: 'RADIUS_HQ',
});
const GUEST: Row = row({
  name: 'GUEST_5GHZ', rawName: 'KirgusNET_Gast',
  security: 'open', wpaVersions: ['wpa2'], radiusProfile: 'RADIUS_HQ',
});

beforeEach(() => {
  mockFindMany.mockReset();
});

// --- isUnmRadiusProfile — pinned to the WLC01 capture ------------------------

describe('isUnmRadiusProfile', () => {
  it('is true only for UNM\'s own RADIUS profile (RADIUS_UNM_HQ)', () => {
    expect(isUnmRadiusProfile('RADIUS_UNM_HQ')).toBe(true);
  });

  it('is false for the capture\'s external RADIUS profiles', () => {
    // radius-server-profiles.txt: the non-UNM backends on WLC01.
    for (const p of ['RADIUS_HQ', 'RADIUS_HQ_RALF', 'RADIUS_INTERN', 'RADIUS_TEST']) {
      expect(isUnmRadiusProfile(p)).toBe(false);
    }
  });

  it('is false for null/empty/unknown — eap-peap is the safe default', () => {
    expect(isUnmRadiusProfile(null)).toBe(false);
    expect(isUnmRadiusProfile('')).toBe(false);
    expect(isUnmRadiusProfile('RADIUS_SOME_BRANCH')).toBe(false);
  });

  it('matches case-sensitively — a case-folded name is unknown', () => {
    expect(isUnmRadiusProfile('radius_unm_hq')).toBe(false);
    expect(isUnmRadiusProfile('RADIUS_UNM_hq')).toBe(false);
  });
});

// --- detectSsidGroups — grouping by rawName ----------------------------------

describe('detectSsidGroups: grouping', () => {
  it('collapses KirgusNET\'s two logical networks into ONE eap-tls group', async () => {
    mockFindMany.mockResolvedValue([NET_24, NET_5GHZ_WPA2]);
    const groups = await detectSsidGroups();
    expect(groups).toHaveLength(1);
    expect(groups[0]).toEqual({
      rawName: 'KirgusNET', // exact case preserved (SSID_STR)
      type: 'eap-tls', // RADIUS_UNM_HQ = UNM's own RADIUS
      encryptionType: 'WPA3', // wpa3 present in the union
      hidden: false,
      radiusProfile: 'RADIUS_UNM_HQ',
      memberLogicalNetworks: ['INTRANET_24GHZ', 'INTRANET_5GHZ_WPA2'],
    });
  });

  it('classifies KIRGUSNET (all caps) as eap-peap via external RADIUS_HQ', async () => {
    mockFindMany.mockResolvedValue([NET_5GHZ_WPA3, NET_6GHZ]);
    const groups = await detectSsidGroups();
    expect(groups).toHaveLength(1);
    expect(groups[0]).toEqual({
      rawName: 'KIRGUSNET',
      type: 'eap-peap', // RADIUS_HQ = external RADIUS (not UNM's own)
      encryptionType: 'WPA3',
      hidden: false,
      radiusProfile: 'RADIUS_HQ',
      memberLogicalNetworks: ['INTRANET_5GHZ_WPA3', 'INTRANET_6GHZ'],
    });
  });

  it('keeps KirgusNET and KIRGUSNET case-distinct, groups in first-seen order', async () => {
    mockFindMany.mockResolvedValue([NET_24, NET_5GHZ_WPA3, NET_5GHZ_WPA2, NET_6GHZ]);
    const groups = await detectSsidGroups();
    expect(groups.map((g) => g.rawName)).toEqual(['KirgusNET', 'KIRGUSNET']);
    expect(groups[0]!.memberLogicalNetworks).toEqual(['INTRANET_24GHZ', 'INTRANET_5GHZ_WPA2']);
    expect(groups[1]!.memberLogicalNetworks).toEqual(['INTRANET_5GHZ_WPA3', 'INTRANET_6GHZ']);
  });

  it('unions wpaVersions across members — WPA3 present anywhere → WPA3', async () => {
    // KirgusNET_Office shape: OFFICE_6GHZ (wpa3) + OFFICE_5GHZ (wpa2).
    mockFindMany.mockResolvedValue([
      row({ name: 'OFFICE_6GHZ', rawName: 'KirgusNET_Office', security: 'enterprise', wpaVersions: ['wpa3'], radiusProfile: 'RADIUS_UNM_HQ' }),
      row({ name: 'OFFICE_5GHZ', rawName: 'KirgusNET_Office', security: 'enterprise', wpaVersions: ['wpa2'], radiusProfile: 'RADIUS_UNM_HQ' }),
    ]);
    const groups = await detectSsidGroups();
    expect(groups[0]!.encryptionType).toBe('WPA3');
    expect(groups[0]!.type).toBe('eap-tls');
  });

  it('GOLDEN: full WLC01 capture → 9 rawName groups with the pinned types', async () => {
    // All 12 captured network rows in DB order (name asc). VOIP_5GHZ is
    // disabled on the device (Operating=No) — detection includes it by design
    // (the brief's rules skip only null/empty rawName; see task-2-report).
    mockFindMany.mockResolvedValue([
      row({ name: 'FREIFUNK_24GHZ', rawName: 'karlsruhe.freifunk.net', security: 'open', wpaVersions: ['wpa2'], radiusProfile: 'RADIUS_HQ' }),
      GUEST,
      NET_24,
      NET_5GHZ_WPA2,
      NET_5GHZ_WPA3,
      NET_6GHZ,
      row({ name: 'IOT_24GHZ', rawName: 'KirgusNET_IoT', security: 'psk', wpaVersions: ['wpa2'], radiusProfile: 'RADIUS_HQ' }),
      row({ name: 'OFFICE_5GHZ', rawName: 'KirgusNET_Office', security: 'enterprise', wpaVersions: ['wpa2'], radiusProfile: 'RADIUS_UNM_HQ' }),
      row({ name: 'OFFICE_6GHZ', rawName: 'KirgusNET_Office', security: 'enterprise', wpaVersions: ['wpa3'], radiusProfile: 'RADIUS_UNM_HQ' }),
      PRINTING,
      row({ name: 'STREAMING_5GHZ', rawName: 'KirgusNET_Streaming', security: 'psk', wpaVersions: ['wpa2'], radiusProfile: 'RADIUS_HQ' }),
      row({ name: 'VOIP_5GHZ', rawName: 'KirgusNET_VoIP', security: 'enterprise', wpaVersions: ['wpa2'], radiusProfile: 'RADIUS_HQ' }),
    ]);
    const groups = await detectSsidGroups();
    expect(groups.map((g) => [g.rawName, g.type, g.encryptionType])).toEqual([
      ['karlsruhe.freifunk.net', 'eap-peap', 'WPA2'],
      ['KirgusNET_Gast', 'eap-peap', 'WPA2'],
      ['KirgusNET', 'eap-tls', 'WPA3'],
      ['KIRGUSNET', 'eap-peap', 'WPA3'],
      ['KirgusNET_IoT', 'psk', 'WPA2'],
      ['KirgusNET_Office', 'eap-tls', 'WPA3'],
      ['KirgusNET_Printing', 'psk', 'WPA2'],
      ['KirgusNET_Streaming', 'psk', 'WPA2'],
      ['KirgusNET_VoIP', 'eap-peap', 'WPA2'],
    ]);
  });
});

// --- detectSsidGroups — network type classification --------------------------

describe('detectSsidGroups: type classification', () => {
  it('PSK network → psk even with a vestigial RADIUS profile', async () => {
    // WLC01 reality: PRINTING_24GHZ is 802.11i-WPA-PSK (Key masked '*') but
    // carries RADIUS-Profile=RADIUS_HQ. LCOS consults RADIUS only for 802.1X
    // networks, so the entry is inert — security must win over radiusProfile,
    // otherwise the fleet's PSK networks would enroll as broken PEAP profiles.
    mockFindMany.mockResolvedValue([PRINTING]);
    const groups = await detectSsidGroups();
    expect(groups[0]!.type).toBe('psk');
    expect(groups[0]!.encryptionType).toBe('WPA2');
    // radiusProfile mirrors the stored value faithfully (diagnostics); the
    // `type` field is authoritative for generation (Ruling P1).
    expect(groups[0]!.radiusProfile).toBe('RADIUS_HQ');
    expect(groups[0]!.memberLogicalNetworks).toEqual(['PRINTING_24GHZ']);
  });

  it('truly open network (no radius, no WPA) → open / None', async () => {
    mockFindMany.mockResolvedValue([
      row({ name: 'OPEN_NET', rawName: 'OpenNet', security: 'open', wpaVersions: [], radiusProfile: null }),
    ]);
    const groups = await detectSsidGroups();
    expect(groups[0]!.type).toBe('open');
    expect(groups[0]!.encryptionType).toBe('None');
    expect(groups[0]!.radiusProfile).toBeNull();
  });

  it('Enhanced-Open-Transitional guest (open + wpa2 + RADIUS_HQ) → eap-peap / WPA2', async () => {
    // GUEST_5GHZ shape: security 'open' still carries wpaVersions ['wpa2']
    // (device WPA-Version column; cf. wlanWlc.test.ts golden) and a RADIUS
    // profile → EAP network (PEAP, external backend) with WPA2 encryption.
    mockFindMany.mockResolvedValue([GUEST]);
    const groups = await detectSsidGroups();
    expect(groups[0]!.type).toBe('eap-peap');
    expect(groups[0]!.encryptionType).toBe('WPA2');
  });

  it('security null (dangling encryption ref) + RADIUS → EAP; without RADIUS → open', async () => {
    mockFindMany.mockResolvedValue([
      row({ name: 'DANGLING_ENC', rawName: 'DanglingEnc', security: null, wpaVersions: [], radiusProfile: 'RADIUS_HQ' }),
      row({ name: 'NO_ENC', rawName: 'NoEnc', security: null, wpaVersions: [], radiusProfile: null }),
    ]);
    const groups = await detectSsidGroups();
    expect(groups[0]!.type).toBe('eap-peap');
    expect(groups[1]!.type).toBe('open');
  });
});

// --- detectSsidGroups — hidden normalization ---------------------------------

describe('detectSsidGroups: hidden TEXT → bool', () => {
  it.each(['yes', 'Yes', 'YES', 'true', '1', ' true '])(
    'normalizes %p to hidden=true',
    async (value) => {
      mockFindMany.mockResolvedValue([row({ name: 'HIDDEN_NET', hidden: value })]);
      const groups = await detectSsidGroups();
      expect(groups[0]!.hidden).toBe(true);
    },
  );

  it.each(['no', 'No', 'false', '0', '', null])(
    'normalizes %p to hidden=false',
    async (value) => {
      mockFindMany.mockResolvedValue([row({ name: 'VISIBLE_NET', hidden: value })]);
      const groups = await detectSsidGroups();
      expect(groups[0]!.hidden).toBe(false);
    },
  );

  it('any hidden member makes the whole group hidden', async () => {
    mockFindMany.mockResolvedValue([
      NET_24,
      row({ ...NET_5GHZ_WPA2, hidden: 'yes' }),
    ]);
    const groups = await detectSsidGroups();
    expect(groups[0]!.hidden).toBe(true);
  });
});

// --- detectSsidGroups — query behavior ---------------------------------------

describe('detectSsidGroups: query + skip rules', () => {
  it('skips rows with null/empty rawName (no over-air identity)', async () => {
    mockFindMany.mockResolvedValue([
      row({ name: 'NO_RAW_NULL', rawName: null }),
      row({ name: 'NO_RAW_EMPTY', rawName: '' }),
      NET_24,
    ]);
    const groups = await detectSsidGroups();
    expect(groups).toHaveLength(1);
    expect(groups[0]!.rawName).toBe('KirgusNET');
    expect(groups[0]!.memberLogicalNetworks).toEqual(['INTRANET_24GHZ']);
  });

  it('returns [] for an empty registry / all-rawName-less registry', async () => {
    mockFindMany.mockResolvedValue([]);
    expect(await detectSsidGroups()).toEqual([]);
    mockFindMany.mockResolvedValue([row({ name: 'NO_RAW', rawName: null })]);
    expect(await detectSsidGroups()).toEqual([]);
  });

  it('passes the deviceId filter to the query when given, omits it otherwise', async () => {
    mockFindMany.mockResolvedValue([]);
    await detectSsidGroups({ deviceId: 'wlc01' });
    const withDevice = mockFindMany.mock.calls[0]![0] as { where?: unknown; orderBy?: unknown };
    expect(withDevice.where).toBeDefined(); // eq(wlanSsids.deviceId, 'wlc01')
    expect(withDevice.orderBy).toBeDefined(); // deterministic member order

    mockFindMany.mockClear();
    await detectSsidGroups();
    const withoutDevice = mockFindMany.mock.calls[0]![0] as { where?: unknown };
    expect(withoutDevice.where).toBeUndefined();
  });
});
