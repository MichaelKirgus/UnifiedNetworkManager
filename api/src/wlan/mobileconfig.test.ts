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

// --- Task 3 assembler dependencies (stubbable module boundaries) ------------
// Placement rule (same as the db mock above): every jest.mock must be
// registered before './mobileconfig' is imported below, because loading that
// module pulls these in at require time.

// uuid@14 ships ESM-only and this repo's jest config (frozen, ts-jest/CJS)
// cannot require it — the factory below is a faithful RFC 4122 v5 (SHA-1)
// stand-in, verified byte-identical to the real package for every seed the
// Task 3 tests pin (see task-3-report.md). Production imports the real uuid.
jest.mock('uuid', () => {
  const { createHash } = require('crypto') as typeof import('crypto');
  function v5(value: string, namespace: string): string {
    const nsBytes = Buffer.from(namespace.replace(/-/g, ''), 'hex');
    const digest = createHash('sha1').update(nsBytes).update(Buffer.from(value, 'utf8')).digest();
    const out = Buffer.from(digest.subarray(0, 16));
    out[6] = (out[6] & 0x0f) | 0x50; // version 5
    out[8] = (out[8] & 0x3f) | 0x80; // RFC 4122 variant
    const hex = out.toString('hex');
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
  }
  return {
    v5: Object.assign(v5, {
      DNS: '6ba7b810-9dad-11d1-80b4-00c04fd430c8',
      URL: '6ba7b811-9dad-11d1-80b4-00c04fd430c8',
    }),
  };
});

jest.mock('../ca/p12Vault', () => ({ buildWifiP12: jest.fn() }));
jest.mock('../ca/serverCert', () => ({ getRadiusServerCertStatus: jest.fn() }));
jest.mock('../ca/stepCaAdmin', () => ({ getCaBundlePem: jest.fn() }));

import { execFileSync, execSync } from 'child_process';
import * as crypto from 'crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';

import {
  buildMobileconfig,
  detectSsidGroups,
  isUnmRadiusProfile,
  type MobileconfigInput,
  type SsidGroup,
} from './mobileconfig';
import { type PlistValue } from './plist';

const { __mockFindMany: mockFindMany } = jest.requireMock('../db') as {
  __mockFindMany: jest.Mock;
};
const { buildWifiP12: mockBuildWifiP12 } = jest.requireMock('../ca/p12Vault') as {
  buildWifiP12: jest.Mock;
};
const { getRadiusServerCertStatus: mockGetRadiusServerCertStatus } = jest.requireMock(
  '../ca/serverCert',
) as { getRadiusServerCertStatus: jest.Mock };
const { getCaBundlePem: mockGetCaBundlePem } = jest.requireMock('../ca/stepCaAdmin') as {
  getCaBundlePem: jest.Mock;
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

// ===========================================================================
// Task 3 — buildMobileconfig (the EAP-TLS .mobileconfig assembler)
// ===========================================================================
//
// The assembler embeds secret material by Apple design: the PKCS#12 carries
// the client private key and the plist carries the P12 password in the clear.
// Every value below is an obvious fixture placeholder — never real secret
// material. The secret-leak test at the bottom pins the rail: nothing the
// module logs, throws, or returns outside the plist may contain any of it.

// --- Strict plist re-parser (copied from plist.test.ts, Task 1) -------------
// plist.test.ts does not export it; this suite stays self-contained. It guards
// against hand-rolled-writer bugs: the emitted document must parse back into
// the constrained PlistValue tree.
const unescapeXml = (s: string): string =>
  s
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&');

function parsePlistXml(xml: string): PlistValue {
  const open = '<plist version="1.0">';
  const start = xml.indexOf(open);
  const end = xml.lastIndexOf('</plist>');
  if (start < 0 || end < 0) throw new Error('parse: missing plist wrapper');
  const body = xml.slice(start + open.length, end);
  let pos = 0;
  const ws = (): void => {
    while (pos < body.length && /\s/.test(body[pos])) pos++;
  };
  const readTag = (): { name: string; close: boolean; selfClosing: boolean } => {
    ws();
    const m = /^(<\/?)([A-Za-z][\w-]*)([^>]*?)(\/?)>/.exec(body.slice(pos));
    if (!m) throw new Error(`parse: bad tag at offset ${pos}`);
    pos += m[0].length;
    return { close: m[1] === '</', name: m[2], selfClosing: m[4] === '/' };
  };
  const readText = (): string => {
    const next = body.indexOf('<', pos);
    if (next < 0) throw new Error('parse: unterminated text');
    const raw = body.slice(pos, next);
    pos = next;
    return raw;
  };
  const expectClose = (name: string): void => {
    const t = readTag();
    if (!t.close || t.name !== name) throw new Error(`parse: expected </${name}>`);
  };
  const parseValue = (): PlistValue => {
    const t = readTag();
    if (t.close) throw new Error('parse: unexpected close tag');
    if (t.selfClosing) {
      if (t.name === 'true') return true;
      if (t.name === 'false') return false;
      if (t.name === 'dict') return {};
      if (t.name === 'array') return [];
      throw new Error(`parse: unexpected self-closing <${t.name}/>`);
    }
    if (t.name === 'string') {
      const txt = unescapeXml(readText());
      expectClose('string');
      return txt;
    }
    if (t.name === 'integer' || t.name === 'real') {
      const txt = readText().trim();
      expectClose(t.name);
      const n = Number(txt);
      if (!Number.isFinite(n)) throw new Error(`parse: bad numeric literal "${txt}"`);
      return n;
    }
    if (t.name === 'data') {
      const closeIdx = body.indexOf('</data>', pos);
      if (closeIdx < 0) throw new Error('parse: unterminated <data>');
      const payload = body.slice(pos, closeIdx).replace(/\s+/g, '');
      pos = closeIdx + '</data>'.length;
      return { __plistData: payload };
    }
    if (t.name === 'array') {
      const items: PlistValue[] = [];
      for (;;) {
        ws();
        if (body.startsWith('</array>', pos)) {
          pos += '</array>'.length;
          return items;
        }
        items.push(parseValue());
      }
    }
    if (t.name === 'dict') {
      const obj: { [k: string]: PlistValue } = {};
      for (;;) {
        ws();
        if (body.startsWith('</dict>', pos)) {
          pos += '</dict>'.length;
          return obj;
        }
        const kt = readTag();
        if (kt.close || kt.selfClosing || kt.name !== 'key') {
          throw new Error('parse: expected <key> inside <dict>');
        }
        const key = unescapeXml(readText());
        expectClose('key');
        obj[key] = parseValue();
      }
    }
    throw new Error(`parse: unknown tag <${t.name}>`);
  };
  const root = parseValue();
  ws();
  if (pos !== body.length) throw new Error('parse: trailing content after root value');
  return root;
}

// --- Plist navigation helpers -----------------------------------------------

type PlistDict = { [key: string]: PlistValue };

function asDict(value: PlistValue): PlistDict {
  if (
    typeof value !== 'object' ||
    value === null ||
    Array.isArray(value) ||
    '__plistData' in value
  ) {
    throw new Error('expected a plist dict');
  }
  return value as PlistDict;
}

function asArray(value: PlistValue): PlistValue[] {
  if (!Array.isArray(value)) throw new Error('expected a plist array');
  return value;
}

function asData(value: PlistValue): { __plistData: string } {
  if (
    typeof value !== 'object' ||
    value === null ||
    Array.isArray(value) ||
    !('__plistData' in value)
  ) {
    throw new Error('expected plist data');
  }
  return value as { __plistData: string };
}

function contentPayloads(plistXml: string): PlistDict[] {
  return asArray(asDict(parsePlistXml(plistXml))['PayloadContent']).map(asDict);
}

function payloadOfType(payloads: PlistDict[], payloadType: string): PlistDict {
  const matches = payloads.filter((p) => p['PayloadType'] === payloadType);
  if (matches.length !== 1) {
    throw new Error(`expected exactly one ${payloadType} payload, found ${matches.length}`);
  }
  return matches[0];
}

function eapConfigOf(plistXml: string): PlistDict {
  const wifi = payloadOfType(contentPayloads(plistXml), 'com.apple.wifi.managed');
  return asDict(wifi['EAPClientConfiguration']);
}

// --- Fixtures: obvious placeholders, never real secret material --------------

const FIXTURE_SERIAL = 'A1B2C3D4';

/** buildWifiP12 is mocked, so certPem is never parsed — placeholder only. */
const FIXTURE_CERT: MobileconfigInput['cert'] = {
  id: 'fixture-cert-id',
  name: 'Fixture Device',
  certPem:
    '-----BEGIN CERTIFICATE-----\nZml4dHVyZS1wbGFjZWhvbGRlciwgbm90IGEgcmVhbCBjZXJ0\n-----END CERTIFICATE-----',
  keyEncrypted: 'fixture-encrypted-key-placeholder',
  p12PasswordEncrypted: null,
  serial: FIXTURE_SERIAL,
  cn: 'fixture-device.unm.example',
};

const FIXTURE_P12_BYTES = 'fixture-p12-not-real-key-material';
// 44 chars of base64 < 68 (plist.ts DATA_LINE_WIDTH) → renders unwrapped.
const FIXTURE_P12_BASE64 = Buffer.from(FIXTURE_P12_BYTES, 'utf8').toString('base64');
const FIXTURE_P12_PASSWORD='fixture-p12-pw-000';

/** The committed radius fixtures (test-root-a/b.pem) as the CA bundle. */
const CA_FIXTURE_DIR = join(__dirname, '..', 'radius', '__fixtures__');
const CA_BUNDLE_PEM =
  readFileSync(join(CA_FIXTURE_DIR, 'test-root-a.pem'), 'utf8') +
  readFileSync(join(CA_FIXTURE_DIR, 'test-root-b.pem'), 'utf8');

function fixtureDerBase64(name: string): string {
  const pem = readFileSync(join(CA_FIXTURE_DIR, `${name}.pem`), 'utf8');
  return Buffer.from(new crypto.X509Certificate(pem).raw).toString('base64');
}

/** KirgusNET — the eap-tls/WPA3 group from the Task 2 golden vocabulary. */
const TLS_GROUP: SsidGroup = {
  rawName: 'KirgusNET',
  type: 'eap-tls',
  encryptionType: 'WPA3',
  hidden: false,
  radiusProfile: 'RADIUS_UNM_HQ',
  memberLogicalNetworks: ['INTRANET_24GHZ', 'INTRANET_5GHZ_WPA2'],
};

/** getRadiusServerCertStatus() stub: SAN dNSNames + a CN-bearing subject. */
const SERVER_STATUS_WITH_SAN = {
  present: true,
  certPath: '/data/radius/server.crt',
  keyPath: '/data/radius/server.key',
  serial: 'A1B2C3D5',
  subject: 'CN=unm-radius\nO=UnifiedNetworkManager',
  sanDns: ['radius-1.unm.example', 'radius.unm.example'],
};

function fixtureInput(overrides: Partial<MobileconfigInput> = {}): MobileconfigInput {
  return {
    cert: FIXTURE_CERT,
    groups: [TLS_GROUP],
    caBundlePem: CA_BUNDLE_PEM,
    ...overrides,
  };
}

// --- Pinned UUIDs -------------------------------------------------------------
// uuidv5 over the fixed namespace com.unifiednetworkmanager.mobileconfig with
// seeds `${serial}|profile`, `${serial}|identity`, `${serial}|${rawName}|wifi`,
// `${serial}|anchor|${sha256(certDER)}`. Verified byte-identical between the
// real uuid package (14.0.3, loaded via require(esm) under Node) and the RFC
// 4122 v5 stub above — see task-3-report.md.
const PIN_PROFILE_UUID = 'aefe23b6-0f97-5c41-9dc5-d6370c952f58';
const PIN_IDENTITY_UUID = 'c285744c-88e5-5a1a-a7e8-3ffa3e0af9db';
const PIN_WIFI_UUID = '1af172fd-eb88-5fca-b43a-fbe074689a7c';
const PIN_ANCHOR_UUID_A = '159c7e32-7cc4-5b16-878f-82c9bb52b58a';
const PIN_ANCHOR_UUID_B = 'b108a29a-7600-50ed-a31e-fac238c5bfba';

describe('buildMobileconfig — EAP-TLS composition', () => {
  beforeEach(() => {
    mockBuildWifiP12.mockReset();
    mockGetRadiusServerCertStatus.mockReset();
    mockGetCaBundlePem.mockReset();
    mockBuildWifiP12.mockResolvedValue({
      p12Base64: FIXTURE_P12_BASE64,
      password: FIXTURE_P12_PASSWORD,
    });
    mockGetRadiusServerCertStatus.mockReturnValue(SERVER_STATUS_WITH_SAN);
    mockGetCaBundlePem.mockResolvedValue(CA_BUNDLE_PEM);
  });

  it('composes a parseable profile: one wired Wi-Fi payload, identity, anchors', async () => {
    const { plistXml } = await buildMobileconfig(fixtureInput());

    // The whole document strict-parses back into the PlistValue tree.
    const root = asDict(parsePlistXml(plistXml));
    expect(root['PayloadType']).toBe('Configuration');
    expect(root['PayloadVersion']).toBe(1);
    expect(typeof root['PayloadIdentifier']).toBe('string');
    expect(typeof root['PayloadUUID']).toBe('string');

    const payloads = contentPayloads(plistXml);

    // Wi-Fi payload — SSID_STR is the rawName verbatim, exact case.
    const wifi = payloadOfType(payloads, 'com.apple.wifi.managed');
    expect(wifi['SSID_STR']).toBe('KirgusNET');
    expect(wifi['PayloadDisplayName']).toBe('KirgusNET');
    expect(wifi['HIDDEN_NETWORK']).toBe(false);
    expect(wifi['AutoJoin']).toBe(true);
    expect(wifi['EncryptionType']).toBe('WPA3');

    // EAP-TLS client configuration.
    const eap = asDict(wifi['EAPClientConfiguration']);
    expect(eap['AcceptEAPTypes']).toEqual([13]);
    expect(eap['TLSMinimumVersion']).toBe('1.2');
    expect(eap['TLSTrustedServerNames']).toEqual(['radius-1.unm.example', 'radius.unm.example']);

    // Identity payload — the P12 + the vault password.
    const identity = payloadOfType(payloads, 'com.apple.security.pkcs12');
    expect(identity['PayloadDisplayName']).toBe('EAP-TLS identity (fixture-device.unm.example)');
    expect(identity['Password']).toEqual(FIXTURE_P12_PASSWORD);
    expect(identity['AllowAllAppsAccess']).toBe(false);
    expect(asData(identity['PayloadContent']).__plistData).toBe(FIXTURE_P12_BASE64);
    // "the base64 decodes to the P12":
    expect(
      Buffer.from(asData(identity['PayloadContent']).__plistData, 'base64').toString('utf8'),
    ).toBe(FIXTURE_P12_BYTES);

    // Anchor payloads — one per CA cert; the <data> is the cert's DER, base64.
    const anchors = payloads.filter((p) => p['PayloadType'] === 'com.apple.security.root');
    expect(anchors).toHaveLength(2);
    expect(anchors.map((a) => asData(a['PayloadContent']).__plistData)).toEqual([
      fixtureDerBase64('test-root-a'),
      fixtureDerBase64('test-root-b'),
    ]);
    expect(anchors.map((a) => a['PayloadDisplayName'])).toEqual([
      'unm-fixture-root-a',
      'unm-fixture-root-b',
    ]);

    // Wiring: Wi-Fi → identity; EAP config → anchors.
    expect(wifi['PayloadCertificateUUID']).toBe(identity['PayloadUUID']);
    expect(eap['PayloadCertificateAnchorUUID']).toEqual(anchors.map((a) => a['PayloadUUID']));

    // Every payload carries the Apple envelope.
    for (const p of payloads) {
      for (const key of [
        'PayloadType',
        'PayloadIdentifier',
        'PayloadUUID',
        'PayloadDisplayName',
        'PayloadOrganization',
      ]) {
        expect(typeof p[key]).toBe('string');
      }
      expect(p['PayloadOrganization']).toBe('UnifiedNetworkManager');
    }
  });

  it('derives identical UUIDs across builds and pins the seed scheme', async () => {
    const first = await buildMobileconfig(fixtureInput());
    const second = await buildMobileconfig(fixtureInput());
    // Byte-identical output → re-issuing UPDATES the device's payloads.
    expect(second.plistXml).toBe(first.plistXml);

    const root = asDict(parsePlistXml(first.plistXml));
    expect(root['PayloadUUID']).toBe(PIN_PROFILE_UUID);
    expect(root['PayloadIdentifier']).toBe(
      `com.unifiednetworkmanager.mobileconfig.profile.${PIN_PROFILE_UUID}`,
    );

    const payloads = contentPayloads(first.plistXml);
    const identity = payloadOfType(payloads, 'com.apple.security.pkcs12');
    expect(identity['PayloadUUID']).toBe(PIN_IDENTITY_UUID);
    const wifi = payloadOfType(payloads, 'com.apple.wifi.managed');
    expect(wifi['PayloadUUID']).toBe(PIN_WIFI_UUID);
    expect(wifi['PayloadIdentifier']).toBe(
      `com.unifiednetworkmanager.mobileconfig.wifi.${PIN_WIFI_UUID}`,
    );
    const anchors = payloads.filter((p) => p['PayloadType'] === 'com.apple.security.root');
    expect(anchors.map((a) => a['PayloadUUID'])).toEqual([PIN_ANCHOR_UUID_A, PIN_ANCHOR_UUID_B]);
  });

  it('emits one Wi-Fi payload per selected group, all wired to one identity', async () => {
    const office: SsidGroup = {
      ...TLS_GROUP,
      rawName: 'KirgusNET_Office',
      encryptionType: 'WPA2',
      hidden: true,
    };
    const { plistXml } = await buildMobileconfig(fixtureInput({ groups: [TLS_GROUP, office] }));
    const payloads = contentPayloads(plistXml);
    const wifiPayloads = payloads.filter((p) => p['PayloadType'] === 'com.apple.wifi.managed');
    expect(wifiPayloads).toHaveLength(2);
    expect(wifiPayloads.map((w) => w['SSID_STR'])).toEqual(['KirgusNET', 'KirgusNET_Office']);
    expect(wifiPayloads[0]['PayloadUUID']).not.toBe(wifiPayloads[1]['PayloadUUID']); // rawName in the seed
    expect(wifiPayloads[1]['HIDDEN_NETWORK']).toBe(true);
    const identityUuid = payloadOfType(payloads, 'com.apple.security.pkcs12')['PayloadUUID'];
    for (const w of wifiPayloads) {
      expect(w['PayloadCertificateUUID']).toBe(identityUuid);
    }
  });

  it('prefers the trustedServerNames override over the server-cert derivation', async () => {
    const { plistXml } = await buildMobileconfig(
      fixtureInput({ trustedServerNames: ['radius-override.unm.example'] }),
    );
    expect(eapConfigOf(plistXml)['TLSTrustedServerNames']).toEqual(['radius-override.unm.example']);
    expect(mockGetRadiusServerCertStatus).not.toHaveBeenCalled();
  });

  it('falls back to the subject CN when the server cert has no SAN dNSNames', async () => {
    mockGetRadiusServerCertStatus.mockReturnValue({
      present: true,
      certPath: '/data/radius/server.crt',
      keyPath: '/data/radius/server.key',
      subject: 'CN=unm-radius\nO=UnifiedNetworkManager',
    });
    const { plistXml } = await buildMobileconfig(fixtureInput());
    expect(eapConfigOf(plistXml)['TLSTrustedServerNames']).toEqual(['unm-radius']);
  });

  it('omits TLSTrustedServerNames when the server cert is absent or unparseable', async () => {
    mockGetRadiusServerCertStatus.mockReturnValue({
      present: false,
      certPath: '/data/radius/server.crt',
      keyPath: '/data/radius/server.key',
    });
    const absent = await buildMobileconfig(fixtureInput());
    expect('TLSTrustedServerNames' in eapConfigOf(absent.plistXml)).toBe(false);

    mockGetRadiusServerCertStatus.mockReturnValue({
      present: true,
      parseError: true,
      certPath: '/data/radius/server.crt',
      keyPath: '/data/radius/server.key',
      sanDns: ['must-not-be-used.example'],
    });
    const broken = await buildMobileconfig(fixtureInput());
    expect('TLSTrustedServerNames' in eapConfigOf(broken.plistXml)).toBe(false);
  });

  it('loads the CA bundle through getCaBundlePem when no override is given', async () => {
    const { plistXml } = await buildMobileconfig(fixtureInput({ caBundlePem: undefined }));
    expect(mockGetCaBundlePem).toHaveBeenCalledTimes(1);
    const anchors = contentPayloads(plistXml).filter(
      (p) => p['PayloadType'] === 'com.apple.security.root',
    );
    expect(anchors.map((a) => a['PayloadUUID'])).toEqual([PIN_ANCHOR_UUID_A, PIN_ANCHOR_UUID_B]);
  });

  it('throws for non-EAP-TLS groups before any side effect', async () => {
    for (const type of ['psk', 'eap-peap', 'open'] as const) {
      const input = fixtureInput({ groups: [{ ...TLS_GROUP, type }] });
      await expect(buildMobileconfig(input)).rejects.toThrow(
        `SSID type '${type}' is not supported by the assembler yet`,
      );
    }
    // buildWifiP12 can persist a generated vault password — validation must
    // run before it is ever called.
    expect(mockBuildWifiP12).not.toHaveBeenCalled();
  });

  it('never logs secret material — the returned plist is the only carrier', async () => {
    const spies = [
      jest.spyOn(console, 'log').mockImplementation(() => {}),
      jest.spyOn(console, 'info').mockImplementation(() => {}),
      jest.spyOn(console, 'warn').mockImplementation(() => {}),
      jest.spyOn(console, 'error').mockImplementation(() => {}),
      jest.spyOn(console, 'debug').mockImplementation(() => {}),
      jest.spyOn(console, 'trace').mockImplementation(() => {}),
    ];
    try {
      const { plistXml } = await buildMobileconfig(fixtureInput());

      // The secrets ride in the profile itself (Apple's format requires it)…
      expect(plistXml).toContain(FIXTURE_P12_PASSWORD);
      expect(plistXml).toContain(FIXTURE_P12_BASE64);

      // …and nowhere else: zero console output during assembly, and no
      // captured value contains any secret material.
      for (const spy of spies) {
        expect(spy).not.toHaveBeenCalled();
        for (const call of spy.mock.calls) {
          const rendered = call
            .map((arg) => (typeof arg === 'string' ? arg : (JSON.stringify(arg) ?? String(arg))))
            .join(' ');
          expect(rendered).not.toContain(FIXTURE_P12_PASSWORD);
          expect(rendered).not.toContain(FIXTURE_P12_BASE64);
          expect(rendered).not.toContain(FIXTURE_P12_BYTES);
        }
      }
    } finally {
      for (const spy of spies) spy.mockRestore();
    }
  });

  it('parses under python3 plistlib when available (bonus pin)', async () => {
    let python3: string;
    try {
      execSync('command -v python3', { stdio: 'ignore' });
      python3 = 'python3';
    } catch {
      // No python3 on PATH here — the strict re-parse above is the pin.
      return;
    }
    const { plistXml } = await buildMobileconfig(fixtureInput());
    const dir = mkdtempSync(join(tmpdir(), 'unm-mobileconfig-'));
    const file = join(dir, 'profile.mobileconfig');
    try {
      writeFileSync(file, plistXml, 'utf8');
      const script = [
        'import plistlib, json, sys',
        'with open(sys.argv[1], "rb") as f:',
        '    doc = plistlib.load(f)',
        'def enc(o):',
        '    if isinstance(o, bytes): return {"__hex": o.hex()}',
        '    if isinstance(o, dict): return {k: enc(v) for k, v in o.items()}',
        '    if isinstance(o, (list, tuple)): return [enc(v) for v in o]',
        '    return o',
        'print(json.dumps(enc(doc)))',
      ].join('\n');
      const out = execFileSync(python3, ['-c', script, file], { encoding: 'utf8' });
      const doc = JSON.parse(out) as {
        PayloadType: string;
        PayloadContent: Array<Record<string, unknown>>;
      };
      expect(doc.PayloadType).toBe('Configuration');
      const wifi = doc.PayloadContent.find((p) => p['PayloadType'] === 'com.apple.wifi.managed');
      expect(wifi?.['SSID_STR']).toBe('KirgusNET');
      const identity = doc.PayloadContent.find(
        (p) => p['PayloadType'] === 'com.apple.security.pkcs12',
      );
      const content = identity?.['PayloadContent'] as { __hex: string };
      expect(Buffer.from(content.__hex, 'hex').toString('utf8')).toBe(FIXTURE_P12_BYTES);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
