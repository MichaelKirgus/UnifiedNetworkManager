/**
 * Unit tests for GET /wlan/mobileconfig-options (Task 6 — plan
 * 2026-12-18-wifi-mobileconfig): SSID discovery for the .mobileconfig
 * generator.
 *
 * House style (cf. wlan.credentials.test.ts): jest.mock the module
 * boundaries and drive the exported handler seam with fake req/res — this
 * repo has no supertest/HTTP layer. The REAL detectSsidGroups runs against
 * mocked wlanSsids rows (detection itself is pinned in
 * wlan/mobileconfig.test.ts); these tests pin the ROUTE's contract: the
 * credentialConfigured/credentialType augmentation (ruling C8), the
 * no-secret-values guarantee (C4), trustedServerNames: [] (C3 — discovery
 * never hard-fails on trust resolution), device scoping, and the permission
 * gate (structural, cf. ca.serverCertIdentity.test.ts).
 *
 * ── SSID redaction (binding directive) ── All SSID names below are
 * SYNTHETIC: ExampleSSID / TestNet-2G / OfficeNet / GuestNet. The fixture
 * STRUCTURE follows the stored WLC capture vocabulary pinned in
 * wlan/mobileconfig.test.ts; secret-bearing fixture values use
 * REDACTED-style placeholders and must never appear in any response.
 */

// uuid v14 ships ESM node entries that this repo's jest config (ts-jest/CJS)
// cannot require — stub before the router graph loads (house pattern cf.
// wlan.permissions.test.ts). The v5 stub only needs to survive module load
// (mobileconfig.ts computes its payload-UUID namespace at import time);
// detection never calls it.
jest.mock('uuid', () => ({
  v4: () => '00000000-0000-4000-8000-000000000000',
  v5: Object.assign((value: string) => `5-${value}`, {
    DNS: '6ba7b810-9dad-11d1-80b4-00c04fd430c8',
    URL: '6ba7b811-9dad-11d1-80b4-00c04fd430c8',
  }),
}));

jest.mock('../db', () => {
  const ssidFindMany = jest.fn();
  const credFindMany = jest.fn();
  return {
    pool: { query: jest.fn() },
    db: {
      query: {
        wlanSsids: { findMany: ssidFindMany },
        wlanSsidCredentials: { findMany: credFindMany },
      },
      insert: jest.fn(),
      delete: jest.fn(),
    },
    __mockSsidFindMany: ssidFindMany,
    __mockCredFindMany: credFindMany,
  };
});

jest.mock('../secretsProvider', () => ({
  listSecrets: jest.fn(),
  getSecretFresh: jest.fn(),
}));
jest.mock('../deviceAccess', () => ({ allowedDeviceIds: jest.fn() }));
jest.mock('../wlan/import', () => ({ runWlanImport: jest.fn() }));

// Assembler-side dependencies of wlan/mobileconfig.ts — the options route
// never reaches them; stubbed for hermeticity (cf. mobileconfig.test.ts).
jest.mock('../ca/p12Vault', () => ({ buildWifiP12: jest.fn() }));
jest.mock('../ca/serverCert', () => ({ getRadiusServerCertStatus: jest.fn() }));
jest.mock('../ca/stepCaAdmin', () => ({ getCaBundlePem: jest.fn() }));

import { readFileSync } from 'fs';
import { join } from 'path';
import type { Request, Response } from 'express';

import {
  WLAN_MOBILECONFIG_ROUTE_PERMISSIONS,
  mobileconfigOptionsHandler,
} from './wlan';

const {
  __mockSsidFindMany: mockSsidFindMany,
  __mockCredFindMany: mockCredFindMany,
} = jest.requireMock('../db') as {
  __mockSsidFindMany: jest.Mock;
  __mockCredFindMany: jest.Mock;
};
const { allowedDeviceIds: mockAllowedDeviceIds } = jest.requireMock('../deviceAccess') as {
  allowedDeviceIds: jest.Mock;
};

// --- Fixtures (stored wlanSsids shape; vocabulary pinned in mobileconfig.test.ts)

interface Row {
  name: string;
  rawName: string | null;
  hidden: string | null;
  security: string | null;
  wpaVersions: string[] | null;
  radiusProfile: string | null;
}

const row = (over: Partial<Row> & Pick<Row, 'name'>): Row => ({
  rawName: 'SyntheticNet',
  hidden: 'no',
  security: null,
  wpaVersions: [],
  radiusProfile: null,
  ...over,
});

// SYNTHETIC SSID names only (redaction directive). Structure mirrors the
// capture vocabulary: enterprise + RADIUS profile → eap-tls/eap-peap;
// 'psk' security → psk; open → open. Two band members share one broadcast
// rawName (grouping); a null-rawName row never becomes a group.
const SSID_ROWS: Row[] = [
  row({ name: 'EXAMPLE_LAN_H_24GHZ', rawName: 'ExampleSSID', security: 'enterprise', wpaVersions: ['wpa3'], radiusProfile: 'RADIUS_UNM_HQ' }),
  row({ name: 'EXAMPLE_LAN_E_5GHZ', rawName: 'ExampleSSID', security: 'enterprise', wpaVersions: ['wpa2', 'wpa3'], radiusProfile: 'RADIUS_UNM_HQ' }),
  row({ name: 'STAFF_24GHZ', rawName: 'TestNet-2G', security: 'psk', wpaVersions: ['wpa2'] }),
  row({ name: 'LAB_5GHZ', rawName: 'OfficeNet', security: 'enterprise', wpaVersions: ['wpa2', 'wpa3'], radiusProfile: 'RADIUS_EXTERNAL_1' }),
  row({ name: 'EXAMPLE_LAN_G_5GHZ', rawName: 'GuestNet', security: 'open', wpaVersions: ['wpa2'] }),
  row({ name: 'NO_BROADCAST', rawName: null, security: 'open' }),
];

// Task 4 binding rows. The third is a STRAY binding on an eap-tls SSID — it
// must never surface (C8: eap-tls/open always report unconfigured).
const BINDINGS = [
  { ssidKey: 'TestNet-2G', credentialType: 'psk', secretId: 'REDACTED-SECRET-ID-1' },
  { ssidKey: 'OfficeNet', credentialType: 'peap', secretId: 'REDACTED-SECRET-ID-2' },
  { ssidKey: 'ExampleSSID', credentialType: 'psk', secretId: 'REDACTED-SECRET-ID-3' },
];

// --- Fake req/res (house pattern: no supertest in this repo) -----------------

interface FakeRes {
  statusCode: number;
  body: unknown;
  headers: Record<string, string>;
  status(code: number): FakeRes;
  json(body: unknown): FakeRes;
  send(body?: unknown): FakeRes;
  setHeader(name: string, value: string): FakeRes;
}

function makeRes(): FakeRes {
  const res: FakeRes = {
    statusCode: 0,
    body: undefined,
    headers: {},
    status(code) {
      res.statusCode = code;
      return res;
    },
    json(body) {
      res.body = body;
      return res;
    },
    send(body) {
      res.body = body;
      return res;
    },
    setHeader(name, value) {
      res.headers[name] = value;
      return res;
    },
  };
  return res;
}

async function callHandler(
  query: Record<string, unknown>,
): Promise<{ status: number; body: unknown }> {
  const req = { query, user: { sub: 'user-1', username: 'tester' } } as unknown as Request;
  const res = makeRes();
  await mobileconfigOptionsHandler(req, res as unknown as Response);
  return { status: res.statusCode, body: res.body };
}

beforeEach(() => {
  jest.clearAllMocks();
  mockSsidFindMany.mockResolvedValue(SSID_ROWS);
  mockCredFindMany.mockResolvedValue(BINDINGS);
  mockAllowedDeviceIds.mockResolvedValue(null); // unrestricted caller
});

// --- The route ----------------------------------------------------------------

describe('GET /wlan/mobileconfig-options', () => {
  it('returns the device SSID groups augmented with binding metadata', async () => {
    const { status, body } = await callHandler({ deviceId: 'device-1' });
    expect(status).toBe(200);
    expect(body).toEqual({
      ssids: [
        {
          rawName: 'ExampleSSID',
          type: 'eap-tls',
          encryptionType: 'WPA3',
          hidden: false,
          radiusProfile: 'RADIUS_UNM_HQ',
          memberLogicalNetworks: ['EXAMPLE_LAN_H_24GHZ', 'EXAMPLE_LAN_E_5GHZ'],
          credentialConfigured: false,
        },
        {
          rawName: 'TestNet-2G',
          type: 'psk',
          encryptionType: 'WPA2',
          hidden: false,
          radiusProfile: null,
          memberLogicalNetworks: ['STAFF_24GHZ'],
          credentialConfigured: true,
          credentialType: 'psk',
        },
        {
          rawName: 'OfficeNet',
          type: 'eap-peap',
          encryptionType: 'WPA3',
          hidden: false,
          radiusProfile: 'RADIUS_EXTERNAL_1',
          memberLogicalNetworks: ['LAB_5GHZ'],
          credentialConfigured: true,
          credentialType: 'peap',
        },
        {
          rawName: 'GuestNet',
          type: 'open',
          encryptionType: 'WPA2',
          hidden: false,
          radiusProfile: null,
          memberLogicalNetworks: ['EXAMPLE_LAN_G_5GHZ'],
          credentialConfigured: false,
        },
      ],
      // C3: discovery never resolves trust anchors — always empty.
      trustedServerNames: [],
    });
  });

  it('never surfaces a stray binding on an eap-tls/open SSID (C8)', async () => {
    const { body } = await callHandler({ deviceId: 'device-1' });
    const ssids = (body as { ssids: Array<Record<string, unknown>> }).ssids;
    const eapTls = ssids.find((s) => s.rawName === 'ExampleSSID');
    expect(eapTls).toBeDefined();
    expect(eapTls?.credentialConfigured).toBe(false);
    expect(eapTls?.credentialType).toBeUndefined();
  });

  it('returns NO secret material — only the two metadata fields (C4)', async () => {
    const { body } = await callHandler({ deviceId: 'device-1' });
    const wire = JSON.stringify(body);
    for (const forbidden of [
      'REDACTED-SECRET-ID-1',
      'REDACTED-SECRET-ID-2',
      'REDACTED-SECRET-ID-3',
      'secretId',
      'secretLabel',
    ]) {
      expect(wire).not.toContain(forbidden);
    }
    const allowed = new Set([
      'rawName',
      'type',
      'encryptionType',
      'hidden',
      'radiusProfile',
      'memberLogicalNetworks',
      'credentialConfigured',
      'credentialType',
    ]);
    const ssids = (body as { ssids: Array<Record<string, unknown>> }).ssids;
    for (const ssid of ssids) {
      for (const key of Object.keys(ssid)) {
        expect(allowed.has(key)).toBe(true);
      }
    }
  });

  it('400s when deviceId is missing or blank', async () => {
    expect((await callHandler({})).status).toBe(400);
    expect((await callHandler({ deviceId: '   ' })).status).toBe(400);
    expect(mockSsidFindMany).not.toHaveBeenCalled();
  });

  it('403s when the device is outside the caller access scope', async () => {
    mockAllowedDeviceIds.mockResolvedValue(new Set(['other-device']));
    const { status, body } = await callHandler({ deviceId: 'device-1' });
    expect(status).toBe(403);
    expect(body).toEqual({ error: 'Device is outside your access scope' });
    expect(mockSsidFindMany).not.toHaveBeenCalled();
  });

  it('returns empty ssids without a binding lookup when the device has none', async () => {
    mockSsidFindMany.mockResolvedValue([]);
    const { status, body } = await callHandler({ deviceId: 'device-1' });
    expect(status).toBe(200);
    expect(body).toEqual({ ssids: [], trustedServerNames: [] });
    expect(mockCredFindMany).not.toHaveBeenCalled();
  });

  it('500s class-only when detection fails (never leaks the message)', async () => {
    const logSpy = jest.spyOn(console, 'error').mockImplementation(() => {});
    mockSsidFindMany.mockRejectedValue(new Error('REDACTED connection refused to postgres'));
    const { status, body } = await callHandler({ deviceId: 'device-1' });
    expect(status).toBe(500);
    expect(body).toEqual({ error: 'Internal server error' });
    // Class-only logging: the driver message must never reach the log.
    expect(logSpy.mock.calls.flat().join(' ')).not.toContain('REDACTED connection refused');
    logSpy.mockRestore();
  });
});

describe('permission gate (structural — this repo has no supertest)', () => {
  it('pins the options route to wifi:read behind requireAuth', () => {
    expect(WLAN_MOBILECONFIG_ROUTE_PERMISSIONS.options).toBe('wifi:read');
    const src = readFileSync(join(__dirname, 'wlan.ts'), 'utf8');
    expect(src).toMatch(
      /router\.get\(\s*'\/wlan\/mobileconfig-options',\s*requireAuth,\s*requirePermission\(WLAN_MOBILECONFIG_ROUTE_PERMISSIONS\.options\),\s*mobileconfigOptionsHandler,?\s*\)/,
    );
  });
});