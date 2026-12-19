/**
 * Unit tests for POST /ca/wifi-certs/:serial/mobileconfig (Task 6 — plan
 * 2026-12-18-wifi-mobileconfig): .mobileconfig generation.
 *
 * House style: this repo has no supertest/HTTP layer — the exported handler
 * seam is driven with fake req/res (cf. wlan.credentials.test.ts) and the
 * permission gate is pinned structurally (cf. ca.serverCertIdentity.test.ts).
 * The assembler (buildMobileconfig) + detection (detectSsidGroups) are
 * stubbed at the module boundary — their own behavior is pinned in
 * wlan/mobileconfig.test.ts (Task 5). These tests pin the ROUTE's contract:
 * the C1 typed-error → 4xx mapping (never 500, never a half-profile), the
 * serial/lookup gates (400/404/409 mirroring the download route), selection
 * filtering, the attachment headers, the dedicated audit row (identifiers
 * only), and that secret-shaped body fields are ignored (secrets are never
 * accepted in the body — C4).
 *
 * ── SSID redaction (binding directive) ── Synthetic SSID names only
 * (ExampleSSID / TestNet-2G); secret-bearing fixture values use
 * REDACTED-style placeholders.
 */

// uuid v14 ships ESM node entries that this repo's jest config (ts-jest/CJS)
// cannot require — stub before the router graph loads (house pattern). The v5
// stub only needs to survive module load (mobileconfig.ts computes its
// payload-UUID namespace at import time via requireActual below).
jest.mock('uuid', () => ({
  v4: () => '00000000-0000-4000-8000-000000000000',
  v5: Object.assign((value: string) => `5-${value}`, {
    DNS: '6ba7b810-9dad-11d1-80b4-00c04fd430c8',
    URL: '6ba7b811-9dad-11d1-80b4-00c04fd430c8',
  }),
}));

jest.mock('../db', () => {
  const certFindMany = jest.fn();
  return {
    pool: { query: jest.fn() },
    pgErrorCode: jest.fn(),
    db: {
      query: {
        wifiClientCerts: { findMany: certFindMany },
        wlanSsids: { findMany: jest.fn() },
        wlanSsidCredentials: { findMany: jest.fn() },
      },
      insert: jest.fn(),
      update: jest.fn(),
      delete: jest.fn(),
    },
    __mockCertFindMany: certFindMany,
  };
});

// Audit: asserted below (identifiers only) — stubbed at the module boundary.
jest.mock('../ca/audit', () => ({
  recordCaAudit: jest.fn(),
  listCaAudit: jest.fn(),
}));

// Secrets broker + assembler-side vault/CA dependencies: never reached by the
// route with the assembler stubbed; stubbed for hermeticity (cf.
// wlan/mobileconfig.test.ts).
jest.mock('../secretsProvider', () => ({
  getSecretFresh: jest.fn(),
  getSecretFields: jest.fn(),
  resolveSecretsProvider: jest.fn(),
}));
jest.mock('../ca/p12Vault', () => ({ buildWifiP12: jest.fn() }));
jest.mock('../ca/serverCert', () => ({
  getRadiusServerCertStatus: jest.fn(),
  issueRadiusServerCert: jest.fn(),
}));
jest.mock('../ca/stepCaAdmin', () => ({
  getCaBundlePem: jest.fn(),
  getCaStatus: jest.fn(),
  revokeCertificate: jest.fn(),
}));

// The assembler + detection at the module boundary. requireActual keeps the
// REAL MobileconfigError class — so the route's `instanceof` check is pinned
// against the shipped class — while buildMobileconfig/detectSsidGroups become
// per-test stubs.
jest.mock('../wlan/mobileconfig', () => {
  const actual = jest.requireActual('../wlan/mobileconfig');
  return {
    ...actual,
    buildMobileconfig: jest.fn(),
    detectSsidGroups: jest.fn(),
  };
});

import { readFileSync } from 'fs';
import { join } from 'path';
import type { Request, Response } from 'express';

import { wifiCertMobileconfigHandler } from './ca';
import {
  MobileconfigError,
  buildMobileconfig,
  detectSsidGroups,
  type MobileconfigErrorKind,
} from '../wlan/mobileconfig';
import { recordCaAudit } from '../ca/audit';

const { __mockCertFindMany: mockCertFindMany } = jest.requireMock('../db') as {
  __mockCertFindMany: jest.Mock;
};
const mockBuildMobileconfig = buildMobileconfig as jest.Mock;
const mockDetectSsidGroups = detectSsidGroups as jest.Mock;
const mockRecordCaAudit = recordCaAudit as jest.Mock;

// --- Fixtures (synthetic SSIDs; secret-bearing values REDACTED-style) --------

const SERIAL = 'a1b2c3d4e5f6';

const certRow = {
  id: 'cert-row-1',
  name: 'ENROLL-device-1',
  cn: 'device-1.example.internal',
  serial: SERIAL,
  status: 'issued',
  certPem: '-----BEGIN CERTIFICATE-----\nREDACTED-CERT-PEM\n-----END CERTIFICATE-----\n',
  keyEncrypted: 'REDACTED-ENCRYPTED-KEY',
  p12PasswordEncrypted: 'REDACTED-V2-BLOB',
};

const TLS_GROUP = {
  rawName: 'ExampleSSID',
  type: 'eap-tls' as const,
  encryptionType: 'WPA3' as const,
  hidden: false,
  radiusProfile: 'RADIUS_UNM_HQ',
  memberLogicalNetworks: ['EXAMPLE_LAN_H_24GHZ', 'EXAMPLE_LAN_E_5GHZ'],
};
const PSK_GROUP = {
  rawName: 'TestNet-2G',
  type: 'psk' as const,
  encryptionType: 'WPA2' as const,
  hidden: false,
  radiusProfile: null,
  memberLogicalNetworks: ['STAFF_24GHZ'],
};

const PLIST_XML =
  '<?xml version="1.0" encoding="UTF-8"?>\n' +
  '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n' +
  '<plist version="1.0">\n<dict>\n<key>PayloadContent</key>\n<array/>\n</dict>\n</plist>\n';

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

function makeReq(params: Record<string, string>, body: unknown): Request {
  return {
    params,
    body,
    user: { sub: 'user-1', username: 'tester' },
    ip: '127.0.0.1',
    get: (name: string) => (name === 'user-agent' ? 'jest-test' : undefined),
  } as unknown as Request;
}

async function callHandler(
  params: Record<string, string>,
  body: unknown,
): Promise<{ res: FakeRes; error?: unknown }> {
  const res = makeRes();
  let error: unknown;
  try {
    await wifiCertMobileconfigHandler(makeReq(params, body), res as unknown as Response);
  } catch (err) {
    error = err;
  }
  return { res, error };
}

beforeEach(() => {
  jest.clearAllMocks();
  mockCertFindMany.mockResolvedValue([certRow]);
  mockDetectSsidGroups.mockResolvedValue([TLS_GROUP, PSK_GROUP]);
  mockBuildMobileconfig.mockResolvedValue({ plistXml: PLIST_XML });
  mockRecordCaAudit.mockResolvedValue(undefined);
});

// --- The route ----------------------------------------------------------------

describe('POST /ca/wifi-certs/:serial/mobileconfig', () => {
  it('200s with the plist body, attachment headers and an audit row', async () => {
    const { res } = await callHandler({ serial: SERIAL }, { ssids: ['ExampleSSID', 'TestNet-2G'] });
    expect(res.statusCode).toBe(200);
    expect(res.body).toBe(PLIST_XML);
    expect(res.headers['Content-Type']).toBe('application/x-apple-asax-mobileconfig');
    expect(res.headers['Content-Disposition']).toBe(
      'attachment; filename="device-1.example.internal-wifi.mobileconfig"',
    );
    expect(res.headers['Cache-Control']).toBe('no-cache');

    // C9: the wifiClientCerts row IS the vault cert row — the handler's
    // cert object is exactly this row minus `status` (P12VaultCertRow fields
    // + serial/cn); groups = the selected rawNames, in group order.
    const { status: _rowStatus, ...vaultCertFields } = certRow;
    expect(mockBuildMobileconfig).toHaveBeenCalledWith({
      cert: vaultCertFields,
      groups: [TLS_GROUP, PSK_GROUP],
    });
    // No deviceId in the body → global detection (ruling P4), no args.
    expect(mockDetectSsidGroups).toHaveBeenCalledWith();

    // Dedicated audit event — identifiers only (cn + the built rawNames).
    expect(mockRecordCaAudit).toHaveBeenCalledTimes(1);
    const audit = mockRecordCaAudit.mock.calls[0][0] as {
      actor: string;
      action: string;
      targetType: string;
      targetId: string;
      detail: Record<string, unknown>;
    };
    expect(audit).toMatchObject({
      actor: 'user-1',
      action: 'mobileconfig-generate',
      targetType: 'wifi-cert',
      targetId: SERIAL,
    });
    expect(JSON.stringify(audit.detail)).not.toContain('REDACTED');
  });

  it('builds only the selected rawNames', async () => {
    await callHandler({ serial: SERIAL }, { ssids: ['TestNet-2G'] });
    expect(mockBuildMobileconfig).toHaveBeenCalledWith({
      cert: expect.objectContaining({ serial: SERIAL }),
      groups: [PSK_GROUP],
    });
    const audit = mockRecordCaAudit.mock.calls[0][0] as { detail: { ssids: string[] } };
    expect(audit.detail.ssids).toEqual(['TestNet-2G']);
  });

  it('400s a malformed serial (never touches the DB)', async () => {
    for (const bad of ['', 'not-hex!!', 'a'.repeat(65), '0x1234', ' ExampleSSID ']) {
      const { res } = await callHandler({ serial: bad }, { ssids: ['ExampleSSID'] });
      expect(res.statusCode).toBe(400);
      expect(res.body).toEqual({ error: 'serial must be a hex string' });
    }
    expect(mockCertFindMany).not.toHaveBeenCalled();
  });

  it('404s an unknown serial', async () => {
    mockCertFindMany.mockResolvedValue([]);
    const { res } = await callHandler({ serial: SERIAL }, { ssids: ['ExampleSSID'] });
    expect(res.statusCode).toBe(404);
    expect((res.body as { error: string }).error).toContain(SERIAL);
    expect(mockBuildMobileconfig).not.toHaveBeenCalled();
    expect(mockRecordCaAudit).not.toHaveBeenCalled();
  });

  it('409s a revoked certificate (no profile, no audit)', async () => {
    mockCertFindMany.mockResolvedValue([{ ...certRow, status: 'revoked' }]);
    const { res } = await callHandler({ serial: SERIAL }, { ssids: ['ExampleSSID'] });
    expect(res.statusCode).toBe(409);
    expect(mockBuildMobileconfig).not.toHaveBeenCalled();
    expect(mockRecordCaAudit).not.toHaveBeenCalled();
  });

  it('400s an invalid ssids body', async () => {
    for (const body of [
      {},
      { ssids: [] },
      { ssids: 'ExampleSSID' },
      { ssids: [123] },
      { ssids: [''] },
      { ssids: ['  '] },
    ]) {
      const { res } = await callHandler({ serial: SERIAL }, body);
      expect(res.statusCode).toBe(400);
    }
    expect(mockCertFindMany).not.toHaveBeenCalled();
  });

  it('400s when none of the selected SSIDs match any detected group', async () => {
    mockDetectSsidGroups.mockResolvedValue([TLS_GROUP]);
    const { res } = await callHandler({ serial: SERIAL }, { ssids: ['NoSuchNet'] });
    expect(res.statusCode).toBe(400);
    expect(mockBuildMobileconfig).not.toHaveBeenCalled();
    expect(mockRecordCaAudit).not.toHaveBeenCalled();
  });

  it('ignores secret-shaped body fields — secrets are never accepted (C4)', async () => {
    await callHandler(
      { serial: SERIAL },
      {
        ssids: ['ExampleSSID'],
        psk: 'REDACTED-PSK',
        secretId: 'REDACTED-SECRET-ID',
        username: 'REDACTED-USERNAME',
      },
    );
    expect(mockBuildMobileconfig).toHaveBeenCalledTimes(1);
    const input = mockBuildMobileconfig.mock.calls[0][0] as Record<string, unknown>;
    expect(Object.keys(input).sort()).toEqual(['cert', 'groups']);
    const audit = mockRecordCaAudit.mock.calls[0][0] as { detail: Record<string, unknown> };
    expect(JSON.stringify(audit.detail)).not.toContain('REDACTED');
  });

  const typedErrorCases: Array<[MobileconfigErrorKind, number]> = [
    ['ssid-secret-not-configured', 409],
    ['ssid-secret-not-found', 404],
    ['ssid-secret-type-mismatch', 409],
    ['radius-trust-unresolvable', 409],
  ];

  it.each(typedErrorCases)('maps %s → %i (never 500, never a half-profile)', async (kind, status) => {
    mockBuildMobileconfig.mockRejectedValue(
      new MobileconfigError(kind, `${kind} on TestNet-2G`),
    );
    const { res } = await callHandler({ serial: SERIAL }, { ssids: ['TestNet-2G'] });
    expect(res.statusCode).toBe(status);
    expect(res.body).toEqual({ error: `${kind} on TestNet-2G`, kind });
    expect(mockRecordCaAudit).not.toHaveBeenCalled();
  });

  it('propagates non-MobileconfigError infra errors unchanged', async () => {
    mockBuildMobileconfig.mockRejectedValue(new Error('step-ca unreachable (502)'));
    const { res, error } = await callHandler({ serial: SERIAL }, { ssids: ['ExampleSSID'] });
    expect(error).toBeInstanceOf(Error);
    expect((error as Error).message).toBe('step-ca unreachable (502)');
    expect(res.statusCode).toBe(0); // never answered — the error middleware handles it
    expect(mockRecordCaAudit).not.toHaveBeenCalled();
  });
});

describe('permission gate (structural — this repo has no supertest)', () => {
  it('pins the route to ca:manage behind requireAuth', () => {
    const src = readFileSync(join(__dirname, 'ca.ts'), 'utf8');
    expect(src).toMatch(
      /router\.post\(\s*'\/ca\/wifi-certs\/:serial\/mobileconfig',\s*requireAuth,\s*requirePermission\('ca:manage'\),\s*wifiCertMobileconfigHandler,?\s*\)/,
    );
  });
});