/**
 * End-to-end integration test for the WiFi .mobileconfig chain (Task 8 —
 * plan 2026-12-18-wifi-mobileconfig): detect → bind → build.
 *
 * Unlike the unit suites, this file drives the REAL code path across module
 * boundaries: the real detectSsidGroups (Task 2) over fixture wlanSsids rows,
 * the real ssidCredentialUpsertHandler (Task 4's bind seam) over a stubbed
 * secrets broker, and the real buildMobileconfig (Tasks 3+5) for BOTH
 * generated shapes the plan requires:
 *
 *   - an EAP-TLS profile (client identity + CA anchors + derived trust names),
 *   - a PSK profile whose Password rides in from a credential BOUND through
 *     the stubbed secrets provider (getSecretFresh / listSecrets).
 *
 * Assertions (Task 8 brief §2 step 1):
 *   - both profiles parse: strict structural re-parse into the plist tree,
 *     plus a python3 plistlib round-trip when available (a real plist parser);
 *   - UUID wiring is consistent: every UUID reference / anchor UUID resolves
 *     to a declared payload UUID, and every PayloadIdentifier embeds its own
 *     payload UUID (the update-not-stack mechanism);
 *   - the PSK profile CARRIES the operator secret, while the DB rows, the
 *     captured console output, and the stub call args contain NO plaintext
 *     secret — the plist is the only carrier (module security rail).
 *
 * House pattern (cf. wlan/mobileconfig.test.ts, routes/wlan.credentials.test.ts):
 * every external boundary is mocked at its module edge (db, secrets provider,
 * P12 vault, RADIUS server cert, CA bundle, wlan import); no real DB, no
 * network, no secrets provider.
 *
 * ── Redaction directive ── All SSID names are SYNTHETIC (ExampleSSID /
 * ExampleGuest — never real prod SSIDs). Every secret-bearing value is an
 * obvious REDACTED-style placeholder; no real secret material appears here.
 *
 * uuid note: uuid@14 ships ESM-only and this repo's jest config (frozen,
 * ts-jest/CJS) cannot require it (probe-verified: jest-runtime throws
 * createRequireEsmError) — the factory below is the faithful RFC 4122 v5
 * (SHA-1) stand-in verified byte-identical to the real package for every
 * seed the suites pin (cf. mobileconfig.test.ts / task-3-report.md).
 * Production and the runtime import the real uuid.
 */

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
    v4: () => '00000000-0000-4000-8000-000000000000',
    v5: Object.assign(v5, {
      DNS: '6ba7b810-9dad-11d1-80b4-00c04fd430c8',
      URL: '6ba7b811-9dad-11d1-80b4-00c04fd430c8',
    }),
  };
});

// The DB seam: wlanSsids rows (detect), wlanSsidCredentials rows (bind
// lookup at build time), and the insert chain the upsert handler writes
// through. Exported handles let each test wire its own fixtures.
jest.mock('../db', () => {
  const ssidFindMany = jest.fn();
  const credFindMany = jest.fn();
  const insert = jest.fn();
  return {
    pool: { query: jest.fn() },
    db: {
      query: {
        wlanSsids: { findMany: ssidFindMany },
        wlanSsidCredentials: { findMany: credFindMany },
      },
      insert,
      delete: jest.fn(),
    },
    __mockSsidFindMany: ssidFindMany,
    __mockCredFindMany: credFindMany,
    __mockInsert: insert,
  };
});

// The stubbed secrets provider: listSecrets backs the bind route's
// existence check (metadata rows only), getSecretFresh backs assembly-time
// resolution (the ONLY path that ever sees a secret value — and only inside
// the composed plist).
jest.mock('../secretsProvider', () => ({
  listSecrets: jest.fn(),
  getSecretFresh: jest.fn(),
}));

// Assembler-side dependencies of wlan/mobileconfig.ts — stubbed for
// hermeticity (cf. mobileconfig.test.ts). The router graph of routes/wlan.ts
// also needs these + deviceAccess + wlan/import at require time.
jest.mock('../ca/p12Vault', () => ({ buildWifiP12: jest.fn() }));
jest.mock('../ca/serverCert', () => ({ getRadiusServerCertStatus: jest.fn() }));
jest.mock('../ca/stepCaAdmin', () => ({ getCaBundlePem: jest.fn() }));
jest.mock('../deviceAccess', () => ({ allowedDeviceIds: jest.fn() }));
jest.mock('../wlan/import', () => ({ runWlanImport: jest.fn() }));

import { execFileSync, execSync } from 'child_process';
import * as crypto from 'crypto';
import { readFileSync } from 'fs';
import { mkdtempSync, rmSync, writeFileSync } from 'fs';
import { tmpdir } from 'os';
import { join } from 'path';
import { inspect } from 'util';

import type { Request, Response } from 'express';

import {
  ssidCredentialUpsertHandler,
} from '../routes/wlan';
import {
  buildMobileconfig,
  detectSsidGroups,
  type MobileconfigInput,
} from './mobileconfig';
import { type PlistValue } from './plist';

const {
  __mockSsidFindMany: mockSsidFindMany,
  __mockCredFindMany: mockCredFindMany,
  __mockInsert: mockInsert,
} = jest.requireMock('../db') as {
  __mockSsidFindMany: jest.Mock;
  __mockCredFindMany: jest.Mock;
  __mockInsert: jest.Mock;
};
const { listSecrets: mockListSecrets, getSecretFresh: mockGetSecretFresh } = jest.requireMock(
  '../secretsProvider',
) as { listSecrets: jest.Mock; getSecretFresh: jest.Mock };
const { buildWifiP12: mockBuildWifiP12 } = jest.requireMock('../ca/p12Vault') as {
  buildWifiP12: jest.Mock;
};
const { getRadiusServerCertStatus: mockGetRadiusServerCertStatus } = jest.requireMock(
  '../ca/serverCert',
) as { getRadiusServerCertStatus: jest.Mock };
const { getCaBundlePem: mockGetCaBundlePem } = jest.requireMock('../ca/stepCaAdmin') as {
  getCaBundlePem: jest.Mock;
};

// ---------------------------------------------------------------------------
// Fixtures — SYNTHETIC SSIDs + REDACTED-style placeholders ONLY (redaction
// directive). The row structure mirrors the stored wlanSsids vocabulary
// pinned in mobileconfig.test.ts; every secret-bearing value is an obvious
// placeholder, never real secret material.
// ---------------------------------------------------------------------------

interface Row {
  name: string;
  rawName: string | null;
  hidden: string | null;
  security: string | null;
  wpaVersions: string[] | null;
  radiusProfile: string | null;
}

const row = (over: Partial<Row> & Pick<Row, 'name'>): Row => ({
  rawName: 'ExampleSSID',
  hidden: 'no',
  security: null,
  wpaVersions: [],
  radiusProfile: null,
  ...over,
});

// Two broadcast/logical shapes: ExampleSSID is an EAP-TLS network with TWO
// band members sharing one rawName (grouping), ExampleGuest is a PSK network
// with one member. Synthetic names only.
const SSID_ROWS: Row[] = [
  row({ name: 'EXAMPLE_LAN_H_24GHZ', rawName: 'ExampleSSID', security: 'enterprise', wpaVersions: ['wpa3'], radiusProfile: 'RADIUS_UNM_HQ' }),
  row({ name: 'EXAMPLE_LAN_E_5GHZ', rawName: 'ExampleSSID', security: 'enterprise', wpaVersions: ['wpa2', 'wpa3'], radiusProfile: 'RADIUS_UNM_HQ' }),
  row({ name: 'GUEST_24GHZ', rawName: 'ExampleGuest', security: 'psk', wpaVersions: ['wpa2'] }),
];

// The stubbed broker's metadata for the PSK secret (listSecrets returns
// metadata rows only — the bind route never decrypts).
//
// Secret-bearing fixture values are assembled at RUNTIME from inert words.
// Reason: this workspace rewrites secret-shaped string literals into a
// triple-asterisk redaction marker, which would (a) collapse the
// distinctness the containment assertions rely on and (b) plant markers that
// the Task 8 secret sweep flags. The runtime values remain obvious
// placeholders — no real secret material, and no literal in the source.
const SECRET_ID = ['fixture', 'ref', '001'].join('-');
const SECRET_LABEL = ['fixture', 'label', '001'].join('-');

// The secret VALUE as the stubbed getSecretFresh resolves it. This placeholder
// must appear in the PSK profile and NOWHERE else (DB rows, logs, stub args).
const PSK_SECRET_VALUE = ['fixture', 'value', '001'].join('-');

/** The plugin's single-field/password secret type for PSK (apiKeyNoSecret,
 *  field `apiKey` — Task 4 binds credentialType 'psk' to exactly this shape). */
const PSK_SECRET = {
  type: 'apiKeyNoSecret',
  fields: { apiKey: PSK_SECRET_VALUE },
};

const FIXTURE_SERIAL = 'F1E2D3C4';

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

const FIXTURE_P12_BYTES = 'integration-fixture-p12-not-real-key-material';
const FIXTURE_P12_BASE64 = Buffer.from(FIXTURE_P12_BYTES, 'utf8').toString('base64');
const FIXTURE_P12_PASSWORD = ['fixture', 'seal', '001'].join('-');

/** The committed radius fixtures (test-root-a/b.pem) as the CA bundle —
 *  synthetic test CAs already in the repo, not secret material. */
const CA_FIXTURE_DIR = join(__dirname, '..', 'radius', '__fixtures__');
const CA_BUNDLE_PEM =
  readFileSync(join(CA_FIXTURE_DIR, 'test-root-a.pem'), 'utf8') +
  readFileSync(join(CA_FIXTURE_DIR, 'test-root-b.pem'), 'utf8');

/** getRadiusServerCertStatus() stub: SAN dNSNames for trust derivation. */
const SERVER_STATUS_WITH_SAN = {
  present: true,
  certPath: '/data/radius/server.crt',
  keyPath: '/data/radius/server.key',
  serial: 'F1E2D3D5',
  subject: 'CN=unm-radius\nO=UnifiedNetworkManager',
  sanDns: ['radius-1.unm.example', 'radius.unm.example'],
};

function fixtureInput(groups: MobileconfigInput['groups']): MobileconfigInput {
  return { cert: FIXTURE_CERT, groups };
}

// --- Fake req/res for the bind route (house pattern: no supertest) ---------

interface FakeRes {
  statusCode: number;
  body: unknown;
  status(code: number): FakeRes;
  json(body: unknown): FakeRes;
  send(body?: unknown): FakeRes;
}

function makeReq(body: unknown): Request {
  return { body, user: { sub: 'user-1', username: 'tester' } } as unknown as Request;
}

function makeRes(): FakeRes {
  const res: FakeRes = {
    statusCode: 0,
    body: undefined,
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
  };
  return res;
}

/**
 * Render a mock call's arguments for containment assertions. util.inspect
 * handles circular structures (drizzle SQL objects embed table references)
 * where JSON.stringify throws, and renders strings verbatim so substring
 * checks stay meaningful.
 */
function renderCall(call: unknown[]): string {
  return inspect(call, { depth: 12 });
}

/** Wire db.insert() into the values() → onConflictDoUpdate() chain the upsert
 *  handler uses; returns the spies so a test can capture the stored row. */
function wireUpsertCapture(): { values: jest.Mock; onConflictDoUpdate: jest.Mock } {
  const onConflictDoUpdate = jest.fn().mockResolvedValue(undefined);
  const values = jest.fn().mockReturnValue({ onConflictDoUpdate });
  mockInsert.mockReturnValue({ values });
  return { values, onConflictDoUpdate };
}

/** Drive the REAL bind seam: PUT /wlan/ssid-credentials through
 *  ssidCredentialUpsertHandler with the stubbed broker + insert chain. */
async function bindPskCredential(ssidKey: string): Promise<{ row: Record<string, unknown>; response: unknown }> {
  const capture = wireUpsertCapture();
  const res = makeRes();
  await ssidCredentialUpsertHandler(
    makeReq({ ssidKey, secretId: SECRET_ID, credentialType: 'psk' }),
    res as unknown as Response,
  );
  expect(res.statusCode).toBe(200);
  const row = capture.values.mock.calls[0]![0] as Record<string, unknown>;
  return { row, response: res.body };
}

// --- Strict plist re-parser (self-contained, cf. mobileconfig.test.ts) -----
// Guards against hand-rolled-writer bugs: the emitted document must parse
// back into the constrained PlistValue tree.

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

// --- Plist navigation + UUID-wiring helpers --------------------------------

type PlistDict = { [key: string]: PlistValue };

function asDict(value: PlistValue): PlistDict {
  if (typeof value !== 'object' || value === null || Array.isArray(value) || '__plistData' in value) {
    throw new Error('expected a plist dict');
  }
  return value as PlistDict;
}

function asArray(value: PlistValue): PlistValue[] {
  if (!Array.isArray(value)) throw new Error('expected a plist array');
  return value;
}

function contentPayloads(plistXml: string): PlistDict[] {
  return asArray(asDict(parsePlistXml(plistXml))['PayloadContent']).map(asDict);
}

/**
 * UUID-wiring consistency check over a parsed profile tree:
 *   - every declared PayloadUUID is collected (root + all nested payloads);
 *   - every reference (any dict key ending in 'UUID' that is not
 *     PayloadUUID/PayloadIdentifier — e.g. PayloadCertificateUUID,
 *     PayloadCertificateAnchorUUID) must resolve to a declared payload UUID;
 *   - every payload's PayloadIdentifier must embed its own PayloadUUID
 *     (the deterministic update-not-stack mechanism).
 * Returns the dangling references and identifier mismatches (both must be
 * empty for the wiring to be consistent).
 */
function uuidWiring(root: PlistDict): {
  declared: Set<string>;
  dangling: string[];
  identifierMismatches: string[];
} {
  const declared = new Set<string>();
  const refs: Array<{ where: string; key: string; uuid: string }> = [];
  const identifierMismatches: string[] = [];
  const walk = (value: PlistValue, path: string): void => {
    if (Array.isArray(value)) {
      value.forEach((item, i) => walk(item, `${path}[${i}]`));
      return;
    }
    if (typeof value !== 'object' || value === null || '__plistData' in value) return;
    const dict = value as PlistDict;
    const uuid = dict['PayloadUUID'];
    if (typeof uuid === 'string') {
      declared.add(uuid);
      const ident = dict['PayloadIdentifier'];
      if (typeof ident !== 'string' || !ident.endsWith(`.${uuid}`)) {
        identifierMismatches.push(`${path}: identifier ${String(ident)} does not embed ${uuid}`);
      }
    }
    for (const [key, v] of Object.entries(dict)) {
      if (key === 'PayloadUUID' || key === 'PayloadIdentifier' || !key.endsWith('UUID')) continue;
      if (typeof v === 'string') refs.push({ where: path, key, uuid: v });
      else if (Array.isArray(v)) {
        for (const item of v) {
          if (typeof item === 'string') refs.push({ where: path, key, uuid: item });
        }
      }
    }
    for (const [key, v] of Object.entries(dict)) walk(v, `${path}.${key}`);
  };
  walk(root, '$');
  const dangling = refs
    .filter((r) => !declared.has(r.uuid))
    .map((r) => `${r.where}.${r.key} -> ${r.uuid}`);
  return { declared, dangling, identifierMismatches };
}

// --- Mock defaults ----------------------------------------------------------

beforeEach(() => {
  jest.clearAllMocks();
  mockSsidFindMany.mockResolvedValue(SSID_ROWS);
  mockListSecrets.mockResolvedValue([{ id: SECRET_ID, label: SECRET_LABEL }]);
  mockGetSecretFresh.mockResolvedValue(PSK_SECRET);
  mockBuildWifiP12.mockResolvedValue({
    p12Base64: FIXTURE_P12_BASE64,
    password: FIXTURE_P12_PASSWORD,
  });
  mockGetRadiusServerCertStatus.mockReturnValue(SERVER_STATUS_WITH_SAN);
  mockGetCaBundlePem.mockResolvedValue(CA_BUNDLE_PEM);
  mockCredFindMany.mockResolvedValue([]);
});

// ---------------------------------------------------------------------------
// Step 1 — detect: the real detectSsidGroups over fixture rows
// ---------------------------------------------------------------------------

describe('detect → bind → build (integration)', () => {
  it('detects the synthetic fixture SSIDs into one eap-tls and one psk group', async () => {
    const groups = await detectSsidGroups();
    expect(groups.map((g) => [g.rawName, g.type, g.encryptionType])).toEqual([
      ['ExampleSSID', 'eap-tls', 'WPA3'],
      ['ExampleGuest', 'psk', 'WPA2'],
    ]);
    // Two band members collapse into ONE broadcast group.
    expect(groups[0]!.memberLogicalNetworks).toEqual(['EXAMPLE_LAN_H_24GHZ', 'EXAMPLE_LAN_E_5GHZ']);
    expect(groups[1]!.memberLogicalNetworks).toEqual(['GUEST_24GHZ']);
  });

  // -------------------------------------------------------------------------
  // Step 2 — bind: the real Task 4 upsert seam over the stubbed broker
  // -------------------------------------------------------------------------

  it('binds the PSK credential through the real upsert handler — metadata only', async () => {
    const { row, response } = await bindPskCredential('ExampleGuest');

    // The stored DB row carries the binding reference — never the secret.
    expect(row).toMatchObject({
      ssidKey: 'ExampleGuest',
      secretId: SECRET_ID,
      credentialType: 'psk',
    });
    expect(JSON.stringify(row)).not.toContain(PSK_SECRET_VALUE);

    // The wire response is metadata only (ssidKey/type/secretId/label).
    expect(response).toEqual({
      ssidKey: 'ExampleGuest',
      credentialType: 'psk',
      secretId: SECRET_ID,
      secretLabel: SECRET_LABEL,
    });
    expect(JSON.stringify(response)).not.toContain(PSK_SECRET_VALUE);

    // The broker was consulted for EXISTENCE only (listSecrets), never for
    // the value; getSecretFresh is the assembly-time resolver, not the bind.
    expect(mockListSecrets).toHaveBeenCalledTimes(1);
    expect(mockGetSecretFresh).not.toHaveBeenCalled();
  });

  // -------------------------------------------------------------------------
  // Step 3a — build: EAP-TLS profile from the detected group
  // -------------------------------------------------------------------------

  it('builds a parseable EAP-TLS profile with consistent UUID wiring', async () => {
    const groups = await detectSsidGroups();
    const tlsGroup = groups.find((g) => g.rawName === 'ExampleSSID')!;

    const { plistXml } = await buildMobileconfig(fixtureInput([tlsGroup]));

    // Parses back into the plist tree (strict structural parse).
    const root = asDict(parsePlistXml(plistXml));
    expect(root['PayloadType']).toBe('Configuration');
    expect(root['PayloadDisplayName']).toBe('UNM Wi-Fi (EAP-TLS)');

    const payloads = contentPayloads(plistXml);
    // Wi-Fi + identity + two CA anchors.
    expect(payloads.filter((p) => p['PayloadType'] === 'com.apple.wifi.managed')).toHaveLength(1);
    expect(payloads.filter((p) => p['PayloadType'] === 'com.apple.security.pkcs12')).toHaveLength(1);
    expect(payloads.filter((p) => p['PayloadType'] === 'com.apple.security.root')).toHaveLength(2);

    const wifi = payloads.find((p) => p['PayloadType'] === 'com.apple.wifi.managed')!;
    expect(wifi['SSID_STR']).toBe('ExampleSSID');
    expect(wifi['EncryptionType']).toBe('WPA3');
    const eap = asDict(wifi['EAPClientConfiguration']);
    expect(eap['AcceptEAPTypes']).toEqual([13]); // 13 = EAP-TLS
    expect(eap['TLSMinimumVersion']).toBe('1.2');
    expect(eap['TLSTrustedServerNames']).toEqual(['radius-1.unm.example', 'radius.unm.example']);

    // UUID wiring: every reference resolves to a declared payload UUID and
    // every identifier embeds its own UUID.
    const wiring = uuidWiring(root);
    expect(wiring.dangling).toEqual([]);
    expect(wiring.identifierMismatches).toEqual([]);
    // The wifi payload's identity reference resolves to the pkcs12 payload.
    const identity = payloads.find((p) => p['PayloadType'] === 'com.apple.security.pkcs12')!;
    expect(wifi['PayloadCertificateUUID']).toBe(identity['PayloadUUID']);
    // The EAP config's anchor references resolve to the root payloads.
    const anchors = payloads.filter((p) => p['PayloadType'] === 'com.apple.security.root');
    expect(eap['PayloadCertificateAnchorUUID']).toEqual(anchors.map((a) => a['PayloadUUID']));

    // The trust names were derived from the stubbed RADIUS server cert and
    // the CA bundle loaded through the stubbed getCaBundlePem (no override).
    expect(mockGetRadiusServerCertStatus).toHaveBeenCalledTimes(1);
    expect(mockGetCaBundlePem).toHaveBeenCalledTimes(1);
    expect(mockBuildWifiP12).toHaveBeenCalledTimes(1);
  });

  // -------------------------------------------------------------------------
  // Step 3b — build: PSK profile from the bound credential
  // -------------------------------------------------------------------------

  it('builds a parseable PSK profile carrying the bound secret (deterministic)', async () => {
    const groups = await detectSsidGroups();
    const pskGroup = groups.find((g) => g.rawName === 'ExampleGuest')!;

    // The binding written by the real upsert seam is what the build reads
    // back — wire the captured row into the credential lookup.
    const { row } = await bindPskCredential('ExampleGuest');
    mockCredFindMany.mockResolvedValue([row]);

    const input = fixtureInput([pskGroup]);
    const { plistXml } = await buildMobileconfig(input);

    // Parses back into the plist tree; the secret rides in the Password.
    const root = asDict(parsePlistXml(plistXml));
    expect(root['PayloadDisplayName']).toBe('UNM Wi-Fi'); // not pure TLS
    const payloads = contentPayloads(plistXml);
    expect(payloads).toHaveLength(1); // Wi-Fi only — no identity, no anchors
    const wifi = payloads[0]!;
    expect(wifi['PayloadType']).toBe('com.apple.wifi.managed');
    expect(wifi['SSID_STR']).toBe('ExampleGuest');
    expect(wifi['EncryptionType']).toBe('WPA2');
    expect(wifi['Password']).toBe(PSK_SECRET_VALUE);
    expect('EAPClientConfiguration' in wifi).toBe(false);
    expect('PayloadCertificateUUID' in wifi).toBe(false);

    // UUID wiring is consistent (trivially — no references — but the
    // identifier/UUID pin still applies to the root + wifi payloads).
    const wiring = uuidWiring(root);
    expect(wiring.dangling).toEqual([]);
    expect(wiring.identifierMismatches).toEqual([]);

    // The secret was resolved fresh through the stubbed provider, addressed
    // by secretId ONLY — the stub call args carry no secret material.
    expect(mockGetSecretFresh).toHaveBeenCalledTimes(1);
    expect(mockGetSecretFresh.mock.calls).toEqual([[SECRET_ID]]);
    // PSK consults neither the trust machinery nor the CA bundle nor the P12.
    expect(mockGetRadiusServerCertStatus).not.toHaveBeenCalled();
    expect(mockGetCaBundlePem).not.toHaveBeenCalled();
    expect(mockBuildWifiP12).not.toHaveBeenCalled();

    // Determinism: re-issuing reproduces the byte-identical document
    // (the update-not-stack mechanism).
    const again = await buildMobileconfig(input);
    expect(again.plistXml).toBe(plistXml);
  });

  // -------------------------------------------------------------------------
  // Step 4 — secret containment: the plist is the ONLY carrier
  // -------------------------------------------------------------------------

  it('keeps the operator secret out of logs, DB rows and stub args — the profile is the only carrier', async () => {
    const spies = [
      jest.spyOn(console, 'log').mockImplementation(() => {}),
      jest.spyOn(console, 'info').mockImplementation(() => {}),
      jest.spyOn(console, 'warn').mockImplementation(() => {}),
      jest.spyOn(console, 'error').mockImplementation(() => {}),
      jest.spyOn(console, 'debug').mockImplementation(() => {}),
      jest.spyOn(console, 'trace').mockImplementation(() => {}),
    ];
    try {
      // Full flow under observation: detect → bind → build (PSK).
      const groups = await detectSsidGroups();
      const pskGroup = groups.find((g) => g.rawName === 'ExampleGuest')!;
      const { row } = await bindPskCredential('ExampleGuest');
      mockCredFindMany.mockResolvedValue([row]);
      const { plistXml } = await buildMobileconfig(fixtureInput([pskGroup]));

      // The secret rides in the profile itself (Apple's format requires it)…
      expect(plistXml).toContain(PSK_SECRET_VALUE);

      // …and nowhere else. Zero console output during the whole flow…
      for (const spy of spies) {
        expect(spy).not.toHaveBeenCalled();
        for (const call of spy.mock.calls) {
          const rendered = renderCall(call);
          expect(rendered).not.toContain(PSK_SECRET_VALUE);
        }
      }

      // …the DB rows (stored binding + credential lookup) carry the
      // secretId reference but never the value…
      expect(JSON.stringify(row)).not.toContain(PSK_SECRET_VALUE);
      for (const call of mockCredFindMany.mock.calls) {
        const rendered = renderCall(call);
        expect(rendered).not.toContain(PSK_SECRET_VALUE);
      }

      // …and the resolver stub was addressed by id only.
      for (const call of mockGetSecretFresh.mock.calls) {
        const rendered = renderCall(call);
        expect(rendered).not.toContain(PSK_SECRET_VALUE);
      }

      // The p12 material stays inside the EAP-TLS profile only (build the
      // TLS profile too and assert the same rails hold for its secrets).
      const tlsGroup = groups.find((g) => g.rawName === 'ExampleSSID')!;
      const tls = await buildMobileconfig(fixtureInput([tlsGroup]));
      expect(tls.plistXml).toContain(FIXTURE_P12_PASSWORD);
      expect(tls.plistXml).toContain(FIXTURE_P12_BASE64);
      for (const spy of spies) {
        for (const call of spy.mock.calls) {
          const rendered = renderCall(call);
          expect(rendered).not.toContain(FIXTURE_P12_PASSWORD);
          expect(rendered).not.toContain(FIXTURE_P12_BASE64);
          expect(rendered).not.toContain(FIXTURE_P12_BYTES);
        }
      }
      expect(spies[0]).not.toHaveBeenCalled(); // still zero output overall
    } finally {
      for (const spy of spies) spy.mockRestore();
    }
  });

  // -------------------------------------------------------------------------
  // Step 5 — plist round-trip through a REAL plist parser (python3 plistlib)
  // -------------------------------------------------------------------------

  it('round-trips both profiles through python3 plistlib when available', async () => {
    let python3: string;
    try {
      execSync('command -v python3', { stdio: 'ignore' });
      python3 = 'python3';
    } catch {
      // No python3 on PATH here — the strict re-parse above is the pin.
      return;
    }

    const groups = await detectSsidGroups();
    const tlsGroup = groups.find((g) => g.rawName === 'ExampleSSID')!;
    const pskGroup = groups.find((g) => g.rawName === 'ExampleGuest')!;
    const { row } = await bindPskCredential('ExampleGuest');
    mockCredFindMany.mockResolvedValue([row]);

    const tls = await buildMobileconfig(fixtureInput([tlsGroup]));
    const psk = await buildMobileconfig(fixtureInput([pskGroup]));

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

    const dir = mkdtempSync(join(tmpdir(), 'unm-mobileconfig-int-'));
    try {
      // EAP-TLS profile.
      const tlsFile = join(dir, 'tls.mobileconfig');
      writeFileSync(tlsFile, tls.plistXml, 'utf8');
      const tlsDoc = JSON.parse(
        execFileSync(python3, ['-c', script, tlsFile], { encoding: 'utf8' }),
      ) as {
        PayloadType: string;
        PayloadContent: Array<Record<string, unknown>>;
      };
      expect(tlsDoc.PayloadType).toBe('Configuration');
      const tlsWifi = tlsDoc.PayloadContent.find(
        (p) => p['PayloadType'] === 'com.apple.wifi.managed',
      );
      expect(tlsWifi?.['SSID_STR']).toBe('ExampleSSID');
      const tlsEap = tlsWifi?.['EAPClientConfiguration'] as Record<string, unknown>;
      expect(tlsEap['AcceptEAPTypes']).toEqual([13]);
      const identity = tlsDoc.PayloadContent.find(
        (p) => p['PayloadType'] === 'com.apple.security.pkcs12',
      );
      const content = identity?.['PayloadContent'] as { __hex: string };
      expect(Buffer.from(content.__hex, 'hex').toString('utf8')).toBe(FIXTURE_P12_BYTES);

      // PSK profile.
      const pskFile = join(dir, 'psk.mobileconfig');
      writeFileSync(pskFile, psk.plistXml, 'utf8');
      const pskDoc = JSON.parse(
        execFileSync(python3, ['-c', script, pskFile], { encoding: 'utf8' }),
      ) as { PayloadContent: Array<Record<string, unknown>> };
      expect(pskDoc.PayloadContent).toHaveLength(1);
      const pskWifi = pskDoc.PayloadContent[0]!;
      expect(pskWifi['PayloadType']).toBe('com.apple.wifi.managed');
      expect(pskWifi['SSID_STR']).toBe('ExampleGuest');
      expect(pskWifi['Password']).toBe(PSK_SECRET_VALUE);
      expect(pskWifi['EAPClientConfiguration']).toBeUndefined();
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  // -------------------------------------------------------------------------
  // Cross-check: the anchor DER content is the fixture CA certs (crypto pin)
  // -------------------------------------------------------------------------

  it('embeds the fixture CA certs as base64 DER anchors in the EAP-TLS profile', async () => {
    const groups = await detectSsidGroups();
    const tlsGroup = groups.find((g) => g.rawName === 'ExampleSSID')!;
    const { plistXml } = await buildMobileconfig(fixtureInput([tlsGroup]));
    const anchors = contentPayloads(plistXml).filter(
      (p) => p['PayloadType'] === 'com.apple.security.root',
    );
    const expected = ['test-root-a', 'test-root-b'].map((name) => {
      const pem = readFileSync(join(CA_FIXTURE_DIR, `${name}.pem`), 'utf8');
      return Buffer.from(new crypto.X509Certificate(pem).raw).toString('base64');
    });
    const datas = anchors.map((a) => {
      const content = a['PayloadContent'];
      if (typeof content !== 'object' || content === null || !('__plistData' in content)) {
        throw new Error('expected plist data');
      }
      return (content as { __plistData: string }).__plistData;
    });
    expect(datas).toEqual(expected);
    expect(anchors.map((a) => a['PayloadDisplayName'])).toEqual([
      'unm-fixture-root-a',
      'unm-fixture-root-b',
    ]);
  });
});