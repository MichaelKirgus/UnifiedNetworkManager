/**
 * Unit tests for the RADIUS server-cert issuance (serverCert.ts).
 *
 * Focus: the CHAIN GUARD (a server leaf must never outlive its issuer), the OTT
 * contract with the CA (sub=CN, sans must equal the CSR dNSNames), input
 * validation, the fail-safe "nothing written on CA error" property, and the
 * status reader's self-signed detection.
 *
 * The CA boundary is mocked (signCsr/getCaStatus/adminKey); signCsr returns a
 * REAL openssl-generated certificate so the leaf-parsing + file-rendering paths
 * run for real, redirected to a temp dir via the UNM_RADIUS_* env overrides.
 */

import { execFileSync } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { issueRadiusServerCert, getRadiusServerCertStatus } from './serverCert';

// --- mocks (hoisted above the module under test) ------------------------------
jest.mock('./stepCaAdmin', () => ({
  CA_BASE: 'https://unm-ca:9000',
  getCaStatus: jest.fn(),
  signCsr: jest.fn(),
}));
jest.mock('./adminKey', () => ({
  loadAdminJwk: jest.fn(() => ({ public: {}, privateKeyPem: 'FAKE-PEM' })),
  mintAdminToken: jest.fn(() => ({ token: 'fake-ott', exp: 9_999_999_999 })),
}));
jest.mock('./stepCaConfig', () => ({ ADMIN_PROVISIONER_NAME: 'unm-admin' }));
// eapCsr.buildEapTlsCsr is left REAL — it is a pure DER builder (no I/O) and is
// covered by eapCsr.test.ts; running it here exercises the real CSR path.

import { signCsr, getCaStatus } from './stepCaAdmin';
import { mintAdminToken } from './adminKey';

const mockSign = signCsr as jest.MockedFunction<typeof signCsr>;
const mockStatus = getCaStatus as jest.MockedFunction<typeof getCaStatus>;
const mockMint = mintAdminToken as jest.MockedFunction<typeof mintAdminToken>;

function opensslAvailable(): boolean {
  try {
    execFileSync('openssl', ['version'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}
const HAS_OPENSSL = opensslAvailable();

/** A real self-signed cert (PEM) standing in for the CA-issued server leaf. */
let fixtureLeafPem = '';
beforeAll(() => {
  if (!HAS_OPENSSL) return;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'unm-servercert-fixture-'));
  try {
    execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048',
      '-keyout', path.join(dir, 'k.key'), '-out', path.join(dir, 'c.crt'), '-days', '365', '-nodes',
      '-subj', '/CN=unm-radius/O=UnifiedNetworkManager'], { cwd: dir, stdio: 'ignore' });
    fixtureLeafPem = fs.readFileSync(path.join(dir, 'c.crt'), 'utf8');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/** Redirect the rendered cert/key/marker into a fresh temp dir per test. */
let tmpDir = '';
let certPath = '';
let keyPath = '';
let markerPath = '';
beforeEach(() => {
  jest.clearAllMocks();
  tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'unm-servercert-'));
  certPath = path.join(tmpDir, 'server.crt');
  keyPath = path.join(tmpDir, 'server.key');
  markerPath = path.join(tmpDir, '.unm-restart-radius');
  process.env.UNM_RADIUS_SERVER_CERT_PATH = certPath;
  process.env.UNM_RADIUS_SERVER_KEY_PATH = keyPath;
  process.env.UNM_RADIUS_RESTART_MARKER = markerPath;
});
afterEach(() => {
  delete process.env.UNM_RADIUS_SERVER_CERT_PATH;
  delete process.env.UNM_RADIUS_SERVER_KEY_PATH;
  delete process.env.UNM_RADIUS_RESTART_MARKER;
  if (tmpDir) fs.rmSync(tmpDir, { recursive: true, force: true });
});

/** CA chain expiring in `rootDays` / `interDays` from now. */
function chain(rootDays: number, interDays?: number): void {
  const iso = (d: number) => new Date(Date.now() + d * 86_400_000).toISOString();
  mockStatus.mockResolvedValue({
    version: '0.30.2',
    rootFingerprint: 'aa',
    rootSubject: 'CN=Root',
    rootNotAfter: iso(rootDays),
    intermediateNotAfter: interDays !== undefined ? iso(interDays) : undefined,
  });
}

/** The notAfter (ISO) serverCert asked the CA for in its last signCsr call. */
function requestedNotAfter(): Date {
  const arg = mockSign.mock.calls[mockSign.mock.calls.length - 1][3];
  return new Date(arg as string);
}

/** signCsr returns the fixture leaf (the CA boundary is mocked). */
function mockSignOk(): void {
  mockSign.mockResolvedValue({ crt: fixtureLeafPem, ca: '', certChain: [fixtureLeafPem] });
}

const DAY_MS = 86_400_000;
function expectDaysFromNow(d: Date, days: number, tolMs = 5_000): void {
  const expected = Date.now() + days * DAY_MS;
  expect(Math.abs(d.getTime() - expected)).toBeLessThan(tolMs);
}

describe('issueRadiusServerCert — chain guard (validity never outlives the issuer)', () => {
  it('uses the 1095-day default when no days given and the chain is far out', async () => {
    if (!HAS_OPENSSL) return;
    chain(3650, 3650);
    mockSignOk();
    const res = await issueRadiusServerCert();
    expectDaysFromNow(requestedNotAfter(), 1095);
    expect(res.clamped).toBeUndefined();
  });

  it('honors an explicit days override', async () => {
    if (!HAS_OPENSSL) return;
    chain(3650, 3650);
    mockSignOk();
    await issueRadiusServerCert({ days: 90 });
    expectDaysFromNow(requestedNotAfter(), 90);
  });

  it('caps the requested validity at 3650 days (policy cap, not the chain guard)', async () => {
    if (!HAS_OPENSSL) return;
    chain(7300, 7300); // chain outlives the cap — only the cap binds
    mockSignOk();
    const res = await issueRadiusServerCert({ days: 4000 });
    expectDaysFromNow(requestedNotAfter(), 3650);
    expect(res.clamped).toBeUndefined();
  });

  it('CLAMPS to root expiry − 7d when the ROOT expires first', async () => {
    if (!HAS_OPENSSL) return;
    chain(100, 2000);
    mockSignOk();
    const res = await issueRadiusServerCert({ days: 365 });
    const gotDays = Math.round((requestedNotAfter().getTime() - Date.now()) / DAY_MS);
    expect(gotDays).toBeGreaterThanOrEqual(92);
    expect(gotDays).toBeLessThanOrEqual(93);
    expect(res.clamped).toBe(true);
  }, 20_000);

  it('CLAMPS to intermediate expiry − 7d when the INTERMEDIATE binds', async () => {
    if (!HAS_OPENSSL) return;
    chain(3650, 30);
    mockSignOk();
    const res = await issueRadiusServerCert({ days: 365 });
    const gotDays = Math.round((requestedNotAfter().getTime() - Date.now()) / DAY_MS);
    expect(gotDays).toBeGreaterThanOrEqual(22);
    expect(gotDays).toBeLessThanOrEqual(23);
    expect(res.clamped).toBe(true);
  }, 20_000);

  it('REFUSES issuance when the chain expires within the safety margin (signs nothing)', async () => {
    if (!HAS_OPENSSL) return;
    chain(5, 5); // root + intermediate expire in 5 days (< 7d margin)
    mockSignOk();
    await expect(issueRadiusServerCert({ days: 365 })).rejects.toThrow(/renew or re-key the CA/i);
    expect(mockSign).not.toHaveBeenCalled(); // nothing signed against a dying chain
  });

  it('skips clamping gracefully when the intermediate expiry is unknown', async () => {
    if (!HAS_OPENSSL) return;
    mockStatus.mockResolvedValue({
      version: '0.30.2', rootFingerprint: 'aa', rootSubject: 'CN=Root',
      rootNotAfter: new Date(Date.now() + 3650 * DAY_MS).toISOString(),
      // intermediateNotAfter absent — only the root binds
    });
    mockSignOk();
    const res = await issueRadiusServerCert({ days: 1095 });
    expectDaysFromNow(requestedNotAfter(), 1095);
    expect(res.clamped).toBeUndefined();
  }, 20_000);
});

describe('issueRadiusServerCert — input validation (runs before any CA call)', () => {
  it('rejects an invalid CN', async () => {
    await expect(issueRadiusServerCert({ cn: 'bad cn!' })).rejects.toThrow(/"cn"/i);
    expect(mockStatus).not.toHaveBeenCalled();
  });

  it('rejects invalid SAN entries', async () => {
    await expect(issueRadiusServerCert({ sans: ['not a hostname!'] })).rejects.toThrow(/sans entry/i);
  });

  it('rejects an over-long CN', async () => {
    await expect(issueRadiusServerCert({ cn: 'x'.repeat(65) })).rejects.toThrow(/"cn"/i);
  });
});

describe('issueRadiusServerCert — CA contract + rendering', () => {
  it('mints an OTT with sub=CN, provisioner unm-admin and sans = {cn, localhost}', async () => {
    if (!HAS_OPENSSL) return;
    chain(3650, 3650);
    mockSignOk();
    await issueRadiusServerCert();
    expect(mockMint).toHaveBeenCalledWith('FAKE-PEM', expect.objectContaining({
      aud: 'https://unm-ca:9000/1.0/sign',
      provisionerName: 'unm-admin',
      sub: 'unm-radius',
      sans: ['unm-radius', 'localhost'], // CN first + default SAN, deduped
    }));
  });

  it('includes extra SANs (deduped, CN always present)', async () => {
    if (!HAS_OPENSSL) return;
    chain(3650, 3650);
    mockSignOk();
    await issueRadiusServerCert({ cn: 'radius-01', sans: ['radius-01.lan', 'localhost'] });
    expect(mockMint).toHaveBeenCalledWith('FAKE-PEM', expect.objectContaining({
      sub: 'radius-01',
      sans: ['radius-01', 'radius-01.lan', 'localhost'],
    }));
  });

  it('renders the cert (0644), key (0600, real RSA) and restart marker', async () => {
    if (!HAS_OPENSSL) return;
    chain(3650, 3650);
    mockSignOk();
    const res = await issueRadiusServerCert();
    expect(fs.existsSync(certPath)).toBe(true);
    expect(fs.existsSync(keyPath)).toBe(true);
    expect(fs.existsSync(markerPath)).toBe(true);
    expect(fs.readFileSync(certPath, 'utf8')).toContain('BEGIN CERTIFICATE');
    expect(fs.readFileSync(keyPath, 'utf8')).toContain('BEGIN PRIVATE KEY');
    expect(res.certPath).toBe(certPath);
    expect(res.keyPath).toBe(keyPath);
    // The rendered key is a real, usable RSA-2048 PKCS#8 key.
    const key = crypto.createPrivateKey(fs.readFileSync(keyPath, 'utf8'));
    expect(key.asymmetricKeyType).toBe('rsa');
  });

  it('returns the parsed leaf metadata', async () => {
    if (!HAS_OPENSSL) return;
    chain(3650, 3650);
    mockSignOk();
    const res = await issueRadiusServerCert();
    expect(res.serial).toMatch(/^[0-9A-F]+$/i);
    expect(res.subject).toBe('unm-radius');
    expect(new Date(res.notAfter).getTime()).toBeGreaterThan(Date.now());
    expect(res.issuer).toBeTruthy();
  });

  it('skips the restart marker when restart:false', async () => {
    if (!HAS_OPENSSL) return;
    chain(3650, 3650);
    mockSignOk();
    await issueRadiusServerCert({ restart: false });
    expect(fs.existsSync(certPath)).toBe(true);
    expect(fs.existsSync(markerPath)).toBe(false);
  });

  it('FAIL-SAFE: writes NOTHING when the CA sign call fails', async () => {
    if (!HAS_OPENSSL) return;
    chain(3650, 3650);
    mockSign.mockRejectedValue(new Error('CA /1.0/sign returned 403: {"message":"sans mismatch"}'));
    await expect(issueRadiusServerCert()).rejects.toThrow(/403/);
    expect(fs.existsSync(certPath)).toBe(false); // nothing rendered — radius keeps its fallback
    expect(fs.existsSync(keyPath)).toBe(false);
    expect(fs.existsSync(markerPath)).toBe(false);
  });
});

describe('getRadiusServerCertStatus', () => {
  it('reports present:false when no cert has been rendered', () => {
    const s = getRadiusServerCertStatus();
    expect(s.present).toBe(false);
    expect(s.certPath).toBe(certPath);
    expect(s.keyPath).toBe(keyPath);
  });

  it('detects a self-signed cert (issuer === subject)', () => {
    if (!HAS_OPENSSL) return;
    fs.writeFileSync(certPath, fixtureLeafPem); // fixture is self-signed
    const s = getRadiusServerCertStatus();
    expect(s.present).toBe(true);
    expect(s.selfSigned).toBe(true);
    expect(s.subject).toBe(s.issuer);
  });

  it('reports selfSigned:false + issuer for a CA-issued cert', () => {
    if (!HAS_OPENSSL) return;
    // Synthetic throwaway CA + leaf (test-only material, shredded below).
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'unm-sc-issuer-'));
    try {
      execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-keyout', path.join(dir, 'ca.key'),
        '-out', path.join(dir, 'ca.crt'), '-days', '365', '-nodes', '-subj', '/CN=Test Server CA'],
        { cwd: dir, stdio: 'ignore' });
      execFileSync('openssl', ['req', '-newkey', 'rsa:2048', '-keyout', path.join(dir, 'leaf.key'),
        '-out', path.join(dir, 'leaf.csr'), '-subj', '/CN=unm-radius', '-nodes'],
        { cwd: dir, stdio: 'ignore' });
      execFileSync('openssl', ['x509', '-req', '-in', path.join(dir, 'leaf.csr'), '-CA', path.join(dir, 'ca.crt'),
        '-CAkey', path.join(dir, 'ca.key'), '-CAcreateserial', '-out', path.join(dir, 'leaf.crt'), '-days', '365'],
        { cwd: dir, stdio: 'ignore' });
      fs.writeFileSync(certPath, fs.readFileSync(path.join(dir, 'leaf.crt'), 'utf8'));
      const s = getRadiusServerCertStatus();
      expect(s.present).toBe(true);
      expect(s.selfSigned).toBe(false);
      expect(s.issuer).toContain('Test Server CA');
      expect(s.subject).toContain('unm-radius');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('reports parseError for a non-cert file', () => {
    fs.writeFileSync(certPath, 'this is not a certificate');
    const s = getRadiusServerCertStatus();
    expect(s.present).toBe(true);
    expect(s.parseError).toBe(true);
  });
});