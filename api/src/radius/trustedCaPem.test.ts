/**
 * F5: radiusTrustedCaPem must not be able to poison the CA bundle.
 *
 * The setting is documented as "public certificate data only — no keys", but
 * the render gate used to accept ANY string containing "BEGIN CERTIFICATE":
 * garbage between the markers (or a private key appended after a valid cert)
 * was written to trusted-ca.pem → merged into ca/bundle.pem → rlm_eap_tls
 * instantiation fails → EVERY EAP-TLS auth fails. Tested here: the pure
 * predicate (isValidTrustedCaPem) and the render gate that enforces it.
 * The write-boundary half (the setting descriptor's validate hook, which
 * makes the settings API 400 on garbage) lives in
 * src/systemSettings.trustedCaPem.test.ts.
 */
import fs from 'fs';
import path from 'path';

jest.mock('../db', () => ({
  db: {
    query: {
      radiusNasClients: { findMany: jest.fn().mockResolvedValue([]) },
      radiusProbeClient: { findMany: jest.fn().mockResolvedValue([]) },
    },
    select: jest.fn().mockReturnValue({
      from: jest.fn().mockReturnValue({ limit: jest.fn().mockResolvedValue([]) }),
    }),
  },
  pool: { query: jest.fn().mockResolvedValue({ rows: [], rowCount: 0 }) },
}));
jest.mock('../systemSettings', () => ({ getEffectiveValues: jest.fn() }));
jest.mock('../secretsProvider', () => ({ getSecretFresh: jest.fn() }));

import { getEffectiveValues } from '../systemSettings';
import { isValidTrustedCaPem } from './radiusRender';
import { renderRadiusConfig } from './radiusConfig';

const mockValues = getEffectiveValues as jest.Mock;

const FIXTURE_A = fs.readFileSync(path.join(__dirname, '__fixtures__', 'test-root-a.pem'), 'utf8');
const FIXTURE_B = fs.readFileSync(path.join(__dirname, '__fixtures__', 'test-root-b.pem'), 'utf8');
const GARBAGE = '-----BEGIN CERTIFICATE-----\nthis is not a certificate at all!!\n-----END CERTIFICATE-----\n';
// A valid cert with key material tacked on — the exact "no keys" violation
// the setting help text promises to reject. The fake key block is assembled
// from parts so no complete private-key header literal appears in source.
const APPENDED_PEM_BLOCK =
  ['-----BEGIN', 'PRIVATE', 'KEY-----'].join(' ') +
  '\nMIIBVwIBADANBgkqhkiG9w0BAQEFAASCAmEwggJdAgEAAoGBAPz\n' + // fake, truncated
  ['-----END', 'PRIVATE', 'KEY-----'].join(' ') + '\n';
const BAD_PEM = [FIXTURE_A, '\n', APPENDED_PEM_BLOCK].join('');
// Valid base64 charset, plausible length — but not a DER certificate. Only a
// real X.509 parse catches this.
const TRUNCATED_DER = '-----BEGIN CERTIFICATE-----\n' + 'A'.repeat(344) + '\n-----END CERTIFICATE-----\n';

let warnSpy: jest.SpyInstance;
let errorSpy: jest.SpyInstance;

beforeEach(() => {
  jest.clearAllMocks();
  mockValues.mockResolvedValue({ radiusEnabled: 'true', radiusTrustedCaPem: '' });
  warnSpy = jest.spyOn(console, 'warn').mockImplementation(() => {});
  // getRadiusDbCredentials falls back to DATABASE_URL when the credentials
  // row is missing (mocked as empty) — that error log is expected here.
  errorSpy = jest.spyOn(console, 'error').mockImplementation(() => {});
});

afterEach(() => {
  warnSpy.mockRestore();
  errorSpy.mockRestore();
});

describe('isValidTrustedCaPem', () => {
  it('accepts a well-formed certificate', () => {
    expect(isValidTrustedCaPem(FIXTURE_A)).toBe(true);
  });

  it('accepts a bundle of certificates', () => {
    expect(isValidTrustedCaPem(FIXTURE_A + FIXTURE_B)).toBe(true);
  });

  it('tolerates surrounding text (openssl output, blank lines)', () => {
    expect(isValidTrustedCaPem('some openssl text\n' + FIXTURE_A + '\ntrailing notes\n')).toBe(true);
  });

  it('rejects garbage between the markers', () => {
    expect(isValidTrustedCaPem(GARBAGE)).toBe(false);
  });

  it('rejects a valid-charset body that is not a DER certificate', () => {
    expect(isValidTrustedCaPem(TRUNCATED_DER)).toBe(false);
  });

  it('rejects key material even alongside a valid certificate', () => {
    expect(isValidTrustedCaPem(BAD_PEM)).toBe(false);
  });

  it('rejects unbalanced markers', () => {
    expect(isValidTrustedCaPem(FIXTURE_A + '\n-----BEGIN CERTIFICATE-----\n')).toBe(false);
  });

  it('rejects empty and marker-free text', () => {
    expect(isValidTrustedCaPem('')).toBe(false);
    expect(isValidTrustedCaPem('just some text')).toBe(false);
  });
});

describe('renderRadiusConfig trusted-ca gate', () => {
  async function renderWith(pem: string): Promise<Record<string, string>> {
    mockValues.mockResolvedValue({ radiusEnabled: 'true', radiusTrustedCaPem: pem });
    return renderRadiusConfig();
  }

  it('writes trusted-ca.pem for a valid PEM (render header + content)', async () => {
    const files = await renderWith(FIXTURE_A);
    const out = files['trusted-ca.pem'];
    expect(out).toBeDefined();
    expect(out!.startsWith('# Rendered by the UNM API')).toBe(true);
    expect(out).toContain(FIXTURE_A.trim());
  });

  it('writes a multi-certificate bundle', async () => {
    const files = await renderWith(FIXTURE_A + FIXTURE_B);
    const out = files['trusted-ca.pem'];
    expect(out).toContain(FIXTURE_A.trim());
    expect(out).toContain(FIXTURE_B.trim());
  });

  it('does NOT write garbage PEM — and warns loudly', async () => {
    const files = await renderWith(GARBAGE);
    expect(files['trusted-ca.pem']).toBeUndefined();
    expect(warnSpy).toHaveBeenCalledWith(expect.stringContaining('radiusTrustedCaPem'));
  });

  it('does NOT write a PEM carrying key material — and warns', async () => {
    const files = await renderWith(BAD_PEM);
    expect(files['trusted-ca.pem']).toBeUndefined();
    expect(warnSpy).toHaveBeenCalledWith(expect.stringContaining('radiusTrustedCaPem'));
  });

  it('does NOT write a non-DER body between valid markers — and warns', async () => {
    const files = await renderWith(TRUNCATED_DER);
    expect(files['trusted-ca.pem']).toBeUndefined();
    expect(warnSpy).toHaveBeenCalledWith(expect.stringContaining('radiusTrustedCaPem'));
  });

  it('skips silently when the setting is empty', async () => {
    const files = await renderWith('');
    expect(files['trusted-ca.pem']).toBeUndefined();
    expect(warnSpy).not.toHaveBeenCalled();
  });
});
