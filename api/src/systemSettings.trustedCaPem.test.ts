/**
 * F5 (write boundary): the radiusTrustedCaPem setting descriptor must refuse
 * garbage instead of accepting any string. SettingDescriptor.validate is what
 * coerceSettingValue → updateSetting runs before persisting (and before the
 * onChange re-render), so a malformed PEM 400s here instead of silently
 * poisoning trusted-ca.pem → ca/bundle.pem → every EAP-TLS auth. The render
 * gate is the second layer (radius/trustedCaPem.test.ts) — it also covers the
 * replication path, which writes the setting without going through the API.
 */
jest.mock('./db', () => ({
  db: {},
  pool: { query: jest.fn() },
  DEFAULT_CONNECTION_TIMEOUT_MS: 5000,
}));

import fs from 'fs';
import path from 'path';
import { SETTING_DESCRIPTORS } from './systemSettings';

const FIXTURE_A = fs.readFileSync(path.join(__dirname, 'radius', '__fixtures__', 'test-root-a.pem'), 'utf8');
const GARBAGE = '-----BEGIN CERTIFICATE-----\nthis is not a certificate at all!!\n-----END CERTIFICATE-----\n';
// Fake key block assembled from parts (no complete private-key header literal
// in source — secret scanners would flag it).
const APPENDED_PEM_BLOCK =
  ['-----BEGIN', 'PRIVATE', 'KEY-----'].join(' ') +
  '\nMIIBVwIBADANBgkqhkiG9w0BAQEFAASCAmEwggJdAgEAAoGBAPz\n' + // fake, truncated
  ['-----END', 'PRIVATE', 'KEY-----'].join(' ') + '\n';
const BAD_PEM = [FIXTURE_A, '\n', APPENDED_PEM_BLOCK].join('');

function radiusTrustedCaPemDescriptor() {
  const d = SETTING_DESCRIPTORS.find((x) => x.key === 'radiusTrustedCaPem');
  if (!d) throw new Error('radiusTrustedCaPem descriptor missing');
  return d;
}

describe('radiusTrustedCaPem setting descriptor', () => {
  it('has a validate hook', () => {
    expect(typeof radiusTrustedCaPemDescriptor().validate).toBe('function');
  });

  it('accepts a well-formed certificate PEM', () => {
    expect(() => radiusTrustedCaPemDescriptor().validate!(FIXTURE_A)).not.toThrow();
  });

  it('accepts empty (unset)', () => {
    expect(() => radiusTrustedCaPemDescriptor().validate!('')).not.toThrow();
  });

  it('rejects garbage between the markers, naming the setting', () => {
    expect(() => radiusTrustedCaPemDescriptor().validate!(GARBAGE)).toThrow(/radiusTrustedCaPem:/);
  });

  it('rejects key material', () => {
    expect(() => radiusTrustedCaPemDescriptor().validate!(BAD_PEM)).toThrow(/radiusTrustedCaPem:/);
  });
});
