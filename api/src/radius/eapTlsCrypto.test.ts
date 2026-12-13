/**
 * The rendered eap.conf must pin the TLS curve/group policy and version range
 * explicitly — freeradius 3.2.x compiled defaults are hostile here, and this
 * caused a production outage (EAP-TLS with EC client certs rejected at
 * CertificateVerify):
 *
 * - ecdh_curve: omitting it falls back to the compiled default "prime256v1"
 *   (src/main/tls.c CONF_PARSER), pinning the supported-group list to P-256.
 *   OpenSSL then rejects EC client certs on any other curve (our P-384
 *   enrollment) with error 0A00017A "wrong curve" + fatal illegal_parameter.
 *   "" = OpenSSL's default group list (the stock raddb template's own value),
 *   which also re-admits X25519MLKEM768 (PQ hybrid KX, TLS 1.3 only).
 *   NOTE: "group_list" alone does NOT work — ecdh_curve is applied after it
 *   and overrides it, so we must never rely on group_list here.
 * - tls_max_version: freeradius 3.2.x defaults max to 1.2 unless set, which
 *   downgrades TLS 1.3 ClientHellos; EAP-TLS needs "1.3" for PQ hybrid KX
 *   (RFC 9190 / RFC 9427) and for modern supplicants (Windows 11 22H2+, iOS).
 *
 * If these three lines ever disappear from the render, freeradius silently
 * reverts to the broken defaults — that is what this test prevents.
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
import { renderRadiusConfig } from './radiusConfig';

const mockValues = getEffectiveValues as jest.Mock;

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

describe('renderEapConf TLS curve/version policy', () => {
  async function renderEap(): Promise<string> {
    const files = await renderRadiusConfig();
    const out = files['eap.conf'];
    expect(out).toBeDefined();
    return out!;
  }

  it('renders ecdh_curve = "" (OpenSSL default group list, NOT the prime256v1 default)', async () => {
    const eap = await renderEap();
    // Line-anchored: the directive must exist with the empty-string value.
    expect(eap).toMatch(/^ {8}ecdh_curve = ""$/m);
    // The compiled default must never appear as an explicit pin.
    expect(eap).not.toContain('prime256v1');
  });

  it('renders tls_min_version = "1.2" and tls_max_version = "1.3"', async () => {
    const eap = await renderEap();
    expect(eap).toMatch(/^ {8}tls_min_version = "1\.2"$/m);
    expect(eap).toMatch(/^ {8}tls_max_version = "1\.3"$/m);
  });

  it('puts the three directives INSIDE the tls { } block', async () => {
    const eap = await renderEap();
    const tlsOpen = eap.indexOf('    tls {');
    const tlsClose = eap.indexOf('    }', tlsOpen);
    expect(tlsOpen).toBeGreaterThan(-1);
    expect(tlsClose).toBeGreaterThan(tlsOpen);
    for (const directive of ['ecdh_curve', 'tls_min_version', 'tls_max_version']) {
      const idx = eap.indexOf(directive);
      expect(idx).toBeGreaterThan(tlsOpen);
      expect(idx).toBeLessThan(tlsClose);
    }
  });

  it('does not rely on group_list (ecdh_curve is applied after it and overrides it)', async () => {
    const eap = await renderEap();
    expect(eap).not.toMatch(/^\s*group_list\s*=/m);
  });

  it('keeps the rest of the eap block intact', async () => {
    const eap = await renderEap();
    expect(eap).toContain('default_eap_type = tls');
    expect(eap).toContain('certificate_file = ');
    expect(eap).toContain('private_key_file = ');
    expect(eap).toContain('ca_file = ');
    expect(eap).toContain('verify_depth = 2');
    expect(eap).toContain('check_crl = no');
  });
});

// Sanity: the fixture CA files exist (guards against a broken test setup).
describe('fixtures', () => {
  it('test CA fixtures are present', () => {
    expect(fs.existsSync(path.join(__dirname, '__fixtures__', 'test-root-a.pem'))).toBe(true);
  });
});