/**
 * Unit tests for the pure core of the customizable RADIUS server identity:
 *  - parseServerCertIssueBody — POST /ca/radius-server-cert body validation
 *    (same gathered-errors idiom as dnSpec.parseRebootstrapBody).
 *  - currentServerCertIdentity — extract the CN/SANs of the currently rendered
 *    server cert so the automatic CA-swap re-issuances (re-bootstrap + chain
 *    import) keep a custom identity instead of silently reverting to the
 *    unm-radius defaults.
 */
// Cut the heavy import chain before the module under test loads: serverCert
// → stepCaAdmin → systemSettings → db pulls in ESM-only uuid, which jest
// cannot require. Same mocks as serverCert.test.ts — this suite only exercises
// the pure functions; the CA boundary is never touched.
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

import { parseServerCertIssueBody, currentServerCertIdentity } from './serverCertIdentity';
import type { RadiusServerCertStatus } from './serverCert';

describe('parseServerCertIssueBody', () => {
  it('treats a missing/empty body as defaults (no cn, no extra sans, no errors)', () => {
    for (const body of [undefined, null, {}]) {
      expect(parseServerCertIssueBody(body)).toEqual({ cn: null, sans: [], errors: [] });
    }
  });

  it('trims a valid cn and passes it through', () => {
    expect(parseServerCertIssueBody({ cn: '  radius-01  ' }).cn).toBe('radius-01');
  });

  it('treats an empty/whitespace cn as "not specified" (library default applies)', () => {
    expect(parseServerCertIssueBody({ cn: '' }).cn).toBeNull();
    expect(parseServerCertIssueBody({ cn: '   ' }).cn).toBeNull();
  });

  it('rejects a cn with forbidden characters or over 64 chars, naming the field', () => {
    expect(parseServerCertIssueBody({ cn: 'bad cn!' }).errors.join(' ')).toMatch(/cn/i);
    expect(parseServerCertIssueBody({ cn: 'x'.repeat(65) }).errors).toHaveLength(1);
  });

  it('rejects a non-string cn', () => {
    expect(parseServerCertIssueBody({ cn: 42 }).errors.join(' ')).toMatch(/cn must be a string/i);
  });

  it('passes extra sans through and rejects non-array or invalid entries', () => {
    expect(parseServerCertIssueBody({ sans: ['radius.lan', 'radius-01.lan'] }).sans).toEqual([
      'radius.lan',
      'radius-01.lan',
    ]);
    expect(parseServerCertIssueBody({ sans: 'radius.lan' }).errors.join(' ')).toMatch(/sans/i);
    const r = parseServerCertIssueBody({ sans: ['ok.lan', 'not a hostname!', 42] });
    expect(r.errors.length).toBeGreaterThanOrEqual(2);
    expect(r.sans).toEqual(['ok.lan']);
  });

  it('collects every failure (no fail-fast) and reports none for a clean body', () => {
    const r = parseServerCertIssueBody({ cn: 'a!', sans: 'b' });
    expect(r.errors).toHaveLength(2);
    expect(parseServerCertIssueBody({ cn: 'radius-01', sans: [] }).errors).toEqual([]);
  });

  it('rejects a body that is not a JSON object', () => {
    expect(parseServerCertIssueBody(['cn']).errors.join(' ')).toMatch(/object/i);
    expect(parseServerCertIssueBody('cn=x').errors.join(' ')).toMatch(/object/i);
  });
});

describe('currentServerCertIdentity', () => {
  const status = (over: Partial<RadiusServerCertStatus>): RadiusServerCertStatus => ({
    present: true,
    certPath: '/data/radius/server.crt',
    keyPath: '/data/radius/server.key',
    ...over,
  });

  it('extracts the CN from the rendered subject DN and keeps its SANs', () => {
    expect(
      currentServerCertIdentity(
        status({
          subject: 'CN=radius-01,O=UnifiedNetworkManager',
          sanDns: ['radius-01', 'radius.lan', 'localhost'],
        }),
      ),
    ).toEqual({ cn: 'radius-01', sans: ['radius-01', 'radius.lan', 'localhost'] });
  });

  it('finds the CN even when it is not the first RDN', () => {
    expect(
      currentServerCertIdentity(status({ subject: 'O=Kirgus IT, CN=radius-01' })).cn,
    ).toBe('radius-01');
  });

  it('returns nothing when there is no parseable rendered cert (defaults apply)', () => {
    expect(currentServerCertIdentity(status({ present: false }))).toEqual({});
    expect(
      currentServerCertIdentity(status({ present: true, parseError: true, subject: 'CN=x' })),
    ).toEqual({});
  });

  it('falls back to defaults for a CN or SAN that would fail issuance validation', () => {
    const r = currentServerCertIdentity(
      status({ subject: 'CN=bad cn!,O=X', sanDns: ['ok.lan', 'bad san!'] }),
    );
    expect(r.cn).toBeUndefined();
    expect(r.sans).toEqual(['ok.lan']);
  });
});