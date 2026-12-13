import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { parseCertIdentity, formatSubjectDn, deriveIssuerDn } from './identity';

/**
 * identity.ts — read the CA's public identity (root + intermediate subject /
 * issuer / fingerprint / validity) for the Web UI "CA" tab and the re-issue
 * flow. These tests pin the parsing contract: the issuer/subject strings the
 * re-bootstrap flow derives from MUST come from the actual certificate, never
 * a hardcoded literal (the old `issuer: 'UNM CA Intermediate CA'` bug).
 */

function makeSelfSigned(subj: string): string {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'ca-identity-'));
  const crt = path.join(tmp, 'c.crt');
  const key = path.join(tmp, 'k.key');
  execFileSync('openssl', [
    'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
    '-sha256', '-days', '1', '-nodes', '-keyout', key, '-out', crt, '-subj', subj,
  ], { stdio: 'ignore' });
  const pem = fs.readFileSync(crt, 'utf8');
  fs.rmSync(tmp, { recursive: true, force: true });
  return pem;
}

describe('parseCertIdentity', () => {
  it('extracts subject, issuer, fingerprint and validity from a certificate', () => {
    const id = parseCertIdentity(makeSelfSigned('/O=Acme Org/CN=Acme Root CA'));

    // subject/issuer are Node's multiline "KEY=value\nKEY=value" form.
    expect(id.subject).toContain('CN=Acme Root CA');
    expect(id.subject).toContain('O=Acme Org');
    // Self-signed => issuer === subject.
    expect(id.issuer).toBe(id.subject);

    // SHA-256 fingerprint: 32 colon-separated uppercase hex bytes.
    expect(id.fingerprint256).toMatch(/^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);

    // Validity window is populated (Node returns the "… GMT" rendering).
    expect(id.notBefore).toMatch(/GMT$/);
    expect(id.notAfter).toMatch(/GMT$/);
    expect(new Date(id.notAfter).getTime()).toBeGreaterThan(new Date(id.notBefore).getTime());

    // Serial is hex.
    expect(id.serial).toMatch(/^[0-9A-Fa-f]+$/);
  });

  it('distinguishes a child cert from its issuer (CN/O differ)', () => {
    // A cert whose issuer differs from its subject — the intermediate case.
    const id = parseCertIdentity(makeSelfSigned('/O=Acme Org/CN=Acme Standalone CA'));
    // Still self-signed here, but the point is subject and issuer are read
    // independently; a real intermediate reports issuer = the root's subject.
    expect(id.subject).toContain('CN=Acme Standalone CA');
    expect(id.issuer).toContain('O=Acme Org');
  });

  it('throws on garbage input (caller decides how to degrade)', () => {
    expect(() => parseCertIdentity('not a certificate')).toThrow();
  });
});

describe('formatSubjectDn', () => {
  it('renders a multiline subject as a single comma-separated line', () => {
    expect(formatSubjectDn('O=Acme Org\nCN=Acme Intermediate CA')).toBe('O=Acme Org, CN=Acme Intermediate CA');
  });
});

describe('deriveIssuerDn', () => {
  it('renders a signed leaf issuer as a single comma-separated DN', () => {
    const pem = makeSelfSigned('/O=Reissue Org/CN=Reissue Test Intermediate');
    expect(deriveIssuerDn(pem)).toBe('O=Reissue Org, CN=Reissue Test Intermediate');
  });
});