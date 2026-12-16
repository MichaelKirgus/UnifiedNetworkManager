/**
 * Unit tests for the root-bundle format converters (rootFormats.ts).
 *
 * GET /ca/root-bundle?format=cer|p7b serves the CA root as DER (.cer, Windows
 * cert import) and PKCS#7 (.p7b, RADIUS servers / mobile config profiles).
 * The converters shell out to openssl, so the tests build a real self-signed
 * root with host openssl and verify each output with an INDEPENDENT openssl
 * invocation (DER parses as an x509 cert with the right subject; the PKCS#7
 * prints the same cert back). Skips cleanly when openssl is not installed.
 */

import { execFileSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { pemToDer, pemToPkcs7 } from './rootFormats';

function opensslAvailable(): boolean {
  try {
    execFileSync('openssl', ['version'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

const HAS_OPENSSL = opensslAvailable();

interface RootFixture {
  dir: string;
  rootPem: string;
}

/** A self-signed root CA cert (PEM) in a temp dir. */
function makeRootFixture(): RootFixture {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'unm-rootfmt-fixture-'));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
    '-keyout', path.join(dir, 'root.key'), '-out', path.join(dir, 'root.crt'),
    '-days', '3650', '-nodes', '-subj', '/O=UNM Test/CN=Test Root CA'], { cwd: dir, stdio: 'ignore' });
  return { dir, rootPem: fs.readFileSync(path.join(dir, 'root.crt'), 'utf8') };
}

const fixture = makeRootFixture();
afterAll(() => {
  fs.rmSync(fixture.dir, { recursive: true, force: true });
});

describe('pemToDer', () => {
  it('produces a DER SEQUENCE that openssl parses back to the same cert', async () => {
    if (!HAS_OPENSSL) return;
    const der = await pemToDer(fixture.rootPem);
    // DER of a certificate is a SEQUENCE (0x30) — not PEM text.
    expect(der.length).toBeGreaterThan(100);
    expect(der[0]).toBe(0x30);
    expect(der.toString('utf8')).not.toContain('BEGIN CERTIFICATE');

    const derPath = path.join(fixture.dir, 'roundtrip.cer');
    fs.writeFileSync(derPath, der);
    const subject = execFileSync('openssl', ['x509', '-inform', 'DER', '-in', derPath, '-noout', '-subject'],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    expect(subject).toContain('CN=Test Root CA');
  }, 30_000);

  it('rejects non-PEM input with a readable error', async () => {
    if (!HAS_OPENSSL) return;
    await expect(pemToDer('not a certificate')).rejects.toThrow(/openssl/i);
  }, 30_000);
});

describe('pemToPkcs7', () => {
  it('produces a PKCS#7 blob that prints the root cert back', async () => {
    if (!HAS_OPENSSL) return;
    const p7b = await pemToPkcs7(fixture.rootPem);
    expect(p7b.length).toBeGreaterThan(100);
    expect(p7b[0]).toBe(0x30); // DER SEQUENCE

    const p7bPath = path.join(fixture.dir, 'roundtrip.p7b');
    fs.writeFileSync(p7bPath, p7b);
    const printed = execFileSync('openssl', ['pkcs7', '-inform', 'DER', '-in', p7bPath, '-print_certs', '-noout'],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    expect(printed).toContain('CN=Test Root CA');
  }, 30_000);

  it('rejects non-PEM input with a readable error', async () => {
    if (!HAS_OPENSSL) return;
    await expect(pemToPkcs7('not a certificate')).rejects.toThrow(/openssl/i);
  }, 30_000);
});