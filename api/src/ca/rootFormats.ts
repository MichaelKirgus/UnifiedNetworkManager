/**
 * rootFormats — converters for the CA root bundle's alternate formats.
 *
 * GET /ca/root-bundle?format=cer|p7b serves:
 *   - cer: DER binary x509 (what the Windows certificate import dialog expects)
 *   - p7b: PKCS#7 DER content (RADIUS server trust stores / mobile config
 *     profiles that prefer a single .p7b blob)
 *
 * Shells out to `openssl` (installed in the API image) via a temp dir that is
 * deleted in `finally` — same pattern as pkcs12.ts.
 */

import { execFile } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

const OPENSSL_TIMEOUT_MS = 30_000;

function runOpenSSL(args: string[]): Promise<void> {
  return new Promise((resolve, reject) => {
    execFile('openssl', args, { timeout: OPENSSL_TIMEOUT_MS }, (err, _stdout, stderr) => {
      if (err) {
        reject(new Error(`openssl ${args[0]} failed: ${stderr?.trim() || err.message}`));
      } else {
        resolve();
      }
    });
  });
}

/** PEM certificate → DER binary (.cer). Throws with a readable message on failure. */
export async function pemToDer(pem: string): Promise<Buffer> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'unm-rootfmt-'));
  try {
    const inPath = path.join(tmpDir, 'root.pem');
    const outPath = path.join(tmpDir, 'root.cer');
    fs.writeFileSync(inPath, pem);
    await runOpenSSL(['x509', '-inform', 'PEM', '-outform', 'DER', '-in', inPath, '-out', outPath]);
    return fs.readFileSync(outPath);
  } finally {
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch {
      /* ignore — temp dir is OS-managed */
    }
  }
}

/** PEM certificate → PKCS#7 DER content (.p7b; single cert, no CRL). */
export async function pemToPkcs7(pem: string): Promise<Buffer> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'unm-rootfmt-'));
  try {
    const inPath = path.join(tmpDir, 'root.pem');
    const outPath = path.join(tmpDir, 'root.p7b');
    fs.writeFileSync(inPath, pem);
    // crl2pkcs7 neither validates its input (it happily wraps garbage) nor
    // defaults to DER — so check the cert parses first, then emit DER.
    await runOpenSSL(['x509', '-in', inPath, '-noout']);
    await runOpenSSL(['crl2pkcs7', '-nocrl', '-certfile', inPath, '-outform', 'DER', '-out', outPath]);
    return fs.readFileSync(outPath);
  } finally {
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch {
      /* ignore — temp dir is OS-managed */
    }
  }
}