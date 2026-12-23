/**
 * pkcs12 — build a PKCS#12 (.p12) install bundle for one EAP-TLS client cert.
 *
 * Windows, Android, iOS and macOS all import PKCS#12 (PEM is not accepted by
 * their standard import flows), so the download route offers `?format=p12` in
 * addition to the plain PEM bundle. The P12 contains the leaf + intermediate(s)
 * + private key, encrypted with the given password — or a freshly generated
 * random one when none is provided (p12Vault.ts stores the stable per-cert
 * password so re-downloads keep working; the password is shown for re-entry on
 * import and revealed to privileged admins via the audited password route).
 *
 * Implementation: shell out to `openssl pkcs12 -export` (installed in the API
 * image — see api/Dockerfile). The PEMs are written to a temp dir, deleted
 * before return; the password is generated with crypto.randomBytes and never
 * logged. AES-256-CBC + SHA-256 MAC keeps the file compatible with every
 * current OS import dialog (the legacy 3DES default of older openssl builds
 * is rejected by modern Windows).
 */

import { execFile } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import * as crypto from 'crypto';

export interface Pkcs12Bundle {
  /** Base64-encoded .p12 bytes (the UI downloads it as a Blob). */
  p12Base64: string;
  /** Import password (generated, or the stable vault password) — shown for re-entry on import. */
  password: string;
}

/** Generate a random P12 import password (16 chars, unambiguous charset). */
export function generateP12Password(): string {
  const alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';
  // crypto.randomInt is uniform over [0, alphabet.length) — no modulo bias
  // (256 % 55 !== 0, so `randomBytes(i) % len` would favour the first 36 chars).
  let out = '';
  for (let i = 0; i < 16; i++) out += alphabet[crypto.randomInt(alphabet.length)];
  return out;
}

/**
 * Build a PKCS#12 bundle from the leaf+intermediate chain PEM and the PKCS#8
 * private key PEM. Throws with a readable message when openssl is missing or
 * fails (the route maps that to a 500).
 *
 * `friendlyName` (the enrollment name) is stamped on the leaf bag — Windows
 * shows it as the certificate's display name. The CA bags deliberately get no
 * -caname: they must display their real subject CNs (e.g. "Kirgus IT
 * Intermediate CA") instead of a generic placeholder (prod report 2026-12-16).
 */
export async function buildPkcs12(chainPem: string, keyPem: string, password?: string, friendlyName?: string): Promise<Pkcs12Bundle> {
  // A caller-provided password is used as-is (p12Vault.ts holds the stable
  // per-cert password); without one a fresh random password is generated.
  const pw = password ?? generateP12Password();

  // Temp dir with the two PEM inputs + the output file. Everything is deleted
  // in `finally` — the decrypted key must not linger on disk.
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'unm-p12-'));
  try {
    // Split the bundle: first PEM block = leaf (paired with the key via -in),
    // remaining blocks = intermediates (added via -certfile, order preserved).
    const blocks = chainPem.split(/(?=-----BEGIN CERTIFICATE-----)/g).map((b) => b.trim()).filter(Boolean);
    if (blocks.length === 0) throw new Error('no certificates in the provided chain');
    const leafPath = path.join(tmpDir, 'leaf.pem');
    const keyPath = path.join(tmpDir, 'key.pem');
    const outPath = path.join(tmpDir, 'bundle.p12');
    fs.writeFileSync(leafPath, blocks[0] + '\n', { mode: 0o600 });
    fs.writeFileSync(keyPath, keyPem.replace(/\n+$/, '') + '\n', { mode: 0o600 });

    const args = [
      'pkcs12', '-export',
      '-in', leafPath,
      '-inkey', keyPath,
    ];
    if (blocks.length > 1) {
      const caPath = path.join(tmpDir, 'ca.pem');
      fs.writeFileSync(caPath, blocks.slice(1).join('\n') + '\n', { mode: 0o600 });
      args.push('-certfile', caPath);
    }

    await new Promise<void>((resolve, reject) => {
      execFile(
        'openssl',
        [
          ...args,
          // Windows shows the P12 friendlyName as the certificate's display
          // name — stamp the enrollment name (fallback: the legacy default).
          '-name', friendlyName?.trim() || 'unm-eaptls-client',
          '-password', `pass:${pw}`,
          '-out', outPath,
          // Modern crypto — required for current Windows/macOS import dialogs.
          '-keypbe', 'AES-256-CBC',
          '-certpbe', 'AES-256-CBC',
          '-macalg', 'SHA256',
        ],
        { timeout: 30_000 },
        (err, _stdout, stderr) => {
          if (err) reject(new Error(stderr?.trim() || `openssl pkcs12 failed (${err.message})`));
          else resolve();
        }
      );
    });

    const p12Base64 = fs.readFileSync(outPath).toString('base64');
    return { p12Base64, password: pw };
  } finally {
    // Best-effort cleanup of the whole temp dir (key material included).
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch {
      /* ignore — temp dir is OS-managed */
    }
  }
}
