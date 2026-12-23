/**
 * p12Vault — stable PKCS#12 import passwords for EAP-TLS client certs.
 *
 * Before the vault, every .p12 download generated a fresh random password and
 * returned it once — losing the dialog lost the password. The vault generates
 * ONE password per cert at the first .p12 download, stores it AES-256-GCM
 * encrypted (the same keyVault master key that protects the private key) and
 * reuses it on every later download and on the public enrollment portal.
 *
 * Admin reveal: GET /ca/wifi-certs/:serial/password (ca:passwords:read +
 * fresh 2FA, audited via ca/audit.ts). The plaintext password is never logged.
 * Trade-off (accepted): DB + master-key compromise would expose the password —
 * same blast radius as the private keys themselves, which is why the master
 * key lives 0600 on the CA volume, not in the DB.
 */

import { pool } from '../db';
import { decryptKeyPem, encryptKeyPem } from './keyVault';
import { buildPkcs12, generateP12Password, Pkcs12Bundle } from './pkcs12';

/** A wifi_client_certs row subset the vault needs. */
export interface P12VaultCertRow {
  id: string;
  /** Enrollment label — stamped as the P12 leaf friendlyName (the Windows
   *  certificate display name). Optional: the builder falls back to the
   *  legacy 'unm-eaptls-client' when absent. */
  name?: string;
  certPem: string;
  keyEncrypted: string;
  p12PasswordEncrypted: string | null;
}

/**
 * Returns the cert's import password: the decrypted stored one when present,
 * else a freshly generated password that is encrypted and persisted. Exactly
 * one db write, and only on the first .p12 download.
 */
export async function getOrStoreP12Password(row: { id: string; p12PasswordEncrypted: string | null }): Promise<string> {
  if (row.p12PasswordEncrypted) {
    return decryptKeyPem(row.p12PasswordEncrypted);
  }
  const password = generateP12Password();
  await pool.query(
    `UPDATE wifi_client_certs SET "p12PasswordEncrypted" = $1 WHERE id = $2`,
    [encryptKeyPem(password), row.id],
  );
  return password;
}

/** Decrypts the stored key and builds the .p12 bundle with the vault password. */
export async function buildWifiP12(row: P12VaultCertRow): Promise<Pkcs12Bundle> {
  const keyPem = decryptKeyPem(row.keyEncrypted);
  const password = await getOrStoreP12Password(row);
  return buildPkcs12(row.certPem, keyPem, password, row.name);
}