/**
 * Unit tests for the P12 password vault (p12Vault.ts).
 *
 * The vault keeps ONE stable import password per enrolled cert: generated and
 * encrypted (keyVault master key) at the first .p12 download, reused by every
 * later download and by the public enrollment portal. These tests pin the two
 * behaviors that matter: a stored password is returned WITHOUT rewriting it,
 * and a missing password is generated + encrypted + persisted exactly once.
 *
 * The db layer is mocked (repo pattern: mock pool.query, assert SQL + bind
 * params). The keyVault master key comes from a per-file env value; keyVault
 * reads it lazily at first use, so setting it at module scope is safe.
 */

import { execFileSync } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';

process.env.UNM_CA_KEY_VAULT_KEY = crypto.randomBytes(32).toString('hex');

jest.mock('../db', () => {
  const mockPoolQuery = jest.fn(async () => ({ rows: [] }));
  return { pool: { query: mockPoolQuery }, db: {}, pgErrorCode: () => undefined, __mockPoolQuery: mockPoolQuery };
});

// eslint-disable-next-line @typescript-eslint/no-var-requires
const { pool } = require('../db') as { pool: { query: jest.Mock } };
const mockPoolQuery: jest.Mock = pool.query;

import { buildWifiP12, getOrStoreP12Password } from './p12Vault';
import { decryptKeyPem, encryptKeyPem } from './keyVault';

function opensslAvailable(): boolean {
  try {
    execFileSync('openssl', ['version'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
}

const HAS_OPENSSL = opensslAvailable();

beforeEach(() => {
  mockPoolQuery.mockClear();
  mockPoolQuery.mockImplementation(async () => ({ rows: [] }));
});

describe('getOrStoreP12Password', () => {
  it('returns the decrypted STORED password without touching the db', async () => {
    const stored = encryptKeyPem('StoredPw-2026');
    const pw = await getOrStoreP12Password({ id: 'cert-1', p12PasswordEncrypted: stored });
    expect(pw).toBe('StoredPw-2026');
    expect(mockPoolQuery).not.toHaveBeenCalled();
  });

  it('generates, encrypts and persists a password when none is stored', async () => {
    const pw = await getOrStoreP12Password({ id: 'cert-2', p12PasswordEncrypted: null });
    // Generated passwords use the unambiguous 16-char alphabet.
    expect(pw).toMatch(/^[A-HJ-NP-Za-km-z2-9]{16}$/);

    expect(mockPoolQuery).toHaveBeenCalledTimes(1);
    const [sql, params] = mockPoolQuery.mock.calls[0] as [string, unknown[]];
    expect(sql).toMatch(/UPDATE wifi_client_certs/i);
    expect(sql).toContain('"p12PasswordEncrypted"');
    // Bind params: encrypted password first, cert id second — and the blob
    // must decrypt back to the returned plaintext (round-trip, not garbage).
    expect(params).toHaveLength(2);
    expect(params[1]).toBe('cert-2');
    expect(decryptKeyPem(params[0] as string)).toBe(pw);
  });
});

describe('buildWifiP12', () => {
  it('builds the bundle with the STORED password (no regeneration, no rewrite)', async () => {
    if (!HAS_OPENSSL) return;
    // Self-signed leaf + key fixture (single-block chain is enough here).
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'unm-p12vault-'));
    try {
      execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
        '-keyout', path.join(dir, 'k.key'), '-out', path.join(dir, 'c.crt'), '-days', '365', '-nodes',
        '-subj', '/CN=vault-test-client'], { cwd: dir, stdio: 'ignore' });
      const keyDer = execFileSync('openssl', ['ec', '-in', 'k.key', '-outform', 'DER'], { cwd: dir, stdio: ['ignore', 'pipe', 'ignore'] });
      const keyPem = crypto.createPrivateKey({ key: keyDer, format: 'der', type: 'sec1' })
        .export({ format: 'pem', type: 'pkcs8' }) as string;
      const certPem = fs.readFileSync(path.join(dir, 'c.crt'), 'utf8');

      const bundle = await buildWifiP12({
        id: 'cert-3',
        certPem,
        keyEncrypted: encryptKeyPem(keyPem),
        p12PasswordEncrypted: encryptKeyPem('VaultPw-2026'),
      });
      expect(bundle.password).toBe('VaultPw-2026');
      const p12Path = path.join(dir, 'out.p12');
      fs.writeFileSync(p12Path, Buffer.from(bundle.p12Base64, 'base64'));
      const info = execFileSync('openssl', ['pkcs12', '-info', '-in', p12Path, '-passin', 'pass:VaultPw-2026', '-nokeys'],
        { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
      expect(info).toContain('CN=vault-test-client');
      // A stored password must NOT trigger a db write.
      expect(mockPoolQuery).not.toHaveBeenCalled();
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 30_000);

  it('generates and stores a password on the first build when none exists', async () => {
    if (!HAS_OPENSSL) return;
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'unm-p12vault2-'));
    try {
      execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256',
        '-keyout', path.join(dir, 'k.key'), '-out', path.join(dir, 'c.crt'), '-days', '365', '-nodes',
        '-subj', '/CN=vault-test-client-2'], { cwd: dir, stdio: 'ignore' });
      const keyDer = execFileSync('openssl', ['ec', '-in', 'k.key', '-outform', 'DER'], { cwd: dir, stdio: ['ignore', 'pipe', 'ignore'] });
      const keyPem = crypto.createPrivateKey({ key: keyDer, format: 'der', type: 'sec1' })
        .export({ format: 'pem', type: 'pkcs8' }) as string;
      const certPem = fs.readFileSync(path.join(dir, 'c.crt'), 'utf8');

      const bundle = await buildWifiP12({
        id: 'cert-4',
        certPem,
        keyEncrypted: encryptKeyPem(keyPem),
        p12PasswordEncrypted: null,
      });
      expect(bundle.password).toMatch(/^[A-HJ-NP-Za-km-z2-9]{16}$/);
      // Exactly one db write: the encrypted password + the cert id.
      expect(mockPoolQuery).toHaveBeenCalledTimes(1);
      const [, params] = mockPoolQuery.mock.calls[0] as [string, unknown[]];
      expect(decryptKeyPem(params[0] as string)).toBe(bundle.password);
      expect(params[1]).toBe('cert-4');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }, 30_000);
});