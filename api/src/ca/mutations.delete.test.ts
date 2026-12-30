/**
 * Contract tests for deleteWifiCert — the permanent deletion of a REVOKED
 * EAP-TLS client certificate (plan action ca.client-cert.delete).
 *
 * WHY THIS EXISTS: wifi_client_certs.name is UNIQUE, so a revoked cert blocks
 * re-enrollment of the same client name forever unless it can be deleted, and
 * the revoked row keeps the encrypted private key + P12 password at rest.
 * Deleting destroys that key material and frees the name — but the deleted
 * cert must NEVER become authenticatable again, which is why revoked_serials
 * (the ONLY per-auth enforcement list the RADIUS sidecar has) must not be
 * touched by this code path.
 *
 * There is no Postgres in unit tests, so these pin the SQL contract — the
 * real module through a mocked pool boundary (same trade-off as
 * revokeReconcile.test.ts). Each assertion names the production break it
 * catches.
 */
jest.mock('../db', () => ({
  db: {},
  pgErrorCode: () => undefined,
  pool: { query: jest.fn(), connect: jest.fn() },
}));
jest.mock('./stepCaAdmin', () => ({ revokeCertificate: jest.fn(), fetchProvisionerCa: jest.fn() }));
jest.mock('./enroll', () => ({ enrollEapTlsClient: jest.fn(), EnrollValidationError: class extends Error {} }));
jest.mock('./keyVault', () => ({ encryptKeyPem: jest.fn() }));
jest.mock('./registry', () => ({ registerLeaf: jest.fn() }));
jest.mock('./identity', () => ({ deriveIssuerDn: jest.fn() }));

import { pool } from '../db';
import { deleteWifiCert } from './mutations';

const mockConnect = pool.connect as jest.Mock;
const mockPoolQuery = pool.query as jest.Mock;

interface Rec { sql: string; params?: unknown[] }

const REVOKED_ROW = {
  id: 'r1',
  name: 'alice-phone',
  cn: 'alice',
  serial: 'AB12',
  status: 'revoked',
};

/**
 * A recording fake client: BEGIN/COMMIT/ROLLBACK are recorded, SELECT returns
 * the configured rows, everything else reports rowCount 1 (so profileDeleted
 * and invitesRevoked come back true/1 unless a handler says otherwise).
 * `failOn` makes matching statements throw, to drive the rollback path.
 */
function makeClient(opts: { rows?: Array<Record<string, unknown>>; failOn?: RegExp } = {}) {
  const recs: Rec[] = [];
  const client = {
    query: jest.fn(async (sql: string, params?: unknown[]) => {
      recs.push({ sql: String(sql), params });
      if (opts.failOn && opts.failOn.test(String(sql))) throw new Error('boom');
      if (/^\s*SELECT/i.test(String(sql))) {
        const rows = opts.rows ?? [];
        return { rows, rowCount: rows.length };
      }
      return { rows: [], rowCount: 1 };
    }),
    release: jest.fn(),
  };
  return { client, recs };
}

function allSql(recs: Rec[]): string {
  return recs.map((r) => r.sql).join('\n');
}

describe('deleteWifiCert', () => {
  beforeEach(() => {
    mockConnect.mockReset();
    mockPoolQuery.mockReset();
    mockPoolQuery.mockResolvedValue({ rows: [], rowCount: 0 });
  });

  function withClient(opts: Parameters<typeof makeClient>[0] = {}) {
    const { client, recs } = makeClient(opts);
    mockConnect.mockResolvedValue(client);
    return { client, recs };
  }

  it('rejects a non-revoked cert and deletes nothing', async () => {
    const { client, recs } = withClient({ rows: [{ ...REVOKED_ROW, status: 'issued' }] });
    await expect(deleteWifiCert('AB12')).rejects.toThrow(/not revoked/);
    // An issued cert is live — a stray delete here would destroy a working
    // client's key material and lock it off the network.
    expect(allSql(recs)).not.toMatch(/DELETE FROM wifi_client_certs/i);
    expect(allSql(recs)).toMatch(/ROLLBACK/);
    expect(client.release).toHaveBeenCalled();
  });

  it('deletes a revoked cert plus its registry mirror, profile and pending invites', async () => {
    const { client, recs } = withClient({ rows: [REVOKED_ROW] });
    const result = await deleteWifiCert('AB12');

    expect(result).toEqual({
      serial: 'ab12',
      name: 'alice-phone',
      profileDeleted: true,
      invitesRevoked: 1,
    });

    const sql = allSql(recs);
    // The row itself: frees the UNIQUE name + destroys the encrypted key.
    expect(sql).toMatch(/DELETE FROM wifi_client_certs/i);
    // Unified leaf registry mirror (kind='wifi').
    expect(sql).toMatch(/DELETE FROM ca_certificates/i);
    // Reply profile keyed by the dead serial.
    expect(sql).toMatch(/DELETE FROM radius_user_profiles/i);
    // Pending invites must not dead-end at redemption; the reason string is
    // what the admin UI shows when the invitee opens a stale link.
    expect(sql).toMatch(/UPDATE wifi_cert_invites/i);
    expect(sql).toMatch(/certificate deleted/);
    // Single transaction on a dedicated client: BEGIN first, COMMIT last.
    expect(sql.trim().split('\n')[0]).toMatch(/BEGIN/);
    expect(sql.trim().split('\n').slice(-1)[0]).toMatch(/COMMIT/);
    expect(mockConnect).toHaveBeenCalledTimes(1);
    // Nothing goes through the pool directly — the tx owns every statement.
    expect(mockPoolQuery).not.toHaveBeenCalled();
    expect(client.release).toHaveBeenCalled();
  });

  it('never touches revoked_serials — the deleted cert must stay unauthenticatable', async () => {
    const { recs } = withClient({ rows: [REVOKED_ROW] });
    await deleteWifiCert('AB12');
    // revoked_serials is the RADIUS sidecar's ONLY per-auth enforcement list
    // (no CRL/OCSP in step-ca 0.30.x). Removing the serial here would let the
    // deleted — possibly still unexpired — cert authenticate again.
    expect(allSql(recs)).not.toMatch(/revoked_serials/i);
  });

  it('throws on an unknown serial', async () => {
    withClient({ rows: [] });
    await expect(deleteWifiCert('DEAD')).rejects.toThrow(/No WiFi client certificate/);
  });

  it('matches serials case-insensitively (step-ca stores UPPERCASE, callers pass lowercase)', async () => {
    const { recs } = withClient({ rows: [REVOKED_ROW] });
    const result = await deleteWifiCert('AB12');
    const select = recs.find((r) => /^\s*SELECT/i.test(r.sql));
    expect(select?.params).toEqual(['ab12']);
    expect(result.serial).toBe('ab12');
  });

  it('rolls back the whole delete when a mid-transaction statement fails', async () => {
    const { client, recs } = withClient({ rows: [REVOKED_ROW], failOn: /radius_user_profiles/ });
    await expect(deleteWifiCert('AB12')).rejects.toThrow(/boom/);
    // A half-applied delete (cert row gone, mirror row left) is worse than
    // either state alone — the tx must be atomic.
    expect(allSql(recs)).toMatch(/ROLLBACK/);
    expect(allSql(recs)).not.toMatch(/COMMIT/);
    expect(client.release).toHaveBeenCalled();
  });

  it('rejects a non-hex serial before touching the pool', async () => {
    await expect(deleteWifiCert('zzz; DROP TABLE wifi_client_certs')).rejects.toThrow(/Invalid certificate serial/);
    expect(mockConnect).not.toHaveBeenCalled();
  });
});