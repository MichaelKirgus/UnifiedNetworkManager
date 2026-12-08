/**
 * Contract tests for the revoked_serials reconciler.
 *
 * WHY THIS EXISTS: revoked_serials is the ONLY per-auth enforcement list the
 * RADIUS sidecar has — step-ca 0.30.x exposes no CRL/OCSP endpoint, so
 * radius-user-profile.sh rejects a session iff the client cert's serial is on
 * this list. Its writer (ca/mutations.ts recordRevokedSerial) is deliberately
 * fail-OPEN (a DB hiccup during revocation must not fail a CA revocation that
 * has already been applied), so a mirror row can silently go missing — and a
 * missing row means a REVOKED client keeps authenticating forever.
 * reconcileRevokedSerials() heals that drift from the authoritative registries.
 *
 * There is no Postgres in unit tests, so these pin the SQL contract the
 * reconciler must satisfy — executed against the REAL module through a mocked
 * pool boundary (same trade-off as routes/flowsSourcesSql.test.ts, minus the
 * source-grep). Each assertion names the production break it catches.
 */
jest.mock('../db', () => ({ pool: { query: jest.fn() } }));

import { pool } from '../db';
import { reconcileRevokedSerials } from './revokeReconcile';

const mockQuery = pool.query as jest.Mock;

/** All SQL issued through the mocked pool, concatenated (shape-agnostic). */
function allSql(): string {
  return mockQuery.mock.calls.map((c) => String(c[0])).join('\n');
}

describe('reconcileRevokedSerials', () => {
  beforeEach(() => {
    mockQuery.mockReset();
    mockQuery.mockResolvedValue({ rows: [], rowCount: 0 });
  });

  it('re-mirrors revoked serials from BOTH authoritative registries', async () => {
    await reconcileRevokedSerials();
    const sql = allSql();
    expect(sql).toMatch(/INSERT INTO revoked_serials/);
    // wifi_client_certs holds every EAP-TLS client leaf …
    expect(sql).toMatch(/FROM wifi_client_certs/i);
    // … but POST /ca/revoke can passively revoke a serial that never touched
    // wifi_client_certs — ca_certificates must feed the mirror too, or that
    // whole revocation path stays fail-open.
    expect(sql).toMatch(/FROM ca_certificates/i);
  });

  it('only ever pulls rows whose status is revoked — never issued certs', async () => {
    await reconcileRevokedSerials();
    // One status filter per registry sub-select. A missing filter here would
    // mirror ISSUED certs into the enforcement list and lock everyone out.
    const filters = allSql().match(/status\s*=\s*'revoked'/gi) ?? [];
    expect(filters).toHaveLength(2);
  });

  it('lowercases serials — recordRevokedSerial stores them lowercased', async () => {
    await reconcileRevokedSerials();
    // step-ca returns mixed-case serials; the enforcement lookup compares
    // lowercase. Without lower() the healed row would never match.
    expect(allSql()).toMatch(/lower\(serial\)/);
  });

  it('is idempotent: skips rows already on the list, never rewrites them', async () => {
    await reconcileRevokedSerials();
    const sql = allSql();
    // Runs every monitor beat — a second run must be a no-op, and the original
    // revocation timestamp must survive (DO NOTHING, not DO UPDATE).
    expect(sql).toMatch(/ON CONFLICT \(serial\) DO NOTHING/i);
    expect(sql).not.toMatch(/DO UPDATE/i);
  });

  it('never deletes — revocations are permanent, the list only grows', async () => {
    await reconcileRevokedSerials();
    // A DELETE here would silently re-admit revoked clients.
    expect(allSql()).not.toMatch(/\bDELETE\b/i);
  });

  it('returns the number of rows it healed, for worker-side logging', async () => {
    mockQuery.mockResolvedValue({ rows: [], rowCount: 3 });
    await expect(reconcileRevokedSerials()).resolves.toBe(3);
  });

  it('propagates DB errors — the beat must see them and retry next cycle', async () => {
    mockQuery.mockRejectedValue(new Error('connection reset'));
    // Swallowing the error here is what made the ORIGINAL write fail-open and
    // invisible; the reconciler must at least surface failures to its caller.
    await expect(reconcileRevokedSerials()).rejects.toThrow('connection reset');
  });
});