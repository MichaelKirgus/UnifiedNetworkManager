/**
 * revoked_serials drift healing — the safety net for the fail-open mirror write.
 *
 * revoked_serials is the RADIUS sidecar's ONLY per-auth enforcement list:
 * step-ca 0.30.x has no CRL/OCSP endpoint, so radius-user-profile.sh rejects a
 * session iff the presenting client cert's serial appears here. Its writer
 * (recordRevokedSerial in ./mutations.ts) is deliberately fail-OPEN — a DB
 * hiccup during a revocation must not fail a CA revocation that has ALREADY
 * been applied — which means a mirror row can silently go missing, and a
 * missing row lets a revoked client keep authenticating indefinitely.
 *
 * This reconciler re-mirrors every revoked row from the two authoritative
 * registries — wifi_client_certs (every EAP-TLS client leaf) and
 * ca_certificates (the unified leaf registry, which also sees passive
 * revocations via POST /ca/revoke that never touch wifi_client_certs) — into
 * revoked_serials. It is INSERT-ONLY by design: revocations are permanent,
 * nothing in UNM ever removes one, and rows already on the list (including
 * their original revocation timestamps) are never touched.
 *
 * The radiusMonitor worker runs this once per beat (~60s), so any drift —
 * transient DB errors, a crashed API between the CA revoke and the mirror
 * write — self-heals within a minute. Safe on failover slaves as well: their
 * registries are empty (neither table is replicated), so this is a no-op
 * there, and replicated revoked_serials rows are never deleted.
 */

import { pool } from '../db';

/**
 * Heals revoked_serials from the authoritative registries.
 *
 * @returns the number of rows inserted (0 in steady state) — the worker logs a
 *   warning when this is > 0, which is the visibility the fail-open write
 *   itself never had.
 * @throws whatever the DB throws. The caller (monitor beat) isolates it and
 *   retries next cycle; swallowing errors here would recreate the original
 *   invisible-drift problem.
 */
export async function reconcileRevokedSerials(): Promise<number> {
  // One set-based statement: two small registry scans + a PK semi-join.
  // NOT EXISTS skips serials already mirrored (steady state = zero writes);
  // ON CONFLICT DO NOTHING closes the race with a concurrent
  // recordRevokedSerial and handles intra-statement duplicates — every wifi
  // leaf's serial lives in BOTH registries at once.
  const res = await pool.query(
    `INSERT INTO revoked_serials (serial, subject, "revokedAt")
     SELECT src.serial, src.subject, src."revokedAt"
     FROM (
       SELECT lower(serial) AS serial, 'CN=' || cn AS subject, COALESCE("revokedAt", '') AS "revokedAt"
       FROM wifi_client_certs
       WHERE status = 'revoked'
       UNION ALL
       SELECT lower(serial) AS serial, subject, COALESCE("revokedAt", '') AS "revokedAt"
       FROM ca_certificates
       WHERE status = 'revoked'
     ) src
     WHERE NOT EXISTS (SELECT 1 FROM revoked_serials rs WHERE rs.serial = src.serial)
     ON CONFLICT (serial) DO NOTHING`,
  );
  return res.rowCount ?? 0;
}