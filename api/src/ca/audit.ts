/**
 * audit — best-effort security audit trail for sensitive CA operations.
 *
 * Everything that hands out or touches secret material (P12 import passwords,
 * enrollment-invite links, portal redemptions) records WHO/WHAT/WHEN here.
 * The table is separate from security_events (that one is the syslog-derived
 * device event stream). Writes are best-effort by contract: a lost audit row
 * is bad, but a 500'd reveal/redeem is worse — failures are logged, never
 * thrown into the request path.
 *
 * Raw pool.query (not the drizzle chain) so the SQL contract stays explicit
 * and unit-testable — same pattern as recordRevokedSerial in mutations.ts.
 */

import * as crypto from 'crypto';
import { pool } from '../db';

export interface CaAuditEntry {
  /** User sub (admin side) or 'portal' / 'system' for public events. */
  actor: string;
  action: string;
  targetType: 'wifi-cert' | 'invite' | 'ca';
  targetId: string;
  /** Free-form JSON context (CN, failure reason, ...). */
  detail?: Record<string, unknown>;
  ip?: string | null;
  userAgent?: string | null;
}

export interface CaAuditRow {
  id: string;
  tsMs: number;
  actor: string;
  action: string;
  targetType: string;
  targetId: string;
  detail: string | null;
  ip: string | null;
  userAgent: string | null;
}

export const CA_AUDIT_DEFAULT_LIMIT = 50;
export const CA_AUDIT_MAX_LIMIT = 200;

/**
 * Records one audit entry. NEVER throws — db failures are logged and swallowed
 * so an audit outage cannot break the operation being audited.
 */
export async function recordCaAudit(entry: CaAuditEntry): Promise<void> {
  try {
    await pool.query(
      `INSERT INTO ca_security_audit (id, "tsMs", actor, action, "targetType", "targetId", detail, ip, "userAgent")
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`,
      [
        crypto.randomUUID(),
        Date.now(),
        entry.actor,
        entry.action,
        entry.targetType,
        entry.targetId,
        entry.detail ? JSON.stringify(entry.detail) : null,
        entry.ip ?? null,
        entry.userAgent ?? null,
      ],
    );
  } catch (err) {
    console.error('[ca-audit] failed to record audit entry:', (err as { message?: string }).message);
  }
}

/** Newest-first audit listing with clamped paging (limit 1..200, offset >= 0). */
export async function listCaAudit(opts: { limit?: number; offset?: number } = {}): Promise<CaAuditRow[]> {
  const rawLimit = Number(opts.limit);
  const limit = Number.isFinite(rawLimit)
    ? Math.min(Math.max(Math.floor(rawLimit), 1), CA_AUDIT_MAX_LIMIT)
    : CA_AUDIT_DEFAULT_LIMIT;
  const rawOffset = Number(opts.offset);
  const offset = Number.isFinite(rawOffset) ? Math.max(Math.floor(rawOffset), 0) : 0;

  const result = await pool.query(
    `SELECT id, "tsMs", actor, action, "targetType", "targetId", detail, ip, "userAgent"
     FROM ca_security_audit
     ORDER BY "tsMs" DESC, id DESC
     LIMIT $1 OFFSET $2`,
    [limit, offset],
  );
  return result.rows as CaAuditRow[];
}