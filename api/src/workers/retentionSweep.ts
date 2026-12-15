import type { Pool } from 'pg';
import { getEffectiveSettingValue } from '../systemSettings';

/**
 * Shared machinery for the hourly retention sweeps (logRetention,
 * securityEventRetention, firewallEventRetention, dnsQueryRetention,
 * telemetryRetention, hostStateRetention).
 *
 * Two failure modes in big environments:
 *
 * 1. A single unbounded `DELETE ... WHERE ts < cutoff` against a table with
 *    hundreds of thousands of expired rows (e.g. after an ingestion flood or a
 *    long outage) runs as one long statement — minutes of lock/vacuum pressure,
 *    and the hourly timer (or a manual worker trigger) can fire again while it
 *    is still running, stacking parallel sweeps until the pool is exhausted.
 * 2. The same unbounded statement blocks other queries on the table for its
 *    whole duration.
 *
 * So every retention sweep should:
 *   - guard against re-entry with a per-worker {@link BusyGuard} (skip the tick
 *     when the previous sweep is still running — house pattern from
 *     flowSecurity.ts), and
 *   - delete in batches of at most `retentionSweepBatchRows` rows (setting,
 *     Retention category) via {@link batchedDelete}, so each statement stays
 *     short and the sweep yields between batches.
 */

/**
 * Re-entrancy guard for a periodically invoked async beat. The first caller
 * wins; concurrent callers are told to skip. Mirrors the local `let busy`
 * pattern used by flowSecurity.ts, factored out so every retention sweep
 * shares one implementation.
 */
export class BusyGuard {
  private busy = false;

  /** Returns true when this call acquired the guard; false when a previous run is still in flight. */
  tryStart(): boolean {
    if (this.busy) return false;
    this.busy = true;
    return true;
  }

  end(): void {
    this.busy = false;
  }
}

/**
 * Deletes rows matching `whereSql` in batches of at most `limit` rows each and
 * returns the total number deleted. The inner SELECT picks a bounded id set
 * with the SAME predicate as the outer DELETE (so any index on the cutoff
 * column serves it), which keeps every statement short regardless of how many
 * expired rows exist. Works for any table with a primary-key `id` column — all
 * retention-swept tables have one.
 *
 * `whereSql` must be a plain predicate (no ORDER/LIMIT) using $1..$n
 * placeholders; `limit` is appended as the final parameter. The pool is an
 * EXPLICIT parameter with no default: since the DB split every retention
 * sweep targets either the core or the tier-2 (telemetry) instance, and a
 * silently wrong default would delete from the wrong database.
 */
export async function batchedDelete(
  table: string,
  whereSql: string,
  params: readonly unknown[],
  limit: number,
  p: Pool,
): Promise<number> {
  let total = 0;
  for (;;) {
    const res = await p.query(
      `DELETE FROM ${table} WHERE id IN (SELECT id FROM ${table} WHERE ${whereSql} LIMIT $${params.length + 1})`,
      [...params, limit],
    );
    const n = res.rowCount ?? 0;
    total += n;
    if (n === 0) break; // nothing left — settled
  }
  return total;
}

/** Default batch size when the setting is missing/invalid. */
export const DEFAULT_RETENTION_SWEEP_BATCH_ROWS = 5_000;

/**
 * Reads `retentionSweepBatchRows` (Retention category) live, clamped to a sane
 * range; falls back to the default on missing/invalid values.
 */
export async function retentionSweepBatchRows(): Promise<number> {
  const v = Number(await getEffectiveSettingValue('retentionSweepBatchRows'));
  if (!Number.isFinite(v) || v < 100) return DEFAULT_RETENTION_SWEEP_BATCH_ROWS;
  return Math.min(Math.floor(v), 100_000);
}
