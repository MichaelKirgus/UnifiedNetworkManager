import type { Pool, PoolClient } from 'pg';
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

/** Per-statement time bounds for {@link runBoundedTx} (milliseconds; omitted = unbounded). */
export interface BoundedTimeouts {
  statementTimeoutMs?: number;
  lockTimeoutMs?: number;
}

/**
 * Opens a transaction on `client` and applies the provided time bounds with
 * SET LOCAL — so they die with the transaction and can never leak onto a
 * pooled connection afterwards. Only provided values are emitted. The values
 * are integers interpolated into the SQL (internally generated, never user
 * input — same convention as dailyPartitionDDL).
 */
export async function applyBoundedTimeouts(
  client: PoolClient,
  timeouts: BoundedTimeouts,
): Promise<void> {
  await client.query('BEGIN');
  if (timeouts.statementTimeoutMs !== undefined) {
    await client.query(`SET LOCAL statement_timeout = ${timeouts.statementTimeoutMs}`);
  }
  if (timeouts.lockTimeoutMs !== undefined) {
    await client.query(`SET LOCAL lock_timeout = ${timeouts.lockTimeoutMs}`);
  }
}

/**
 * Runs `fn` inside a single transaction bounded by `timeouts`: BEGIN +
 * SET LOCAL (via {@link applyBoundedTimeouts}), `fn(client)`, COMMIT. On any
 * failure — including a failing COMMIT — a best-effort ROLLBACK is attempted
 * and the ORIGINAL error is rethrown; the client is always released back to
 * the pool. This is what keeps a locked or runaway maintenance statement
 * (e.g. the 2026-12 stuck security_events delete) from pinning a connection
 * forever: the transaction aborts on its own timeout and the next tick retries.
 */
export async function runBoundedTx<T>(
  p: Pool,
  timeouts: BoundedTimeouts,
  fn: (client: PoolClient) => Promise<T>,
): Promise<T> {
  const client = await p.connect();
  try {
    await applyBoundedTimeouts(client, timeouts);
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch {
      // Best-effort: the connection may already be broken by the failing
      // statement/COMMIT; release() below still returns it to the pool.
    }
    throw err;
  } finally {
    client.release();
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
 *
 * `options` is OPT-IN (Task 3 of the 2026-12 hardening): when provided, the
 * whole loop runs on ONE dedicated client and every batch is its own bounded
 * transaction (BEGIN + SET LOCAL statement/lock timeouts via
 * {@link applyBoundedTimeouts} + DELETE + COMMIT), so a runaway or
 * lock-blocked batch aborts itself instead of pinning a pooled connection.
 * A failing batch rolls back (best-effort), releases the client and RETHROWS
 * the original error — a silent retention stop is worse than a failed beat.
 * Without `options` the legacy single-statement path is used verbatim (no
 * client, no transaction) by every caller that passes five arguments.
 */
export async function batchedDelete(
  table: string,
  whereSql: string,
  params: readonly unknown[],
  limit: number,
  p: Pool,
  options?: BoundedTimeouts,
): Promise<number> {
  // One template for both paths — the bounded and legacy DELETE statements
  // are identical by construction (pinned in retentionSweep.batchTimeouts).
  const sql = `DELETE FROM ${table} WHERE id IN (SELECT id FROM ${table} WHERE ${whereSql} LIMIT $${params.length + 1})`;
  const args = [...params, limit];

  if (options === undefined) {
    // Legacy path: bare pool.query per batch, no client, no transaction.
    let total = 0;
    for (;;) {
      const res = await p.query(sql, args);
      const n = res.rowCount ?? 0;
      total += n;
      if (n === 0) break; // nothing left — settled
    }
    return total;
  }

  // Bounded path: ONE dedicated client for the whole loop; each batch is its
  // own transaction so the SET LOCAL bounds die with it and can never leak
  // onto the pooled connection afterwards.
  const client = await p.connect();
  try {
    let total = 0;
    for (;;) {
      await applyBoundedTimeouts(client, options);
      const res = await client.query(sql, args);
      const n = res.rowCount ?? 0;
      total += n;
      await client.query('COMMIT');
      if (n === 0) break; // nothing left — settled
    }
    return total;
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch {
      // Best-effort: the connection may already be broken by the failing
      // statement/COMMIT; release() below still returns it to the pool.
    }
    throw err; // a 57014 cancellation must surface as a beat error in the logs
  } finally {
    client.release();
  }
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
