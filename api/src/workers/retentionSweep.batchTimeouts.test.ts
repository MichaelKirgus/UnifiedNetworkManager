/**
 * Task 3 of the 2026-12 security_events retention hardening: batchedDelete
 * takes an OPT-IN { statementTimeoutMs, lockTimeoutMs } options argument.
 *
 * With options, the whole loop runs on ONE dedicated client and every batch
 * is its own bounded transaction (BEGIN + SET LOCAL + DELETE + COMMIT), so a
 * runaway or lock-blocked delete aborts itself instead of pinning a pooled
 * connection — and a 57014 cancellation rolls back, releases and RETHROWS
 * (a silent retention stop is worse than a failed beat). Without options the
 * legacy single-statement path stays byte-identical for the other retention
 * sweeps (they pass five arguments).
 */

jest.mock('../db', () => ({ pool: { query: jest.fn(), connect: jest.fn() } }));
jest.mock('../systemSettings', () => ({ getEffectiveSettingValue: jest.fn() }));

import type { Pool, PoolClient } from 'pg';
import { batchedDelete } from './retentionSweep';

interface RecordedCall {
  sql: string;
  params?: readonly unknown[];
}

/** A scripted answer for a DELETE: a rowCount result, or an error to throw. */
type DeleteAnswer = { rowCount: number } | Error;

interface PoolFixture {
  pool: Pool;
  /** Every statement the dedicated client received, in order. */
  clientQueries: RecordedCall[];
  /** Every statement the pool itself received (legacy path), in order. */
  poolQueries: RecordedCall[];
  connect: jest.Mock;
  release: jest.Mock;
}

/**
 * A Pool whose connect() hands out a recording client. DELETE answers are
 * scripted per handle; the last scripted answer repeats (the loop settles on
 * a rowCount-0 batch). Non-DELETE statements resolve with rowCount 0.
 */
function makePool(answers: { client?: DeleteAnswer[]; pool?: DeleteAnswer[] } = {}): PoolFixture {
  const clientQueries: RecordedCall[] = [];
  const poolQueries: RecordedCall[] = [];
  const release = jest.fn();

  const responder = (script: DeleteAnswer[], record: RecordedCall[]) => {
    let index = 0;
    return async (sql: string, params?: readonly unknown[]) => {
      record.push({ sql, params });
      if (!sql.startsWith('DELETE')) return { rows: [], rowCount: 0 };
      const answer = script[Math.min(index, script.length - 1)];
      index += 1;
      if (answer instanceof Error) throw answer;
      return { rows: [], rowCount: answer.rowCount };
    };
  };

  const client = {
    query: jest.fn(responder(answers.client ?? [{ rowCount: 0 }], clientQueries)),
    release,
  };
  const connect = jest.fn(async () => client);
  const pool = {
    query: jest.fn(responder(answers.pool ?? [{ rowCount: 0 }], poolQueries)),
    connect,
  } as unknown as Pool;
  return { pool, clientQueries, poolQueries, connect, release };
}

const OPTIONS = { statementTimeoutMs: 120_000, lockTimeoutMs: 10_000 };
const DELETE_SQL =
  'DELETE FROM security_events WHERE id IN (SELECT id FROM security_events WHERE "tsMs" < $1 LIMIT $2)';

describe('batchedDelete — bounded mode (options passed)', () => {
  it('wraps each batch in a bounded transaction when options are passed', async () => {
    const fx = makePool({ client: [{ rowCount: 5_000 }, { rowCount: 0 }] });

    const total = await batchedDelete(
      'security_events',
      '"tsMs" < $1',
      [1_700_000_000_000],
      5_000,
      fx.pool,
      OPTIONS,
    );

    expect(total).toBe(5_000);
    // ONE dedicated client for the whole loop; the legacy pool path is never
    // touched when options are passed.
    expect(fx.connect).toHaveBeenCalledTimes(1);
    expect(fx.release).toHaveBeenCalledTimes(1);
    expect(fx.poolQueries).toHaveLength(0);
    // Per batch: BEGIN + SET LOCAL bounds + the legacy DELETE + COMMIT —
    // including the settling empty batch.
    expect(fx.clientQueries.map((c) => c.sql)).toEqual([
      'BEGIN',
      'SET LOCAL statement_timeout = 120000',
      'SET LOCAL lock_timeout = 10000',
      DELETE_SQL,
      'COMMIT',
      'BEGIN',
      'SET LOCAL statement_timeout = 120000',
      'SET LOCAL lock_timeout = 10000',
      DELETE_SQL,
      'COMMIT',
    ]);
    // The DELETE statement carries the legacy params with the limit appended.
    const deletes = fx.clientQueries.filter((c) => c.sql === DELETE_SQL);
    expect(deletes).toHaveLength(2);
    for (const d of deletes) {
      expect(d.params).toEqual([1_700_000_000_000, 5_000]);
    }
  });

  it('rethrows and rolls back on statement timeout (57014)', async () => {
    const timeout = Object.assign(new Error('canceling statement due to statement timeout'), {
      code: '57014',
    });
    const fx = makePool({ client: [timeout] });

    const err = await batchedDelete(
      'security_events',
      '"tsMs" < $1',
      [1_700_000_000_000],
      5_000,
      fx.pool,
      OPTIONS,
    ).catch((e: unknown) => e);

    // The ORIGINAL 57014 error must surface — a silent retention stop is
    // worse than a failed beat.
    expect(err).toBe(timeout);
    expect((err as { code?: string }).code).toBe('57014');
    expect(fx.clientQueries.map((c) => c.sql)).toEqual([
      'BEGIN',
      'SET LOCAL statement_timeout = 120000',
      'SET LOCAL lock_timeout = 10000',
      DELETE_SQL,
      'ROLLBACK',
    ]);
    expect(fx.release).toHaveBeenCalledTimes(1);
  });

  it('releases the client on the success path and the error path', async () => {
    const ok = makePool({ client: [{ rowCount: 1 }, { rowCount: 0 }] });
    await batchedDelete('security_events', '"tsMs" < $1', [1], 10, ok.pool, OPTIONS);
    expect(ok.connect).toHaveBeenCalledTimes(1);
    expect(ok.release).toHaveBeenCalledTimes(1);

    const bad = makePool({ client: [new Error('connection terminated unexpectedly')] });
    await expect(
      batchedDelete('security_events', '"tsMs" < $1', [1], 10, bad.pool, OPTIONS),
    ).rejects.toThrow('connection terminated unexpectedly');
    expect(bad.release).toHaveBeenCalledTimes(1);
    expect(bad.clientQueries.map((c) => c.sql)).toContain('ROLLBACK');
  });
});

describe('batchedDelete — legacy mode (options omitted)', () => {
  it('keeps the legacy single-statement path when options are omitted', async () => {
    const fx = makePool({ pool: [{ rowCount: 5_000 }, { rowCount: 0 }] });

    const total = await batchedDelete('security_events', '"tsMs" < $1', [1_700_000_000_000], 5_000, fx.pool);

    expect(total).toBe(5_000);
    // No client, no transaction: bare pool.query per batch, byte-identical
    // to the pre-Task-3 statement template.
    expect(fx.connect).not.toHaveBeenCalled();
    expect(fx.clientQueries).toHaveLength(0);
    expect(fx.poolQueries.map((c) => c.sql)).toEqual([DELETE_SQL, DELETE_SQL]);
    for (const c of fx.poolQueries) {
      expect(c.params).toEqual([1_700_000_000_000, 5_000]);
    }
  });
});
