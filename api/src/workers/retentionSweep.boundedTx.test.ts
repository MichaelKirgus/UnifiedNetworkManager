/**
 * Unit tests for the bounded-transaction helpers (Task 2 of the 2026-12
 * security_events retention hardening). runBoundedTx must open a transaction,
 * apply SET LOCAL time bounds ONLY for the provided values, run the callback,
 * and COMMIT — on any failure: best-effort ROLLBACK, rethrow the ORIGINAL
 * error, and always release the client. These helpers keep a locked or
 * runaway maintenance statement from pinning a pooled connection the way the
 * 2026-12 stuck delete did.
 */

jest.mock('../db', () => ({ pool: { query: jest.fn() } }));
jest.mock('../systemSettings', () => ({ getEffectiveSettingValue: jest.fn() }));

import type { Pool, PoolClient } from 'pg';
import { runBoundedTx } from './retentionSweep';

interface PoolFixture {
  pool: Pool;
  client: PoolClient;
  /** Every query the client received, in order. */
  queries: string[];
  release: jest.Mock;
}

/** A Pool whose connect() hands out a client that records every query in order. */
function makePool(opts: { commitFails?: boolean } = {}): PoolFixture {
  const queries: string[] = [];
  const release = jest.fn();
  const client = {
    query: jest.fn(async (sql: string) => {
      queries.push(sql);
      if (opts.commitFails && sql === 'COMMIT') throw new Error('commit failed');
      return { rows: [], rowCount: 0 };
    }),
    release,
  };
  const pool = { connect: jest.fn(async () => client) } as unknown as Pool;
  return { pool, client: client as unknown as PoolClient, queries, release };
}

describe('runBoundedTx', () => {
  it('commits and applies SET LOCAL for provided timeouts', async () => {
    const fx = makePool();
    const fn = jest.fn(async (client: PoolClient) => {
      await client.query('SELECT 1');
      return 'done';
    });

    const result = await runBoundedTx(fx.pool, { statementTimeoutMs: 60000, lockTimeoutMs: 10000 }, fn);

    expect(result).toBe('done');
    expect(fx.queries).toEqual([
      'BEGIN',
      'SET LOCAL statement_timeout = 60000',
      'SET LOCAL lock_timeout = 10000',
      'SELECT 1',
      'COMMIT',
    ]);
    expect(fn).toHaveBeenCalledWith(fx.client); // the callback received the tx client
    expect(fx.release).toHaveBeenCalledTimes(1);
  });

  it('omits SET LOCAL for unspecified timeouts', async () => {
    const fx = makePool();
    const fn = jest.fn(async (client: PoolClient) => {
      await client.query('SELECT 1');
      return 42;
    });

    await runBoundedTx(fx.pool, {}, fn);
    expect(fx.queries).toEqual(['BEGIN', 'SELECT 1', 'COMMIT']);

    // One-sided bounds emit only their own SET LOCAL line.
    const fx2 = makePool();
    await runBoundedTx(fx2.pool, { lockTimeoutMs: 10000 }, fn);
    expect(fx2.queries).toEqual(['BEGIN', 'SET LOCAL lock_timeout = 10000', 'SELECT 1', 'COMMIT']);
  });

  it('rolls back and rethrows on fn error, releases client', async () => {
    const fx = makePool();
    const boom = new Error('boom');
    const fn = jest.fn(async () => {
      throw boom;
    });

    await expect(runBoundedTx(fx.pool, { statementTimeoutMs: 60000 }, fn)).rejects.toBe(boom);

    expect(fx.queries).toEqual(['BEGIN', 'SET LOCAL statement_timeout = 60000', 'ROLLBACK']);
    expect(fx.release).toHaveBeenCalledTimes(1);
  });

  it('rolls back when COMMIT itself fails', async () => {
    const fx = makePool({ commitFails: true });
    const fn = jest.fn(async () => 'x');

    await expect(runBoundedTx(fx.pool, {}, fn)).rejects.toThrow('commit failed');

    expect(fx.queries).toEqual(['BEGIN', 'COMMIT', 'ROLLBACK']);
    expect(fx.release).toHaveBeenCalledTimes(1);
  });
});
