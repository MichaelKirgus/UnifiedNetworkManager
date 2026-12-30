/**
 * Task 2 of the 2026-12 security_events retention hardening: partition
 * maintenance must run EVERY tick — unguarded and time-bounded — so a stuck
 * batched delete can never starve it again. 2026-12 incident: the BusyGuard
 * was held by a long delete for days while maintainPartitions never ran and
 * ~134M rows piled into the DEFAULT partition.
 *
 * Pinned here:
 *  - maintenance (catalog read + daily CREATEs) runs before the guard and
 *    goes through the bounded-tx client (BEGIN/SET LOCAL/COMMIT);
 *  - guard-skip records a worker skip via Task 1's counters, and a
 *    successful guarded delete resets them;
 *  - maintenance failure is contained (warn) and never blocks the delete;
 *  - per-day CREATE tolerance: 23505 races and DEFAULT-holds-rows days are
 *    skipped (savepoint rollback) while the remaining days are still ensured.
 */

jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));

// Shared with the hoisted ../db and ./retentionSweep factories below; outer
// variables referenced from hoisted mock factories must begin with `mock`
// (unm-worker-test-harness).
let mockGuardBusy = false;
let mockGuardEndCalls = 0;
const mockTx = {
  /** SQL issued through the bounded-tx client, in order. */
  queries: [] as string[],
  /** Per-test routing: return a result, or throw to simulate a DB error. */
  answer: (_sql: string): { rows?: Array<{ name: string }>; rowCount?: number } => ({ rowCount: 0 }),
};

jest.mock('./retentionSweep', () => {
  const actual = jest.requireActual('./retentionSweep');
  class BusyGuardStub {
    tryStart(): boolean {
      return !mockGuardBusy;
    }
    end(): void {
      mockGuardEndCalls += 1;
    }
  }
  return {
    ...actual, // real runBoundedTx / applyBoundedTimeouts — the units under test
    BusyGuard: BusyGuardStub,
    // Recorder with the real batchedDelete parameter signature, including
    // the optional 6th options argument (Task 3).
    batchedDelete: jest.fn(
      async (_t: string, _w: string, _p: readonly unknown[], _l: number, _pool: unknown, _o?: unknown) => 0,
    ),
    retentionSweepBatchRows: jest.fn(async () => 5000),
  };
});

jest.mock('../db', () => {
  const client = {
    query: jest.fn((sql: string) => {
      mockTx.queries.push(sql);
      // Resolve on a later tick so a synchronous throw becomes a rejection —
      // exactly how a real pg client behaves.
      return Promise.resolve().then(() => mockTx.answer(sql));
    }),
    release: jest.fn(),
  };
  // The legacy pool.query path routes the same way but is NOT recorded —
  // after Task 2 nothing in this worker may use it; mockTx.queries is the
  // contract.
  const pool = {
    query: jest.fn((sql: string) => Promise.resolve().then(() => mockTx.answer(sql))),
    connect: jest.fn(async () => client),
  };
  return { pool, poolTelemetry: pool };
});

jest.mock('../systemSettings', () => ({
  getEffectiveSettingValue: jest.fn(),
  getEffectiveValues: jest.fn(),
}));

jest.mock('./stats', () => ({
  initWorker: jest.fn(),
  trackBeat: jest.fn(),
  setLeaderState: jest.fn(),
  recordEvent: jest.fn(),
  setWorkerSchedule: jest.fn(),
  recordWorkerSkip: jest.fn(),
  resetWorkerSkips: jest.fn(),
  getWorkerSkips: jest.fn(() => ({ total: 0, consecutive: 0 })),
}));

import { sweepExpiredSecurityEvents } from './securityEventRetention';
import { batchedDelete } from './retentionSweep';
import { recordWorkerSkip, resetWorkerSkips } from './stats';
import { getEffectiveSettingValue } from '../systemSettings';
import { poolTelemetry } from '../db';
import { DAY_MS } from '../db/partitioning';

const mockSetting = getEffectiveSettingValue as unknown as jest.Mock;
const mockDelete = batchedDelete as unknown as jest.Mock;
const mockRecordSkip = recordWorkerSkip as unknown as jest.Mock;
const mockResetSkips = resetWorkerSkips as unknown as jest.Mock;

beforeEach(() => {
  // clear (not reset): preserves the factory implementations above, clears calls.
  jest.clearAllMocks();
  mockGuardBusy = false;
  mockGuardEndCalls = 0;
  mockTx.queries.length = 0;
  mockTx.answer = (sql: string) => (sql.includes('pg_inherits') ? { rows: [] } : { rowCount: 0 });
  mockSetting.mockImplementation(async (key: string) =>
    key === 'securityEventRetentionDays' ? 7 : 5000,
  );
});

describe('sweepExpiredSecurityEvents — maintenance decoupled from the delete guard', () => {
  it('runs partition maintenance even when the delete guard is held', async () => {
    mockGuardBusy = true;

    await sweepExpiredSecurityEvents();

    // The catalog read (with the child-partition join) went through the
    // bounded-tx client — maintenance is not blockable by the delete.
    const catalog = mockTx.queries.find((s) => s.includes('pg_inherits'));
    expect(catalog).toBeDefined();
    expect(catalog).toContain('i.inhrelid'); // the child join — regressing it breaks every tick
    expect(mockTx.queries[0]).toBe('BEGIN');
    expect(mockTx.queries).toContain('SET LOCAL statement_timeout = 60000');
    expect(mockTx.queries).toContain('SET LOCAL lock_timeout = 10000');
    // The delete was skipped and the skip counted (Task 1's counters).
    expect(mockDelete).not.toHaveBeenCalled();
    expect(mockRecordSkip).toHaveBeenCalledWith('securityEventRetention');
    expect(mockResetSkips).not.toHaveBeenCalled();
  });

  it('ensures partitions and deletes when the guard is acquired', async () => {
    const before = Date.now();

    await sweepExpiredSecurityEvents();

    const after = Date.now();
    // Catalog + the full ensure window: 7d retention + today + 2 lookahead = 10 CREATEs.
    expect(mockTx.queries.some((s) => s.includes('pg_inherits'))).toBe(true);
    const creates = mockTx.queries.filter((s) => s.includes('PARTITION OF security_events'));
    expect(creates).toHaveLength(10);
    expect(mockTx.queries[mockTx.queries.length - 1]).toBe('COMMIT');
    // Every successful CREATE is bracketed by SAVEPOINT/RELEASE; dropping
    // either line would still pass the ROLLBACK pins but break on real PG.
    expect(mockTx.queries.some((s) => s.startsWith('SAVEPOINT sec_evt_'))).toBe(true);
    expect(mockTx.queries.some((s) => s.startsWith('RELEASE SAVEPOINT sec_evt_'))).toBe(true);

    // The guarded delete ran with the documented arguments — plus Task 3's
    // bounded-timeout options as the 6th argument (statement/lock timeouts
    // on the batched-delete transaction).
    expect(mockDelete).toHaveBeenCalledTimes(1);
    const call = mockDelete.mock.calls[0] as [string, string, readonly number[], number, unknown, unknown];
    expect(call[0]).toBe('security_events');
    expect(call[1]).toBe('"tsMs" < $1');
    const cutoffMs = call[2][0];
    expect(cutoffMs).toBeGreaterThanOrEqual(before - 7 * DAY_MS);
    expect(cutoffMs).toBeLessThanOrEqual(after - 7 * DAY_MS);
    expect(call[3]).toBe(5000);
    expect(call[4]).toBe(poolTelemetry); // split-DB: the delete targets the telemetry pool
    expect(call[5]).toEqual({ statementTimeoutMs: 120000, lockTimeoutMs: 10000 });
    expect(mockResetSkips).toHaveBeenCalledWith('securityEventRetention');
    expect(mockRecordSkip).not.toHaveBeenCalled();
    expect(mockGuardEndCalls).toBe(1); // the guard was released
  });

  it('maintenance failure does not block the delete', async () => {
    mockTx.answer = (sql: string) => {
      if (sql.includes('pg_inherits')) throw new Error('canceling statement due to lock timeout');
      return { rowCount: 0 };
    };
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});

    await expect(sweepExpiredSecurityEvents()).resolves.toBeUndefined();

    expect(warn).toHaveBeenCalled();
    expect(String(warn.mock.calls[0]?.[0])).toContain('partition maintenance failed');
    expect(mockTx.queries).toContain('ROLLBACK'); // the bounded tx rolled back, not left dangling
    expect(mockDelete).toHaveBeenCalledTimes(1); // the fallback still enforces retention
    warn.mockRestore();
  });

  it('tolerates duplicate_object (23505) on a concurrent CREATE and continues', async () => {
    let createAttempts = 0;
    mockTx.answer = (sql: string) => {
      if (sql.includes('PARTITION OF security_events')) {
        createAttempts += 1;
        if (createAttempts === 1) {
          throw Object.assign(
            new Error('duplicate key value violates unique constraint "pg_class_relname_nsp_index"'),
            { code: '23505' },
          );
        }
      }
      return sql.includes('pg_inherits') ? { rows: [] } : { rowCount: 0 };
    };

    await expect(sweepExpiredSecurityEvents()).resolves.toBeUndefined();

    // The raced day was rolled back to its savepoint; the other 9 were still ensured.
    const issued = mockTx.queries.filter((s) => s.includes('PARTITION OF security_events'));
    expect(issued).toHaveLength(10);
    expect(mockTx.queries.some((s) => s.startsWith('SAVEPOINT sec_evt_'))).toBe(true);
    expect(mockTx.queries.some((s) => s.startsWith('ROLLBACK TO SAVEPOINT'))).toBe(true);
    expect(mockTx.queries[mockTx.queries.length - 1]).toBe('COMMIT'); // the pass completed
    expect(mockDelete).toHaveBeenCalledTimes(1);
  });

  it('a non-23505 maintenance error is contained and does not throw out of the sweep', async () => {
    mockTx.answer = (sql: string) => {
      if (sql.includes('PARTITION OF security_events')) throw new Error('connection terminated unexpectedly');
      return sql.includes('pg_inherits') ? { rows: [] } : { rowCount: 0 };
    };
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});

    await expect(sweepExpiredSecurityEvents()).resolves.toBeUndefined();

    expect(warn).toHaveBeenCalled();
    expect(mockDelete).toHaveBeenCalledTimes(1); // the fallback still enforces retention
    warn.mockRestore();
  });

  it('skips a day whose CREATE fails because DEFAULT holds rows in range', async () => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    let createAttempts = 0;
    mockTx.answer = (sql: string) => {
      if (sql.includes('PARTITION OF security_events')) {
        createAttempts += 1;
        if (createAttempts === 3) {
          // Real SQLSTATE for "updated partition constraint for default
          // partition … would be violated by some row" is 23514
          // (check_violation), stable across PG 10+ (postgresql.org lists;
          // field reports on PG 14–18). The message match remains the
          // primary guard per the task brief; the code is fixture fidelity.
          throw Object.assign(
            new Error(
              'updated partition constraint for default partition "security_events_default" would be violated by some row',
            ),
            { code: '23514' },
          );
        }
      }
      return sql.includes('pg_inherits') ? { rows: [] } : { rowCount: 0 };
    };

    await expect(sweepExpiredSecurityEvents()).resolves.toBeUndefined();

    const skipWarn = warn.mock.calls.map((c) => String(c[0])).find((m) => m.includes('skipped partition'));
    expect(skipWarn).toBeDefined();
    expect(String(skipWarn)).toContain('DEFAULT still holds rows for this range');
    // The blocked day did not stop the days after it.
    const issued = mockTx.queries.filter((s) => s.includes('PARTITION OF security_events'));
    expect(issued).toHaveLength(10);
    expect(mockTx.queries.some((s) => s.startsWith('SAVEPOINT sec_evt_'))).toBe(true);
    expect(mockTx.queries.some((s) => s.startsWith('ROLLBACK TO SAVEPOINT'))).toBe(true);
    expect(mockDelete).toHaveBeenCalledTimes(1);
    warn.mockRestore();
  });
});
