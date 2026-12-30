/**
 * Unit tests for the security_events retention sweep.
 *
 * 2026-12 prod incident: security_events had grown to ~76M rows / 68 GB
 * because the hourly sweep chipped at a huge expired backlog in 5k-row
 * batches — beats ran ~9 minutes and starved the connection pool (workers
 * across the fleet timed out acquiring connections). The sweep now maintains
 * daily RANGE partitions on "tsMs" (ensure the retention window + lookahead,
 * DROP whole expired days) and keeps the batched delete only as a fallback
 * for boundary/DEFAULT-partition stragglers.
 *
 * Since retention-hardening Task 2, partition maintenance runs through ONE
 * bounded transaction (runBoundedTx → connect()) BEFORE the BusyGuard, and
 * the guard only protects the batched delete. All worker SQL — the tx client
 * and the legacy pool.query delete path alike — is recorded on mockTx.queries
 * so assertions read real call sequences, not mock-internal state.
 */

// Shared recorder referenced from the hoisted ../db factory; outer variables
// used inside hoisted mock factories must begin with `mock`
// (unm-worker-test-harness).
const mockTx = {
  /** Every SQL statement the worker issues, in order (tx client + pool.query). */
  queries: [] as string[],
  /** Per-test routing: return a result (or a promise for it), or throw. */
  answer: (_sql: string): unknown => ({ rowCount: 0 }),
};

jest.mock('../db', () => {
  const route = (sql: string) => {
    mockTx.queries.push(sql);
    // Resolve on a later tick so a synchronous throw becomes a rejection —
    // exactly how a real pg client behaves.
    return Promise.resolve().then(() => mockTx.answer(sql));
  };
  const client = { query: jest.fn(route), release: jest.fn() };
  const pool = { query: jest.fn(route), connect: jest.fn(async () => client) };
  // Split-DB aliases: the sweep partitions + deletes on the telemetry pool;
  // in tests both handles are the same mock.
  return { pool, poolTelemetry: pool };
});
jest.mock('../systemSettings', () => ({ getEffectiveSettingValue: jest.fn() }));

import { getEffectiveSettingValue } from '../systemSettings';
import { sweepExpiredSecurityEvents } from './securityEventRetention';
import { DAY_MS, dailyPartitionDDL, dailyPartitionName, utcDayStartMs } from '../db/partitioning';

const mockSetting = getEffectiveSettingValue as jest.Mock;

/** All SQL issued by the worker so far, in order. */
function sqls(): string[] {
  return [...mockTx.queries];
}

/** Default behavior: retention 7d, batch 5000, no existing partitions, nothing to delete. */
function defaultMocks(existingPartitions: Array<{ name: string }> = []): void {
  mockSetting.mockImplementation(async (key: string) => (key === 'securityEventRetentionDays' ? 7 : 5_000));
  mockTx.answer = (sql: string) => {
    if (sql.includes('pg_inherits')) return { rows: existingPartitions };
    return { rowCount: 0 };
  };
}

beforeEach(() => {
  mockTx.queries.length = 0;
  mockSetting.mockReset();
  defaultMocks();
});

afterEach(() => {
  mockSetting.mockReset();
});

describe('sweepExpiredSecurityEvents', () => {
  it('ensures the daily partitions covering the retention window + 2-day lookahead', async () => {
    await sweepExpiredSecurityEvents();

    const creates = sqls().filter((s) => s.includes('PARTITION OF security_events'));
    const today = utcDayStartMs(Date.now());
    const cutoffDay = utcDayStartMs(Date.now() - 7 * DAY_MS);
    // cutoffDay .. today+2 inclusive = 7 + 1 + 2 = 10 daily partitions
    expect(creates).toHaveLength(10);
    expect(creates).toContain(dailyPartitionDDL('security_events', cutoffDay));
    expect(creates).toContain(dailyPartitionDDL('security_events', today + DAY_MS));
    expect(creates).toContain(dailyPartitionDDL('security_events', today + 2 * DAY_MS));
  });

  it('skips creating partitions that already exist', async () => {
    const today = utcDayStartMs(Date.now());
    defaultMocks([{ name: dailyPartitionName('security_events', today) }, { name: 'security_events_default' }]);

    await sweepExpiredSecurityEvents();

    const creates = sqls().filter((s) => s.includes('PARTITION OF security_events'));
    expect(creates).not.toContain(dailyPartitionDDL('security_events', today));
    expect(creates).toContain(dailyPartitionDDL('security_events', today + DAY_MS));
  });

  it('drops whole expired days, keeps the boundary day, the DEFAULT partition and today', async () => {
    const today = utcDayStartMs(Date.now());
    const oldExpired = dailyPartitionName('security_events', today - 30 * DAY_MS);
    const boundary = dailyPartitionName('security_events', today - 7 * DAY_MS); // contains the exact cutoff — keep
    defaultMocks([
      { name: oldExpired },
      { name: 'security_events_default' },
      { name: boundary },
      { name: dailyPartitionName('security_events', today) },
    ]);

    await sweepExpiredSecurityEvents();

    const drops = sqls().filter((s) => s.startsWith('DROP TABLE'));
    expect(drops).toEqual([`DROP TABLE IF EXISTS ${oldExpired}`]);
  });

  it('still runs the batched-delete fallback for boundary/DEFAULT stragglers', async () => {
    let deleteCalls = 0;
    mockSetting.mockImplementation(async (key: string) => (key === 'securityEventRetentionDays' ? 7 : 5_000));
    mockTx.answer = (sql: string) => {
      if (sql.includes('pg_inherits')) return { rows: [] };
      if (sql.startsWith('DELETE FROM security_events')) {
        deleteCalls += 1;
        return { rowCount: deleteCalls === 1 ? 250 : 0 }; // one batch, then settled
      }
      return { rowCount: 0 };
    };

    await sweepExpiredSecurityEvents();

    const deletes = sqls().filter((s) => s.startsWith('DELETE FROM security_events'));
    expect(deletes).toHaveLength(2); // 250 rows then the settling empty batch
    expect(deletes[0]).toContain('LIMIT');
    expect(deletes[0]).toContain('"tsMs" < $1');
  });

  it('partition maintenance failure does not kill the sweep — batched delete still runs', async () => {
    mockSetting.mockImplementation(async (key: string) => (key === 'securityEventRetentionDays' ? 7 : 5_000));
    mockTx.answer = (sql: string) => {
      if (sql.includes('PARTITION OF') || sql.includes('pg_inherits') || sql.startsWith('DROP TABLE')) {
        throw new Error('lock timeout');
      }
      return { rowCount: 0 };
    };
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});

    await expect(sweepExpiredSecurityEvents()).resolves.toBeUndefined();

    expect(warn).toHaveBeenCalled();
    expect(String(warn.mock.calls[0]?.[0])).toContain('partition maintenance failed');
    expect(sqls()).toContain('ROLLBACK'); // the bounded tx rolled back, not left dangling
    expect(sqls().some((s) => s.startsWith('DELETE FROM security_events'))).toBe(true);
    warn.mockRestore();
  });

  it('runs maintenance but skips the delete while a previous delete is in flight (BusyGuard)', async () => {
    // 2026-12 incident shape: a delete hangs holding the guard. Maintenance
    // must STILL run on the next tick (it is unguarded and time-bounded);
    // only the delete is skipped.
    let releaseDelete: ((v: { rowCount: number }) => void) | undefined;
    mockTx.answer = (sql: string) => {
      if (sql.startsWith('DELETE FROM security_events')) {
        return new Promise((resolve) => {
          releaseDelete = resolve;
        });
      }
      return sql.includes('pg_inherits') ? { rows: [] } : { rowCount: 0 };
    };

    const first = sweepExpiredSecurityEvents();
    await new Promise((r) => setImmediate(r)); // let the first sweep reach its hanging DELETE
    const countSql = (fragment: string) => sqls().filter((s) => s.includes(fragment)).length;
    expect(countSql('DELETE FROM security_events')).toBe(1);

    await sweepExpiredSecurityEvents(); // second tick while the delete is stuck

    // Maintenance is NOT blockable by the held guard: the second tick still
    // read the catalog and ensured partitions…
    expect(countSql('pg_inherits')).toBe(2);
    // …but no second DELETE was stacked on top of the stuck one.
    expect(countSql('DELETE FROM security_events')).toBe(1);

    releaseDelete?.({ rowCount: 0 });
    await first;
  });
});
