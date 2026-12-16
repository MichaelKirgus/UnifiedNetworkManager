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
 */

jest.mock('../db', () => {
  const pool = { query: jest.fn() };
  // Split-DB aliases: the sweep partitions + deletes on the telemetry pool;
  // in tests both handles are the same mock.
  return { pool, poolTelemetry: pool };
});
jest.mock('../systemSettings', () => ({ getEffectiveSettingValue: jest.fn() }));

import { pool } from '../db';
import { getEffectiveSettingValue } from '../systemSettings';
import { sweepExpiredSecurityEvents } from './securityEventRetention';
import { DAY_MS, dailyPartitionDDL, dailyPartitionName, utcDayStartMs } from '../db/partitioning';

const mockQuery = pool.query as jest.Mock;
const mockSetting = getEffectiveSettingValue as jest.Mock;

function sqls(): string[] {
  return mockQuery.mock.calls.map((c) => String(c[0]));
}

/** Default behavior: retention 7d, batch 5000, no existing partitions, nothing to delete. */
function defaultMocks(existingPartitions: Array<{ name: string }> = []): void {
  mockSetting.mockImplementation(async (key: string) => (key === 'securityEventRetentionDays' ? 7 : 5_000));
  mockQuery.mockImplementation(async (sql: string) => {
    if (sql.includes('pg_inherits')) return { rows: existingPartitions };
    return { rowCount: 0 };
  });
}

beforeEach(() => {
  mockQuery.mockReset();
  mockSetting.mockReset();
  defaultMocks();
});

afterEach(() => {
  mockQuery.mockReset();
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
    mockQuery.mockImplementation(async (sql: string) => {
      if (sql.includes('pg_inherits')) return { rows: [] };
      if (sql.startsWith('DELETE FROM security_events')) {
        deleteCalls += 1;
        return { rowCount: deleteCalls === 1 ? 250 : 0 }; // one batch, then settled
      }
      return { rowCount: 0 };
    });

    await sweepExpiredSecurityEvents();

    const deletes = sqls().filter((s) => s.startsWith('DELETE FROM security_events'));
    expect(deletes).toHaveLength(2); // 250 rows then the settling empty batch
    expect(deletes[0]).toContain('LIMIT');
    expect(deletes[0]).toContain('"tsMs" < $1');
  });

  it('partition maintenance failure does not kill the sweep — batched delete still runs', async () => {
    mockSetting.mockImplementation(async (key: string) => (key === 'securityEventRetentionDays' ? 7 : 5_000));
    mockQuery.mockImplementation(async (sql: string) => {
      if (sql.includes('PARTITION OF') || sql.includes('pg_inherits') || sql.startsWith('DROP TABLE')) {
        throw new Error('lock timeout');
      }
      return { rowCount: 0 };
    });

    await expect(sweepExpiredSecurityEvents()).resolves.toBeUndefined();

    expect(sqls().some((s) => s.startsWith('DELETE FROM security_events'))).toBe(true);
  });

  it('skips entirely while a previous sweep is still in flight (BusyGuard)', async () => {
    const resolvers: Array<(v: { rows: Array<{ name: string }>; rowCount: number }) => void> = [];
    mockQuery.mockImplementation(
      (sql: string) => {
        if (sql.includes('pg_inherits')) {
          return new Promise((resolve) => {
            resolvers.push(resolve);
          });
        }
        return Promise.resolve({ rows: [], rowCount: 0 }); // CREATEs / DELETEs settle at once
      }
    );

    const first = sweepExpiredSecurityEvents();
    await new Promise((r) => setImmediate(r)); // let the first sweep reach its first await
    const callsAfterFirst = mockQuery.mock.calls.length;
    expect(callsAfterFirst).toBeGreaterThan(0);

    await sweepExpiredSecurityEvents(); // second call — must skip without querying
    expect(mockQuery.mock.calls.length).toBe(callsAfterFirst);

    for (const r of resolvers) r({ rows: [], rowCount: 0 });
    await first;
  });
});