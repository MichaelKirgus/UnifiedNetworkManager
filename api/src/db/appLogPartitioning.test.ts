/**
 * ensureAppLogPartitioning — DDL assertions against a fake pool. House pattern:
 * routes/flows.ipHistory.test.ts mocks pg by recording query strings; here the
 * module takes the Pool as a parameter, so a plain fake pool suffices.
 *
 * Pinned: the three partitioned parents (RANGE "tsMs" / RANGE bucket), DEFAULT
 * partitions for clock-skew safety, today/+1/+2 daily partitions per table,
 * the app_log_micro index set (BRIN tsMs per spec §6.2, btree
 * ("applicationId","tsMs"), btree "tsMs", GIN trgm message), partition-key-
 * inclusive unique indexes on both aggregates, and NO primary keys on the
 * partitioned parents (the security_events partition-key rule).
 */
import { ensureAppLogPartitioning } from './appLogPartitioning';
import { dailyPartitionName, utcDayStartMs, DAY_MS } from './partitioning';

function fakePool() {
  const queries: string[] = [];
  return {
    queries,
    query: jest.fn(async (sql: string) => {
      queries.push(sql);
      return { rows: [] };
    }),
  };
}

const TABLES = ['app_log_micro', 'app_log_agg_5m', 'app_log_agg_1h'];

describe('ensureAppLogPartitioning', () => {
  it('creates the three partitioned parents', async () => {
    const p = fakePool();
    await ensureAppLogPartitioning(p as never);
    const joined = p.queries.join('\n');
    expect(joined).toContain('CREATE TABLE IF NOT EXISTS app_log_micro');
    // id column: per-row uuid, required by the retention sweep's batchedDelete
    // (WHERE id IN (SELECT id ...)) — not a primary key (partition-key rule).
    expect(joined).toContain('id TEXT NOT NULL');
    expect(joined).toContain('PARTITION BY RANGE ("tsMs")');
    expect(joined).toContain('CREATE TABLE IF NOT EXISTS app_log_agg_5m');
    expect(joined).toContain('CREATE TABLE IF NOT EXISTS app_log_agg_1h');
    expect(joined).toContain('PARTITION BY RANGE (bucket)');
  });

  it('creates a DEFAULT partition + today/+1/+2 daily partitions per table', async () => {
    const p = fakePool();
    await ensureAppLogPartitioning(p as never);
    for (const table of TABLES) {
      expect(
        p.queries.some((q) => q.includes(`${table}_default PARTITION OF ${table} DEFAULT`)),
      ).toBe(true);
      for (let d = 0; d <= 2; d++) {
        const name = dailyPartitionName(table, utcDayStartMs(Date.now() + d * DAY_MS));
        expect(p.queries.some((q) => q.includes(name))).toBe(true);
      }
    }
  });

  it('indexes app_log_micro: BRIN tsMs + btree (applicationId, tsMs) + btree tsMs + trgm message', async () => {
    const p = fakePool();
    await ensureAppLogPartitioning(p as never);
    const joined = p.queries.join('\n');
    expect(joined).toContain('USING brin ("tsMs")');
    expect(joined).toContain('ON app_log_micro ("applicationId", "tsMs")');
    expect(joined).toContain('ON app_log_micro ("tsMs")');
    expect(joined).toContain('USING gin (message gin_trgm_ops)');
  });

  it('unique indexes on the aggregates include the partition key (bucket)', async () => {
    const p = fakePool();
    await ensureAppLogPartitioning(p as never);
    const joined = p.queries.join('\n');
    expect(joined).toMatch(/CREATE UNIQUE INDEX[^;]*ON app_log_agg_5m \("applicationId", level, bucket\)/);
    expect(joined).toMatch(/CREATE UNIQUE INDEX[^;]*ON app_log_agg_1h \("applicationId", level, bucket\)/);
  });

  it('declares no PRIMARY KEY on the partitioned parents (partition-key rule)', async () => {
    const p = fakePool();
    await ensureAppLogPartitioning(p as never);
    expect(p.queries.join('\n')).not.toContain('PRIMARY KEY');
  });

  it('is idempotent — a second run neither throws nor drops anything', async () => {
    const p = fakePool();
    await ensureAppLogPartitioning(p as never);
    await expect(ensureAppLogPartitioning(p as never)).resolves.toBeUndefined();
    for (const q of p.queries) {
      expect(q).not.toMatch(/DROP\s+(TABLE|INDEX)/i);
    }
    // every statement is guarded by IF NOT EXISTS (idempotent re-runs)
    const unguarded = p.queries.filter((q) => !q.includes('IF NOT EXISTS'));
    expect(unguarded).toEqual([]);
  });
});