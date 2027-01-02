/**
 * ensureSecurityEventsPartitioning — the shared security_events bootstrap used
 * by BOTH initDbSteps (core pool) and initDbTelemetry (tier-2 pool) after the
 * telemetry split. Behaviour is pinned with a mock pool; the db.ts wiring is
 * structurally pinned (repo pattern: db.radpostauthIndex.test.ts) so the inline
 * DDL can never drift back into db.ts or diverge between the two pools.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import {
  ensureSecurityEventsPartitioning,
  ensureSecurityEventsPartitioningWithRetry,
} from './db/securityEventsPartitioning';

interface MockPool {
  query: jest.Mock;
  queries: string[];
}

/**
 * Mock pool: `relkind` feeds the partition-conversion probe, `uqCols` feeds the
 * uq_security_events_vendor shape probe (null = probe returns no row,
 * 'throw' = probe fails). Everything else returns an empty result.
 */
function mockPool(
  relkind: Array<{ relkind: string }> | Error,
  uqCols: string[] | null | 'throw' = null,
): MockPool {
  const queries: string[] = [];
  const query = jest.fn(async (sql: string) => {
    queries.push(sql);
    if (sql.includes('array_agg(a.attname')) {
      if (uqCols === 'throw') throw new Error('shape probe down');
      return { rows: uqCols ? [{ cols: uqCols }] : [], rowCount: 0 };
    }
    if (sql.includes('pg_class')) {
      if (relkind instanceof Error) throw relkind;
      return { rows: relkind, rowCount: relkind.length };
    }
    return { rows: [], rowCount: 0 };
  });
  return { query, queries };
}

const sql = (p: MockPool, needle: string): number => p.queries.findIndex((q) => q.includes(needle));

describe('ensureSecurityEventsPartitioning (mock pool)', () => {
  it('renames a pre-existing plain table aside BEFORE creating the partitioned parent', async () => {
    const p = mockPool([{ relkind: 'r' }]);
    await ensureSecurityEventsPartitioning(p as never);
    expect(sql(p, 'RENAME TO security_events_pre_partition')).toBeGreaterThan(-1);
    expect(sql(p, 'PARTITION BY RANGE ("tsMs")')).toBeGreaterThan(-1);
    expect(sql(p, 'RENAME TO')).toBeLessThan(sql(p, 'PARTITION BY RANGE'));
  });

  it('does not rename an already-partitioned table (idempotent on restart)', async () => {
    const p = mockPool([{ relkind: 'p' }]);
    await ensureSecurityEventsPartitioning(p as never);
    expect(sql(p, 'RENAME')).toBe(-1);
    expect(sql(p, 'PARTITION BY RANGE ("tsMs")')).toBeGreaterThan(-1);
  });

  it('does not rename when the table is absent (fresh database)', async () => {
    const p = mockPool([]);
    await ensureSecurityEventsPartitioning(p as never);
    expect(sql(p, 'RENAME')).toBe(-1);
    expect(sql(p, 'PARTITION BY RANGE ("tsMs")')).toBeGreaterThan(-1);
  });

  it('survives a catalog failure — conversion skipped, creation still attempted', async () => {
    const p = mockPool(new Error('catalog down'));
    await expect(ensureSecurityEventsPartitioning(p as never)).resolves.toBeUndefined();
    expect(sql(p, 'PARTITION BY RANGE ("tsMs")')).toBeGreaterThan(-1);
  });

  it('creates the DEFAULT partition plus today + 2 lookahead daily partitions', async () => {
    const p = mockPool([{ relkind: 'p' }]);
    await ensureSecurityEventsPartitioning(p as never);
    expect(sql(p, 'PARTITION OF security_events DEFAULT')).toBeGreaterThan(-1);
    const daily = p.queries.filter((q) => /security_events_\d{8} PARTITION OF security_events/.test(q));
    expect(daily).toHaveLength(3);
  });

  it('skips a day whose CREATE fails on the DEFAULT constraint and still creates later days', async () => {
    // Boot-ensure tolerance (task-5 brief, preflight ruling): the boot loop's
    // CREATEs are autocommit (NOT inside an explicit transaction like the
    // sweep's runBoundedTx path), so tolerance is a plain per-CREATE
    // try/catch + continue — no SAVEPOINT machinery. A restart while today's
    // rows sit in DEFAULT must still create tomorrow/day-after, instead of
    // leaving up to a 1 h gap until the hourly sweep runs.
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    const queries: string[] = [];
    let dailyCreates = 0;
    const p = {
      query: jest.fn(async (sqlText: string) => {
        queries.push(sqlText);
        if (sqlText.includes('pg_class')) return { rows: [{ relkind: 'p' }] };
        if (/security_events_\d{8} PARTITION OF security_events/.test(sqlText)) {
          dailyCreates += 1;
          if (dailyCreates === 1) {
            // Real SQLSTATE for "updated partition constraint for default
            // partition … would be violated by some row" is 23514
            // (check_violation), stable across PG 10+; the brief's original
            // '55000' was corrected in task review (same fixture + source
            // note in workers/securityEventRetention.partitionGuard.test.ts).
            // The MESSAGE match remains the primary guard — the tolerance
            // must fire on the message regardless of code; the code here is
            // fixture fidelity, not the discriminator.
            throw Object.assign(
              new Error(
                'updated partition constraint for default partition "security_events_default" would be violated by some row',
              ),
              { code: '23514' },
            );
          }
        }
        return { rows: [], rowCount: 0 };
      }),
    };
    await expect(ensureSecurityEventsPartitioning(p as never)).resolves.toBeUndefined();
    // The failed day did not abort the loop: all 3 daily CREATEs were attempted.
    expect(dailyCreates).toBe(3);
    expect(queries.filter((q) => /security_events_\d{8} PARTITION OF security_events/.test(q))).toHaveLength(3);
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('skipped partition'));
    warn.mockRestore();
  });

  it('replaces the old 2-column unique index with the partition-key version', async () => {
    // Live index carries the LEGACY 2-column shape → the drop must fire.
    const p = mockPool([{ relkind: 'p' }], ['pluginId', 'vendorEventId']);
    await ensureSecurityEventsPartitioning(p as never);
    expect(sql(p, 'DROP INDEX IF EXISTS uq_security_events_vendor')).toBeGreaterThan(-1);
    expect(sql(p, '"pluginId", "vendorEventId", "tsMs"')).toBeGreaterThan(-1);
    expect(sql(p, 'DROP INDEX')).toBeLessThan(sql(p, '"pluginId", "vendorEventId", "tsMs"'));
  });

  it('does NOT drop the unique index when it already has the partition-key shape (no per-boot rebuild)', async () => {
    // Steady state: the unconditional DROP used to force a full rebuild across
    // all daily partitions on every boot — minutes on large installs.
    const p = mockPool([{ relkind: 'p' }], ['pluginId', 'vendorEventId', 'tsMs']);
    await ensureSecurityEventsPartitioning(p as never);
    expect(p.queries.some((q) => q.includes('DROP INDEX'))).toBe(false);
    // The CREATE remains (idempotent name-check no-op) so a missing index still lands.
    expect(sql(p, 'CREATE UNIQUE INDEX IF NOT EXISTS uq_security_events_vendor')).toBeGreaterThan(-1);
  });

  it('casts attname to ::text in the shape probe (name[] does not parse into a JS array)', async () => {
    // Real-driver regression (v0.42.0): pg_attribute.attname is type "name";
    // array_agg(name) -> name[], which node-postgres returns as the raw
    // literal '{pluginId,vendorEventId,tsMs}' (no parser for name[]). The
    // mock pool cannot catch that — it hands back a JS array regardless —
    // so the cast itself is pinned here. Without it the shape gate never
    // fires and uq_security_events_vendor is dropped + rebuilt on every boot.
    const p = mockPool([{ relkind: 'p' }], ['pluginId', 'vendorEventId', 'tsMs']);
    await ensureSecurityEventsPartitioning(p as never);
    const probe = p.queries.find((q) => q.includes('array_agg(a.attname'));
    expect(probe).toBeDefined();
    expect(probe).toContain('attname::text');
  });

  it('drops defensively when the shape probe fails (index absent or catalog error)', async () => {
    const p = mockPool([{ relkind: 'p' }], 'throw');
    await expect(ensureSecurityEventsPartitioning(p as never)).resolves.toBeUndefined();
    expect(sql(p, 'DROP INDEX IF EXISTS uq_security_events_vendor')).toBeGreaterThan(-1);
  });

  it('creates the partitioned parent WITHOUT a PRIMARY KEY (PG rejects PKs lacking the partition key)', async () => {
    // Real-Postgres regression (CI smoke 2026-12-15): `id TEXT PRIMARY KEY` +
    // PARTITION BY RANGE ("tsMs") aborts startup with "unique constraint on
    // partitioned table must include all partitioning columns". Identity is
    // the uq_security_events_vendor index (pluginId, vendorEventId, tsMs) —
    // the same target ingest's ON CONFLICT uses.
    const p = mockPool([{ relkind: 'p' }]);
    await ensureSecurityEventsPartitioning(p as never);
    const create = p.queries.find((q) => q.includes('PARTITION BY RANGE'));
    expect(create).toBeDefined();
    // Strip SQL line comments — the explanatory comment mentions "PRIMARY KEY".
    const effective = (create as string).replace(/--[^\n]*/g, '');
    expect(effective).not.toMatch(/PRIMARY KEY/);
    expect(effective).toMatch(/id TEXT NOT NULL/);
  });
});

describe('db.ts wiring (structural pin)', () => {
  const dbSrc = fs.readFileSync(path.join(__dirname, 'db.ts'), 'utf8');

  it('delegates to the RETRY-WRAPPED shared function for the core pool', () => {
    // Boot-time bounded retry (task 5): a slow-starting database must not
    // leave security_events unpartitioned until the hourly sweep runs.
    expect(dbSrc).toMatch(/await ensureSecurityEventsPartitioningWithRetry\(pool\);/);
  });

  it('runs the same retry wrapper against the tier-2 pool inside initDbTelemetry', () => {
    expect(dbSrc).toMatch(/await ensureSecurityEventsPartitioningWithRetry\(poolTelemetry\);/);
  });

  it('holds no inline security_events partition DDL anymore (single source)', () => {
    expect(dbSrc).not.toMatch(/PARTITION BY RANGE/);
    expect(dbSrc).not.toMatch(/security_events_pre_partition/);
  });

  it('initDbTelemetry is a no-op in single-instance mode', () => {
    expect(dbSrc).toMatch(/if \(!isTelemetrySplit \|\| poolTelemetry === pool\) return;/);
  });
});

describe('ensureSecurityEventsPartitioningWithRetry (boot retry wrapper)', () => {
  // Seam choice (pinned): the wrapper takes an injectable `run?:` option
  // defaulting to the module's own ensureSecurityEventsPartitioning. The
  // existing harness imports the real function and drives it with a mock
  // pool — no jest.mock of this module — so an injectable seam keeps the
  // retry tests in the same style. jest.spyOn on the module export would
  // NOT intercept the wrapper's internal call (ts-jest CJS output binds the
  // local function reference), hence `run?:`.
  const noopSleep = jest.fn(async (_ms: number) => {});

  beforeEach(() => {
    noopSleep.mockClear();
  });

  it('retries a failing ensure and succeeds on the third attempt', async () => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    const run = jest.fn(async (_p: unknown): Promise<void> => {});
    // Reject, reject, resolve — the once-queue takes precedence over the
    // (resolving) base implementation for the first three calls.
    run.mockRejectedValueOnce(new Error('database starting up'))
      .mockRejectedValueOnce(new Error('database starting up'))
      .mockResolvedValueOnce(undefined);
    await expect(
      ensureSecurityEventsPartitioningWithRetry({} as never, {
        run,
        sleep: noopSleep,
      }),
    ).resolves.toBeUndefined();
    expect(run).toHaveBeenCalledTimes(3);
    // sleeps use the default backoff schedule: delaysMs[attempt-1]
    expect(noopSleep.mock.calls.map((c) => c[0])).toEqual([10_000, 30_000]);
    expect(warn).toHaveBeenCalledWith(
      expect.stringContaining('attempt 1/6 failed: database starting up'),
    );
    warn.mockRestore();
  });

  it('gives up after the configured attempts and does not throw', async () => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    const error = jest.spyOn(console, 'error').mockImplementation(() => {});
    const run = jest.fn(async (_p: unknown): Promise<void> => {
      throw new Error('still down');
    });
    await expect(
      ensureSecurityEventsPartitioningWithRetry({} as never, {
        attempts: 3,
        run,
        sleep: noopSleep,
      }),
    ).resolves.toBeUndefined();
    expect(run).toHaveBeenCalledTimes(3);
    expect(noopSleep).toHaveBeenCalledTimes(2); // no sleep after the final failure
    expect(error).toHaveBeenCalledWith(
      expect.stringContaining('gave up after 3 attempts (hourly sweep will retry): still down'),
    );
    warn.mockRestore();
    error.mockRestore();
  });

  it('succeeds on the first attempt without sleeping', async () => {
    const run = jest.fn(async (_p: unknown): Promise<void> => {});
    await expect(
      ensureSecurityEventsPartitioningWithRetry({} as never, {
        run,
        sleep: noopSleep,
      }),
    ).resolves.toBeUndefined();
    expect(run).toHaveBeenCalledTimes(1);
    expect(noopSleep).not.toHaveBeenCalled();
  });

  it('defaults the run seam to the real ensureSecurityEventsPartitioning', async () => {
    // Pin: with no `run` injected the wrapper delegates to the module's own
    // ensure function — proven by the DDL reaching the mock pool.
    const p = mockPool([{ relkind: 'p' }]);
    await expect(
      ensureSecurityEventsPartitioningWithRetry(p as never, { sleep: noopSleep }),
    ).resolves.toBeUndefined();
    expect(sql(p, 'PARTITION BY RANGE ("tsMs")')).toBeGreaterThan(-1);
    expect(noopSleep).not.toHaveBeenCalled();
  });
});