/**
 * ensureTelemetryPartitions — DDL + sequencing assertions against a mock pool.
 * House pattern: db.securityEventsPartitioning.test.ts records query strings
 * on a fake pg pool. The module takes the Pool as a parameter (tier-2 callers
 * pass poolTelemetry), so a plain fake pool suffices — never a live Postgres.
 *
 * Pinned: the relkind-gated best-effort conversion (probe → rename the heap
 * aside → partitioned parent with the EXACT db/schema.ts:817-829 column list
 * and NO primary key), the DEFAULT partition, the today..today+horizonDays
 * daily partitions with quoted ISO-string bounds, the stranded-index freeing
 * step (probe pg_indexes for idx_telemetry_* ownership → rename-aside when
 * owned by the detached heap, ordered BEFORE the parent's CREATE INDEX IF
 * NOT EXISTS; no free when owned by the parent or absent; best-effort when
 * the probe throws), the two tier-2 indexes
 * verbatim, the 23505 / "would be violated by some row" per-CREATE tolerance,
 * propagation of unexpected errors to the retry wrapper, and the wrapper's
 * resolve-never-throws boot contract (6 attempts,
 * [10s, 30s, 60s, 120s, 300s] backoff).
 */
import {
  ensureTelemetryPartitions,
  ensureTelemetryPartitionsWithRetry,
} from './telemetryPartitioning';
import {
  DAY_MS,
  dailyPartitionDDLText,
  dailyPartitionName,
  partitionNameDayStartMs,
  utcDayStartMs,
} from './partitioning';

interface MockPool {
  query: jest.Mock;
  queries: string[];
  dailyCreates: () => number;
}

/**
 * Mock pool: `relkind` feeds the partition-conversion probe (Error = catalog
 * probe fails). Hooks let a test fail the rename (lock), fail the
 * index-ownership probe, or fail specific daily CREATEs (race tolerance /
 * unexpected error). `indexOwners` maps an index name to the table that owns
 * it (absent = the name does not exist) and feeds the pg_indexes ownership
 * probe of the stranded-index freeing step. Everything else returns an
 * empty result.
 */
function mockPool(
  relkind: Array<{ relkind: string }> | Error = [],
  hooks: {
    renameThrows?: boolean;
    dailyError?: (dayIndex: number) => Error | null;
    indexOwners?: Record<string, string>;
    indexProbeThrows?: boolean;
  } = {},
): MockPool {
  const queries: string[] = [];
  let dailyCount = 0;
  const query = jest.fn(async (sql: string) => {
    queries.push(sql);
    if (sql.includes('pg_class')) {
      if (relkind instanceof Error) throw relkind;
      return { rows: relkind, rowCount: relkind.length };
    }
    if (sql.includes('pg_indexes')) {
      if (hooks.indexProbeThrows) throw new Error('pg_indexes probe failed');
      const m = /indexname = '([^']+)'/.exec(sql);
      const owner = m ? hooks.indexOwners?.[m[1]] : undefined;
      return {
        rows: owner === undefined ? [] : [{ tablename: owner }],
        rowCount: owner === undefined ? 0 : 1,
      };
    }
    if (sql.includes('RENAME TO telemetry_pre_partition') && hooks.renameThrows) {
      throw new Error('cannot RENAME: another user holds an exclusive lock');
    }
    if (/telemetry_\d{8} PARTITION OF telemetry/.test(sql)) {
      const err = hooks.dailyError?.(dailyCount++) ?? null;
      if (err) throw err;
    }
    return { rows: [], rowCount: 0 };
  });
  return { query, queries, dailyCreates: () => dailyCount };
}

const sql = (p: MockPool, needle: string): number =>
  p.queries.findIndex((q) => q.includes(needle));

const DAILY_RE = /telemetry_\d{8} PARTITION OF telemetry/;

describe('ensureTelemetryPartitions (mock pool)', () => {
  it('relkind r: probe → rename → partitioned parent → DEFAULT → 3 dailies → 2 indexes, in order', async () => {
    const p = mockPool([{ relkind: 'r' }]);
    await ensureTelemetryPartitions(p as never);

    // (a) the relkind probe runs first, scoped to public.telemetry
    expect(p.queries[0]).toContain('pg_class');
    expect(p.queries[0]).toContain('pg_namespace');
    expect(p.queries[0]).toContain("nspname = 'public'");
    expect(p.queries[0]).toContain("relname = 'telemetry'");

    // (b) the rename happens BEFORE the parent CREATE
    expect(sql(p, 'RENAME TO telemetry_pre_partition')).toBeGreaterThan(-1);
    expect(sql(p, 'RENAME TO')).toBeLessThan(sql(p, 'PARTITION BY RANGE'));

    // (c) partitioned parent: exact PARTITION BY text + the schema.ts column
    // list, and NO primary key (partition-key rule).
    const create = p.queries.find((q) => q.includes('PARTITION BY RANGE'));
    expect(create).toBeDefined();
    expect(create).toContain('PARTITION BY RANGE ("collectedAt")');
    for (const col of [
      'id TEXT NOT NULL',
      '"deviceId" TEXT NOT NULL',
      '"pluginId" TEXT',
      '"collectedAt" TEXT NOT NULL',
      "health TEXT NOT NULL DEFAULT 'unknown'",
      '"healthReasons" TEXT',
      "metrics TEXT NOT NULL DEFAULT '{}'",
      '"metricDescriptors" TEXT',
    ]) {
      expect(create).toContain(col);
    }
    // the no-PK comment cites the schema.ts precedent
    expect(create).toContain('schema.ts');
    expect(create).toContain('securityEventsPartitioning.ts:62-67');
    const effective = (create as string).replace(/--[^\n]*/g, '');
    expect(effective).not.toMatch(/PRIMARY KEY/);

    // (d) DEFAULT partition
    expect(
      sql(p, 'CREATE TABLE IF NOT EXISTS telemetry_default PARTITION OF telemetry DEFAULT'),
    ).toBeGreaterThan(-1);
    expect(sql(p, 'telemetry_default PARTITION OF')).toBeGreaterThan(
      sql(p, 'PARTITION BY RANGE'),
    );

    // (e) 3 daily partitions (today..today+2) with exact ISO-string bounds
    const daily = p.queries.filter((q) => DAILY_RE.test(q));
    expect(daily).toHaveLength(3);
    for (let d = 0; d <= 2; d++) {
      const ds = utcDayStartMs(Date.now() + d * DAY_MS);
      expect(p.queries).toContain(dailyPartitionDDLText('telemetry', ds));
      expect(daily.some((q) => q.includes(dailyPartitionName('telemetry', ds)))).toBe(true);
    }

    // (f) the two tier-2 indexes — byte-identical to the TIER2_INDEX_DDL /
    // schema.ts statements (partitioned indexes propagate to partitions)
    expect(p.queries).toContain(
      'CREATE INDEX IF NOT EXISTS idx_telemetry_collected_at\n      ON telemetry ("collectedAt")',
    );
    expect(p.queries).toContain(
      'CREATE INDEX IF NOT EXISTS idx_telemetry_device_plugin_collected\n      ON telemetry ("deviceId", "pluginId", "collectedAt")',
    );
  });

  it('relkind p: skips rename AND parent CREATE; dailies + indexes still ensured (idempotent re-run)', async () => {
    const p = mockPool([{ relkind: 'p' }]);
    await ensureTelemetryPartitions(p as never);
    expect(sql(p, 'RENAME')).toBe(-1);
    expect(sql(p, 'PARTITION BY RANGE')).toBe(-1);
    expect(sql(p, 'telemetry_default PARTITION OF telemetry DEFAULT')).toBeGreaterThan(-1);
    expect(p.queries.filter((q) => DAILY_RE.test(q))).toHaveLength(3);
    expect(sql(p, 'idx_telemetry_collected_at')).toBeGreaterThan(-1);
    expect(sql(p, 'idx_telemetry_device_plugin_collected')).toBeGreaterThan(-1);
  });

  it('fresh install (probe returns no rows): no rename, parent created', async () => {
    const p = mockPool([]);
    await ensureTelemetryPartitions(p as never);
    expect(sql(p, 'RENAME')).toBe(-1);
    expect(sql(p, 'PARTITION BY RANGE ("collectedAt")')).toBeGreaterThan(-1);
  });

  it('catalog probe failure: warns, conversion skipped, creation still attempted', async () => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    const p = mockPool(new Error('catalog down'));
    await expect(ensureTelemetryPartitions(p as never)).resolves.toBeUndefined();
    expect(warn).toHaveBeenCalledWith(
      expect.stringContaining('[db-telemetry]'),
      'catalog down',
    );
    expect(sql(p, 'PARTITION BY RANGE ("collectedAt")')).toBeGreaterThan(-1);
    warn.mockRestore();
  });

  it('rename throws (lock): warns and CONTINUES to the parent CREATE (boot survives)', async () => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    const p = mockPool([{ relkind: 'r' }], { renameThrows: true });
    await expect(ensureTelemetryPartitions(p as never)).resolves.toBeUndefined();
    expect(warn).toHaveBeenCalledWith(
      expect.stringContaining('conversion skipped'),
      expect.stringContaining('exclusive lock'),
    );
    // the sequence continued past the failed rename
    expect(sql(p, 'PARTITION BY RANGE ("collectedAt")')).toBeGreaterThan(-1);
    expect(sql(p, 'telemetry_default PARTITION OF telemetry DEFAULT')).toBeGreaterThan(-1);
    warn.mockRestore();
  });

  it('one daily CREATE fails with 23505: swallowed, remaining dailies still issued', async () => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    const p = mockPool([{ relkind: 'p' }], {
      dailyError: (i) =>
        i === 0
          ? Object.assign(new Error('duplicate key value violates unique constraint'), {
              code: '23505',
            })
          : null,
    });
    await expect(ensureTelemetryPartitions(p as never)).resolves.toBeUndefined();
    expect(p.dailyCreates()).toBe(3); // all three days attempted
    expect(warn).toHaveBeenCalledWith(expect.stringContaining('skipped partition'));
    warn.mockRestore();
  });

  it('tolerates the DEFAULT-constraint violation message regardless of SQLSTATE', async () => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    const p = mockPool([{ relkind: 'p' }], {
      dailyError: (i) =>
        i === 1
          ? Object.assign(
              new Error(
                'updated partition constraint for default partition "telemetry_default" would be violated by some row',
              ),
              { code: '23514' },
            )
          : null,
    });
    await expect(ensureTelemetryPartitions(p as never)).resolves.toBeUndefined();
    expect(p.dailyCreates()).toBe(3);
    warn.mockRestore();
  });

  it("non-23505 daily CREATE error propagates (the retry wrapper's job)", async () => {
    const p = mockPool([{ relkind: 'p' }], {
      dailyError: () => new Error('connection terminated unexpectedly'),
    });
    await expect(ensureTelemetryPartitions(p as never)).rejects.toThrow(
      'connection terminated unexpectedly',
    );
  });

  it('horizonDays option controls the daily lookahead (default = 2, matching security_events)', async () => {
    const p = mockPool([{ relkind: 'p' }]);
    await ensureTelemetryPartitions(p as never, { horizonDays: 1 });
    expect(p.queries.filter((q) => DAILY_RE.test(q))).toHaveLength(2);
  });

  // --- C1 fix (2026-12-30 whole-branch review): free the stranded
  // idx_telemetry_* index names before the parent's CREATE INDEX IF NOT
  // EXISTS. PG keeps index names across a table rename, so the heap's
  // indexes move to telemetry_pre_partition WITH their names — without
  // freeing them first, both CREATEs silently no-op and the partitioned
  // parent ends up un-indexed. A mock pool cannot model schema-wide
  // index-name uniqueness on its own, hence these explicit ownership pins.

  it('C1: names stranded on the heap → ownership probe, stale-target drop + rename-aside free, ordered BEFORE the parent CREATEs', async () => {
    const p = mockPool([{ relkind: 'r' }], {
      indexOwners: {
        idx_telemetry_collected_at: 'telemetry_pre_partition',
        idx_telemetry_device_plugin_collected: 'telemetry_pre_partition',
      },
    });
    await ensureTelemetryPartitions(p as never);

    // The ownership probe runs AFTER the table rename (before the rename the
    // names are still owned by the heap table itself) and is scoped to public.
    const renameAt = sql(p, 'RENAME TO telemetry_pre_partition');
    expect(renameAt).toBeGreaterThan(-1);
    for (const name of [
      'idx_telemetry_collected_at',
      'idx_telemetry_device_plugin_collected',
    ]) {
      const probeAt = sql(p, `indexname = '${name}'`);
      expect(probeAt).toBeGreaterThan(renameAt);
      expect(p.queries[probeAt]).toContain('pg_indexes');
      expect(p.queries[probeAt]).toContain("schemaname = 'public'");
    }

    // Exact free SQL, pinned verbatim the way the CREATEs are pinned: drop a
    // stale `<name>_pre_partition` target first (partial previous run — the
    // rename must not fail on 42P07), then rename-aside the heap's index.
    expect(p.queries).toContain(
      'DROP INDEX IF EXISTS idx_telemetry_collected_at_pre_partition',
    );
    expect(p.queries).toContain(
      'ALTER INDEX IF EXISTS idx_telemetry_collected_at RENAME TO idx_telemetry_collected_at_pre_partition',
    );
    expect(p.queries).toContain(
      'DROP INDEX IF EXISTS idx_telemetry_device_plugin_collected_pre_partition',
    );
    expect(p.queries).toContain(
      'ALTER INDEX IF EXISTS idx_telemetry_device_plugin_collected RENAME TO idx_telemetry_device_plugin_collected_pre_partition',
    );

    // ORDERED BEFORE the parent's CREATE INDEX IF NOT EXISTS for each name —
    // otherwise the CREATEs no-op on the still-stranded names (the C1 bug).
    for (const name of [
      'idx_telemetry_collected_at',
      'idx_telemetry_device_plugin_collected',
    ]) {
      expect(sql(p, `RENAME TO ${name}_pre_partition`)).toBeLessThan(
        sql(p, `CREATE INDEX IF NOT EXISTS ${name}`),
      );
    }
  });

  it('C1: name owned by the partitioned parent → NO free, just the IF NOT EXISTS CREATE (idempotent steady state)', async () => {
    const p = mockPool([{ relkind: 'p' }], {
      indexOwners: {
        idx_telemetry_collected_at: 'telemetry',
        idx_telemetry_device_plugin_collected: 'telemetry',
      },
    });
    await ensureTelemetryPartitions(p as never);
    expect(sql(p, 'ALTER INDEX')).toBe(-1);
    expect(sql(p, 'DROP INDEX')).toBe(-1);
    expect(
      sql(p, 'CREATE INDEX IF NOT EXISTS idx_telemetry_collected_at'),
    ).toBeGreaterThan(-1);
    expect(
      sql(p, 'CREATE INDEX IF NOT EXISTS idx_telemetry_device_plugin_collected'),
    ).toBeGreaterThan(-1);
  });

  it('C1: name absent (no probe row) → NO free', async () => {
    const p = mockPool([{ relkind: 'p' }], { indexOwners: {} });
    await ensureTelemetryPartitions(p as never);
    expect(sql(p, 'ALTER INDEX')).toBe(-1);
    expect(sql(p, 'DROP INDEX')).toBe(-1);
    expect(
      sql(p, 'CREATE INDEX IF NOT EXISTS idx_telemetry_collected_at'),
    ).toBeGreaterThan(-1);
  });

  it('C1: freeing is UNCONDITIONAL — crash recovery with no table row but stranded names still frees', async () => {
    // Crash between the table rename and the index CREATEs: a restart sees
    // relkind undefined (telemetry renamed away) yet the indexes are still
    // stranded on the heap. A conversion-branch-only fix would not heal this.
    const p = mockPool([], {
      indexOwners: { idx_telemetry_collected_at: 'telemetry_pre_partition' },
    });
    await ensureTelemetryPartitions(p as never);
    expect(
      sql(
        p,
        'ALTER INDEX IF EXISTS idx_telemetry_collected_at RENAME TO idx_telemetry_collected_at_pre_partition',
      ),
    ).toBeGreaterThan(-1);
    expect(sql(p, 'RENAME TO telemetry_pre_partition')).toBe(-1); // no table to rename
  });

  it('C1: ownership probe throws → boot NOT aborted, index CREATEs still attempted, warning logged', async () => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    const p = mockPool([{ relkind: 'p' }], { indexProbeThrows: true });
    await expect(ensureTelemetryPartitions(p as never)).resolves.toBeUndefined();
    expect(warn).toHaveBeenCalledWith(
      expect.stringContaining('[db-telemetry]'),
      'pg_indexes probe failed',
    );
    expect(
      sql(p, 'CREATE INDEX IF NOT EXISTS idx_telemetry_collected_at'),
    ).toBeGreaterThan(-1);
    expect(
      sql(p, 'CREATE INDEX IF NOT EXISTS idx_telemetry_device_plugin_collected'),
    ).toBeGreaterThan(-1);
    warn.mockRestore();
  });
});

describe('ensureTelemetryPartitionsWithRetry (boot retry wrapper)', () => {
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
      ensureTelemetryPartitionsWithRetry({} as never, { run, sleep: noopSleep }),
    ).resolves.toBeUndefined();
    expect(run).toHaveBeenCalledTimes(3);
    // sleeps use the default backoff schedule: delaysMs[attempt-1]
    expect(noopSleep.mock.calls.map((c) => c[0])).toEqual([10_000, 30_000]);
    expect(warn).toHaveBeenCalledWith(
      expect.stringContaining('attempt 1/6 failed: database starting up'),
    );
    warn.mockRestore();
  });

  it('gives up after 6 attempts: RESOLVES + warns, never throws into boot', async () => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    const run = jest.fn(async (_p: unknown): Promise<void> => {
      throw new Error('still down');
    });
    await expect(
      ensureTelemetryPartitionsWithRetry({} as never, { run, sleep: noopSleep }),
    ).resolves.toBeUndefined();
    expect(run).toHaveBeenCalledTimes(6);
    expect(noopSleep).toHaveBeenCalledTimes(5); // no sleep after the final failure
    expect(noopSleep.mock.calls.map((c) => c[0])).toEqual([
      10_000, 30_000, 60_000, 120_000, 300_000,
    ]);
    expect(warn).toHaveBeenCalledWith(
      expect.stringContaining('gave up after 6 attempts (hourly sweep will retry): still down'),
    );
    warn.mockRestore();
  });

  it('succeeds on the first attempt without sleeping', async () => {
    const run = jest.fn(async (_p: unknown): Promise<void> => {});
    await expect(
      ensureTelemetryPartitionsWithRetry({} as never, { run, sleep: noopSleep }),
    ).resolves.toBeUndefined();
    expect(run).toHaveBeenCalledTimes(1);
    expect(noopSleep).not.toHaveBeenCalled();
  });

  it('defaults the run seam to ensureTelemetryPartitions', async () => {
    const p = mockPool([{ relkind: 'p' }]);
    await expect(
      ensureTelemetryPartitionsWithRetry(p as never, { sleep: noopSleep }),
    ).resolves.toBeUndefined();
    expect(sql(p, 'idx_telemetry_collected_at')).toBeGreaterThan(-1);
    expect(noopSleep).not.toHaveBeenCalled();
  });
});

describe('partitionNameDayStartMs (telemetry)', () => {
  it('the DEFAULT partition name never parses as a day', () => {
    expect(partitionNameDayStartMs('telemetry', 'telemetry_default')).toBeNull();
  });

  it('the pre-conversion heap name never parses as a day', () => {
    expect(partitionNameDayStartMs('telemetry', 'telemetry_pre_partition')).toBeNull();
  });

  it('a well-formed daily name round-trips', () => {
    expect(partitionNameDayStartMs('telemetry', 'telemetry_20261230')).toBe(
      Date.UTC(2026, 11, 30),
    );
  });
});