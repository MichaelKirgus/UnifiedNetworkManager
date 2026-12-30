/**
 * Unit tests for the telemetry retention sweep.
 *
 * Telemetry is RANGE-partitioned by UTC day on "collectedAt" (conversion at
 * bootstrap; the old heap is kept as telemetry_pre_partition). The hourly
 * sweep is now DROP-first: whole expired days go away as partition drops,
 * and the batched cutoff DELETE survives ONLY as a fallback for
 * DEFAULT-partition rows, pre-conversion heaps and plain (not-yet-converted)
 * tables — where the partition listing is empty and behavior must be
 * byte-identical to the pre-partitioning sweep.
 *
 * Mirrors securityEventRetention.test.ts mock style: one mock pool records
 * every SQL statement (text + params) so assertions read real call
 * sequences, not mock-internal state. Boundary rule pinned here: a partition
 * drops only when its WHOLE day is past the cutoff (`day + DAY_MS <=
 * cutoffMs`); a partially expired day is NEVER dropped.
 */

// Shared recorder referenced from the hoisted ../db factory; outer variables
// used inside hoisted mock factories must begin with `mock`
// (unm-worker-test-harness).
const mockTx = {
  /** Every SQL statement the worker issues, in order, with bind params. */
  queries: [] as Array<{ sql: string; params: unknown[] }>,
  /** Per-test routing: return a result (or a promise for it), or throw. */
  answer: (_sql: string): unknown => ({ rowCount: 0 }),
};

jest.mock('../db', () => {
  const route = (sql: string, params?: unknown[]) => {
    mockTx.queries.push({ sql, params: params ?? [] });
    // Resolve on a later tick so a synchronous throw becomes a rejection —
    // exactly how a real pg client behaves.
    return Promise.resolve().then(() => mockTx.answer(sql));
  };
  const pool = { query: jest.fn(route), connect: jest.fn() };
  // Split-DB aliases: the sweep drops + deletes on the telemetry pool;
  // in tests both handles are the same mock.
  return { pool, poolTelemetry: pool };
});
jest.mock('../systemSettings', () => ({ getEffectiveSettingValue: jest.fn() }));

import { getEffectiveSettingValue } from '../systemSettings';
import { sweepExpiredTelemetry } from './telemetryRetention';
import {
  DAY_MS,
  dailyPartitionDDLText,
  dailyPartitionName,
  defaultPartitionDDLText,
  utcDayStartMs,
} from '../db/partitioning';

const mockSetting = getEffectiveSettingValue as jest.Mock;

/** All SQL issued by the worker so far, in order. */
function sqls(): string[] {
  return mockTx.queries.map((q) => q.sql);
}

/** Recorded statements matching a predicate, with their bind params. */
function recorded(pred: (sql: string) => boolean): Array<{ sql: string; params: unknown[] }> {
  return mockTx.queries.filter((q) => pred(q.sql));
}

function dropSqls(): string[] {
  return sqls().filter((s) => s.startsWith('DROP TABLE'));
}

function deleteSqls(): Array<{ sql: string; params: unknown[] }> {
  return recorded((s) => s.startsWith('DELETE FROM telemetry'));
}

function createSqls(): string[] {
  return sqls().filter((s) => s.startsWith('CREATE TABLE'));
}

function probeSqls(): string[] {
  return sqls().filter((s) => s.includes('c.relkind FROM pg_class'));
}

/**
 * Default behavior: retention 7d, batch 5000, given partition list, nothing
 * to delete. `opts.relkind` routes the horizon-ensure's relkind probe:
 * undefined → the probe answers no rows (ensure skipped, as on a pre-fix
 * single-instance install); 'p' → partitioned (the ensure runs); 'r' →
 * plain heap (the ensure skips).
 */
function defaultMocks(
  existingPartitions: Array<{ name: string }> = [],
  opts: { relkind?: string } = {},
): void {
  mockSetting.mockImplementation(async (key: string) =>
    key === 'telemetryRetentionDays' ? 7 : key === 'retentionSweepBatchRows' ? 5_000 : undefined,
  );
  mockTx.answer = (sql: string) => {
    if (sql.includes('c.relkind FROM pg_class')) {
      return opts.relkind === undefined ? { rowCount: 0 } : { rows: [{ relkind: opts.relkind }] };
    }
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
  jest.restoreAllMocks();
  mockSetting.mockReset();
});

describe('sweepExpiredTelemetry', () => {
  it('drops ONLY whole expired days; skips partial day, DEFAULT, pre_partition and malformed names', async () => {
    // now = 2027-01-04T12:00Z, retention 7 → cutoff = 2026-12-28T12:00Z.
    // telemetry_20261201 ends 2026-12-02 → whole day past cutoff → DROP.
    // telemetry_20261228 spans the cutoff (ends 2026-12-29) → partially
    // expired → KEEP. default/pre_partition/badname → never dropped.
    const now = Date.UTC(2027, 0, 4, 12);
    jest.spyOn(Date, 'now').mockReturnValue(now);
    defaultMocks([
      { name: 'telemetry_20261201' },
      { name: 'telemetry_20261228' },
      { name: 'telemetry_default' },
      { name: 'telemetry_pre_partition' },
      { name: 'telemetry_badname' },
    ]);
    const log = jest.spyOn(console, 'log').mockImplementation(() => {});

    await sweepExpiredTelemetry();

    expect(dropSqls()).toEqual(['DROP TABLE IF EXISTS telemetry_20261201']);
    expect(String(log.mock.calls.map((c) => c[0]).join('\n'))).toContain(
      'dropped expired partition telemetry_20261201',
    );
  });

  it('drops a partition whose day end equals the cutoff exactly (<=), keeps one that ends 1 ms past', async () => {
    // Partition telemetry_20261221 covers [2026-12-21T00:00Z, 2026-12-22T00:00Z).
    // Case A: now = 2026-12-29T00:00Z → cutoff = 2026-12-22T00:00Z = dayEnd
    //   exactly → whole day past cutoff → DROPPED (boundary is <=).
    // Case B: now = 2026-12-28T23:59:59.999Z → cutoff =
    //   2026-12-21T23:59:59.999Z → dayEnd is 1 ms past the cutoff → KEPT.
    jest.spyOn(Date, 'now').mockReturnValue(Date.UTC(2026, 11, 29));
    defaultMocks([{ name: 'telemetry_20261221' }]);
    await sweepExpiredTelemetry();
    expect(dropSqls()).toEqual(['DROP TABLE IF EXISTS telemetry_20261221']);

    mockTx.queries.length = 0;
    jest.spyOn(Date, 'now').mockReturnValue(Date.UTC(2026, 11, 28, 23, 59, 59, 999));
    defaultMocks([{ name: 'telemetry_20261221' }]);
    await sweepExpiredTelemetry();
    expect(dropSqls()).toEqual([]);

    // Sanity: the cutoff math above is what the helper claims.
    const cutoffA = Date.UTC(2026, 11, 29) - 7 * DAY_MS;
    expect(utcDayStartMs(Date.UTC(2026, 11, 21)) + DAY_MS).toBe(cutoffA);
  });

  it('still runs the batched-delete fallback with the ISO cutoff string + batch rows on the telemetry pool', async () => {
    const now = Date.UTC(2027, 0, 4, 12);
    jest.spyOn(Date, 'now').mockReturnValue(now);
    defaultMocks([{ name: 'telemetry_20261201' }]);

    await sweepExpiredTelemetry();

    const deletes = deleteSqls();
    expect(deletes).toHaveLength(1); // one batch, then the settling empty batch
    expect(deletes[0]!.sql).toContain('DELETE FROM telemetry');
    expect(deletes[0]!.sql).toContain('"collectedAt" < $1');
    expect(deletes[0]!.sql).toContain('LIMIT $2');
    // EXACT fallback shape: [cutoffISO, retentionSweepBatchRows()] — the
    // cutoff is the ISO-8601 string of now - 7d, batch size from settings.
    expect(deletes[0]!.params).toEqual([new Date(now - 7 * DAY_MS).toISOString(), 5_000]);
  });

  it('non-partitioned table (empty partition list): zero DROPs, fallback delete still runs', async () => {
    jest.spyOn(Date, 'now').mockReturnValue(Date.UTC(2027, 0, 4, 12));
    defaultMocks([]); // pre-conversion: pg_inherits listing returns no rows

    await sweepExpiredTelemetry();

    expect(dropSqls()).toEqual([]);
    expect(deleteSqls().length).toBeGreaterThan(0);
    expect(deleteSqls()[0]!.sql).toContain('"collectedAt" < $1');
  });

  it('second sweep while the first is in flight is skipped entirely (BusyGuard)', async () => {
    let releaseDelete: ((v: { rowCount: number }) => void) | undefined;
    mockSetting.mockImplementation(async (key: string) => (key === 'retentionSweepBatchRows' ? 5_000 : 7));
    mockTx.answer = (sql: string) => {
      if (sql.startsWith('DELETE FROM telemetry')) {
        return new Promise((resolve) => {
          releaseDelete = resolve;
        });
      }
      if (sql.includes('c.relkind FROM pg_class')) return { rowCount: 0 }; // probe: no rows → ensure skipped
      return sql.includes('pg_inherits') ? { rows: [] } : { rowCount: 0 };
    };

    const first = sweepExpiredTelemetry();
    // Flush the microtask chain until the first sweep parks on its DELETE.
    for (let i = 0; i < 10 && !releaseDelete; i++) await new Promise((r) => setImmediate(r));
    expect(releaseDelete).toBeDefined();
    const queriesAtPark = mockTx.queries.length;

    await sweepExpiredTelemetry(); // second tick while the first is stuck

    // The guard sits at the top of the sweep: the skipped tick issues NO SQL
    // at all — no second partition listing, no stacked DELETE.
    expect(mockTx.queries.length).toBe(queriesAtPark);
    expect(deleteSqls()).toHaveLength(1);

    releaseDelete?.({ rowCount: 0 });
    await first;
  });
});

describe('sweepExpiredTelemetry — horizon ensure (self-healing, relkind-gated)', () => {
  // now = 2027-01-04T12:00Z → today = 20270104, horizon today..today+2 =
  // 20270104 / 20270105 / 20270106. cutoff = 2026-12-28T12:00Z.
  const NOW = Date.UTC(2027, 0, 4, 12);
  const TODAY = utcDayStartMs(NOW);

  it('partitioned (relkind p): creates ONLY the missing DEFAULT + dailies, with exact TEXT/ISO DDL', async () => {
    jest.spyOn(Date, 'now').mockReturnValue(NOW);
    // today + DEFAULT already exist; today+1 and today+2 are missing.
    defaultMocks(
      [{ name: 'telemetry_default' }, { name: dailyPartitionName('telemetry', TODAY) }],
      { relkind: 'p' },
    );

    await sweepExpiredTelemetry();

    const creates = createSqls();
    expect(creates).toEqual([
      dailyPartitionDDLText('telemetry', TODAY + DAY_MS),
      dailyPartitionDDLText('telemetry', TODAY + 2 * DAY_MS),
    ]);
    // Pin the DDL text shape (ISO-8601 quoted bounds) independently of the
    // helper, so a helper regression cannot silently pass both sides.
    expect(creates[0]).toBe(
      `CREATE TABLE IF NOT EXISTS telemetry_20270105 PARTITION OF telemetry ` +
        `FOR VALUES FROM ('2027-01-05T00:00:00.000Z') TO ('2027-01-06T00:00:00.000Z')`,
    );
    expect(creates[1]).toBe(
      `CREATE TABLE IF NOT EXISTS telemetry_20270106 PARTITION OF telemetry ` +
        `FOR VALUES FROM ('2027-01-06T00:00:00.000Z') TO ('2027-01-07T00:00:00.000Z')`,
    );
    // The relkind probe ran and gated the ensure.
    expect(probeSqls()).toHaveLength(1);
    expect(probeSqls()[0]).toContain("n.nspname = 'public'");
    expect(probeSqls()[0]).toContain("c.relname = 'telemetry'");
  });

  it('partitioned with the full horizon present: zero CREATEs, sweep still completes', async () => {
    jest.spyOn(Date, 'now').mockReturnValue(NOW);
    defaultMocks(
      [
        { name: 'telemetry_default' },
        { name: dailyPartitionName('telemetry', TODAY) },
        { name: dailyPartitionName('telemetry', TODAY + DAY_MS) },
        { name: dailyPartitionName('telemetry', TODAY + 2 * DAY_MS) },
      ],
      { relkind: 'p' },
    );

    await sweepExpiredTelemetry();

    expect(createSqls()).toEqual([]);
    expect(deleteSqls()).toHaveLength(1); // fallback still ran
  });

  it('missing DEFAULT partition is created first, ahead of the dailies', async () => {
    jest.spyOn(Date, 'now').mockReturnValue(NOW);
    defaultMocks([{ name: dailyPartitionName('telemetry', TODAY) }], { relkind: 'p' });

    await sweepExpiredTelemetry();

    const creates = createSqls();
    expect(creates[0]).toBe(defaultPartitionDDLText('telemetry'));
    expect(creates[0]).toContain('telemetry_default');
    expect(creates).toHaveLength(3); // DEFAULT + today+1 + today+2 (today exists)
  });

  it('tolerates 23505 on one day and continues creating the later days', async () => {
    jest.spyOn(Date, 'now').mockReturnValue(NOW);
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    // DEFAULT + today exist; today+1 and today+2 are missing.
    defaultMocks(
      [{ name: 'telemetry_default' }, { name: dailyPartitionName('telemetry', TODAY) }],
      { relkind: 'p' },
    );
    const baseAnswer = mockTx.answer;
    mockTx.answer = (sql: string) => {
      if (sql.includes(dailyPartitionName('telemetry', TODAY + DAY_MS))) {
        throw Object.assign(new Error('duplicate partition'), { code: '23505' });
      }
      return baseAnswer(sql);
    };

    await sweepExpiredTelemetry();

    // today+1 failed with 23505 (tolerated + warned), today+2 still created.
    expect(createSqls()).toHaveLength(2);
    expect(createSqls()[0]).toContain(dailyPartitionName('telemetry', TODAY + DAY_MS));
    expect(createSqls()[1]).toContain(dailyPartitionName('telemetry', TODAY + 2 * DAY_MS));
    expect(String(warn.mock.calls.map((c) => c[0]).join('\n'))).toContain(
      `skipped partition ${dailyPartitionName('telemetry', TODAY + DAY_MS)}`,
    );
    expect(deleteSqls()).toHaveLength(1); // sweep completed through the fallback
  });

  it("tolerates the DEFAULT 'would be violated by some row' violation (SQLSTATE 23514) and continues", async () => {
    jest.spyOn(Date, 'now').mockReturnValue(NOW);
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    defaultMocks(
      [{ name: 'telemetry_default' }, { name: dailyPartitionName('telemetry', TODAY) }],
      { relkind: 'p' },
    );
    const baseAnswer = mockTx.answer;
    mockTx.answer = (sql: string) => {
      if (sql.includes(dailyPartitionName('telemetry', TODAY + DAY_MS))) {
        throw Object.assign(
          new Error(
            'updated partition constraint for default partition "telemetry_default" would be violated by some row',
          ),
          { code: '23514' },
        );
      }
      return baseAnswer(sql);
    };

    await sweepExpiredTelemetry();

    expect(createSqls()).toHaveLength(2);
    expect(String(warn.mock.calls.map((c) => c[0]).join('\n'))).toContain(
      'would be violated by some row',
    );
    // The later day was still created despite the blocked day.
    expect(createSqls()[1]).toContain(dailyPartitionName('telemetry', TODAY + 2 * DAY_MS));
    expect(deleteSqls()).toHaveLength(1);
  });

  it('unexpected ensure error is contained: warns, then DROP + batched-delete fallback still run', async () => {
    jest.spyOn(Date, 'now').mockReturnValue(NOW);
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    // An expired partition exists so the DROP path has work to do.
    defaultMocks([{ name: 'telemetry_20261201' }], { relkind: 'p' });
    const baseAnswer = mockTx.answer;
    mockTx.answer = (sql: string) => {
      if (sql.startsWith('CREATE TABLE')) {
        throw new Error('canceling statement due to lock timeout');
      }
      return baseAnswer(sql);
    };

    await sweepExpiredTelemetry();

    // The unexpected error aborted the ensure pass, but the sweep survived.
    expect(String(warn.mock.calls.map((c) => c[0]).join('\n'))).toContain(
      'partition horizon ensure failed',
    );
    expect(dropSqls()).toEqual(['DROP TABLE IF EXISTS telemetry_20261201']);
    const deletes = deleteSqls();
    expect(deletes).toHaveLength(1);
    expect(deletes[0]!.params).toEqual([new Date(NOW - 7 * DAY_MS).toISOString(), 5_000]);
  });

  it('plain heap (relkind r): ensure skipped — zero CREATEs, fallback-only behavior', async () => {
    jest.spyOn(Date, 'now').mockReturnValue(NOW);
    defaultMocks([{ name: 'telemetry_20261201' }], { relkind: 'r' });

    await sweepExpiredTelemetry();

    expect(probeSqls()).toHaveLength(1);
    expect(createSqls()).toEqual([]);
    // DROP-first + fallback still ran exactly as on the pre-fix sweep.
    expect(dropSqls()).toEqual(['DROP TABLE IF EXISTS telemetry_20261201']);
    expect(deleteSqls()).toHaveLength(1);
  });

  it('relkind probe failure: ensure skipped with a warn, sweep unaffected', async () => {
    jest.spyOn(Date, 'now').mockReturnValue(NOW);
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    defaultMocks([], { relkind: 'p' });
    const baseAnswer = mockTx.answer;
    mockTx.answer = (sql: string) => {
      if (sql.includes('c.relkind FROM pg_class')) {
        throw new Error('connection terminated unexpectedly');
      }
      return baseAnswer(sql);
    };

    await sweepExpiredTelemetry();

    expect(String(warn.mock.calls.map((c) => c[0]).join('\n'))).toContain(
      'relkind probe failed',
    );
    expect(createSqls()).toEqual([]);
    expect(deleteSqls()).toHaveLength(1); // fallback still enforced retention
  });

  it('ensure runs BEFORE the DROP listing and does not alter cutoff/fallback semantics', async () => {
    jest.spyOn(Date, 'now').mockReturnValue(NOW);
    defaultMocks(
      [
        { name: 'telemetry_20261201' }, // expired → DROP
        { name: 'telemetry_20261228' }, // boundary day → KEEP
        { name: 'telemetry_default' },
      ],
      { relkind: 'p' },
    );

    await sweepExpiredTelemetry();

    const order = sqls();
    const probeIdx = order.findIndex((s) => s.includes('c.relkind FROM pg_class'));
    // The ensure listing and the DROP step's listing are byte-identical SQL —
    // both must appear, in order: ensure's first, the DROP step's second.
    const listingIdxs = order.reduce<number[]>(
      (acc, s, i) => (s.includes('pg_inherits') ? [...acc, i] : acc),
      [],
    );
    const firstCreate = order.findIndex((s) => s.startsWith('CREATE TABLE'));
    const firstDrop = order.findIndex((s) => s.startsWith('DROP TABLE'));
    const firstDelete = order.findIndex((s) => s.startsWith('DELETE FROM telemetry'));
    expect(probeIdx).toBe(0); // probe is the very first statement
    expect(listingIdxs).toHaveLength(2);
    expect(listingIdxs[0]).toBeLessThan(firstCreate); // ensure lists, then creates
    expect(firstCreate).toBeLessThan(listingIdxs[1]!); // ensure finishes before DROP step lists
    expect(listingIdxs[1]).toBeLessThan(firstDrop);
    expect(firstDrop).toBeLessThan(firstDelete);
    // Boundary-day rule unchanged: only the whole expired day was dropped.
    expect(dropSqls()).toEqual(['DROP TABLE IF EXISTS telemetry_20261201']);
    // Exact fallback shape unchanged.
    expect(deleteSqls()[0]!.params).toEqual([new Date(NOW - 7 * DAY_MS).toISOString(), 5_000]);
  });
});