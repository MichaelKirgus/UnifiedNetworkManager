/**
 * ensureSecurityEventsPartitioning — the shared security_events bootstrap used
 * by BOTH initDbSteps (core pool) and initDbTelemetry (tier-2 pool) after the
 * telemetry split. Behaviour is pinned with a mock pool; the db.ts wiring is
 * structurally pinned (repo pattern: db.radpostauthIndex.test.ts) so the inline
 * DDL can never drift back into db.ts or diverge between the two pools.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import { ensureSecurityEventsPartitioning } from './db/securityEventsPartitioning';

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

  it('delegates to the shared function for the core pool', () => {
    expect(dbSrc).toMatch(/await ensureSecurityEventsPartitioning\(pool\);/);
  });

  it('runs the same function against the tier-2 pool inside initDbTelemetry', () => {
    expect(dbSrc).toMatch(/await ensureSecurityEventsPartitioning\(poolTelemetry\);/);
  });

  it('holds no inline security_events partition DDL anymore (single source)', () => {
    expect(dbSrc).not.toMatch(/PARTITION BY RANGE/);
    expect(dbSrc).not.toMatch(/security_events_pre_partition/);
  });

  it('initDbTelemetry is a no-op in single-instance mode', () => {
    expect(dbSrc).toMatch(/if \(!isTelemetrySplit \|\| poolTelemetry === pool\) return;/);
  });
});