/**
 * db.tier2Indexes.test.ts — structural pin for the tier-2 index DDL.
 *
 * The performance indexes on tier-2 tables are raw DDL in db.ts (initDbSteps),
 * NOT declared in db/schema.ts — the filtered additive sync can never create
 * them. db/tier2Indexes.ts carries verbatim copies (TIER2_INDEX_DDL) that
 * initDbTelemetry() runs on the tier-2 pool; db.ts keeps its inline copies for
 * the core pool. This test pins the two copies together (set equality on
 * normalized SQL) so an index can never exist on one instance but not the
 * other, and pins the db.ts wiring that actually runs them.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { TIER2_TABLES } from './telemetrySplit';
import { TIER2_INDEX_DDL } from './tier2Indexes';

const norm = (sql: string): string => sql.replace(/\s+/g, ' ').trim().replace(/;+$/, '');

// Same regex the extraction used — `await pool.query(` + template literal
// holding a CREATE [UNIQUE] INDEX IF NOT EXISTS <name> ON <table> statement.
const STMT =
  /await pool\.query\(\s*`\s*(CREATE (?:UNIQUE )?INDEX IF NOT EXISTS (\w+)\s+ON (\w+)[\s\S]*?)`\s*\);/g;

function dbTier2IndexStatements(): Map<string, string> {
  const src = readFileSync(join(__dirname, '..', 'db.ts'), 'utf8');
  const out = new Map<string, string>();
  for (const m of src.matchAll(STMT)) {
    const [, sql, name, table] = m;
    if (!TIER2_TABLES.has(table)) continue;
    if (name.startsWith('uq_')) continue; // drizzle-declared; the sync covers tier-2
    out.set(name, norm(sql));
  }
  return out;
}

describe('db.tier2Indexes', () => {
  it('finds tier-2 index statements in db.ts (anchors have not drifted)', () => {
    expect(dbTier2IndexStatements().size).toBeGreaterThanOrEqual(15);
  });

  it('TIER2_INDEX_DDL is set-equal to the db.ts tier-2 index DDL', () => {
    const fromDb = dbTier2IndexStatements();
    const fromModule = new Map<string, string>();
    for (const sql of TIER2_INDEX_DDL) {
      const m = sql.match(/CREATE (?:UNIQUE )?INDEX IF NOT EXISTS (\w+)\s+ON (\w+)/);
      expect(m).not.toBeNull();
      fromModule.set(m![1], norm(sql));
    }
    expect([...fromModule.keys()].sort()).toEqual([...fromDb.keys()].sort());
    for (const [name, sql] of fromModule) {
      expect(fromDb.get(name)).toBe(sql);
    }
  });

  it('every TIER2_INDEX_DDL entry targets a tier-2 table', () => {
    for (const sql of TIER2_INDEX_DDL) {
      const m = sql.match(/ON (\w+)/);
      expect(m).not.toBeNull();
      expect(TIER2_TABLES.has(m![1])).toBe(true);
    }
  });

  it('db.ts wires TIER2_INDEX_DDL + pg_trgm into initDbTelemetry', () => {
    const src = readFileSync(join(__dirname, '..', 'db.ts'), 'utf8');
    expect(src).toContain('TIER2_INDEX_DDL');
    expect(src).toContain('CREATE EXTENSION IF NOT EXISTS pg_trgm');
    // The index loop must run inside initDbTelemetry (tier-2 pool).
    const fnStart = src.indexOf('async function initDbTelemetry');
    expect(fnStart).toBeGreaterThan(-1);
    const fnEnd = src.indexOf('\n}', fnStart);
    expect(fnEnd).toBeGreaterThan(fnStart);
    expect(src.slice(fnStart, fnEnd)).toContain('TIER2_INDEX_DDL');
  });
});