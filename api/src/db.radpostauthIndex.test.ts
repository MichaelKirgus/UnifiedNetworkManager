/**
 * F7 regression gate: the radpostauth index set must stay consistent between
 * the drizzle declaration (src/db/schema.ts) and the raw-SQL bootstrap
 * (src/db.ts), and the authdate-LEADING index the 24h counters
 * (routes/backups.ts) and the retention DELETE (workers/radiusMonitor.ts)
 * range-scan on must actually exist.
 *
 * Historical drift: radpostauth_authdate_idx was created on (id, authdate) —
 * a name promising an authdate-leading index that never existed, so every
 * authdate-range query seq-scanned. The bootstrap must also HEAL existing
 * databases (rename the old-shape index) because CREATE INDEX IF NOT EXISTS
 * never replaces a wrong index.
 *
 * Structural pinning (repo pattern: flowsSourcesSql.test.ts) — the live plan
 * evidence lives in the dev-stack verification, this gates drift.
 */
import * as fs from 'node:fs';
import * as path from 'node:path';

const schemaSrc = fs.readFileSync(path.join(__dirname, 'db/schema.ts'), 'utf8');
const dbSrc = fs.readFileSync(path.join(__dirname, 'db.ts'), 'utf8');

/** {indexName: [columns…]} declared inside the radpostauth pgTable block. */
function declaredIndexes(): Record<string, string[]> {
  const start = schemaSrc.indexOf("export const radpostauth = pgTable(");
  expect(start).toBeGreaterThan(-1);
  const end = schemaSrc.indexOf('\n);', start);
  const block = schemaSrc.slice(start, end);
  const out: Record<string, string[]> = {};
  for (const m of block.matchAll(/index\('([^']+)'\)\.on\(([^)]*)\)/g)) {
    out[m[1]] = m[2]
      .split(',')
      .map((c) => c.trim().replace(/^t\./, ''))
      .filter(Boolean);
  }
  return out;
}

/** {indexName: [columns…]} created by the raw-SQL bootstrap. */
function bootstrapIndexes(): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  for (const m of dbSrc.matchAll(/CREATE INDEX IF NOT EXISTS (\w+) ON radpostauth \(([^)]*)\)/g)) {
    out[m[1]] = m[2]
      .split(',')
      .map((c) => c.trim())
      .filter(Boolean);
  }
  return out;
}

describe('radpostauth index set (schema.ts <-> db.ts bootstrap)', () => {
  it('declares the honest index set: username, (id, authdate) under its real name, and authdate-LEADING', () => {
    expect(declaredIndexes()).toEqual({
      radpostauth_username_idx: ['username'],
      radpostauth_id_authdate_idx: ['id', 'authdate'],
      radpostauth_authdate_idx: ['authdate'],
    });
  });

  it('bootstrap creates every declared index with the same shape (no drift)', () => {
    expect(bootstrapIndexes()).toEqual(declaredIndexes());
  });

  it('bootstrap heals the historical misnamed (id, authdate) index on existing databases', () => {
    // CREATE INDEX IF NOT EXISTS never replaces a wrong index — the rename
    // has to be explicit, gated on the old shape.
    expect(dbSrc).toMatch(/ALTER INDEX radpostauth_authdate_idx RENAME TO radpostauth_id_authdate_idx/);
    // …and only when the existing index really is (id, authdate).
    expect(dbSrc).toMatch(/\['id',\s*'authdate'\]/);
  });

  it('heal survives the additive schema sync having created the target index first', () => {
    // ensureSchemaBootstrapped() runs BEFORE initDb() and ensures indexes by
    // NAME only: on an upgraded DB it creates radpostauth_id_authdate_idx
    // (fresh name from schema.ts) while the misnamed (id, authdate) index
    // keeps its old name. Renaming into an occupied name fails with 42P07 and
    // crash-loops every boot (observed in the field on v0.23.0). The heal
    // must check the target's shape and DROP the redundant duplicate instead.
    expect(dbSrc).toMatch(/WHERE c\.relname = 'radpostauth_id_authdate_idx'/);
    expect(dbSrc).toMatch(/DROP INDEX radpostauth_authdate_idx/);
    // The rename branch stays gated on BOTH the old shape and a free target.
    expect(dbSrc).toMatch(
      /IF target_cols IS NULL THEN\s+ALTER INDEX radpostauth_authdate_idx RENAME TO radpostauth_id_authdate_idx/
    );
    // …and the duplicate-drop only when the target carries the same shape.
    expect(dbSrc).toMatch(
      /ELSIF target_cols = ARRAY\['id',\s*'authdate'\]::text\[\] THEN\s+DROP INDEX radpostauth_authdate_idx/
    );
  });
});
