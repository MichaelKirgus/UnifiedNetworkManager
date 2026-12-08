/**
 * Structural pins for radpostauth's PUSH-CREATED shape convergence (sibling
 * of db.radpostauthIdentity.test.ts): schema.ts must declare the SAME column
 * set as db.ts's raw DDL — including the stock `Class` column and authdate's
 * `default now()` — and the bootstrap must heal existing push-created tables
 * that predate the declaration.
 *
 * Why structural: the divergence is a source-of-truth mismatch between two
 * files (the drizzle declaration vs the raw DDL). The live write path (the
 * unmauthlog exec script) is unaffected either way — it passes authdate
 * explicitly and never touches Class — what breaks is table-shape
 * convergence across fresh installs, restores and replication.
 */
import * as fs from 'fs';
import * as path from 'path';

const dbSrc = fs.readFileSync(path.join(__dirname, 'db.ts'), 'utf8');
const schemaSrc = fs.readFileSync(path.join(__dirname, 'db', 'schema.ts'), 'utf8');

/** The radpostauth pgTable(...) block in schema.ts (anchored on the quoted name). */
function radpostauthBlock(): string {
  const start = schemaSrc.indexOf("  'radpostauth',");
  if (start < 0) throw new Error('radpostauth pgTable not found in schema.ts');
  const end = schemaSrc.indexOf('pgTable(', start);
  if (end < 0) throw new Error('no pgTable( after the radpostauth block');
  return schemaSrc.slice(start, end);
}

/** Column names declared in a drizzle pgTable block (quoted snake_case names). */
function declaredColumns(block: string): string[] {
  const re = /(bigint|text|timestamp|integer|boolean|jsonb|uuid|numeric)\('([a-z_]+)'/g;
  const names: string[] = [];
  let m: RegExpExecArray | null;
  while ((m = re.exec(block)) !== null) names.push(m[2]);
  return names;
}

// The raw DDL (db.ts) creates these 8 columns; unquoted identifiers fold to
// lowercase — the drizzle declaration must reference the folded names.
const RAW_DDL_COLUMNS = [
  'id',
  'username',
  'pass',
  'reply',
  'calledstationid',
  'callingstationid',
  'authdate',
  'class',
];

describe('radpostauth push-shape convergence', () => {
  it('schema.ts declares the full raw-DDL column set (incl. class)', () => {
    expect(declaredColumns(radpostauthBlock())).toEqual(RAW_DDL_COLUMNS);
  });

  it('schema.ts gives authdate its now() default', () => {
    expect(radpostauthBlock()).toContain(
      "authdate: timestamp('authdate', { withTimezone: true }).notNull().defaultNow()"
    );
  });

  it('bootstrap heals the missing class column on existing tables', () => {
    expect(dbSrc).toContain('ALTER TABLE radpostauth ADD COLUMN IF NOT EXISTS class text');
  });

  it('bootstrap heals the missing authdate default on existing tables', () => {
    expect(dbSrc).toContain('ALTER TABLE radpostauth ALTER COLUMN authdate SET DEFAULT now()');
  });

  it('the class heal sits in the radpostauth bootstrap region, before the GRANTs', () => {
    const healIdx = dbSrc.indexOf('ADD COLUMN IF NOT EXISTS class text');
    const grantIdx = dbSrc.indexOf('GRANT INSERT ON radpostauth');
    expect(healIdx).toBeGreaterThan(0);
    expect(grantIdx).toBeGreaterThan(0);
    expect(healIdx).toBeLessThan(grantIdx);
  });
});
