/**
 * onlyTables filter for applyAdditiveSchema — the tier-2 (telemetry) sync pass
 * must create ONLY the drizzle-declared tier-2 tables on the telemetry
 * instance, never the core control-plane tables. Fixtures are verbatim
 * excerpts of `drizzle-kit generate` output (same style as schemaSync.test.ts).
 */
import { applyAdditiveSchema } from './schemaSync';

const SAMPLE_SQL = [
  'CREATE TABLE "telemetry" (',
  '        "id" text PRIMARY KEY NOT NULL,',
  '        "deviceId" text NOT NULL',
  ');',
  '--> statement-breakpoint',
  'CREATE TABLE "users" (',
  '        "id" text PRIMARY KEY NOT NULL',
  ');',
  '--> statement-breakpoint',
  'CREATE INDEX "idx_telemetry_collected_at" ON "telemetry" USING btree ("collectedAt");--> statement-breakpoint',
].join('\n');

interface MockPool {
  query: jest.Mock;
  queries: Array<{ sql: string; values?: unknown[] }>;
}

/** Mock pool over an empty live schema: every table query reports "absent". */
function mockPool(liveTables: string[] = []): MockPool {
  const queries: Array<{ sql: string; values?: unknown[] }> = [];
  const query = jest.fn(async (sqlStr: string, values?: unknown[]) => {
    queries.push({ sql: sqlStr, values });
    if (sqlStr.includes("relkind IN ('r', 'p')")) return { rows: liveTables.map((n) => ({ relname: n })) };
    if (/relkind IN \('i', 'I'\)|relkind = 'i'/.test(sqlStr)) return { rows: [] };
    if (sqlStr.includes('pg_attribute')) return { rows: [] };
    if (sqlStr.includes('pg_constraint')) return { rows: [] };
    return { rows: [], rowCount: 0 };
  });
  return { query, queries };
}

describe('applyAdditiveSchema onlyTables filter (tier-2 sync pass)', () => {
  it('creates only the allowed tables on a tier-2 instance', async () => {
    const p = mockPool();
    await applyAdditiveSchema(p as never, SAMPLE_SQL, { onlyTables: new Set(['telemetry']) });
    const creates = p.queries.filter((q) => q.sql.startsWith('CREATE TABLE'));
    expect(creates).toHaveLength(1);
    expect(creates[0].sql).toContain('"telemetry"');
    expect(creates[0].sql).not.toContain('"users"');
  });

  it('does not add columns or indexes for non-allowed tables', async () => {
    // telemetry exists but "users" also exists live — the filter must keep the
    // pass away from users entirely (no column introspection for it).
    const p = mockPool(['users']);
    await applyAdditiveSchema(p as never, SAMPLE_SQL, { onlyTables: new Set(['telemetry']) });
    // Introspection is batched (one pg_attribute query with the table list in
    // $1) — "users" must never appear in that list, nor in any index DDL.
    const introspectionWithUsers = p.queries.some(
      (q) => q.sql.includes('pg_attribute') && ((q.values?.[0] as string[]) ?? []).includes('users'),
    );
    expect(introspectionWithUsers).toBe(false);
    expect(p.queries.some((q) => q.sql.startsWith('CREATE INDEX') && q.sql.includes('"users"'))).toBe(false);
  });

  it('without the filter, every table is created (core behaviour unchanged)', async () => {
    const p = mockPool();
    await applyAdditiveSchema(p as never, SAMPLE_SQL);
    expect(p.queries.filter((q) => q.sql.startsWith('CREATE TABLE'))).toHaveLength(2);
  });
});