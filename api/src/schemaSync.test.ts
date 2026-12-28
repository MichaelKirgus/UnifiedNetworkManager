/**
 * Unit tests for the additive schema sync's pure logic (DDL parsing + statement building).
 * Fixtures are verbatim excerpts of `drizzle-kit generate` output for src/db/schema.ts.
 * The live database path is covered by dev/prod E2E (drop tables → restart api → auto-heal).
 */

import { applyAdditiveSchema, buildAddColumn, buildIdempotentIndex, extractColumnDefs, parseMigrationSql } from './schemaSync';

const SAMPLE_SQL = [
  'CREATE TABLE "notification_rules" (',
  '        "id" text PRIMARY KEY NOT NULL,',
  '        "name" text NOT NULL,',
  '        "enabled" boolean DEFAULT true NOT NULL,',
  '        "filter" text DEFAULT \'{}\' NOT NULL,',
  '        "channelIds" text DEFAULT \'[]\' NOT NULL,',
  '        "audience" text DEFAULT \'{"type":"all"}\' NOT NULL,',
  '        "cooldownSec" integer DEFAULT 300 NOT NULL,',
  '        "createdAt" text NOT NULL',
  ');',
  '--> statement-breakpoint',
  'CREATE TABLE "threat_iocs" (',
  '        "id" text PRIMARY KEY NOT NULL,',
  '        "sourceId" text NOT NULL,',
  '        CONSTRAINT "uq_threat_iocs_source_ioc" UNIQUE("sourceId","ioc")',
  ');',
  '--> statement-breakpoint',
  'ALTER TABLE "threat_iocs" ADD CONSTRAINT "threat_iocs_sourceId_threat_intel_sources_id_fk" FOREIGN KEY ("sourceId") REFERENCES "public"."threat_intel_sources"("id") ON DELETE cascade ON UPDATE no action;--> statement-breakpoint',
  'CREATE INDEX "idx_notification_rules_audience" ON "notification_rules" USING btree ("audience");--> statement-breakpoint',
  'CREATE UNIQUE INDEX "uq_threat_iocs_source_ioc2" ON "threat_iocs" USING btree ("sourceId","ioc");--> statement-breakpoint',
  'SOME FUTURE STATEMENT TYPE THAT MUST BE IGNORED;',
].join('\n');

describe('parseMigrationSql', () => {
  it('classifies tables, indexes and foreign keys; ignores unknown statements', () => {
    const parsed = parseMigrationSql(SAMPLE_SQL);

    expect(parsed.tables.map((t) => t.name)).toEqual(['notification_rules', 'threat_iocs']);
    expect(parsed.indexes).toHaveLength(2);
    expect(parsed.foreignKeys).toHaveLength(1);
  });

  it('keeps the verbatim CREATE TABLE DDL for missing-table creation', () => {
    const parsed = parseMigrationSql(SAMPLE_SQL);
    const rules = parsed.tables[0];
    expect(rules.ddl.startsWith('CREATE TABLE "notification_rules" (')).toBe(true);
    expect(rules.ddl).toContain('"audience" text DEFAULT \'{"type":"all"}\' NOT NULL');
  });

  it('parses index uniqueness and target table', () => {
    const parsed = parseMigrationSql(SAMPLE_SQL);
    expect(parsed.indexes[0]).toMatchObject({ name: 'idx_notification_rules_audience', table: 'notification_rules', unique: false });
    expect(parsed.indexes[1]).toMatchObject({ name: 'uq_threat_iocs_source_ioc2', table: 'threat_iocs', unique: true });
  });

  it('parses the FK constraint name and owning table (incl. statements glued to the breakpoint marker)', () => {
    const parsed = parseMigrationSql(SAMPLE_SQL);
    expect(parsed.foreignKeys[0]).toMatchObject({
      table: 'threat_iocs',
      constraintName: 'threat_iocs_sourceId_threat_intel_sources_id_fk',
    });
  });

  it('returns empty units for empty input', () => {
    const parsed = parseMigrationSql('--> statement-breakpoint\n');
    expect(parsed).toEqual({ tables: [], indexes: [], foreignKeys: [] });
  });
});

describe('extractColumnDefs', () => {
  it('extracts one definition per column and skips table-level constraints', () => {
    const parsed = parseMigrationSql(SAMPLE_SQL);
    const rulesCols = parsed.tables[0].columns;
    expect(rulesCols).toEqual([
      '"id" text PRIMARY KEY NOT NULL',
      '"name" text NOT NULL',
      '"enabled" boolean DEFAULT true NOT NULL',
      '"filter" text DEFAULT \'{}\' NOT NULL',
      '"channelIds" text DEFAULT \'[]\' NOT NULL',
      '"audience" text DEFAULT \'{"type":"all"}\' NOT NULL',
      '"cooldownSec" integer DEFAULT 300 NOT NULL',
      '"createdAt" text NOT NULL',
    ]);

    const iocsCols = parsed.tables[1].columns;
    expect(iocsCols).toEqual(['"id" text PRIMARY KEY NOT NULL', '"sourceId" text NOT NULL']);
  });

  it('handles a composite table-level PRIMARY KEY constraint line', () => {
    const sql = 'CREATE TABLE "automation_state" (\n        "a" text NOT NULL,\n        CONSTRAINT "pkey" PRIMARY KEY("a","b")\n);';
    expect(extractColumnDefs(sql)).toEqual(['"a" text NOT NULL']);
  });

  it('returns [] when no parentheses are present', () => {
    expect(extractColumnDefs('CREATE TABLE broken')).toEqual([]);
  });
});

describe('buildAddColumn', () => {
  it('wraps a plain column definition in an idempotent ALTER TABLE', () => {
    const { sql, primaryKeyStripped } = buildAddColumn('notification_channels', '"ownerId" text');
    expect(sql).toBe('ALTER TABLE "notification_channels" ADD COLUMN IF NOT EXISTS "ownerId" text');
    expect(primaryKeyStripped).toBe(false);
  });

  it('preserves defaults and nullability in the generated statement', () => {
    const { sql } = buildAddColumn('notification_rules', '"audience" text DEFAULT \'{"type":"all"}\' NOT NULL');
    expect(sql).toBe(
      'ALTER TABLE "notification_rules" ADD COLUMN IF NOT EXISTS "audience" text DEFAULT \'{"type":"all"}\' NOT NULL'
    );
  });

  it('strips an inline PRIMARY KEY marker on a column added to an existing table', () => {
    const { sql, primaryKeyStripped } = buildAddColumn('t', '"id" text PRIMARY KEY NOT NULL');
    expect(sql).toBe('ALTER TABLE "t" ADD COLUMN IF NOT EXISTS "id" text NOT NULL');
    expect(primaryKeyStripped).toBe(true);
  });
});

describe('buildIdempotentIndex', () => {
  it('adds IF NOT EXISTS to plain indexes', () => {
    const sql = buildIdempotentIndex({
      name: 'idx_x', table: 't', unique: false,
      ddl: 'CREATE INDEX "idx_x" ON "t" USING btree ("a");',
    });
    expect(sql).toBe('CREATE INDEX IF NOT EXISTS "idx_x" ON "t" USING btree ("a");');
  });

  it('adds IF NOT EXISTS to unique indexes without breaking the UNIQUE keyword order', () => {
    const sql = buildIdempotentIndex({
      name: 'uq_x', table: 't', unique: true,
      ddl: 'CREATE UNIQUE INDEX "uq_x" ON "t" USING btree ("a","b");',
    });
    expect(sql).toBe('CREATE UNIQUE INDEX IF NOT EXISTS "uq_x" ON "t" USING btree ("a","b");');
  });
});

describe('applyAdditiveSchema (index visibility + catalog pre-check)', () => {
  const DDL = [
    'CREATE TABLE "existing" ("id" uuid PRIMARY KEY);',
    '--> statement-breakpoint',
    'CREATE INDEX "idx_existing" ON "existing" ("id");',
    '--> statement-breakpoint',
    'CREATE INDEX "idx_new" ON "existing" ("id");',
  ].join('\n');

  interface FakePoolOpts {
    tables?: string[];
    /** Plain index names (relkind 'i') or {name, kind} to model partitioned ('I') indexes. */
    indexes?: Array<string | { name: string; kind: 'i' | 'I' }>;
    columns?: Record<string, string[]>;
    failIndex?: string;
  }

  function makeFakePool(opts: FakePoolOpts) {
    const executed: string[] = [];
    const pool = {
      query: jest.fn(async (sql: string, values?: unknown[]) => {
        if (/relkind IN \('r', 'p'\)/.test(sql)) return { rows: (opts.tables ?? []).map((relname) => ({ relname })) };
        if (/relkind IN \('i', 'I'\)/.test(sql) || /relkind = 'i'/.test(sql)) {
          // Emulate the catalog filter: an `= 'i'` query cannot see partitioned
          // indexes (relkind 'I'), an `IN ('i', 'I')` query sees both.
          const seesPartitioned = /IN \('i', 'I'\)/.test(sql);
          return {
            rows: (opts.indexes ?? [])
              .map((i) => (typeof i === 'string' ? { name: i, kind: 'i' as const } : i))
              .filter((i) => i.kind === 'i' || (i.kind === 'I' && seesPartitioned))
              .map((i) => ({ relname: i.name })),
          };
        }
        if (/pg_attribute/.test(sql)) {
          // Batched introspection: values[0] is the list of table names to fetch.
          const wanted: string[] = Array.isArray(values?.[0]) ? (values[0] as string[]) : [];
          const rows: Array<{ table_name: string; column_name: string }> = [];
          for (const [table, cols] of Object.entries(opts.columns ?? {})) {
            if (!wanted.includes(table)) continue;
            for (const column_name of cols) rows.push({ table_name: table, column_name });
          }
          return { rows };
        }
        if (/FROM pg_constraint/.test(sql)) return { rows: [] }; // no FK constraints present
        executed.push(sql); // DDL statements (CREATE TABLE / CREATE INDEX / ALTER TABLE)
        if (opts.failIndex && sql.includes(`"${opts.failIndex}"`)) throw new Error('simulated index build failure');
        return { rows: [] };
      }),
    };
    return { pool, executed };
  }

  let logSpy: jest.SpyInstance;
  beforeEach(() => { logSpy = jest.spyOn(console, 'log').mockImplementation(() => {}); });
  afterEach(() => { logSpy.mockRestore(); });

  it('builds only missing indexes and logs start + done for each', async () => {
    const { pool, executed } = makeFakePool({ tables: ['existing'], indexes: ['idx_existing'], columns: { existing: ['id'] } });
    const summary = await applyAdditiveSchema(pool as never, DDL);

    const indexDdls = executed.filter((sql) => sql.startsWith('CREATE INDEX'));
    expect(indexDdls).toHaveLength(1); // idx_existing skipped via catalog pre-check
    expect(indexDdls[0]).toContain('"idx_new"');
    expect(summary.ensuredIndexes).toBe(1);

    const lines = logSpy.mock.calls.map((c) => String(c[0]));
    expect(lines).toContain('[api] schema sync: creating index "idx_new" on "existing"…');
    expect(lines.some((l) => l.includes('creating index "idx_new" on "existing" — done in'))).toBe(true);
    // pre-existing index must NOT produce a progress line
    expect(lines.some((l) => l.includes('idx_existing'))).toBe(false);
  });

  it('steady state: all indexes present → zero DDL executed, no progress lines', async () => {
    const { pool, executed } = makeFakePool({ tables: ['existing'], indexes: ['idx_existing', 'idx_new'], columns: { existing: ['id'] } });
    const summary = await applyAdditiveSchema(pool as never, DDL);

    expect(executed).toHaveLength(0);
    expect(summary.ensuredIndexes).toBe(0);
    expect(logSpy.mock.calls.map((c) => String(c[0]))).not.toContainEqual(expect.stringContaining('creating index'));
  });

  it('recognizes partitioned indexes (relkind I): no rebuild, no false "created" count', async () => {
    // Partitioned-table indexes carry relkind 'I', not 'i'. A pre-check that
    // only looks for 'i' misses them, re-issues CREATE INDEX IF NOT EXISTS
    // every boot and counts them as "ensured" — the sync must see both kinds.
    const { pool, executed } = makeFakePool({
      tables: ['existing'],
      indexes: [{ name: 'idx_existing', kind: 'i' }, { name: 'idx_new', kind: 'I' }],
      columns: { existing: ['id'] },
    });
    const summary = await applyAdditiveSchema(pool as never, DDL);

    expect(executed.filter((sql) => sql.startsWith('CREATE INDEX'))).toHaveLength(0);
    expect(summary.ensuredIndexes).toBe(0);
  });

  it('introspects columns in ONE batched catalog query, not one per table', async () => {
    const { pool } = makeFakePool({ tables: ['existing'], indexes: ['idx_existing', 'idx_new'], columns: { existing: ['id'] } });
    await applyAdditiveSchema(pool as never, DDL);

    const queries = pool.query.mock.calls.map((call) => call[0]);
    expect(queries.filter((sql) => /pg_attribute/.test(sql))).toHaveLength(1);
    // The per-table information_schema.columns pattern is gone (it cost 20-75ms
    // PER QUERY — ~100 queries per boot on the real schema).
    expect(queries.filter((sql) => /information_schema\.columns/.test(sql))).toHaveLength(0);
  });

  it('failed index build is collected in errors, not fatal', async () => {
    const { pool } = makeFakePool({ tables: ['existing'], indexes: [], columns: { existing: ['id'] }, failIndex: 'idx_new' });
    const summary = await applyAdditiveSchema(pool as never, DDL);

    expect(summary.ensuredIndexes).toBe(1); // idx_existing built fine
    expect(summary.errors).toHaveLength(1);
    expect(summary.errors[0]).toContain('CREATE INDEX idx_new failed');
  });
});
