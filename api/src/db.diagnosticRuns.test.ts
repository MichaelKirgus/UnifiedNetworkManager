/**
 * Structural pin for the diagnostics persistence foundation (Plan 2, Task 2):
 * the `diagnostic_runs` table, its two query indexes, and the plugins
 * `diagnosticsDescriptor` discovery-cache column. Tasks 3–5 (broker, capture,
 * history) build on these EXACT names — a rename or a nullability flip here
 * silently breaks them, so the shape is pinned at the drizzle declaration
 * level. The live DB is brought up to this shape by the additive schema sync
 * at boot (schemaBootstrap.ts) — no migration file, house style.
 *
 * Introspects the drizzle table definition objects (no DB connection).
 */
import { getTableConfig } from 'drizzle-orm/pg-core';
import * as schema from './db/schema';

/** {columnName: {columnType, notNull, primary}} for a drizzle pgTable. */
function columnMap(table: Parameters<typeof getTableConfig>[0]): Record<string, { columnType: string; notNull: boolean; primary: boolean }> {
  const out: Record<string, { columnType: string; notNull: boolean; primary: boolean }> = {};
  for (const col of getTableConfig(table).columns) {
    out[col.name] = { columnType: col.columnType, notNull: col.notNull, primary: col.primary };
  }
  return out;
}

/** {indexName: [columnName…]} declared on a drizzle pgTable. */
function indexMap(table: Parameters<typeof getTableConfig>[0]): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  for (const ix of getTableConfig(table).indexes) {
    // Runtime shape is always Column[] here; the type union includes SQL
    // expressions (index-on-expression), which this table does not use.
    // `name` is optional in the drizzle type but always set by index('…').
    out[ix.config.name as string] = (ix.config.columns as { name: string }[]).map((c) => c.name);
  }
  return out;
}

describe('diagnostic_runs table (schema.diagnosticRuns)', () => {
  it('is declared on the schema with the diagnostic_runs table name', () => {
    expect(schema.diagnosticRuns).toBeDefined();
    expect(getTableConfig(schema.diagnosticRuns).name).toBe('diagnostic_runs');
  });

  it('has the contractual column set with the contractual types + nullability', () => {
    expect(columnMap(schema.diagnosticRuns)).toEqual({
      id: { columnType: 'PgText', notNull: true, primary: true },
      deviceId: { columnType: 'PgText', notNull: true, primary: false },
      pluginId: { columnType: 'PgText', notNull: true, primary: false },
      testType: { columnType: 'PgText', notNull: true, primary: false },
      params: { columnType: 'PgJsonb', notNull: true, primary: false },
      status: { columnType: 'PgText', notNull: true, primary: false },
      // result/error/artifactFileId/executedBy stay NULL until/unless the run
      // produces them — the broker inserts the row before the device answers.
      result: { columnType: 'PgJsonb', notNull: false, primary: false },
      error: { columnType: 'PgText', notNull: false, primary: false },
      artifactFileId: { columnType: 'PgText', notNull: false, primary: false },
      executedBy: { columnType: 'PgText', notNull: false, primary: false },
      startedAt: { columnType: 'PgText', notNull: true, primary: false },
      finishedAt: { columnType: 'PgText', notNull: false, primary: false },
      durationMs: { columnType: 'PgInteger', notNull: false, primary: false },
    });
  });

  it('carries the two query indexes (device timeline + per-type timeline)', () => {
    expect(indexMap(schema.diagnosticRuns)).toEqual({
      idx_diagnostic_runs_device_started: ['deviceId', 'startedAt'],
      idx_diagnostic_runs_type_started: ['testType', 'startedAt'],
    });
  });

  it('has NO foreign keys (house style — device_id/plugin_id are plain indexed text)', () => {
    expect(getTableConfig(schema.diagnosticRuns).foreignKeys).toHaveLength(0);
  });
});

describe('plugins.diagnosticsDescriptor discovery-cache column', () => {
  it('exists as a nullable text column (JSON of PluginDiagnosticsDescriptor)', () => {
    const cols = columnMap(schema.plugins);
    expect(cols.diagnosticsDescriptor).toBeDefined();
    expect(cols.diagnosticsDescriptor.columnType).toBe('PgText');
    expect(cols.diagnosticsDescriptor.notNull).toBe(false);
  });
});