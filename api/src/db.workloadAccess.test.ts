/**
 * Structural pin for the workload-access discovery cache (App Observability
 * Plan 2, Task 1): the plugins `workloadAccessDescriptor` column — the
 * verbatim /discover WorkloadAccessDescriptor cache for capability-
 * 'workloadAccess' plugins (docker, ix-truenas, generic-ssh). Tasks 2-5
 * (plugin routes, broker, health worker) build on this EXACT name — a rename
 * or a nullability flip here silently breaks them, so the shape is pinned at
 * the drizzle declaration level. The live DB is brought up to this shape by
 * the additive schema sync at boot (schemaBootstrap.ts) — no migration file,
 * house style.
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

describe('plugins.workloadAccessDescriptor discovery-cache column', () => {
  it('exists as a nullable text column (JSON of WorkloadAccessDescriptor)', () => {
    const cols = columnMap(schema.plugins);
    expect(cols.workloadAccessDescriptor).toBeDefined();
    expect(cols.workloadAccessDescriptor.columnType).toBe('PgText');
    expect(cols.workloadAccessDescriptor.notNull).toBe(false);
  });
});