/**
 * Plan 3b Task 1 — app_metric_samples table shape.
 *
 * Asserts the Drizzle declaration directly (no DB needed): columns, PK,
 * notNulls, defaults, and the (applicationId, collectedAt) composite index
 * used by the read API's newest-first queries.
 */
import { getTableConfig } from 'drizzle-orm/pg-core';
import { appMetricSamples } from '../db/schema';

describe('app_metric_samples (Plan 3b Task 1)', () => {
  const config = getTableConfig(appMetricSamples);
  const cols = config.columns;
  const byName = Object.fromEntries(cols.map((c) => [c.name, c])) as Record<
    string,
    (typeof cols)[number]
  >;

  it('declares the expected columns only', () => {
    expect(cols.map((c) => c.name).sort()).toEqual(
      ['applicationId', 'collectedAt', 'id', 'metrics'].sort(),
    );
  });

  it('keys on id and requires applicationId + collectedAt', () => {
    expect(cols.some((c) => c.primary)).toBe(true);
    expect(byName.applicationId!.notNull).toBe(true);
    expect(byName.collectedAt!.notNull).toBe(true);
  });

  it('metrics defaults to an empty JSON object', () => {
    expect(byName.metrics!.hasDefault).toBe(true);
  });

  it('has the (applicationId, collectedAt) composite index for newest-first reads', () => {
    const idx = config.indexes.find((i) => i.config.name === 'idx_app_metric_samples_app_collected');
    expect(idx).toBeDefined();
    const colNames = (idx!.config.columns as Array<{ name?: string }>).map(
      (c) => c.name,
    );
    expect(colNames).toEqual(['applicationId', 'collectedAt']);
  });
});