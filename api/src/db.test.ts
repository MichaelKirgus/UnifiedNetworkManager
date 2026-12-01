/**
 * Pool configuration guard (v0.19.3): the pg pool must carry a FINITE
 * connection timeout — when postgres is stalled and every backend is pinned,
 * callers have to fail fast (logged error) instead of hanging forever and
 * dragging the whole API down with them.
 */

// uuid v14 ships an ESM node entry that jest cannot require — db.ts only uses
// it for row ids, which this test never asserts on.
jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));

import { CONNECTION_TIMEOUT_MS, applyPoolSettings, pool } from './db';

describe('pg pool configuration', () => {
  it('has a finite, sane connection timeout by default', () => {
    expect(CONNECTION_TIMEOUT_MS).toBe(5_000);
    expect(pool.options.connectionTimeoutMillis).toBe(5_000);
    expect(Number.isFinite(pool.options.connectionTimeoutMillis)).toBe(true);
  });

  it('keeps a bounded pool size', () => {
    expect(pool.options.max).toBeGreaterThan(0);
    expect(pool.options.max).toBeLessThanOrEqual(100);
  });
});

/**
 * v0.19.4 — the pool connection timeout is settings-configurable
 * (`dbPoolConnectionTimeoutMs`): applyPoolSettings() must update the LIVE pool
 * (pg-pool reads options.connectionTimeoutMillis per connect) and must ignore
 * garbage instead of corrupting the running configuration.
 */
describe('applyPoolSettings', () => {
  const original = pool.options.connectionTimeoutMillis;

  afterAll(() => {
    pool.options.connectionTimeoutMillis = original;
  });

  it('applies a valid stored timeout to the live pool', () => {
    applyPoolSettings({ connectionTimeoutMs: 7_500 });
    expect(pool.options.connectionTimeoutMillis).toBe(7_500);
  });

  it('ignores invalid values and keeps the previous timeout', () => {
    const before = pool.options.connectionTimeoutMillis;
    applyPoolSettings({ connectionTimeoutMs: Number.NaN });
    applyPoolSettings({});
    applyPoolSettings({ connectionTimeoutMs: 10 }); // below the 1 s floor
    expect(pool.options.connectionTimeoutMillis).toBe(before);
  });
});
