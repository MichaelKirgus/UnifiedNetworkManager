/**
 * Pool configuration guard (v0.19.3): the pg pool must carry a FINITE
 * connection timeout — when postgres is stalled and every backend is pinned,
 * callers have to fail fast (logged error) instead of hanging forever and
 * dragging the whole API down with them.
 */

// uuid v14 ships an ESM node entry that jest cannot require — db.ts only uses
// it for row ids, which this test never asserts on.
jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));

import { CONNECTION_TIMEOUT_MS, applyPoolSettings, instrumentBootstrapPool, pool, summarizeBootstrapSql } from './db';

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

/**
 * Bootstrap visibility: initDb() runs ~400 defensive migration statements before the API
 * serves traffic. instrumentBootstrapPool() must make every one of them visible in the
 * container logs (start + done with duration) and restore the original query method after.
 */
describe('summarizeBootstrapSql', () => {
  it('labels a quoted unique index creation', () => {
    expect(summarizeBootstrapSql('CREATE UNIQUE INDEX IF NOT EXISTS "uq_device_ips" ON "device_ips" ("deviceId", address)')).toBe(
      'CREATE UNIQUE INDEX IF NOT EXISTS "uq_device_ips"'
    );
  });

  it('labels an unquoted index creation', () => {
    expect(summarizeBootstrapSql('CREATE INDEX idx_telemetry_collected_at ON telemetry (collectedAt)')).toBe(
      'CREATE INDEX idx_telemetry_collected_at'
    );
  });

  it('labels an additive column migration with the target column', () => {
    expect(summarizeBootstrapSql(`ALTER TABLE telemetry ADD COLUMN IF NOT EXISTS "metricDescriptors" TEXT`)).toBe(
      'ALTER TABLE telemetry ADD COLUMN IF NOT EXISTS "metricDescriptors"'
    );
  });

  it('collapses multi-line DO blocks to a short label', () => {
    expect(summarizeBootstrapSql('DO $$\nBEGIN\n  UPDATE x SET y = 1;\nEND\n$$;')).toBe('DO block');
  });

  it('truncates unmatched statements to 60 chars with an ellipsis', () => {
    const sql = 'SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_name = \'telemetry\')';
    expect(summarizeBootstrapSql(sql)).toHaveLength(61);
    expect(summarizeBootstrapSql(sql).endsWith('…')).toBe(true);
  });
});

describe('instrumentBootstrapPool', () => {
  let logSpy: jest.SpyInstance;
  let errorSpy: jest.SpyInstance;
  beforeEach(() => {
    logSpy = jest.spyOn(console, 'log').mockImplementation(() => {});
    errorSpy = jest.spyOn(console, 'error').mockImplementation(() => {});
  });
  afterEach(() => {
    logSpy.mockRestore();
    errorSpy.mockRestore();
  });

  it('logs start + completion for each statement and passes arguments through', async () => {
    const original = jest.fn(async (_sql: string, _values?: unknown[]) => ({ rows: [] }));
    const fake = { query: original };
    const restore = instrumentBootstrapPool(fake as never);

    await (fake.query as (sql: string, values?: unknown[]) => Promise<unknown>)('CREATE INDEX "a" ON t (x)', ['v']);

    expect(original).toHaveBeenCalledTimes(1);
    expect(original.mock.calls[0][0]).toBe('CREATE INDEX "a" ON t (x)');
    expect(original.mock.calls[0][1]).toEqual(['v']);
    const lines = logSpy.mock.calls.map((c) => String(c[0]));
    expect(lines).toContain('[db] bootstrap ▸ CREATE INDEX "a"');
    expect(lines.some((l) => l.startsWith('[db] bootstrap ✓ CREATE INDEX "a" ('))).toBe(true);
  });

  it('handles drizzle prepared-statement form (QueryConfig object, not string) without crashing', async () => {
    // v0.19.6 boot crash: drizzle's NodePgPreparedQuery calls pool.query with an
    // object ({ name, text }) — the wrapper must label from .text and pass the
    // args through untouched instead of calling sql.replace on it.
    const original = jest.fn(async (cfg: { name: string; text: string }, values?: unknown[]) => ({ rows: [{ id: 1 }] }));
    const fake = { query: original };
    const restore = instrumentBootstrapPool(fake as never);

    const cfg = { name: 's0', text: 'select "id", "username" from "users" where "username" = $1 limit $2' };
    const res = await (fake.query as (c: unknown, v?: unknown[]) => Promise<unknown>)(cfg, ['admin', 1]);

    expect(res).toEqual({ rows: [{ id: 1 }] });
    expect(original).toHaveBeenCalledTimes(1);
    expect(original.mock.calls[0][0]).toBe(cfg); // object passed through unchanged
    expect(original.mock.calls[0][1]).toEqual(['admin', 1]);
    const lines = logSpy.mock.calls.map((c) => String(c[0]));
    // Falls through to the 60-char slice + ellipsis (no DDL pattern matches a select).
    expect(
      lines.some(
        (l) => l.startsWith('[db] bootstrap ▸ ') && l.includes('select "id", "username" from "users"') && l.endsWith('…')
      )
    ).toBe(true);
    restore();
  });

  it('passes pg callback-form calls through without promise handling', (done) => {
    const original = jest.fn((text: string, values?: unknown[], cb?: (err: Error | null, res?: { rows: number[] }) => void) => {
      if (typeof cb === 'function') process.nextTick(() => cb(null, { rows: [42] }));
      return undefined;
    });
    const fake = { query: original };
    const restore = instrumentBootstrapPool(fake as never);

    const out: Array<Error | null> = [];
    (fake.query as (t: string, v?: unknown[], cb?: (e: Error | null, r?: { rows: number[] }) => void) => unknown)(
      'SELECT 42',
      [],
      (err: Error | null, res?: { rows: number[] }) => {
        out.push(err);
        expect(res?.rows).toEqual([42]);
        restore();
        done();
      }
    );
    expect(original).toHaveBeenCalledTimes(1);
  });

  it('restores the exact original query method and stops logging', async () => {
    const original = jest.fn(async () => ({ rows: [] }));
    const fake = { query: original };
    const restore = instrumentBootstrapPool(fake as never);

    await (fake.query as (sql: string) => Promise<unknown>)('SELECT 1');
    restore();
    expect(fake.query).toBe(original);

    logSpy.mockClear();
    await (fake.query as (sql: string) => Promise<unknown>)('SELECT 2');
    expect(logSpy.mock.calls.map((c) => String(c[0]))).not.toContainEqual(expect.stringContaining('[db] bootstrap ▸'));
  });

  it('logs a final summary with statement count on restore', () => {
    const fake = { query: jest.fn(async () => ({ rows: [] })) };
    const restore = instrumentBootstrapPool(fake as never);
    restore();
    expect(logSpy.mock.calls.map((c) => String(c[0]))).toContainEqual(
      expect.stringMatching(/^\[db\] bootstrap complete: 0 statement\(s\) in \d+\.\ds$/)
    );
  });

  it('reports failed statements and rethrows so initDb still aborts', async () => {
    const fake = { query: jest.fn(async () => { throw new Error('boom'); }) };
    const restore = instrumentBootstrapPool(fake as never);
    let threw = false;
    try {
      await (fake.query as (sql: string) => Promise<unknown>)('CREATE INDEX "bad" ON t (x)');
    } catch (err) {
      threw = true;
      expect((err as Error).message).toBe('boom');
    } finally {
      restore();
    }
    expect(threw).toBe(true);
    expect(errorSpy.mock.calls.map((c) => String(c[0]))).toContainEqual(
      expect.stringContaining('[db] bootstrap ✗ CREATE INDEX "bad" FAILED after')
    );
    expect(logSpy.mock.calls.map((c) => String(c[0]))).toContainEqual(
      expect.stringMatching(/^\[db\] bootstrap complete: 1 statement\(s\) in \d+\.\ds, 1 FAILED$/)
    );
  });
});
