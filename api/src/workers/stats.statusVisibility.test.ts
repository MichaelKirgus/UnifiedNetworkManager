/**
 * Task 4 — status visibility: a wedged retention pipeline must surface on the
 * Workers/Status page instead of failing silently.
 *
 * Pinned here:
 *  1. workers[] entries carry `skippedOverlaps { total, consecutive }` once a
 *     worker has skipped at least one cycle (guard hit); a never-skipped worker
 *     omits the field entirely so existing payload serialization is unchanged.
 *  2. postgres.telemetry gains `securityEventsDefault { approxRows, sizeBytes }`
 *     from ONE read-only pg_catalog probe on the TELEMETRY pool (never core),
 *     coerced to numbers — pg delivers bigint as string.
 *  3. The probe is failure-tolerant by contract: a rejecting query omits the
 *     field, warns, and status building must NOT fail.
 *  4. The growth warning ('… — investigate') fires at most once per 10 minutes
 *     per condition when the DEFAULT partition exceeds
 *     SECURITY_EVENTS_DEFAULT_WARN_BYTES.
 *
 * Harness notes (unm-worker-test-harness):
 *  - stats.ts keeps module-level Maps (runtimes, workerSkips, lastWarnedAt)
 *    that persist across tests in one file → jest.resetModules() per test gives
 *    a fresh registry (house precedent: radius/renderedFileModes.test.ts).
 *  - Date fixtures are wall-clock-relative (realNow + offsets), never
 *    hardcoded (time-bomb pitfall).
 *  - The '../db' mock must alias poolTelemetry — stats.ts imports it at module
 *    scope; omitting it → TypeError 'query' of undefined on the telemetry path.
 */

jest.mock('../db', () => {
  const pool = { query: jest.fn() };
  // Split-DB alias: the security_events DEFAULT probe runs on the telemetry
  // pool; tests assert against this separate stub (core pool gets its own).
  const poolTelemetry = { query: jest.fn() };
  return { pool, poolTelemetry, isTelemetrySplit: true };
});

type StatsModule = typeof import('./stats');
type DbModule = {
  pool: { query: jest.Mock };
  poolTelemetry: { query: jest.Mock };
  isTelemetrySplit: boolean;
};

let stats: StatsModule;
let db: DbModule;
let warnSpy: jest.SpyInstance;

/** SQL fragment identifying the DEFAULT-partition probe (incl. its namespace predicate). */
const DEFAULT_PARTITION_SQL = "nspname = 'public' AND c.relname = 'security_events_default'";

/** The 2026-12 incident scale (~134M rows ≈ 67 GiB), as pg delivers bigints. */
const INCIDENT_ROWS = '134599434';
const INCIDENT_SIZE_BYTES = '72057594060';

beforeEach(() => {
  // Fresh module registry → fresh runtimes/workerSkips/lastWarnedAt Maps and
  // fresh db mocks (resetModules re-runs the jest.mock factories above).
  jest.resetModules();
  stats = require('./stats');
  db = require('../db');
  warnSpy = jest.spyOn(console, 'warn').mockImplementation(() => {});
  // Default: every catalog query returns empty rows; the DEFAULT-partition
  // probe returns the incident-scale fixture (string bigints, as pg sends).
  db.pool.query.mockImplementation(() => Promise.resolve({ rows: [] }));
  db.poolTelemetry.query.mockImplementation((sql: string) =>
    String(sql).includes(DEFAULT_PARTITION_SQL)
      ? Promise.resolve({ rows: [{ rows: INCIDENT_ROWS, size: INCIDENT_SIZE_BYTES }] })
      : Promise.resolve({ rows: [] })
  );
});

afterEach(() => {
  jest.restoreAllMocks();
});

describe('workers[] skip-streak visibility', () => {
  it('worker entries carry skippedOverlaps when skips were recorded', () => {
    stats.initWorker('securityEventRetention', 7);
    stats.initWorker('neverSkippedControl', 8);
    stats.recordWorkerSkip('securityEventRetention');
    stats.recordWorkerSkip('securityEventRetention');

    const workers = stats.getWorkerRuntimes();
    const retention = workers.find((w) => w.name === 'securityEventRetention');
    const control = workers.find((w) => w.name === 'neverSkippedControl');

    expect(retention).toBeDefined();
    expect(retention?.skippedOverlaps).toEqual({ total: 2, consecutive: 2 });
    // A never-skipped worker serializes exactly as before the feature.
    expect(control).toBeDefined();
    expect(control).not.toHaveProperty('skippedOverlaps');
  });

  it('skippedOverlaps persists after resetWorkerSkips zeroes the streak (gate is total > 0, not consecutive)', () => {
    stats.initWorker('securityEventRetention', 7);
    stats.recordWorkerSkip('securityEventRetention');
    stats.recordWorkerSkip('securityEventRetention');
    stats.resetWorkerSkips('securityEventRetention');

    const workers = stats.getWorkerRuntimes();
    const retention = workers.find((w) => w.name === 'securityEventRetention');

    expect(retention).toBeDefined();
    // Reviewer minor (Task 4): the presence gate is total > 0 — after a reset
    // the field must remain with consecutive zeroed (total kept for visibility).
    expect(retention?.skippedOverlaps).toEqual({ total: 2, consecutive: 0 });
  });
});

describe('postgres.telemetry securityEventsDefault', () => {
  it('telemetry sub-object includes securityEventsDefault from the telemetry pool', async () => {
    const result = await stats.getPostgresStats();

    expect(result.telemetry).toBeDefined();
    expect(result.telemetry?.securityEventsDefault).toEqual({
      approxRows: 134599434,
      sizeBytes: 72057594060,
    });
    // pg returns bigint as string — the builder must coerce to numbers.
    expect(typeof result.telemetry?.securityEventsDefault?.approxRows).toBe('number');
    expect(typeof result.telemetry?.securityEventsDefault?.sizeBytes).toBe('number');

    // Exactly ONE probe, on the TELEMETRY pool — never against core.
    const telemetryProbes = db.poolTelemetry.query.mock.calls.filter(
      ([sql]) => String(sql).includes(DEFAULT_PARTITION_SQL)
    );
    expect(telemetryProbes).toHaveLength(1);
    const coreProbes = db.pool.query.mock.calls.filter(
      ([sql]) => String(sql).includes(DEFAULT_PARTITION_SQL)
    );
    expect(coreProbes).toHaveLength(0);
  });

  it('omits securityEventsDefault and warns when the query fails', async () => {
    // The DEFAULT-partition probe dies (statement timeout / pool exhausted) —
    // status building must survive and omit the field.
    db.poolTelemetry.query.mockImplementation((sql: string) =>
      String(sql).includes(DEFAULT_PARTITION_SQL)
        ? Promise.reject(new Error('canceling statement due to statement timeout'))
        : Promise.resolve({ rows: [] })
    );

    const result = await stats.getPostgresStats(); // must NOT throw

    expect(result.telemetry).toBeDefined(); // rest of the telemetry snapshot intact
    expect(result.telemetry?.securityEventsDefault).toBeUndefined();
    expect(result.version).toBeDefined(); // core snapshot intact
    expect(result.tables).toBeDefined();
    // The failure is surfaced as a warning, not as a broken status payload.
    expect(warnSpy).toHaveBeenCalled();
    expect(
      warnSpy.mock.calls.some(([msg]) => String(msg).includes('security_events DEFAULT'))
    ).toBe(true);
  });

  it('growth warning dedupes within 10 minutes', async () => {
    // Wall-clock-relative instants (time-bomb pitfall: never hardcode).
    const t0 = Date.now();
    const nowSpy = jest.spyOn(Date, 'now').mockReturnValue(t0);
    try {
      // Build #1 — fixture size (≈67 GiB) is above the warn threshold → warns.
      await stats.getPostgresStats();
      expect(warnSpy).toHaveBeenCalledTimes(1);

      // Build #2, five minutes later — inside the 10-minute window → suppressed.
      nowSpy.mockReturnValue(t0 + 5 * 60_000);
      await stats.getPostgresStats();
      expect(warnSpy).toHaveBeenCalledTimes(1);

      // Build #3, 601 s after the first warning — window elapsed → warns again.
      nowSpy.mockReturnValue(t0 + 601_000);
      await stats.getPostgresStats();
      expect(warnSpy).toHaveBeenCalledTimes(2);
    } finally {
      nowSpy.mockRestore();
    }
  });
});
