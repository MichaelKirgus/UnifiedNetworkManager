/**
 * Unit tests for workers/dnsZoneRetention.ts — the hourly sweeper deleting
 * device_dns_zone_events rows past dnsZoneHistoryRetentionDays (default 30).
 *
 * House harness for retention sweeps (diagnosticRetention.test.ts): mock the
 * pool + settings, exercise the sweep through its exported seam, pin the
 * batched-DELETE SQL shape. No real db, no fake timers for the sweep itself.
 */

// uuid v14 ships an ESM node entry jest cannot require (house pattern).
jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));

jest.mock('../db', () => ({
  pool: { query: jest.fn() },
  poolTelemetry: { query: jest.fn() },
  db: { query: {} },
}));
jest.mock('../systemSettings', () => ({ getEffectiveSettingValue: jest.fn() }));
jest.mock('./stats', () => ({
  initWorker: jest.fn(),
  trackBeat: jest.fn(),
}));
jest.mock('./trigger', () => ({
  registerWorkerTrigger: jest.fn(),
  unregisterWorkerTrigger: jest.fn(),
}));

import { pool, poolTelemetry } from '../db';
import { getEffectiveSettingValue } from '../systemSettings';
import { initWorker, trackBeat } from './stats';
import { registerWorkerTrigger, unregisterWorkerTrigger } from './trigger';
import { LEADER_KEYS } from './leader';
import { startDnsZoneRetentionWorker, sweepExpiredDnsZoneEvents } from './dnsZoneRetention';

const mockPoolQuery = pool.query as jest.Mock;
const mockTier2Query = poolTelemetry.query as jest.Mock;
const mockGetSetting = getEffectiveSettingValue as jest.Mock;
const mockTrackBeat = trackBeat as jest.Mock;

const DAY_MS = 24 * 60 * 60 * 1000;

/** The batched DELETE issued by batchedDelete() against device_dns_zone_events. */
function findEventDeleteCall(): [string, unknown[]] | undefined {
  const call = mockPoolQuery.mock.calls.find((c) => String(c[0]).startsWith('DELETE FROM device_dns_zone_events'));
  return call ? [String(call[0]), call[1] as unknown[]] : undefined;
}

/** Cutoff ≈ now - ageDays, with slack for test/sweep clock drift. */
function expectCutoffAbout(actualIso: string, ageDays: number): void {
  const expected = Date.now() - ageDays * DAY_MS;
  expect(Math.abs(Date.parse(actualIso) - expected)).toBeLessThan(5_000);
}

beforeEach(() => {
  jest.resetAllMocks();
  mockGetSetting.mockResolvedValue(undefined); // no setting → house default (30d)
  mockPoolQuery.mockResolvedValue({ rowCount: 0 });
  mockTier2Query.mockResolvedValue({ rowCount: 0 }); // keep a tier-2 misroute a clean assertion failure, not a crash
  jest.spyOn(console, 'log').mockImplementation(() => {});
  jest.spyOn(console, 'error').mockImplementation(() => {});
});

afterEach(() => {
  jest.restoreAllMocks();
});

describe('sweepExpiredDnsZoneEvents', () => {
  it('deletes events past the cutoff (30d default) with the house batched-DELETE shape', async () => {
    // First batch sweeps rows, second comes back empty (settled).
    mockPoolQuery.mockResolvedValueOnce({ rowCount: 2 }).mockResolvedValue({ rowCount: 0 });

    await sweepExpiredDnsZoneEvents();

    const del = findEventDeleteCall();
    expect(del).toBeDefined();
    // batchedDelete SQL: DELETE ... WHERE id IN (SELECT id ... WHERE "detectedAt" < $1 LIMIT $2)
    expect(del![0]).toContain('"detectedAt" < $1');
    expect(del![0]).toContain('LIMIT $2');
    expectCutoffAbout(String(del![1][0]), 30); // default retention window
    expect(del![1][1]).toBe(5_000); // DEFAULT_RETENTION_SWEEP_BATCH_ROWS
    expect(console.log).toHaveBeenCalledWith('[dns-zone-retention] swept 2 row(s)');
  });

  it('keeps recent events — the cutoff predicate is the ONLY delete bound', async () => {
    mockPoolQuery.mockResolvedValue({ rowCount: 0 });

    await sweepExpiredDnsZoneEvents();

    expect(console.log).not.toHaveBeenCalled(); // nothing swept → no log noise
    const del = findEventDeleteCall();
    expect(del).toBeDefined();
    expect(del![0]).toContain('"detectedAt" < $1');
    expect(del![0]).not.toContain('OR'); // no unbounded escape hatch
    expectCutoffAbout(String(del![1][0]), 30);
  });

  it('respects the dnsZoneHistoryRetentionDays setting override', async () => {
    mockGetSetting.mockImplementation(async (key: string) =>
      key === 'dnsZoneHistoryRetentionDays' ? '3' : undefined
    );
    mockPoolQuery.mockResolvedValue({ rowCount: 0 });

    await sweepExpiredDnsZoneEvents();

    const del = findEventDeleteCall();
    expectCutoffAbout(String(del![1][0]), 3); // 3d window, NOT 30d
  });

  it('sweeps the CORE pool — device_dns_zone_events is NOT a tier-2 table', async () => {
    // The table is created by the CORE additive sync: it is declared in
    // schema.ts but deliberately absent from TIER2_TABLES (db/telemetrySplit.ts),
    // the dnsZones ingest writes it via `db`, and the DNS Zones tab reads it
    // via `db.query`. On a split install (DATABASE_URL_TELEMETRY set) the
    // tier-2 instance has no such relation — sweeping poolTelemetry failed
    // every beat with `relation "device_dns_zone_events" does not exist`
    // (prod, v0.40.x). The DELETE must land on the core pool and ONLY there.
    mockPoolQuery.mockResolvedValue({ rowCount: 0 });
    mockTier2Query.mockResolvedValue({ rowCount: 0 });

    await sweepExpiredDnsZoneEvents();

    const del = findEventDeleteCall();
    expect(del).toBeDefined(); // DELETE landed on pool (core)
    const tier2Delete = mockTier2Query.mock.calls.find((c) =>
      String(c[0]).includes('device_dns_zone_events')
    );
    expect(tier2Delete).toBeUndefined(); // never tier-2
  });
});

describe('startDnsZoneRetentionWorker', () => {
  it('registers the beat/trigger under a stable leader key and stops cleanly', () => {
    jest.useFakeTimers();
    try {
      expect(LEADER_KEYS.dnsZoneRetention).toBe(9039); // stable across restarts
      mockTrackBeat.mockResolvedValue(undefined);
      const logSpy = jest.spyOn(console, 'log').mockImplementation(() => {});

      const stop = startDnsZoneRetentionWorker();

      expect(initWorker).toHaveBeenCalledWith('dnsZoneRetention', LEADER_KEYS.dnsZoneRetention);
      expect(mockTrackBeat).toHaveBeenCalled(); // initial sweep fires immediately
      expect(registerWorkerTrigger).toHaveBeenCalledWith('dnsZoneRetention', expect.any(Function), 3_600_000);
      expect(jest.getTimerCount()).toBe(1); // hourly interval armed
      expect(logSpy).toHaveBeenCalled();

      stop();
      expect(unregisterWorkerTrigger).toHaveBeenCalledWith('dnsZoneRetention');
      expect(jest.getTimerCount()).toBe(0); // interval cleared
    } finally {
      jest.useRealTimers();
    }
  });
});