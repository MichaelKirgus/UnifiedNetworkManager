/**
 * Auto-recovery rate-limit contract for the RADIUS monitor worker.
 *
 * A probe TIMEOUT at critical streak means radiusd is dropping UNM's requests
 * entirely; the worker asks the sidecar to restart radiusd via a marker file
 * in the shared render dir. The old gate (failStreak === CRIT_STREAK) wrote
 * the marker exactly ONCE per escalation episode — during a sustained outage
 * failStreak climbs 6, 7, 8… and never matches again, so the sidecar got a
 * single restart request while the outage continued. The documented contract
 * is "at most one forced restart per ~6 min": while the probe STAYS critical
 * the marker must be re-written on that cadence.
 *
 * Drives the REAL startRadiusMonitorWorker() on fake timers; only the
 * infrastructure boundaries are mocked (DB, settings, notifications, the UDP
 * probe, leader keys). The render path is a REAL temp dir, so the marker file
 * — and its content, the faked wall-clock timestamp — is directly observable.
 */
jest.mock('../db', () => ({ pool: { query: jest.fn() } }));
jest.mock('../systemSettings', () => ({ getEffectiveSettingValue: jest.fn() }));
jest.mock('../notifications', () => ({
  emitNotification: jest.fn(),
  resolveNotificationsByDedupeKeys: jest.fn(),
}));
jest.mock('../radius/probe', () => ({
  PROBE_USERNAME: 'unm-selftest',
  probeRadius: jest.fn(),
}));
jest.mock('../radius/radiusConfig', () => ({
  // Real temp dir — the marker write must actually land somewhere observable.
  RADIUS_CONFIG_PATH: require('fs').mkdtempSync(
    require('path').join(require('os').tmpdir(), 'unm-radius-marker-'),
  ),
}));
jest.mock('./leader', () => ({ LEADER_KEYS: { radiusMonitor: 1 } }));

import fs from 'fs';
import path from 'path';
import { pool } from '../db';
import { getEffectiveSettingValue } from '../systemSettings';
import { RADIUS_CONFIG_PATH } from '../radius/radiusConfig';
import { probeRadius } from '../radius/probe';
import { startRadiusMonitorWorker } from './radiusMonitor';

const mockQuery = pool.query as jest.Mock;
const mockSetting = getEffectiveSettingValue as jest.Mock;
const mockProbe = probeRadius as jest.Mock;

const MARKER = path.join(RADIUS_CONFIG_PATH, '.unm-restart-radius');

/** Flush pending microtasks so an in-flight beat chain actually progresses. */
async function drain(turns = 50): Promise<void> {
  for (let i = 0; i < turns; i++) await Promise.resolve();
}

let stopWorker: (() => void) | null = null;
let logSpy: jest.SpyInstance;
let warnSpy: jest.SpyInstance;

beforeEach(() => {
  mockQuery.mockReset();
  // The probe client row is REQUIRED for the beat to probe at all (no row =
  // "bootstrap not done yet" → the probe job returns early). Everything else
  // stays empty: no monitor state, no scan cursor, no slaves, nothing to prune.
  mockQuery.mockImplementation(async (sql: string) =>
    /radius_probe_client/.test(sql)
      ? { rows: [{ ip: '127.0.0.1', secret: 'test-secret' }], rowCount: 1 }
      : { rows: [], rowCount: 0 },
  );
  mockSetting.mockReset();
  // radiusEnabled on; retention window irrelevant (no rows to prune).
  mockSetting.mockImplementation(async (key: string) => (key === 'radiusEnabled' ? 'true' : '30'));
  // Every probe times out — the exact outcome that opens the restart channel.
  mockProbe.mockReset();
  mockProbe.mockResolvedValue({ outcome: 'timeout', packetType: null, latencyMs: null, detail: 'no response' });
  fs.rmSync(MARKER, { force: true });
  logSpy = jest.spyOn(console, 'log').mockImplementation(() => {});
  warnSpy = jest.spyOn(console, 'warn').mockImplementation(() => {});
  jest.useFakeTimers();
});

afterEach(() => {
  stopWorker?.();
  stopWorker = null;
  logSpy.mockRestore();
  warnSpy.mockRestore();
  jest.useRealTimers();
  jest.clearAllTimers();
});

afterAll(() => {
  fs.rmSync(RADIUS_CONFIG_PATH, { recursive: true, force: true });
});

describe('radiusMonitor restart-marker rate limit', () => {
  it('writes the marker on the transition into critical, then re-fires it at most every ~6 min while the outage persists', async () => {
    const t0 = Date.now();
    stopWorker = startRadiusMonitorWorker();

    // Beats 1-6: failStreak climbs 1..6. Beat 6 (t0+6min) is the CRIT_STREAK
    // transition → first marker write.
    for (let i = 0; i < 6; i++) {
      await jest.advanceTimersByTimeAsync(60_000);
      await drain();
    }
    expect(fs.existsSync(MARKER)).toBe(true);
    const first = fs.readFileSync(MARKER, 'utf8');
    expect(first).toBe(new Date(t0 + 360_000).toISOString());

    // Beats 7-11 (t0+7..11min): the streak is PAST critical and the probe is
    // still timing out. The rate limit must hold — no re-write within 6 min of
    // the first marker (this is what a bare `>=` without the limit gets wrong).
    for (let i = 0; i < 5; i++) {
      await jest.advanceTimersByTimeAsync(60_000);
      await drain();
    }
    expect(fs.readFileSync(MARKER, 'utf8')).toBe(first);

    // Beat 12 (t0+12min): 360s have passed since the first marker → the worker
    // must ask for ANOTHER restart. Under the old strict-equality gate this is
    // where the marker silently stopped updating for the rest of the outage.
    await jest.advanceTimersByTimeAsync(60_000);
    await drain();
    expect(fs.readFileSync(MARKER, 'utf8')).toBe(new Date(t0 + 720_000).toISOString());
  });
});
