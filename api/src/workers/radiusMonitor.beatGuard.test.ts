/**
 * Re-entrancy contract for the RADIUS monitor beat.
 *
 * A beat CAN outlast BEAT_MS: N failover slaves × SLAVE_POLL_TIMEOUT_MS (15s
 * each, polled sequentially) plus up to 50 retention batches per prune loop.
 * workers/trigger.ts documents why stacking matters — "workers are not
 * re-entrant, and piling up copies of a slow beat is exactly what saturated
 * prod once" — and the telemetry worker counts cyclesSkippedOverlap for the
 * same reason. The monitor beat needs the same guard.
 *
 * These tests drive the REAL startRadiusMonitorWorker() on fake timers; only
 * the infrastructure boundaries are mocked (DB, settings, notifications, the
 * UDP probe, the render path, leader keys). The guard and the beat body are
 * exercised as production code.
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
jest.mock('../radius/radiusConfig', () => ({ RADIUS_CONFIG_PATH: '/tmp/unm-radius-beatguard-test' }));
jest.mock('./leader', () => ({ LEADER_KEYS: { radiusMonitor: 1 } }));

import { pool } from '../db';
import { getEffectiveSettingValue } from '../systemSettings';
import { startRadiusMonitorWorker } from './radiusMonitor';

const mockQuery = pool.query as jest.Mock;
const mockSetting = getEffectiveSettingValue as jest.Mock;

/** All SQL issued through the mocked pool, concatenated (shape-agnostic). */
function allSql(): string {
  return mockQuery.mock.calls.map((c) => String(c[0])).join('\n');
}

/** How many times the beat reached the probe-client lookup (= started a probe). */
function probeSelectCount(): number {
  return mockQuery.mock.calls.filter((c) => /radius_probe_client/.test(String(c[0]))).length;
}

/** Flush pending microtasks so an in-flight beat chain actually progresses. */
async function drain(turns = 50): Promise<void> {
  for (let i = 0; i < turns; i++) await Promise.resolve();
}

let stopWorker: (() => void) | null = null;
let warnSpy: jest.SpyInstance;

beforeEach(() => {
  mockQuery.mockReset();
  mockQuery.mockResolvedValue({ rows: [], rowCount: 0 });
  mockSetting.mockReset();
  // radiusEnabled on; retention window irrelevant (no rows to prune).
  mockSetting.mockImplementation(async (key: string) => (key === 'radiusEnabled' ? 'true' : '30'));
  warnSpy = jest.spyOn(console, 'warn').mockImplementation(() => {});
  jest.useFakeTimers();
});

afterEach(() => {
  stopWorker?.();
  stopWorker = null;
  warnSpy.mockRestore();
  jest.useRealTimers();
  jest.clearAllTimers();
});

describe('radiusMonitor beat re-entrancy', () => {
  it('skips a tick while the previous beat is still running, and resumes once it completes', async () => {
    // Hold the FIRST probe-client lookup open — the first thing a stuck beat
    // does. Later calls resolve normally so the released beat can finish.
    let releaseGate: (v: unknown) => void = () => {};
    const gate = new Promise((resolve) => {
      releaseGate = resolve;
    });
    let firstProbeSelect = true;
    mockQuery.mockImplementation(async (sql: string) => {
      if (/radius_probe_client/.test(sql) && firstProbeSelect) {
        firstProbeSelect = false;
        return gate;
      }
      return { rows: [], rowCount: 0 };
    });

    stopWorker = startRadiusMonitorWorker();

    // Tick 1 — the beat starts and gets stuck on the probe lookup.
    await jest.advanceTimersByTimeAsync(60_000);
    await drain();
    expect(probeSelectCount()).toBe(1);

    // Tick 2 — the previous beat is STILL running. The tick must be skipped,
    // not stacked: without the guard this issues a second probe lookup and
    // slow beats pile up on each other.
    await jest.advanceTimersByTimeAsync(60_000);
    await drain();
    expect(probeSelectCount()).toBe(1);
    // The skip must be observable (distinguishes "skipped" from "timer never
    // fired" — without this the count alone could pass for a dead timer).
    expect(warnSpy).toHaveBeenCalledWith(expect.stringContaining('skipping'));

    // Release the stuck beat and let it run to completion.
    releaseGate({ rows: [], rowCount: 0 });
    await drain();

    // Tick 3 — the guard was released on completion: the cadence resumes.
    await jest.advanceTimersByTimeAsync(60_000);
    await drain();
    expect(probeSelectCount()).toBe(2);
  });

  it('each beat re-syncs the revoked_serials enforcement mirror', async () => {
    stopWorker = startRadiusMonitorWorker();
    await jest.advanceTimersByTimeAsync(60_000);
    await drain();
    // recordRevokedSerial is fail-open by design (a DB hiccup must not fail an
    // applied revocation), so a revoked serial can silently miss the only
    // per-auth enforcement list. Every beat must heal that drift from the
    // registries — see ca/revokeReconcile.ts.
    expect(allSql()).toMatch(/INSERT INTO revoked_serials/i);
  });
});