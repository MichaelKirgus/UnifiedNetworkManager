/**
 * Unit tests for workers/syslogSilence.ts — the configurable heuristic that
 * detects syslog senders which have gone quiet (silence is a security signal:
 * broken forwarder, network partition, or an attacker disabling logging).
 */

// uuid v14 ships an ESM node entry that jest cannot require — none of these
// code paths mint ids.
jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));
jest.mock('../db', () => {
  const pool = { query: jest.fn() };
  // Split-DB aliases: the silence worker queries security_events on the
  // telemetry pool; in tests both handles are the same mock.
  return { pool, poolTelemetry: pool };
});
jest.mock('../systemSettings', () => ({ getEffectiveSettingValue: jest.fn() }));
jest.mock('../notifications', () => ({
  emitNotification: jest.fn(),
  resolveNotificationsByDedupeKeys: jest.fn(),
}));

import { pool } from '../db';
import { emitNotification, resolveNotificationsByDedupeKeys } from '../notifications';
import { getEffectiveSettingValue } from '../systemSettings';
import { findSilentSources, runSilenceCheck, syslogSourceKey, type SyslogSourceRow } from './syslogSilence';

const NOW = Date.parse('2026-12-01T12:00:00Z');
const HOUR = 3_600_000;

function src(
  deviceId: string | null,
  senderIp: string | null,
  hostname: string | null,
  count: number,
  lastSeenMs: number
): SyslogSourceRow {
  return { deviceId, senderIp, hostname, count, lastSeenMs };
}

describe('syslogSourceKey', () => {
  it('prefers deviceId, then senderIp, then hostname; all-null → null', () => {
    expect(syslogSourceKey(src('dev-1', '10.0.0.2', 'fw.local', 5, NOW))).toBe('dev-1');
    expect(syslogSourceKey(src(null, '10.0.0.2', 'fw.local', 5, NOW))).toBe('10.0.0.2');
    expect(syslogSourceKey(src(null, null, 'fw.local', 5, NOW))).toBe('fw.local');
    expect(syslogSourceKey(src(null, null, null, 5, NOW))).toBeNull();
  });
});

describe('findSilentSources', () => {
  const opts = { nowMs: NOW, minVolume: 10, thresholdMs: HOUR };

  it('flags an expected sender that went quiet beyond the threshold', () => {
    const { silent, recovered } = findSilentSources([src('dev-1', '10.0.0.2', 'fw.local', 500, NOW - 3 * HOUR)], opts);
    expect(silent.map((r) => r.deviceId)).toEqual(['dev-1']);
    expect(recovered).toHaveLength(0);
  });

  it('treats a sender exactly at the threshold as still alive (strict >)', () => {
    const { silent, recovered } = findSilentSources([src(null, '10.0.0.3', null, 20, NOW - HOUR)], opts);
    expect(silent).toHaveLength(0);
    expect(recovered.map((r) => r.senderIp)).toEqual(['10.0.0.3']);
  });

  it('ignores low-volume senders entirely (event-only devices are not monitored)', () => {
    const { silent, recovered } = findSilentSources([src(null, null, 'rare.local', 9, NOW - 48 * HOUR)], opts);
    expect(silent).toHaveLength(0);
    expect(recovered).toHaveLength(0);
  });

  it('skips rows without any identity (null/null/null)', () => {
    const { silent, recovered } = findSilentSources([src(null, null, null, 100, NOW - 48 * HOUR)], opts);
    expect(silent).toHaveLength(0);
    expect(recovered).toHaveLength(0);
  });

  it('splits a mixed fleet into silent and recovered', () => {
    const { silent, recovered } = findSilentSources(
      [
        src('dev-1', '10.0.0.2', 'a', 500, NOW - 5 * HOUR), // silent
        src('dev-2', '10.0.0.3', 'b', 400, NOW - HOUR / 2), // fresh
        src(null, null, 'c', 9, NOW - 100 * HOUR), // below min volume → ignored
      ],
      opts
    );
    expect(silent).toHaveLength(1);
    expect(recovered.map((r) => r.deviceId)).toEqual(['dev-2']);
  });
});

describe('runSilenceCheck', () => {
  function mockSettings(overrides: Record<string, unknown> = {}) {
    const defaults: Record<string, unknown> = {
      syslogSilenceDetectionEnabled: true,
      syslogSilenceBaselineHours: 24,
      syslogSilenceMinVolume: 10,
      syslogSilenceThresholdMinutes: 60,
      syslogSilenceSeverity: 'warning',
      securityEventRetentionDays: 7,
    };
    (getEffectiveSettingValue as jest.Mock).mockImplementation(async (key: string) => overrides[key] ?? defaults[key]);
  }

  beforeEach(() => {
    jest.clearAllMocks();
    jest.useFakeTimers();
    jest.setSystemTime(NOW);
  });

  afterEach(() => {
    jest.useRealTimers();
  });

  it('emits a deduplicated notification per silent source and resolves recovered ones', async () => {
    mockSettings();
    (pool.query as jest.Mock).mockResolvedValue({
      rows: [
        { deviceId: 'dev-1', senderIp: '10.0.0.2', hostname: 'fw.local', count: '500', lastSeenMs: String(NOW - 3 * HOUR) },
        { deviceId: 'dev-2', senderIp: '10.0.0.3', hostname: 'rt.local', count: '400', lastSeenMs: String(NOW - HOUR / 2) },
      ],
    });

    await runSilenceCheck();

    expect(pool.query).toHaveBeenCalledTimes(1);
    // Window = baseline 24h (retention 7d does not clamp it).
    expect((pool.query as jest.Mock).mock.calls[0][1][0]).toBe(NOW - 24 * HOUR);
    expect(emitNotification).toHaveBeenCalledTimes(1);
    const arg = (emitNotification as jest.Mock).mock.calls[0][0];
    expect(arg.dedupeKey).toBe('syslog-silence:dev-1');
    expect(arg.deviceId).toBe('dev-1');
    expect(arg.severity).toBe('warning');
    expect(arg.source).toBe('system');
    expect(resolveNotificationsByDedupeKeys).toHaveBeenCalledWith(['syslog-silence:dev-2']);
  });

  it('does nothing when the feature is disabled', async () => {
    mockSettings({ syslogSilenceDetectionEnabled: false });
    await runSilenceCheck();
    expect(pool.query).not.toHaveBeenCalled();
    expect(emitNotification).not.toHaveBeenCalled();
    expect(resolveNotificationsByDedupeKeys).not.toHaveBeenCalled();
  });

  it('clamps the baseline window to the retention period', async () => {
    mockSettings({ syslogSilenceBaselineHours: 168, securityEventRetentionDays: 1 });
    (pool.query as jest.Mock).mockResolvedValue({ rows: [] });

    await runSilenceCheck();

    // 168h baseline clamped to the 24h retention.
    expect((pool.query as jest.Mock).mock.calls[0][1][0]).toBe(NOW - 24 * HOUR);
    expect(emitNotification).not.toHaveBeenCalled();
  });
});
