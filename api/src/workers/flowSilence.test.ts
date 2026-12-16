/**
 * Unit tests for workers/flowSilence.ts — the configurable heuristic that
 * detects flow exporters (IPs pushing sFlow/NetFlow to a collector) which have
 * gone quiet. Silence is a security signal: broken export config, network
 * partition, or an attacker disabling telemetry.
 */

// uuid v14 ships an ESM node entry that jest cannot require — none of these
// code paths mint ids.
jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));
jest.mock('../db', () => {
  const pool = { query: jest.fn() };
  // Split-DB aliases: the silence worker queries flow_micro on the telemetry
  // pool; in tests both handles are the same mock (assertions key on SQL).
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
import { findSilentFlowSources, flowSourceKey, runFlowSilenceCheck, type FlowSourceRow } from './flowSilence';

const NOW = Date.parse('2026-12-01T12:00:00Z');
const HOUR = 3_600_000;

function src(collectorId: string, agentIp: string, tuples: number, lastSeenMs: number): FlowSourceRow {
  return { collectorId, agentIp, tuples, lastSeenMs };
}

describe('flowSourceKey', () => {
  it('joins collector and exporter IP with a colon', () => {
    expect(flowSourceKey(src('col-1', '10.0.0.2', 5, NOW))).toBe('col-1:10.0.0.2');
  });
});

describe('findSilentFlowSources', () => {
  const opts = { nowMs: NOW, minVolume: 100, thresholdMs: HOUR };

  it('flags an expected exporter that went quiet beyond the threshold', () => {
    const { silent, recovered } = findSilentFlowSources([src('col-1', '10.0.0.2', 5000, NOW - 3 * HOUR)], opts);
    expect(silent.map((r) => r.agentIp)).toEqual(['10.0.0.2']);
    expect(recovered).toHaveLength(0);
  });

  it('treats an exporter exactly at the threshold as still alive (strict >)', () => {
    const { silent, recovered } = findSilentFlowSources([src('col-1', '10.0.0.3', 200, NOW - HOUR)], opts);
    expect(silent).toHaveLength(0);
    expect(recovered.map((r) => r.agentIp)).toEqual(['10.0.0.3']);
  });

  it('ignores low-volume exporters entirely (rare segments are not monitored)', () => {
    const { silent, recovered } = findSilentFlowSources([src('col-1', '10.0.0.9', 99, NOW - 48 * HOUR)], opts);
    expect(silent).toHaveLength(0);
    expect(recovered).toHaveLength(0);
  });

  it('skips rows without any identity (older collector versions)', () => {
    const { silent, recovered } = findSilentFlowSources([src('', '', 1000, NOW - 48 * HOUR)], opts);
    expect(silent).toHaveLength(0);
    expect(recovered).toHaveLength(0);
  });

  it('splits a mixed fleet into silent and recovered', () => {
    const { silent, recovered } = findSilentFlowSources(
      [
        src('col-1', '10.0.0.2', 5000, NOW - 5 * HOUR), // silent
        src('col-2', '10.0.0.3', 4000, NOW - HOUR / 2), // fresh
        src('col-1', '10.0.0.9', 99, NOW - 100 * HOUR), // below min volume → ignored
      ],
      opts
    );
    expect(silent).toHaveLength(1);
    expect(recovered.map((r) => r.agentIp)).toEqual(['10.0.0.3']);
  });

  it('keeps the same exporter on different collectors as separate sources', () => {
    const { silent } = findSilentFlowSources(
      [src('col-1', '10.0.0.2', 5000, NOW - 5 * HOUR), src('col-2', '10.0.0.2', 5000, NOW - 5 * HOUR)],
      opts
    );
    expect(silent).toHaveLength(2);
    expect(flowSourceKey(silent[0])).not.toBe(flowSourceKey(silent[1]));
  });
});

describe('runFlowSilenceCheck', () => {
  function mockSettings(overrides: Record<string, unknown> = {}) {
    const defaults: Record<string, unknown> = {
      flowSilenceDetectionEnabled: true,
      flowSilenceBaselineHours: 24,
      flowSilenceMinVolume: 100,
      flowSilenceThresholdMinutes: 60,
      flowSilenceSeverity: 'warning',
      flowMicroRetentionDays: 7,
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
    (pool.query as jest.Mock).mockImplementation(async (sql: string) => {
      if (/FROM flow_micro/i.test(sql)) {
        return {
          rows: [
            { collectorId: 'col-1', agentIp: '10.0.0.2', tuples: '5000', lastSeenMs: String(NOW - 3 * HOUR) },
            { collectorId: 'col-2', agentIp: '10.0.0.3', tuples: '4000', lastSeenMs: String(NOW - HOUR / 2) },
          ],
        };
      }
      if (/FROM plugins/i.test(sql)) return { rows: [{ id: 'col-1', name: 'Flow Collector A' }] };
      return { rows: [] }; // device attribution
    });

    await runFlowSilenceCheck();

    // Window = baseline 24h (7d retention does not clamp it).
    expect((pool.query as jest.Mock).mock.calls[0][1][0]).toBe(NOW - 24 * HOUR);
    expect(emitNotification).toHaveBeenCalledTimes(1);
    const arg = (emitNotification as jest.Mock).mock.calls[0][0];
    expect(arg.dedupeKey).toBe('flow-silence:col-1:10.0.0.2');
    expect(arg.severity).toBe('warning');
    expect(arg.source).toBe('system');
    expect(arg.title).toContain('10.0.0.2');
    expect(arg.title).toContain('Flow Collector A');
    expect(resolveNotificationsByDedupeKeys).toHaveBeenCalledWith(['flow-silence:col-2:10.0.0.3']);
  });

  it('does nothing when the feature is disabled', async () => {
    mockSettings({ flowSilenceDetectionEnabled: false });
    await runFlowSilenceCheck();
    expect(pool.query).not.toHaveBeenCalled();
    expect(emitNotification).not.toHaveBeenCalled();
    expect(resolveNotificationsByDedupeKeys).not.toHaveBeenCalled();
  });

  it('clamps the baseline window to the raw tier retention', async () => {
    mockSettings({ flowSilenceBaselineHours: 168, flowMicroRetentionDays: 1 });
    (pool.query as jest.Mock).mockResolvedValue({ rows: [] });

    await runFlowSilenceCheck();

    // 168h baseline clamped to the 24h retention.
    expect((pool.query as jest.Mock).mock.calls[0][1][0]).toBe(NOW - 24 * HOUR);
    expect(emitNotification).not.toHaveBeenCalled();
  });
});
