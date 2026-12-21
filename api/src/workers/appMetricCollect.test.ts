/**
 * Plan 3b Task 4 — appMetricCollect worker: pure candidate selection,
 * sample-row shaping, and retention sweep. The DB/broker/settings shells are
 * mocked (house pattern: appObservability.test.ts — keeps ESM-only deps out
 * of Jest-CommonJS).
 */
jest.mock('../db', () => ({
  db: {},
  pool: {},
  poolTelemetry: {},
  isTelemetrySplit: false,
}));
jest.mock('../deviceWorkload', () => ({
  fetchWorkloadExec: jest.fn(),
  fetchWorkloadResolve: jest.fn(),
}));
jest.mock('../systemSettings', () => ({
  getEffectiveSettingValue: jest.fn(async () => false),
}));
jest.mock('./retentionSweep', () => ({
  BusyGuard: class {
    private busy = false;
    tryStart(): boolean {
      if (this.busy) return false;
      this.busy = true;
      return true;
    }
    end(): void {
      this.busy = false;
    }
  },
  batchedDelete: jest.fn(async () => 0),
  DEFAULT_RETENTION_SWEEP_BATCH_ROWS: 5000,
}));

import {
  selectMetricCandidates,
  buildMetricSampleRows,
  sweepMetricRetention,
  type MetricAppInput,
  type MetricProfileInput,
} from './appMetricCollect';
import { batchedDelete, DEFAULT_RETENTION_SWEEP_BATCH_ROWS } from './retentionSweep';
import { pool } from '../db';

const app = (over: Partial<MetricAppInput> = {}): MetricAppInput => ({
  id: 'a1',
  status: 'UNKNOWN',
  profileId: 'nextcloud',
  sourceDeviceId: 'd1',
  sourcePluginId: 'ix-truenas',
  sourceLocator: 'nextcloud',
  ...over,
});

const HTTP_PROFILE: MetricProfileInput = {
  id: 'nextcloud',
  metrics: JSON.stringify([
    { type: 'http', url: 'http://host:8080/status.php', fields: [{ name: 'execTime', jsonPath: 'timeserver' }] },
  ]),
};
const EXEC_PROFILE: MetricProfileInput = {
  id: 'pg',
  metrics: JSON.stringify([
    { type: 'exec', command: ['psql', '-c', 'select 1'], fields: [{ name: 'n', regex: '(\\d+)' }] },
  ]),
};
const MIXED_PROFILE: MetricProfileInput = {
  id: 'mixed',
  metrics: JSON.stringify([
    { type: 'http', url: 'http://h/m', fields: [{ name: 'a', jsonPath: 'a' }] },
    { type: 'exec', command: ['c'], fields: [{ name: 'b', regex: '(\\d+)' }] },
  ]),
};

describe('selectMetricCandidates (Plan 3b Task 4)', () => {
  it('keeps apps whose profile declares metrics and binds execTarget from the app row', () => {
    const out = selectMetricCandidates({
      apps: [app()],
      profiles: [HTTP_PROFILE],
    });
    expect(out).toHaveLength(1);
    expect(out[0]!.applicationId).toBe('a1');
    expect(out[0]!.decls).toHaveLength(1);
    expect(out[0]!.execTarget).toEqual({ deviceId: 'd1', pluginId: 'ix-truenas', locator: 'nextcloud' });
  });

  it('skips STALE apps, profile-less apps, and profiles without usable declarations', () => {
    const profiles = [
      HTTP_PROFILE,
      { id: 'empty', metrics: '[]' },
      { id: 'garbage', metrics: 'not json' },
      { id: 'no-fields', metrics: JSON.stringify([{ type: 'http', url: 'http://x' }]) },
    ];
    const out = selectMetricCandidates({
      apps: [
        app({ id: 'stale', status: 'STALE' }),
        app({ id: 'no-profile', profileId: null }),
        app({ id: 'empty-profile', profileId: 'empty' }),
        app({ id: 'garbage-profile', profileId: 'garbage' }),
        app({ id: 'no-fields-profile', profileId: 'no-fields' }),
        app({ id: 'unknown-profile', profileId: 'missing' }),
      ],
      profiles,
    });
    expect(out).toEqual([]);
  });

  it('keeps a host-less app when it has http decls (execTarget null)', () => {
    const out = selectMetricCandidates({
      apps: [app({ sourceDeviceId: null, profileId: 'mixed' })],
      profiles: [MIXED_PROFILE],
    });
    expect(out).toHaveLength(1);
    expect(out[0]!.execTarget).toBeNull();
    // Both decls travel — the disabled gate skips the exec one at collection.
    expect(out[0]!.decls).toHaveLength(2);
  });

  it('skips a host-less app whose decls are exec-only (nothing can run)', () => {
    const out = selectMetricCandidates({
      apps: [app({ sourceDeviceId: null, profileId: 'pg' })],
      profiles: [EXEC_PROFILE],
    });
    expect(out).toEqual([]);
  });

  it('preserves application order', () => {
    const out = selectMetricCandidates({
      apps: [app({ id: 'b' }), app({ id: 'a' })],
      profiles: [HTTP_PROFILE],
    });
    expect(out.map((c) => c.applicationId)).toEqual(['b', 'a']);
  });
});

describe('buildMetricSampleRows (Plan 3b Task 4)', () => {
  it('shapes rows with fresh uuid ids and JSON-stringified metrics', () => {
    const rows = buildMetricSampleRows([
      { applicationId: 'a1', collectedAt: '2026-12-21T00:00:00.000Z', metrics: { up: 1 } },
      { applicationId: 'a2', collectedAt: '2026-12-21T00:00:00.000Z', metrics: {} },
    ]);
    expect(rows).toHaveLength(2);
    for (const row of rows) {
      expect(typeof row.id).toBe('string');
      expect(row.id).toMatch(/^[0-9a-f-]{36}$/);
      expect(row.applicationId).toBeTruthy();
      expect(row.collectedAt).toBe('2026-12-21T00:00:00.000Z');
    }
    expect(rows[0]!.metrics).toBe('{"up":1}');
    expect(rows[1]!.metrics).toBe('{}');
  });
});

describe('sweepMetricRetention (Plan 3b Task 4)', () => {
  beforeEach(() => {
    (batchedDelete as jest.Mock).mockClear();
  });

  it('deletes by collectedAt cutoff in batches against the core pool', async () => {
    const nowMs = Date.parse('2026-12-21T12:00:00.000Z');
    const deleted = await sweepMetricRetention(nowMs, 30);
    const cutoff = new Date(nowMs - 30 * 86_400_000).toISOString();
    expect(batchedDelete).toHaveBeenCalledWith(
      'app_metric_samples',
      '"collectedAt" < $1',
      [cutoff],
      DEFAULT_RETENTION_SWEEP_BATCH_ROWS,
      pool,
    );
    expect(deleted).toBe(0);
  });

  it('computes the cutoff for small retentions too', async () => {
    const nowMs = Date.parse('2026-12-21T12:00:00.000Z');
    await sweepMetricRetention(nowMs, 1);
    const cutoff = new Date(nowMs - 86_400_000).toISOString();
    expect((batchedDelete as jest.Mock).mock.calls[0]![2]).toEqual([cutoff]);
  });
});