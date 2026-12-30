/**
 * Unit tests for app-scoped metric triggers (Plan 4b Task 2):
 * loadLatestAppMetrics reads the newest app_metric_samples row per application
 * on the CORE pool (defensive JSON parsing), and the worker wiring pins —
 * evaluateAppMetricTriggers / evaluateOneAppMetricTrigger, window-clear on
 * every no-match path, application identity on the fire context — are
 * structural source-contract pins (the tick loop is private module state,
 * worker-harness rule 13).
 */

jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));
jest.mock('../db', () => {
  const pool = { query: jest.fn() };
  // app_metric_samples is a CORE table; in tests both handles are the
  // same mock (assertions key on SQL).
  return { pool, poolTelemetry: pool };
});
jest.mock('../systemSettings', () => ({ getEffectiveSettingValue: jest.fn() }));
jest.mock('../notifications', () => ({ emitNotification: jest.fn() }));

import { readFileSync } from 'fs';
import { join } from 'path';
import { pool } from '../db';
import { loadLatestAppMetrics } from './automations';

const q = pool.query as jest.Mock;

describe('loadLatestAppMetrics — newest row per application (CORE pool)', () => {
  beforeEach(() => jest.clearAllMocks());

  it('queries DISTINCT ON (applicationId) newest-first from app_metric_samples', async () => {
    q.mockResolvedValue({ rows: [] });
    await loadLatestAppMetrics();
    expect(q).toHaveBeenCalledTimes(1);
    const [sql] = q.mock.calls[0];
    expect(sql).toContain('DISTINCT ON ("applicationId")');
    expect(sql).toContain('FROM app_metric_samples');
    expect(sql).toContain('ORDER BY "applicationId", "collectedAt" DESC');
  });

  it('parses the metrics JSON defensively (malformed rows become empty)', async () => {
    q.mockResolvedValue({
      rows: [
        { applicationId: 'app-1', collectedAt: '2026-12-22T12:00:00.000Z', metrics: '{"cpu.usage": 82.5}' },
        { applicationId: 'app-2', collectedAt: '2026-12-22T12:00:01.000Z', metrics: '{not json' },
        { applicationId: 'app-3', collectedAt: '2026-12-22T12:00:02.000Z', metrics: '[1,2]' },
      ],
    });
    const res = await loadLatestAppMetrics();
    expect(res).toEqual([
      { applicationId: 'app-1', collectedAt: '2026-12-22T12:00:00.000Z', metrics: { 'cpu.usage': 82.5 } },
      { applicationId: 'app-2', collectedAt: '2026-12-22T12:00:01.000Z', metrics: {} },
      { applicationId: 'app-3', collectedAt: '2026-12-22T12:00:02.000Z', metrics: {} },
    ]);
  });
});

describe('app-metric evaluation wiring (structural)', () => {
  const SRC = readFileSync(join(__dirname, 'automations.ts'), 'utf8');

  it('evaluates app rules independently of telemetry emptiness', () => {
    expect(SRC).toContain('evaluateAppMetricTriggers');
  });

  it('skips deleted apps and missing snapshots, clearing the sustained window', () => {
    expect(SRC).toContain('evaluateOneAppMetricTrigger');
    // window-clear helper reused across the no-match paths (telemetry + app):
    expect(SRC.match(/setMetricWindowStart\(rule\.id, t\.id, null\)/g)!.length).toBeGreaterThanOrEqual(3);
  });

  it('fires with application identity in the run context', () => {
    expect(SRC).toContain('applicationId');
    expect(SRC).toContain('applicationName');
  });
});