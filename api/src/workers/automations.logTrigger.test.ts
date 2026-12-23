/**
 * Unit tests for the log trigger 'app' source (Plan 4a Task 5):
 * scanLogMatches over app_log_micro on the TELEMETRY pool — first-run floor /
 * stored watermark, levels + pluginId filters, pattern matching with the
 * invalid-pattern no-throw contract, application identity on matches and the
 * watermark = max scanned tsMs. The evaluateLogTriggers wiring (batch name
 * resolution + {{log.application}} context) is pinned structurally — the tick
 * loop is private module state (worker-harness rule 13).
 */

jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));
jest.mock('../db', () => {
  const pool = { query: jest.fn() };
  // app_log_micro lives on the telemetry pool; in tests both handles are the
  // same mock (assertions key on SQL).
  return { pool, poolTelemetry: pool };
});
jest.mock('../systemSettings', () => ({ getEffectiveSettingValue: jest.fn() }));
jest.mock('../notifications', () => ({ emitNotification: jest.fn() }));

import { readFileSync } from 'fs';
import { join } from 'path';
import { LogTrigger } from '../automations/types';
import { pool } from '../db';
import { scanLogMatches } from './automations';

const q = pool.query as jest.Mock;

function trigger(over: Partial<LogTrigger> = {}): LogTrigger {
  return { id: 't1', type: 'log', source: 'app', pattern: 'failed', ...over };
}

describe('scanLogMatches — app source (app_log_micro)', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    jest.useFakeTimers();
    jest.setSystemTime(Date.parse('2026-12-22T12:00:00Z'));
  });
  afterEach(() => {
    jest.useRealTimers();
  });

  it('queries app_log_micro with the tsMs guard; first run floors at now - 24h', async () => {
    q.mockResolvedValue({ rows: [] });
    await scanLogMatches(trigger(), null);
    expect(q).toHaveBeenCalledTimes(1);
    const [sql, params] = q.mock.calls[0];
    expect(sql).toContain('FROM app_log_micro');
    expect(sql).toContain('"tsMs" > $1');
    expect(sql).toContain('ORDER BY "tsMs" ASC');
    expect(params[0]).toBe(Date.now() - 24 * 3600_000);
  });

  it('uses the stored watermark when present (number axis)', async () => {
    q.mockResolvedValue({ rows: [] });
    await scanLogMatches(trigger(), '1700000000000');
    expect(q.mock.calls[0][1][0]).toBe(1700000000000);
  });

  it('applies the levels filter only when provided', async () => {
    q.mockResolvedValue({ rows: [] });
    await scanLogMatches(trigger({ levels: ['error', 'warn'] }), null);
    expect(q.mock.calls[0][0]).toContain('level = ANY(');
    expect(q.mock.calls[0][1]).toContainEqual(['error', 'warn']);

    q.mockClear();
    await scanLogMatches(trigger(), null);
    expect(q.mock.calls[0][0]).not.toContain('level = ANY(');
  });

  it('applies the pluginId filter only when provided (host-plugin filter)', async () => {
    q.mockResolvedValue({ rows: [] });
    await scanLogMatches(trigger({ pluginId: 'p1' }), null);
    expect(q.mock.calls[0][0]).toContain('"pluginId" = $');
    expect(q.mock.calls[0][1]).toContain('p1');

    q.mockClear();
    await scanLogMatches(trigger(), null);
    expect(q.mock.calls[0][0]).not.toContain('"pluginId" =');
  });

  it('returns matches with application identity; watermark = max scanned tsMs (non-matching rows included)', async () => {
    q.mockResolvedValue({
      rows: [
        { deviceId: 'dev-1', message: 'auth failed for alice', tsMs: 1700000000111, applicationId: 'app-1' },
        { deviceId: null, message: 'healthy', tsMs: 1700000000222, applicationId: 'app-1' },
      ],
    });
    const res = await scanLogMatches(trigger(), null);
    expect(res.matches).toEqual([
      { deviceId: 'dev-1', message: 'auth failed for alice', axisValue: 1700000000111, applicationId: 'app-1' },
    ]);
    expect(res.newWatermark).toBe(1700000000222);
  });

  it('invalid pattern → no throw, no matches, watermark still advances', async () => {
    q.mockResolvedValue({ rows: [{ deviceId: null, message: 'x', tsMs: 1700000000333, applicationId: 'app-1' }] });
    const res = await scanLogMatches(trigger({ pattern: '[' }), null);
    expect(res.matches).toEqual([]);
    expect(res.newWatermark).toBe(1700000000333);
  });
});

describe('evaluateLogTriggers — app wiring (structural)', () => {
  const SRC = readFileSync(join(__dirname, 'automations.ts'), 'utf8');

  it('batch-resolves application names on the CORE pool and passes the token context', () => {
    expect(SRC).toContain('FROM applications WHERE id = ANY');
    expect(SRC).toContain('logApplication');
  });
});