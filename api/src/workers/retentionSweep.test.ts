/**
 * Unit tests for workers/retentionSweep.ts — the shared re-entry guard and
 * batched-delete machinery behind every hourly retention sweep.
 */

jest.mock('../db', () => ({ pool: { query: jest.fn() } }));
jest.mock('../systemSettings', () => ({ getEffectiveSettingValue: jest.fn() }));

import { pool } from '../db';
import { getEffectiveSettingValue } from '../systemSettings';
import { BusyGuard, batchedDelete, retentionSweepBatchRows, DEFAULT_RETENTION_SWEEP_BATCH_ROWS } from './retentionSweep';

const mockQuery = pool.query as jest.Mock;
const mockSetting = getEffectiveSettingValue as jest.Mock;

afterEach(() => {
  mockQuery.mockReset();
  mockSetting.mockReset();
});

describe('BusyGuard', () => {
  it('lets the first caller in and skips concurrent callers', () => {
    const g = new BusyGuard();
    expect(g.tryStart()).toBe(true);
    expect(g.tryStart()).toBe(false); // previous run still in flight
    expect(g.tryStart()).toBe(false);
  });

  it('releases on end() so the next tick can run', () => {
    const g = new BusyGuard();
    expect(g.tryStart()).toBe(true);
    g.end();
    expect(g.tryStart()).toBe(true);
    g.end();
    expect(g.tryStart()).toBe(true); // free again after a full cycle
    g.end();
  });

  it('is independent per instance', () => {
    const a = new BusyGuard();
    const b = new BusyGuard();
    expect(a.tryStart()).toBe(true);
    expect(b.tryStart()).toBe(true); // different sweep — no cross-talk
  });
});

describe('batchedDelete', () => {
  it('loops in batches until an empty batch and returns the total', async () => {
    mockQuery.mockResolvedValueOnce({ rowCount: 5_000 });
    mockQuery.mockResolvedValueOnce({ rowCount: 5_000 });
    mockQuery.mockResolvedValueOnce({ rowCount: 300 });
    mockQuery.mockResolvedValueOnce({ rowCount: 0 });

    const total = await batchedDelete('plugin_logs', '"emittedAt" < $1', ['2026-01-01T00:00:00.000Z'], 5_000, pool);

    expect(total).toBe(10_300);
    expect(mockQuery).toHaveBeenCalledTimes(4);
    // First statement: bounded id subselect with the same predicate, limit appended last.
    const [sql, params] = mockQuery.mock.calls[0];
    expect(sql).toBe(
      'DELETE FROM plugin_logs WHERE id IN (SELECT id FROM plugin_logs WHERE "emittedAt" < $1 LIMIT $2)',
    );
    expect(params).toEqual(['2026-01-01T00:00:00.000Z', 5_000]);
  });

  it('deletes on the EXPLICITLY passed pool (split-DB contract)', async () => {
    const fake = { query: jest.fn().mockResolvedValue({ rowCount: 0 }) };
    await batchedDelete('plugin_logs', '"emittedAt" < $1', ['x'], 1_000, fake as never);
    expect(fake.query).toHaveBeenCalledTimes(1);
    // The module-level pool must NOT be touched — a wrong default would
    // delete from the wrong database once core and tier-2 are split.
    expect(mockQuery).not.toHaveBeenCalled();
  });

  it('stops immediately when nothing matches (no extra round-trip)', async () => {
    mockQuery.mockResolvedValueOnce({ rowCount: 0 });
    const total = await batchedDelete('telemetry', '"collectedAt" < $1', ['cutoff'], 1_000, pool);
    expect(total).toBe(0);
    expect(mockQuery).toHaveBeenCalledTimes(1);
  });

  it('passes multi-parameter predicates through with the limit last', async () => {
    mockQuery.mockResolvedValueOnce({ rowCount: 7 });
    mockQuery.mockResolvedValueOnce({ rowCount: 0 });
    await batchedDelete('firewall_events', '"tsMs" < $1 OR ("tsMs" IS NULL AND "ts" < $2)', [123, 'iso'], 5_000, pool);
    const [sql, params] = mockQuery.mock.calls[0];
    expect(sql).toContain('LIMIT $3');
    expect(params).toEqual([123, 'iso', 5_000]);
  });

  it('treats a missing rowCount as zero (settled)', async () => {
    mockQuery.mockResolvedValueOnce({});
    const total = await batchedDelete('host_states', '"walkedAtMs" < $1', [1], 5_000, pool);
    expect(total).toBe(0);
    expect(mockQuery).toHaveBeenCalledTimes(1);
  });
});

describe('retentionSweepBatchRows', () => {
  it('returns the configured value when sane', async () => {
    mockSetting.mockResolvedValue(25_000);
    await expect(retentionSweepBatchRows()).resolves.toBe(25_000);
  });

  it('falls back to the default on non-numeric values', async () => {
    mockSetting.mockResolvedValue('nonsense');
    await expect(retentionSweepBatchRows()).resolves.toBe(DEFAULT_RETENTION_SWEEP_BATCH_ROWS);
  });

  it('falls back to the default below the minimum', async () => {
    mockSetting.mockResolvedValue(50);
    await expect(retentionSweepBatchRows()).resolves.toBe(DEFAULT_RETENTION_SWEEP_BATCH_ROWS);
  });

  it('clamps to the maximum above 100k', async () => {
    mockSetting.mockResolvedValue(999_999);
    await expect(retentionSweepBatchRows()).resolves.toBe(100_000);
  });

  it('floors fractional values', async () => {
    mockSetting.mockResolvedValue(4_999.7);
    await expect(retentionSweepBatchRows()).resolves.toBe(4_999);
  });
});
