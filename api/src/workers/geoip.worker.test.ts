/**
 * Unit tests for workers/geoip.ts — the stored-geo backfill load controls added
 * after the v0.19.0 prod incident (first active database in a deployment with
 * months of history → unbounded 2000-IP UPDATEs, one per beat, piling up).
 *
 * Covers: chunk splitting, the per-beat row budget (default + small + zero),
 * transaction hygiene (BEGIN/COMMIT/release, ROLLBACK on failure), and the
 * no-op gates (disabled / no active file).
 */

jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));
jest.mock('../db', () => ({ pool: { query: jest.fn(), connect: jest.fn() } }));
jest.mock('../systemSettings', () => ({
  getEffectiveValues: jest.fn(),
  invalidateSystemSettingsCache: jest.fn(),
}));
jest.mock('../utils/geoIp', () => ({
  lookupGeoIp: jest.fn(),
  resetGeoIpCache: jest.fn(),
}));

import { pool } from '../db';
import { getEffectiveValues } from '../systemSettings';
import { lookupGeoIp } from '../utils/geoIp';
import { backfillStoredGeo, chunkCodes } from './geoip';

const poolQuery = pool.query as jest.Mock;
const poolConnect = pool.connect as jest.Mock;
const getValues = getEffectiveValues as jest.Mock;
const lookup = lookupGeoIp as jest.Mock;

/** Builds a fake pooled client recording every SQL statement it receives. */
function makeClient(updateOutcome: { rowCount?: number } | Error): {
  client: { query: jest.Mock; release: jest.Mock };
  calls: string[];
} {
  const calls: string[] = [];
  const query = jest.fn(async (sql: string) => {
    calls.push(sql);
    if (/^UPDATE /i.test(sql)) {
      if (updateOutcome instanceof Error) throw updateOutcome;
      return updateOutcome;
    }
    return {}; // BEGIN / SET LOCAL statement_timeout / COMMIT / ROLLBACK
  });
  const release = jest.fn();
  return { client: { query, release }, calls };
}

/** n distinct pending IPs for the FIRST discovery SELECT only (later passes empty). */
function primePendingSelect(n: number): void {
  poolQuery
    .mockImplementationOnce(() => Promise.resolve({ rows: Array.from({ length: n }, (_, i) => ({ ip: `10.9.${Math.floor(i / 256)}.${i % 256}` })) }))
    .mockImplementation(() => Promise.resolve({ rows: [] }));
}

const BASE_VALUES = { geoipEnabled: true, geoipActiveFileId: 'file-1' };

beforeEach(() => {
  jest.resetAllMocks();
  getValues.mockResolvedValue({ ...BASE_VALUES });
  lookup.mockResolvedValue({ countryCode: 'US', countryName: 'United States' });
});

describe('chunkCodes', () => {
  it('returns [] for empty input', () => {
    expect(chunkCodes([], 100)).toEqual([]);
  });

  it('splits into chunks of at most `size` (no trailing empty chunk)', () => {
    const codes = Array.from({ length: 250 }, (_, i) => [`1.2.3.${i}`, 'US'] as [string, string]);
    const chunks = chunkCodes(codes, 100);
    expect(chunks.map((c) => c.length)).toEqual([100, 100, 50]);
    // exact multiple → no empty tail
    expect(chunkCodes(codes.slice(0, 200), 100).map((c) => c.length)).toEqual([100, 100]);
  });

  it('keeps entries in order across chunks', () => {
    const codes = Array.from({ length: 5 }, (_, i) => [`ip${i}`, 'X'] as [string, string]);
    const flat = chunkCodes(codes, 2).flat();
    expect(flat).toEqual(codes);
  });
});

describe('backfillStoredGeo — no-op gates', () => {
  it('does nothing when geoip is disabled', async () => {
    getValues.mockResolvedValue({ ...BASE_VALUES, geoipEnabled: false });
    await backfillStoredGeo();
    expect(poolQuery).not.toHaveBeenCalled();
    expect(poolConnect).not.toHaveBeenCalled();
  });

  it('does nothing when no active file is set', async () => {
    getValues.mockResolvedValue({ ...BASE_VALUES, geoipActiveFileId: '' });
    await backfillStoredGeo();
    expect(poolQuery).not.toHaveBeenCalled();
    expect(poolConnect).not.toHaveBeenCalled();
  });

  it('does nothing when there is no pending work', async () => {
    primePendingSelect(0);
    await backfillStoredGeo();
    // all four tier/direction passes run their (empty) discovery SELECTs — index-only, cheap
    expect(poolQuery).toHaveBeenCalledTimes(4);
    expect(poolConnect).not.toHaveBeenCalled();
  });
});

describe('backfillStoredGeo — chunking + row budget', () => {
  it('splits a 250-IP pass into 100/100/50 UPDATE chunks, each in its own transaction', async () => {
    getValues.mockResolvedValue({ ...BASE_VALUES, geoipBackfillMaxRowsPerBeat: 1_000_000 });
    primePendingSelect(250);
    const { client, calls } = makeClient({ rowCount: 10 });
    poolConnect.mockResolvedValue(client);

    await backfillStoredGeo();

    const updates = calls.filter((s) => /^UPDATE /i.test(s));
    expect(updates).toHaveLength(3);
    // each VALUES pair emits exactly one ::inet cast (on the ip param)
    expect(updates.map((s) => (s.match(/::inet/g) ?? []).length)).toEqual([100, 100, 50]);
    // every chunk: BEGIN → SET LOCAL statement_timeout → UPDATE → COMMIT
    for (const s of calls) {
      if (/^UPDATE /i.test(s)) continue;
      expect(['BEGIN', 'COMMIT', 'SET LOCAL statement_timeout = 600000']).toContain(s);
    }
    expect(calls.filter((s) => s === 'BEGIN').length).toBe(3);
    expect(client.release).toHaveBeenCalledTimes(3);
  });

  it('stops issuing chunks once the row budget is exhausted', async () => {
    // 400 pending IPs would run 4 chunks without a budget. Budget 250 with 100
    // rows per chunk: after chunk 3 remaining = -50, so the 4th chunk must NOT run.
    getValues.mockResolvedValue({ ...BASE_VALUES, geoipBackfillMaxRowsPerBeat: 250 });
    primePendingSelect(400);
    const { client, calls } = makeClient({ rowCount: 100 });
    poolConnect.mockResolvedValue(client);

    await backfillStoredGeo();

    const updates = calls.filter((s) => /^UPDATE /i.test(s));
    expect(updates).toHaveLength(3);
    expect(updates.map((s) => (s.match(/::inet/g) ?? []).length)).toEqual([100, 100, 100]);
    expect(client.release).toHaveBeenCalledTimes(3);
  });

  it('shrinks chunks to the remaining budget for small budgets', async () => {
    // Budget 37 → chunk size min(100, 37) = 37; first chunk (rowCount 50) blows
    // the budget, so only ONE 37-IP chunk may be issued.
    getValues.mockResolvedValue({ ...BASE_VALUES, geoipBackfillMaxRowsPerBeat: 37 });
    primePendingSelect(100);
    const { client, calls } = makeClient({ rowCount: 50 });
    poolConnect.mockResolvedValue(client);

    await backfillStoredGeo();

    const updates = calls.filter((s) => /^UPDATE /i.test(s));
    expect(updates).toHaveLength(1);
    expect((updates[0].match(/::inet/g) ?? []).length).toBe(37);
  });

  it('pauses entirely when the budget is 0', async () => {
    getValues.mockResolvedValue({ ...BASE_VALUES, geoipBackfillMaxRowsPerBeat: 0 });
    primePendingSelect(100);
    await backfillStoredGeo();
    expect(poolQuery).not.toHaveBeenCalled();
    expect(poolConnect).not.toHaveBeenCalled();
  });

  it('falls back to the default budget when the setting is missing/invalid', async () => {
    getValues.mockResolvedValue({ ...BASE_VALUES, geoipBackfillMaxRowsPerBeat: 'garbage' as unknown as number });
    primePendingSelect(100);
    const { client } = makeClient({ rowCount: 5 });
    poolConnect.mockResolvedValue(client);

    await backfillStoredGeo();

    // Default budget 50k → full 100-IP chunk runs (10 IPs × 5 rows each, far under).
    expect(poolConnect).toHaveBeenCalledTimes(1);
  });
});

describe('backfillStoredGeo — failure hygiene', () => {
  it('rolls back + releases when an UPDATE fails, and does not throw', async () => {
    getValues.mockResolvedValue({ ...BASE_VALUES, geoipBackfillMaxRowsPerBeat: 1_000_000 });
    primePendingSelect(50);
    const { client, calls } = makeClient(new Error('canceling statement due to statement timeout'));
    poolConnect.mockResolvedValue(client);

    await expect(backfillStoredGeo()).resolves.toBeUndefined();

    expect(calls).toContain('ROLLBACK');
    expect(calls).not.toContain('COMMIT');
    expect(client.release).toHaveBeenCalledTimes(1);
  });
});
