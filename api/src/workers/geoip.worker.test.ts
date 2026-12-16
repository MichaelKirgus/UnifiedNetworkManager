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
jest.mock('../db', () => {
  const pool = { query: jest.fn(), connect: jest.fn() };
  // Split-DB aliases: the backfill UPDATEs go through the telemetry pool's
  // connect(); core reads (system_settings) stay on pool. Same mock for both.
  return { pool, poolTelemetry: pool };
});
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
    if (/^SELECT /i.test(sql)) {
      const next = pendingSelects.shift() ?? [];
      if (next instanceof Error) throw next;
      return { rows: next };
    }
    return {}; // BEGIN / SET LOCAL statement_timeout / COMMIT / ROLLBACK
  });
  const release = jest.fn();
  return { client: { query, release }, calls };
}

/** Discovery SELECT results queued per pass (shifted in order; empty after). */
let pendingSelects: Array<Array<{ ip: string }> | Error> = [];

/** n pending IPs for the FIRST discovery pass only (later passes empty). */
function primePendingSelect(n: number): void {
  pendingSelects = [Array.from({ length: n }, (_, i) => ({ ip: `10.9.${Math.floor(i / 256)}.${i % 256}` }))];
}

const BASE_VALUES = { geoipEnabled: true, geoipActiveFileId: 'file-1' };

beforeEach(() => {
  jest.resetAllMocks();
  pendingSelects = [];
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
    const { client } = makeClient({ rowCount: 1 });
    poolConnect.mockResolvedValue(client);
    await backfillStoredGeo();
    // all four tier/direction passes run their (empty) discovery SELECTs — index-only, cheap
    expect(poolConnect).toHaveBeenCalledTimes(4);
    expect(poolQuery).not.toHaveBeenCalled();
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
    // every chunk: BEGIN → SET LOCAL statement_timeout → UPDATE → COMMIT;
    // discovery adds its own txn with the shorter scan timeout
    for (const s of calls) {
      if (/^UPDATE /i.test(s) || /^SELECT /i.test(s)) continue;
      expect(['BEGIN', 'COMMIT', 'SET LOCAL statement_timeout = 600000', 'SET LOCAL statement_timeout = 60000']).toContain(s);
    }
    expect(calls.filter((s) => s === 'BEGIN').length).toBe(7); // 4 discovery + 3 chunks
    expect(client.release).toHaveBeenCalledTimes(7);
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
    expect(client.release).toHaveBeenCalledTimes(4); // discovery + 3 chunks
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
    expect(poolConnect).toHaveBeenCalledTimes(5); // 4 discovery + one chunk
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
    // only the four discovery txns committed; the failed UPDATE txn rolled back
    expect(calls.filter((s) => s === 'COMMIT').length).toBe(4);
    expect(client.release).toHaveBeenCalledTimes(5); // 4 discovery + failed chunk
  });

  it('rolls back + releases when the discovery scan itself times out (no zombie backend)', async () => {
    pendingSelects = [new Error('canceling statement due to statement timeout')];
    const { client, calls } = makeClient({ rowCount: 5 });
    poolConnect.mockResolvedValue(client);

    await expect(backfillStoredGeo()).resolves.toBeUndefined(); // beat must not throw

    expect(calls).toContain('ROLLBACK');
    // every one of the four discovery clients was released — none left pinned in postgres
    expect(client.release).toHaveBeenCalledTimes(4);
  });
});

describe('backfillStoredGeo — discovery scan guards (v0.19.2)', () => {
  it('bounds the discovery scan with its own (shorter) statement timeout', async () => {
    primePendingSelect(5);
    const { client, calls } = makeClient({ rowCount: 5 });
    poolConnect.mockResolvedValue(client);

    await backfillStoredGeo();

    expect(calls).toContain('SET LOCAL statement_timeout = 60000'); // discovery scan
    expect(calls).toContain('SET LOCAL statement_timeout = 600000'); // UPDATE chunks
  });

  it('dedupes repeated IPs from the plain (non-DISTINCT) discovery scan', async () => {
    pendingSelects = [[{ ip: '10.9.0.1' }, { ip: '10.9.0.1' }, { ip: '10.9.0.2' }]];
    const { client, calls } = makeClient({ rowCount: 5 });
    poolConnect.mockResolvedValue(client);

    await backfillStoredGeo();

    const updates = calls.filter((s) => /^UPDATE /i.test(s));
    expect(updates).toHaveLength(1); // only the first pass has rows
    // the 3 scan rows collapse to 2 distinct IPs in the UPDATE
    expect((updates[0].match(/::inet/g) ?? []).length).toBe(2);
  });

  it('uses a plain LIMIT scan (no DISTINCT — the v0.19.x zombie-scan cause)', async () => {
    primePendingSelect(3);
    const { client, calls } = makeClient({ rowCount: 3 });
    poolConnect.mockResolvedValue(client);

    await backfillStoredGeo();

    const select = calls.find((s) => /^SELECT /i.test(s));
    expect(select).toBeDefined();
    expect(select).not.toMatch(/DISTINCT/);
    expect(select).toMatch(/LIMIT \$1$/);
  });
});

describe('backfillStoredGeo — configurable limits (v0.19.4)', () => {
  it('honors custom discovery/statement timeouts from settings', async () => {
    getValues.mockResolvedValue({
      ...BASE_VALUES,
      geoipBackfillMaxRowsPerBeat: 1_000_000,
      geoipBackfillDiscoveryTimeoutMs: 45_000,
      geoipBackfillStatementTimeoutMs: 300_000,
    });
    primePendingSelect(5);
    const { client, calls } = makeClient({ rowCount: 5 });
    poolConnect.mockResolvedValue(client);

    await backfillStoredGeo();

    expect(calls).toContain('SET LOCAL statement_timeout = 45000'); // discovery scan
    expect(calls).toContain('SET LOCAL statement_timeout = 300000'); // UPDATE chunks
    expect(calls).not.toContain('SET LOCAL statement_timeout = 60000');
    expect(calls).not.toContain('SET LOCAL statement_timeout = 600000');
  });

  it('honors custom discovery batch + chunk size from settings', async () => {
    getValues.mockResolvedValue({
      ...BASE_VALUES,
      geoipBackfillMaxRowsPerBeat: 1_000_000,
      geoipBackfillBatchLimit: 500,
      geoipBackfillChunkSize: 25,
    });
    primePendingSelect(60); // first pass only; discovery LIMIT is the batch limit
    const { client, calls } = makeClient({ rowCount: 100 });
    poolConnect.mockResolvedValue(client);

    await backfillStoredGeo();

    const updates = calls.filter((s) => /^UPDATE /i.test(s));
    // 60 pending IPs → chunks of 25: 25/25/10
    expect(updates.map((s) => (s.match(/::inet/g) ?? []).length)).toEqual([25, 25, 10]);
  });

  it('falls back to the built-in defaults when the new settings are absent or invalid', async () => {
    getValues.mockResolvedValue({
      ...BASE_VALUES,
      geoipBackfillMaxRowsPerBeat: 1_000_000,
      geoipBackfillDiscoveryTimeoutMs: 'garbage' as unknown as number,
      geoipBackfillStatementTimeoutMs: -5 as unknown as number,
      geoipBackfillBatchLimit: 0 as unknown as number,
      geoipBackfillChunkSize: undefined,
    });
    primePendingSelect(120);
    const { client, calls } = makeClient({ rowCount: 100 });
    poolConnect.mockResolvedValue(client);

    await backfillStoredGeo();

    expect(calls).toContain('SET LOCAL statement_timeout = 60000'); // default discovery timeout
    expect(calls).toContain('SET LOCAL statement_timeout = 600000'); // default write timeout
    const updates = calls.filter((s) => /^UPDATE /i.test(s));
    // default chunk size 100 → 120 pending IPs → 100/20
    expect(updates.map((s) => (s.match(/::inet/g) ?? []).length)).toEqual([100, 20]);
  });
});
