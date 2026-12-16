/**
 * Unit tests for workers/diagnosticRetention.ts (Plan 2, Task 5) — the hourly
 * sweeper deleting diagnostic_runs rows past diagnosticRetentionDays (default
 * 14) TOGETHER WITH their pcap artifacts (the runs outlive nothing: deleting a
 * row without releasing its file-repo bytes would orphan the blob forever).
 *
 * No real db / no fake timers for the sweep itself: the house harness for
 * retention sweeps (retentionSweep.test.ts, geoip.worker.test.ts) mocks the
 * db + settings + file-repo and exercises the sweep through its exported seam.
 * The drizzle WHERE of the artifact SELECT is pinned by rendering it with
 * drizzle's PgDialect (SQL + bound params), and the batched DELETE is pinned
 * by its exact house SQL shape (batchedDelete in retentionSweep.ts).
 */

// uuid v14 ships an ESM node entry jest cannot require — the module graph
// reaches it via db (house pattern: deviceDiagnostics.test.ts).
jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));

jest.mock('../db', () => ({
  pool: { query: jest.fn() },
  db: { query: { diagnosticRuns: { findMany: jest.fn() } } },
}));
jest.mock('../systemSettings', () => ({ getEffectiveSettingValue: jest.fn() }));
jest.mock('../fileRepo', () => {
  class FileRepoError extends Error {
    status: number;
    constructor(status: number, message: string) {
      super(message);
      this.status = status;
    }
  }
  return { deleteRepoFile: jest.fn(), FileRepoError };
});
jest.mock('./stats', () => ({
  initWorker: jest.fn(),
  setLeaderState: jest.fn(),
  trackBeat: jest.fn(),
}));
jest.mock('./trigger', () => ({
  registerWorkerTrigger: jest.fn(),
  unregisterWorkerTrigger: jest.fn(),
}));

import { PgDialect } from 'drizzle-orm/pg-core';
import { db, pool } from '../db';
import { deleteRepoFile, FileRepoError } from '../fileRepo';
import { getEffectiveSettingValue } from '../systemSettings';
import { initWorker, trackBeat } from './stats';
import { registerWorkerTrigger, unregisterWorkerTrigger } from './trigger';
import { LEADER_KEYS } from './leader';
import { startDiagnosticRetentionWorker, sweepExpiredDiagnosticRuns } from './diagnosticRetention';

const mockPoolQuery = pool.query as jest.Mock;
const mockFindMany = db.query.diagnosticRuns.findMany as jest.Mock;
const mockGetSetting = getEffectiveSettingValue as jest.Mock;
const mockDeleteFile = deleteRepoFile as jest.Mock;
const mockTrackBeat = trackBeat as jest.Mock;

const dialect = new PgDialect();
const DAY_MS = 24 * 60 * 60 * 1000;

/** The batched DELETE issued by batchedDelete() against diagnostic_runs. */
function findRunDeleteCall(): [string, unknown[]] | undefined {
  const call = mockPoolQuery.mock.calls.find((c) => String(c[0]).startsWith('DELETE FROM diagnostic_runs'));
  return call ? [String(call[0]), call[1] as unknown[]] : undefined;
}

/** Cutoff ≈ now - ageDays, with slack for test/sweep clock drift. */
function expectCutoffAbout(actualIso: string, ageDays: number): void {
  const expected = Date.now() - ageDays * DAY_MS;
  expect(Math.abs(Date.parse(actualIso) - expected)).toBeLessThan(5_000);
}

beforeEach(() => {
  jest.resetAllMocks();
  mockGetSetting.mockResolvedValue(undefined); // no setting → house defaults
  mockFindMany.mockResolvedValue([]);
  mockDeleteFile.mockResolvedValue(undefined);
  mockPoolQuery.mockResolvedValue({ rowCount: 0 });
  jest.spyOn(console, 'log').mockImplementation(() => {});
  jest.spyOn(console, 'error').mockImplementation(() => {});
});

afterEach(() => {
  jest.restoreAllMocks();
});

describe('sweepExpiredDiagnosticRuns', () => {
  it('deletes runs past the cutoff and their artifacts', async () => {
    // Two expired runs, each carrying a pcap artifact.
    mockFindMany.mockResolvedValue([{ artifactFileId: 'file-1' }, { artifactFileId: 'file-2' }]);
    mockPoolQuery.mockResolvedValueOnce({ rowCount: 2 }).mockResolvedValue({ rowCount: 0 });

    await sweepExpiredDiagnosticRuns();

    // One deleteRepoFile per expired run's artifact.
    expect(mockDeleteFile.mock.calls.map((c) => c[0]).sort()).toEqual(['file-1', 'file-2']);

    // The artifact SELECT filters startedAt < cutoff (TEXT/ISO lexicographic —
    // the house convention) AND artifactFileId IS NOT NULL, bounded by the
    // sweep batch budget.
    expect(mockFindMany).toHaveBeenCalledTimes(1);
    const selArg = mockFindMany.mock.calls[0][0];
    const rendered = dialect.sqlToQuery(selArg.where);
    expect(rendered.sql).toContain('"startedAt" <');
    expect(rendered.sql).toContain('"artifactFileId" is not null');
    expectCutoffAbout(String(rendered.params[0]), 14); // default retention window
    expect(selArg.limit).toBe(5_000); // DEFAULT_RETENTION_SWEEP_BATCH_ROWS

    // batchedDelete on diagnostic_runs with the SAME cutoff predicate + budget.
    const del = findRunDeleteCall();
    expect(del).toBeDefined();
    expect(del![0]).toContain('"startedAt" < $1');
    expectCutoffAbout(String(del![1][0]), 14);
    expect(del![1][1]).toBe(5_000);
  });

  it('keeps recent runs — the cutoff predicate is the ONLY delete bound', async () => {
    // Nothing past the cutoff: the artifact SELECT comes back empty and the
    // batched DELETE matches zero rows (the mocks stand in for the predicate).
    mockFindMany.mockResolvedValue([]);
    mockPoolQuery.mockResolvedValue({ rowCount: 0 });

    await sweepExpiredDiagnosticRuns();

    expect(mockDeleteFile).not.toHaveBeenCalled();
    expect(console.log).not.toHaveBeenCalled(); // nothing swept → no log noise

    // The delete predicate is the SAME startedAt < cutoff bound (14d default),
    // so a run started inside the window is lexicographically >= cutoff and can
    // never match — recent runs survive by construction.
    const del = findRunDeleteCall();
    expect(del).toBeDefined();
    expect(del![0]).toContain('"startedAt" < $1');
    expect(del![0]).not.toContain('OR'); // no unbounded escape hatch
    expectCutoffAbout(String(del![1][0]), 14);
  });

  it('a failing deleteRepoFile is logged and does not block row deletion', async () => {
    mockFindMany.mockResolvedValue([{ artifactFileId: 'file-1' }]);
    mockDeleteFile.mockRejectedValue(new Error('repo down'));
    mockPoolQuery.mockResolvedValueOnce({ rowCount: 1 }).mockResolvedValue({ rowCount: 0 });

    await expect(sweepExpiredDiagnosticRuns()).resolves.toBeUndefined();

    expect(console.error).toHaveBeenCalled(); // failure visible...
    expect(findRunDeleteCall()).toBeDefined(); // ...but the run rows still go
  });

  it('respects the diagnosticRetentionDays setting override', async () => {
    mockGetSetting.mockImplementation(async (key: string) =>
      key === 'diagnosticRetentionDays' ? '3' : undefined
    );
    mockFindMany.mockResolvedValue([]);
    mockPoolQuery.mockResolvedValue({ rowCount: 0 });

    await sweepExpiredDiagnosticRuns();

    const rendered = dialect.sqlToQuery(mockFindMany.mock.calls[0][0].where);
    expectCutoffAbout(String(rendered.params[0]), 3); // 3d window, NOT 14d
    const del = findRunDeleteCall();
    expectCutoffAbout(String(del![1][0]), 3);
  });

  it('tolerates an already-deleted artifact (FileRepoError 404) without logging', async () => {
    // The artifact was removed through the Files UI before retention caught up:
    // 404 IS the goal state, not an error — stay quiet but keep sweeping.
    mockFindMany.mockResolvedValue([{ artifactFileId: 'file-gone' }]);
    mockDeleteFile.mockRejectedValue(new FileRepoError(404, 'File not found'));
    mockPoolQuery.mockResolvedValueOnce({ rowCount: 1 }).mockResolvedValue({ rowCount: 0 });

    await sweepExpiredDiagnosticRuns();

    expect(console.error).not.toHaveBeenCalled();
    expect(findRunDeleteCall()).toBeDefined();
  });
});

describe('startDiagnosticRetentionWorker', () => {
  it('registers the beat/trigger under a stable leader key and stops cleanly', () => {
    jest.useFakeTimers();
    try {
      expect(LEADER_KEYS.diagnosticsRetention).toBe(9033); // stable across restarts
      mockTrackBeat.mockResolvedValue(undefined);
      const logSpy = jest.spyOn(console, 'log').mockImplementation(() => {});

      const stop = startDiagnosticRetentionWorker();

      expect(initWorker).toHaveBeenCalledWith('diagnostics-retention', LEADER_KEYS.diagnosticsRetention);
      expect(mockTrackBeat).toHaveBeenCalled(); // initial sweep fires immediately
      expect(registerWorkerTrigger).toHaveBeenCalledWith('diagnostics-retention', expect.any(Function), 3_600_000);
      expect(jest.getTimerCount()).toBe(1); // hourly interval armed
      expect(logSpy).toHaveBeenCalled();

      stop();
      expect(unregisterWorkerTrigger).toHaveBeenCalledWith('diagnostics-retention');
      expect(jest.getTimerCount()).toBe(0); // interval cleared
    } finally {
      jest.useRealTimers();
    }
  });
});