import { and, isNotNull, lt } from 'drizzle-orm';
import { db, pool } from '../db';
import * as schema from '../db/schema';
import { deleteRepoFile, FileRepoError } from '../fileRepo';
import { getEffectiveSettingValue } from '../systemSettings';
import { LEADER_KEYS } from './leader';
import { BusyGuard, batchedDelete, retentionSweepBatchRows } from './retentionSweep';
import { initWorker, trackBeat } from './stats';
import { registerWorkerTrigger, unregisterWorkerTrigger } from './trigger';

/**
 * Diagnostics run-history retention (Plan 2, Task 5).
 *
 * Deletes diagnostic_runs rows past `diagnosticRetentionDays` (Settings,
 * default 14) TOGETHER WITH their capture artifacts: a run row deleted without
 * releasing its file-repo bytes would orphan the pcap blob forever (nothing
 * references it anymore). Structure mirrors logRetention.ts — hourly sweep,
 * BusyGuard re-entry guard, batched deletes, leader-gated from index.ts.
 *
 * startedAt/finishedAt are ISO-8601 TEXT (house convention), so the cutoff is
 * compared lexicographically — same trick logRetention relies on.
 */

const SWEEP_INTERVAL_MS = 3_600_000; // hourly, same cadence as log retention
const sweepGuard = new BusyGuard();

/** One retention sweep: expired artifacts first, then the run rows. */
export async function sweepExpiredDiagnosticRuns(): Promise<void> {
  if (!sweepGuard.tryStart()) return; // a previous sweep is still running
  try {
    const days = Number(await getEffectiveSettingValue('diagnosticRetentionDays')) || 14;
    const cutoff = new Date(Date.now() - days * 24 * 60 * 60 * 1000).toISOString();
    const batchRows = await retentionSweepBatchRows();

    // Artifact pass FIRST, while the rows pointing at the blobs still exist.
    // Bounded by the shared sweep budget (the same one batchedDelete uses) —
    // expired runs are operator-initiated, so the backlog realistically never
    // approaches it; the bound is a statement-size guard, not a limiter.
    const expired = await db.query.diagnosticRuns.findMany({
      where: and(
        lt(schema.diagnosticRuns.startedAt, cutoff),
        isNotNull(schema.diagnosticRuns.artifactFileId),
      ),
      columns: { artifactFileId: true },
      limit: batchRows,
    });
    let artifactsDeleted = 0;
    for (const row of expired) {
      const fileId = row.artifactFileId;
      if (!fileId) continue;
      try {
        await deleteRepoFile(fileId);
        artifactsDeleted += 1;
      } catch (err) {
        // 404 = the file row is already gone (deleted via the Files UI or an
        // earlier partial sweep) — that IS the goal state, stay quiet.
        if (err instanceof FileRepoError && err.status === 404) continue;
        // Orphan trade-off (deliberate): the run row is deleted below
        // regardless, so a failed artifact delete leaves the blob orphaned in
        // the repo. A file-repo failure must not wedge the sweeper — retention
        // stalling is worse than a stray blob (fileRepo's contract treats
        // orphaned blobs as harmless, and its deletes are idempotent).
        // eslint-disable-next-line no-console
        console.error('[diagnostics-retention] artifact deletion failed', { fileId, err });
      }
    }

    // Row pass: delete the expired runs themselves (batched, house pattern).
    const runsDeleted = await batchedDelete('diagnostic_runs', '"startedAt" < $1', [cutoff], batchRows, pool);
    if (runsDeleted > 0 || artifactsDeleted > 0) {
      // eslint-disable-next-line no-console
      console.log(`[diagnostics-retention] swept ${runsDeleted} run row(s), ${artifactsDeleted} artifact file(s)`);
    }
  } finally {
    sweepGuard.end();
  }
}

/**
 * Starts the worker: registers stats/trigger hooks, fires the first sweep
 * immediately, then sweeps hourly. Returns the teardown fn (unregister +
 * clearInterval) — index.ts pushes it into `workerStops` for SIGTERM.
 */
export function startDiagnosticRetentionWorker(): () => void {
  initWorker('diagnostics-retention', LEADER_KEYS.diagnosticsRetention);
  // eslint-disable-next-line no-console
  console.log('[diagnostics-retention] worker started (retention window read live from Settings)');

  void trackBeat('diagnostics-retention', sweepExpiredDiagnosticRuns).catch((err) => {
    // eslint-disable-next-line no-console
    console.error('[diagnostics-retention] initial sweep failed:', err);
  });

  const timer = setInterval(() => {
    void trackBeat('diagnostics-retention', sweepExpiredDiagnosticRuns).catch((err) => {
      // eslint-disable-next-line no-console
      console.error('[diagnostics-retention] sweep failed:', err);
    });
  }, SWEEP_INTERVAL_MS);

  registerWorkerTrigger(
    'diagnostics-retention',
    () => trackBeat('diagnostics-retention', sweepExpiredDiagnosticRuns),
    SWEEP_INTERVAL_MS
  );

  return () => {
    unregisterWorkerTrigger('diagnostics-retention');
    clearInterval(timer);
  };
}