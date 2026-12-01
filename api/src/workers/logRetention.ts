import { lt } from 'drizzle-orm';
import { db } from '../db';
import * as schema from '../db/schema';
import { LEADER_KEYS } from './leader';
import { initWorker, trackBeat } from './stats';
import { registerWorkerTrigger, unregisterWorkerTrigger } from './trigger';
import { getEffectiveSettingValue } from '../systemSettings';

/**
 * Retention for plugin log entries (see routes/internal.ts POST /plugin/logs)
 * and plugin self-metrics samples (see workers/pluginMetrics.ts). Rows older
 * than LOG_RETENTION_DAYS are deleted on an hourly sweep — the same
 * cutoff-DELETE pattern as the telemetry worker's stale-inventory sweep.
 * ISO-8601 strings compare correctly lexicographically, so a plain string
 * comparison is safe against the TEXT timestamp columns.
 */

const SWEEP_INTERVAL_MS = 3_600_000; // hourly — log volume makes this cheap enough to run often

async function sweepExpiredLogs(): Promise<void> {
  const retentionDays = Number(await getEffectiveSettingValue('logRetentionDays')) || 7;
  const cutoff = new Date(Date.now() - retentionDays * 24 * 60 * 60 * 1000).toISOString();
  await db.delete(schema.pluginLogs).where(lt(schema.pluginLogs.emittedAt, cutoff));
  // Self-metrics samples share the retention window (one row per plugin per
  // 30s — ~2.9k rows/plugin/week at default settings; cheap to keep a week).
  await db.delete(schema.pluginMetrics).where(lt(schema.pluginMetrics.sampledAt, cutoff));
}

/**
 * Starts the log retention sweep. Must be called only after the API has bound
 * its port (same rule as every other worker — see index.ts app.listen callback).
 */
export function startLogRetentionWorker(): () => void {
  initWorker('retention', LEADER_KEYS.retention);
  // eslint-disable-next-line no-console
  console.log('[log-retention] worker started (retention read live from Settings)');

  // First sweep runs immediately so stale rows from before the feature (or a
  // retention change) are cleaned up without waiting an hour.
  void trackBeat('retention', sweepExpiredLogs).catch((err) => {
    // eslint-disable-next-line no-console
    console.error('[log-retention] initial sweep failed:', err);
  });

  const timer = setInterval(() => {
    void trackBeat('retention', sweepExpiredLogs).catch((err) => {
      // eslint-disable-next-line no-console
      console.error('[log-retention] sweep failed:', err);
    });
  }, SWEEP_INTERVAL_MS);

  registerWorkerTrigger('retention', () => trackBeat('retention', sweepExpiredLogs), SWEEP_INTERVAL_MS);

  return () => {
    unregisterWorkerTrigger('retention');
    clearInterval(timer);
  };
}
