import { poolTelemetry } from '../db';
import { LEADER_KEYS } from './leader';
import { initWorker, trackBeat } from './stats';
import { registerWorkerTrigger, unregisterWorkerTrigger } from './trigger';
import { getEffectiveSettingValue } from '../systemSettings';
import { BusyGuard, batchedDelete, retentionSweepBatchRows } from './retentionSweep';

/**
 * Retention for firewall event-log rows (see routes/internal.ts
 * POST /plugin/firewall-events). The table is an append-only log — busy
 * firewalls can push thousands of events per minute, so without retention it
 * grows unbounded. This worker deletes rows older than
 * FIREWALL_EVENT_RETENTION_DAYS on an hourly sweep — the same cutoff-DELETE
 * pattern as telemetryRetention.ts. Rows are cut by `tsMs` (epoch ms resolved
 * at ingest from the appliance-local timestamp + the device's known UTC
 * offset); rows whose timestamp was unparseable (tsMs NULL) fall back to a
 * lexicographic compare on the raw `ts` string so they still age out.
 */

const SWEEP_INTERVAL_MS = 3_600_000; // hourly — same cadence as log retention
const sweepGuard = new BusyGuard();

async function sweepExpiredFirewallEvents(): Promise<void> {
  if (!sweepGuard.tryStart()) return; // previous sweep still running — skip this tick
  try {
    const retentionDays = Number(await getEffectiveSettingValue('firewallEventRetentionDays')) || 7;
    const cutoffMs = Date.now() - retentionDays * 24 * 60 * 60 * 1000;
    const batchRows = await retentionSweepBatchRows();
    const deleted = await batchedDelete(
      'firewall_events',
      '"tsMs" < $1 OR ("tsMs" IS NULL AND "ts" < $2)',
      [cutoffMs, new Date(cutoffMs).toISOString()],
      batchRows,
      poolTelemetry,
    );
    if (deleted > 0) {
      // eslint-disable-next-line no-console
      console.log(`[firewall-event-retention] swept ${deleted} row(s)`);
    }
  } finally {
    sweepGuard.end();
  }
}

/**
 * Starts the firewall-event retention sweep. Must be called only after the API
 * has bound its port (same rule as every other worker — see index.ts app.listen).
 */
export function startFirewallEventRetentionWorker(): () => void {
  initWorker('firewallEventRetention', LEADER_KEYS.firewallEventRetention);
  // eslint-disable-next-line no-console
  console.log('[firewall-event-retention] worker started (retention read live from Settings)');

  // First sweep runs immediately so stale rows from before the feature (or a
  // retention change) are cleaned up without waiting an hour.
  void trackBeat('firewallEventRetention', sweepExpiredFirewallEvents).catch((err) => {
    // eslint-disable-next-line no-console
    console.error('[firewall-event-retention] initial sweep failed:', err);
  });

  const timer = setInterval(() => {
    void trackBeat('firewallEventRetention', sweepExpiredFirewallEvents).catch((err) => {
      // eslint-disable-next-line no-console
      console.error('[firewall-event-retention] sweep failed:', err);
    });
  }, SWEEP_INTERVAL_MS);

  registerWorkerTrigger(
    'firewallEventRetention',
    () => trackBeat('firewallEventRetention', sweepExpiredFirewallEvents),
    SWEEP_INTERVAL_MS,
  );

  return () => {
    unregisterWorkerTrigger('firewallEventRetention');
    clearInterval(timer);
  };
}
