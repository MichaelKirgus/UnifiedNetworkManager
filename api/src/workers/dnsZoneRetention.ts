import { LEADER_KEYS } from './leader';
import { initWorker, trackBeat } from './stats';
import { registerWorkerTrigger, unregisterWorkerTrigger } from './trigger';
import { getEffectiveSettingValue } from '../systemSettings';
import { poolTelemetry } from '../db';
import { BusyGuard, batchedDelete, retentionSweepBatchRows } from './retentionSweep';

/**
 * Retention for DNS zone change-event rows (device_dns_zone_events — emitted by
 * the telemetry worker's dnsZones ingest as appeared / serial-changed /
 * disappeared). The table is an append-only change history; without retention
 * it grows unbounded. This worker deletes events older than
 * dnsZoneHistoryRetentionDays (Settings → DNS, default 30) on an hourly sweep —
 * the same cutoff-DELETE pattern as dnsQueryRetention.ts.
 *
 * Cutoff is lexicographic ISO-8601 TEXT (house convention — detectedAt is
 * stored as `new Date().toISOString()` output). Only the HISTORY expires:
 * current zone/record state lives in deviceDnsZones/deviceDnsRecords and is
 * maintained by the telemetry ingest + 24h stale sweep, not here.
 */

const SWEEP_INTERVAL_MS = 3_600_000; // hourly — same cadence as log retention
const sweepGuard = new BusyGuard();

/** Exported for tests — the sweep body without the timer/leader wiring. */
export async function sweepExpiredDnsZoneEvents(): Promise<void> {
  if (!sweepGuard.tryStart()) return; // previous sweep still running — skip this tick
  try {
    const retentionDays = Number(await getEffectiveSettingValue('dnsZoneHistoryRetentionDays')) || 30;
    const cutoff = new Date(Date.now() - retentionDays * 24 * 60 * 60 * 1000).toISOString();
    const batchRows = await retentionSweepBatchRows();
    const deleted = await batchedDelete('device_dns_zone_events', '"detectedAt" < $1', [cutoff], batchRows, poolTelemetry);
    if (deleted > 0) {
      // eslint-disable-next-line no-console
      console.log(`[dns-zone-retention] swept ${deleted} row(s)`);
    }
  } finally {
    sweepGuard.end();
  }
}

/**
 * Starts the DNS zone-event retention sweep. Must be called only after the API
 * has bound its port (same rule as every other worker — see index.ts app.listen).
 */
export function startDnsZoneRetentionWorker(): () => void {
  initWorker('dnsZoneRetention', LEADER_KEYS.dnsZoneRetention);
  // eslint-disable-next-line no-console
  console.log('[dns-zone-retention] worker started (retention read live from Settings)');

  // First sweep runs immediately so stale rows from before the feature (or a
  // retention change) are cleaned up without waiting an hour.
  void trackBeat('dnsZoneRetention', sweepExpiredDnsZoneEvents).catch((err) => {
    // eslint-disable-next-line no-console
    console.error('[dns-zone-retention] initial sweep failed:', err);
  });

  const timer = setInterval(() => {
    void trackBeat('dnsZoneRetention', sweepExpiredDnsZoneEvents).catch((err) => {
      // eslint-disable-next-line no-console
      console.error('[dns-zone-retention] sweep failed:', err);
    });
  }, SWEEP_INTERVAL_MS);

  registerWorkerTrigger('dnsZoneRetention', () => trackBeat('dnsZoneRetention', sweepExpiredDnsZoneEvents), SWEEP_INTERVAL_MS);

  return () => {
    unregisterWorkerTrigger('dnsZoneRetention');
    clearInterval(timer);
  };
}