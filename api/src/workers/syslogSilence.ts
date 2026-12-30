import {pool, poolTelemetry} from '../db';
import { emitNotification, resolveNotificationsByDedupeKeys, type NotificationSeverity } from '../notifications';
import { getEffectiveSettingValue } from '../systemSettings';
import { LEADER_KEYS } from './leader';
import { initWorker, trackBeat } from './stats';
import { registerWorkerTrigger, unregisterWorkerTrigger } from './trigger';

/**
 * Syslog silence detection — the security watch for devices that STOPPED
 * sending logs. A device that used to log steadily and then goes quiet can
 * mean a broken syslog forwarder, a network partition … or an attacker
 * disabling logging before covering their tracks. The user asked for exactly
 * this: "detect if a device stopped to send logs at all — there we also need
 * a notification and a configurable heuristic system."
 *
 * Heuristic (all knobs read LIVE from Settings every check, ≤5s TTL cache):
 *   1. Aggregate security_events over the baseline window
 *      (syslogSilenceBaselineHours, default 24h) by attribution tuple
 *      (deviceId, senderIp, hostname).
 *   2. "Expected" senders = those with at least syslogSilenceMinVolume
 *      messages in the window — rare event-only devices are not monitored and
 *      can never trigger alerts.
 *   3. An expected sender whose newest message is older than
 *      syslogSilenceThresholdMinutes (default 60) is SILENT → emit a
 *      notification with a stable dedupe key, so the alert upserts (occurrences++)
 *      while the silence persists instead of flooding the bell.
 *   4. Expected senders that are alive again get their open silence alert
 *      auto-RESOLVED (recovery lifecycle).
 *
 * The baseline window is clamped to the security-event retention: if rows
 * needed for the volume measurement were already deleted, monitoring would
 * silently break — so a misconfigured pair can never disable detection.
 */

const BEAT_MS = 5 * 60_000; // every 5 minutes

export interface SyslogSourceRow {
  deviceId: string | null;
  senderIp: string | null;
  hostname: string | null;
  count: number;
  lastSeenMs: number;
}

/** Stable identity of a syslog source — used for notification dedupe keys. */
export function syslogSourceKey(row: Pick<SyslogSourceRow, 'deviceId' | 'senderIp' | 'hostname'>): string | null {
  return row.deviceId ?? row.senderIp ?? row.hostname ?? null;
}

export interface SilenceOptions {
  nowMs: number;
  minVolume: number;
  thresholdMs: number;
}

/**
 * Pure heuristic — split window rows into silent expected senders and the
 * recovered ones (expected senders currently alive). Rows below minVolume or
 * without any identity are ignored entirely. Exported for unit tests.
 */
export function findSilentSources(
  rows: SyslogSourceRow[],
  opts: SilenceOptions
): { silent: SyslogSourceRow[]; recovered: SyslogSourceRow[] } {
  const silent: SyslogSourceRow[] = [];
  const recovered: SyslogSourceRow[] = [];
  for (const row of rows) {
    if (row.count < opts.minVolume || syslogSourceKey(row) === null) continue;
    if (opts.nowMs - row.lastSeenMs > opts.thresholdMs) silent.push(row);
    else recovered.push(row);
  }
  return { silent, recovered };
}

/** One detection pass. Exported so the re-trigger registry and tests can call it. */
export async function runSilenceCheck(): Promise<void> {
  if ((await getEffectiveSettingValue('syslogSilenceDetectionEnabled')) !== true) return;

  const baselineHours = Math.max(1, Number(await getEffectiveSettingValue('syslogSilenceBaselineHours')) || 24);
  const minVolume = Math.max(1, Number(await getEffectiveSettingValue('syslogSilenceMinVolume')) || 10);
  const thresholdMinutes = Math.max(5, Number(await getEffectiveSettingValue('syslogSilenceThresholdMinutes')) || 60);
  const severityRaw = await getEffectiveSettingValue('syslogSilenceSeverity');
  const severity: NotificationSeverity = severityRaw === 'info' || severityRaw === 'critical' ? severityRaw : 'warning';

  // Clamp the baseline to retention (see module docs).
  const retentionDays = Math.max(1, Number(await getEffectiveSettingValue('securityEventRetentionDays')) || 7);
  const effectiveBaselineHours = Math.min(baselineHours, retentionDays * 24);
  const baselineMs = effectiveBaselineHours * 3_600_000;

  const nowMs = Date.now();
  const result = await poolTelemetry.query(
    `SELECT "deviceId", "senderIp", "hostname",
            COUNT(*)::bigint AS count, MAX("tsMs")::bigint AS "lastSeenMs"
     FROM security_events
     WHERE "tsMs" >= $1
     GROUP BY "deviceId", "senderIp", "hostname"`,
    [nowMs - baselineMs]
  );

  const rows: SyslogSourceRow[] = result.rows.map((r) => ({
    deviceId: r.deviceId ?? null,
    senderIp: r.senderIp ?? null,
    hostname: r.hostname ?? null,
    count: Number(r.count),
    lastSeenMs: Number(r.lastSeenMs),
  }));

  const { silent, recovered } = findSilentSources(rows, { nowMs, minVolume, thresholdMs: thresholdMinutes * 60_000 });

  for (const row of silent) {
    const key = syslogSourceKey(row);
    if (!key) continue;
    const label = row.hostname ?? row.senderIp ?? 'unknown sender';
    const quietMinutes = Math.round((nowMs - row.lastSeenMs) / 60_000);
    await emitNotification({
      severity,
      source: 'system',
      deviceId: row.deviceId ?? undefined,
      title: `Syslog silence: ${label} stopped sending logs`,
      message: `No syslog messages from ${label} for ${quietMinutes} min (last seen ${new Date(row.lastSeenMs).toISOString()}); expected ≥${minVolume} messages in the last ${effectiveBaselineHours}h. A silent device can mean a broken forwarder, a network partition — or an attacker disabling logging.`,
      dedupeKey: `syslog-silence:${key}`,
      context: {
        kind: 'syslog-silence',
        deviceId: row.deviceId,
        senderIp: row.senderIp,
        hostname: row.hostname,
        volumeInWindow: row.count,
        lastSeenIso: new Date(row.lastSeenMs).toISOString(),
        baselineHours: effectiveBaselineHours,
        thresholdMinutes,
      },
    });
  }

  // Recovery: expected senders that are alive again → resolve their open alerts.
  const recoveredKeys = recovered
    .map((r) => syslogSourceKey(r))
    .filter((k): k is string => k !== null)
    .map((k) => `syslog-silence:${k}`);
  if (recoveredKeys.length > 0) await resolveNotificationsByDedupeKeys(recoveredKeys);
}

export function startSyslogSilenceWorker(): () => void {
  initWorker('syslogSilence', LEADER_KEYS.syslogSilence);
  // eslint-disable-next-line no-console
  console.log('[syslog-silence] worker started (heuristics read live from Settings)');

  // Immediate first check so a fresh install gets coverage without waiting.
  void trackBeat('syslogSilence', runSilenceCheck).catch((err) => {
    // eslint-disable-next-line no-console
    console.error('[syslog-silence] initial check failed:', err);
  });

  const timer = setInterval(() => {
    void trackBeat('syslogSilence', runSilenceCheck).catch((err) => {
      // eslint-disable-next-line no-console
      console.error('[syslog-silence] check failed:', err);
    });
  }, BEAT_MS);

  registerWorkerTrigger('syslogSilence', () => trackBeat('syslogSilence', runSilenceCheck), BEAT_MS);

  return () => {
    unregisterWorkerTrigger('syslogSilence');
    clearInterval(timer);
  };
}
