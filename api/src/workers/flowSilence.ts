/**
 * Flow silence detection — "which IPs send flow data, and what if one stops?"
 *
 * The flow-pipeline twin of workers/syslogSilence.ts: an exporter (a device
 * with sFlow/NetFlow export enabled) pushes tuples to a flow-collector plugin
 * every few seconds. Each row in flow_micro carries the collector that
 * received it ("collectorId") and, since exporter tracking went live, the
 * EXPORTER's own IP ("agentIp" — NULL on rows from older collector versions).
 *
 * Heuristic (all knobs read LIVE from Settings every check, ≤5s TTL cache):
 *   1. Aggregate flow_micro over the baseline window
 *      (flowSilenceBaselineHours, default 24h) per (collectorId, agentIp).
 *   2. "Expected" exporters = those with at least flowSilenceMinVolume tuples
 *      in the window — rare event-only segments are not monitored and can
 *      never trigger alerts. Tuple counts (not bytes) so sampling-rate
 *      differences between exporters don't skew the floor.
 *   3. An expected exporter whose newest tuple is older than
 *      flowSilenceThresholdMinutes (default 30) is SILENT → emit a
 *      notification with a stable dedupe key, so the alert upserts
 *      (occurrences++) while the silence persists instead of flooding the bell.
 *   4. Expected exporters that are alive again get their open silence alert
 *      auto-RESOLVED (recovery lifecycle).
 *
 * flow_micro is queried directly — NOT the agg tiers — because the aggregate
 * tables intentionally drop collector identity: per-exporter dedup merges rows
 * across collectors, so only the raw tier can attribute a tuple to a specific
 * exporter. The baseline window is clamped to the raw tier's retention
 * (flowMicroRetentionDays), same as syslogSilence clamps to
 * securityEventRetentionDays: if the rows needed for the volume measurement
 * were already deleted, monitoring would silently break.
 */
import {pool, poolTelemetry} from '../db';
import { emitNotification, resolveNotificationsByDedupeKeys, type NotificationSeverity } from '../notifications';
import { getEffectiveSettingValue } from '../systemSettings';
import { LEADER_KEYS } from './leader';
import { initWorker, trackBeat } from './stats';
import { registerWorkerTrigger, unregisterWorkerTrigger } from './trigger';

const BEAT_MS = 5 * 60_000; // every 5 minutes

export interface FlowSourceRow {
  collectorId: string;
  agentIp: string;
  /** Tuples contributed by this exporter inside the baseline window. */
  tuples: number;
  /** Epoch ms of this exporter's most recent tuple in the window. */
  lastSeenMs: number;
}

/** Stable identity of a flow source (collector + exporter) — dedupe keys. */
export function flowSourceKey(row: Pick<FlowSourceRow, 'collectorId' | 'agentIp'>): string {
  return `${row.collectorId}:${row.agentIp}`;
}

export interface FlowSilenceOptions {
  nowMs: number;
  minVolume: number;
  thresholdMs: number;
}

/**
 * Pure heuristic — split window rows into silent expected exporters and the
 * recovered ones (expected exporters currently alive). Rows below minVolume or
 * without any identity are ignored entirely. Exported for unit tests.
 */
export function findSilentFlowSources(
  rows: FlowSourceRow[],
  opts: FlowSilenceOptions,
): { silent: FlowSourceRow[]; recovered: FlowSourceRow[] } {
  const silent: FlowSourceRow[] = [];
  const recovered: FlowSourceRow[] = [];
  for (const row of rows) {
    // No exporter identity (older collector versions) → nothing to monitor.
    if (!row.agentIp || !row.collectorId || row.tuples < opts.minVolume) continue;
    if (opts.nowMs - row.lastSeenMs > opts.thresholdMs) silent.push(row);
    else recovered.push(row);
  }
  return { silent, recovered };
}

/** One detection pass. Exported so the re-trigger registry and tests can call it. */
export async function runFlowSilenceCheck(): Promise<void> {
  if ((await getEffectiveSettingValue('flowSilenceDetectionEnabled')) !== true) return;

  const baselineHours = Math.max(1, Number(await getEffectiveSettingValue('flowSilenceBaselineHours')) || 24);
  const minVolume = Math.max(1, Number(await getEffectiveSettingValue('flowSilenceMinVolume')) || 100);
  const thresholdMinutes = Math.max(5, Number(await getEffectiveSettingValue('flowSilenceThresholdMinutes')) || 30);
  const severityRaw = await getEffectiveSettingValue('flowSilenceSeverity');
  const severity: NotificationSeverity = severityRaw === 'info' || severityRaw === 'critical' ? severityRaw : 'warning';

  // Clamp the baseline to the raw tier's retention (see module docs).
  const retentionDays = Math.max(1, Number(await getEffectiveSettingValue('flowMicroRetentionDays')) || 7);
  const effectiveBaselineHours = Math.min(baselineHours, retentionDays * 24);
  const baselineMs = effectiveBaselineHours * 3_600_000;

  const nowMs = Date.now();
  // ts is TIMESTAMPTZ — epoch ms via EXTRACT(EPOCH FROM ...). Rows without an
  // exporter identity are excluded: no stable key to dedupe against.
  const result = await poolTelemetry.query(
    `SELECT "collectorId", "agentIp", COUNT(*)::bigint AS tuples,
            (EXTRACT(EPOCH FROM MAX("ts")) * 1000)::bigint AS "lastSeenMs"
     FROM flow_micro
     WHERE "ts" >= to_timestamp($1 / 1000.0)
       AND COALESCE("agentIp", '') <> ''
     GROUP BY "collectorId", "agentIp"`,
    [nowMs - baselineMs]
  );

  const rows: FlowSourceRow[] = result.rows.map((r) => ({
    collectorId: String(r.collectorId),
    agentIp: String(r.agentIp),
    tuples: Number(r.tuples),
    lastSeenMs: Number(r.lastSeenMs),
  }));

  const { silent, recovered } = findSilentFlowSources(rows, { nowMs, minVolume, thresholdMs: thresholdMinutes * 60_000 });

  // Collector display names for the notification titles (one batched query).
  const collectorIds = [...new Set(silent.map((r) => r.collectorId))];
  const collectorNames = new Map<string, string>();
  if (collectorIds.length > 0) {
    const cRes = await pool.query(`SELECT id, name FROM plugins WHERE id = ANY($1::text[])`, [collectorIds]);
    for (const r of cRes.rows) collectorNames.set(String(r.id), String(r.name));
  }

  // Best-effort device attribution for the silent exporters: match the
  // exporter IP against registered devices (primary managementAddress +
  // secondary IPs) so notifications group by device like syslog-silence does.
  const agentIps = [...new Set(silent.map((r) => r.agentIp))];
  const ipToDeviceId = new Map<string, string>();
  if (agentIps.length > 0) {
    const dRes = await pool.query(
      `SELECT address, "deviceId" FROM (
         SELECT "managementAddress" AS address, id AS "deviceId" FROM devices WHERE "managementAddress" IS NOT NULL
         UNION ALL
         SELECT address, "deviceId" FROM device_ips
       ) all_ips WHERE address = ANY($1::text[])`,
      [agentIps]
    );
    for (const r of dRes.rows) {
      const ip = String(r.address);
      if (!ipToDeviceId.has(ip)) ipToDeviceId.set(ip, String(r.deviceId));
    }
  }

  for (const row of silent) {
    const collectorName = collectorNames.get(row.collectorId) ?? row.collectorId;
    const quietMinutes = Math.round((nowMs - row.lastSeenMs) / 60_000);
    await emitNotification({
      severity,
      source: 'system',
      deviceId: ipToDeviceId.get(row.agentIp),
      title: `Flow silence: ${row.agentIp} stopped sending flows to ${collectorName}`,
      message: `No flow data from exporter ${row.agentIp} for ${quietMinutes} min (last seen ${new Date(row.lastSeenMs).toISOString()}); expected ≥${minVolume} tuples in the last ${effectiveBaselineHours}h. A silent exporter can mean a broken export config, a network partition — or a device that stopped its telemetry on purpose.`,
      dedupeKey: `flow-silence:${flowSourceKey(row)}`,
      context: {
        kind: 'flow-silence',
        collectorId: row.collectorId,
        agentIp: row.agentIp,
        volumeInWindow: row.tuples,
        lastSeenIso: new Date(row.lastSeenMs).toISOString(),
        baselineHours: effectiveBaselineHours,
        thresholdMinutes,
      },
    });
  }

  // Recovery: expected exporters that are alive again → resolve their open alerts.
  const recoveredKeys = recovered.map((r) => `flow-silence:${flowSourceKey(r)}`);
  if (recoveredKeys.length > 0) await resolveNotificationsByDedupeKeys(recoveredKeys);
}

export function startFlowSilenceWorker(): () => void {
  initWorker('flowSilence', LEADER_KEYS.flowSilence);
  // eslint-disable-next-line no-console
  console.log('[flow-silence] worker started (heuristics read live from Settings)');

  // Immediate first check so a fresh install gets coverage without waiting.
  void trackBeat('flowSilence', runFlowSilenceCheck).catch((err) => {
    // eslint-disable-next-line no-console
    console.error('[flow-silence] initial check failed:', err);
  });

  const timer = setInterval(() => {
    void trackBeat('flowSilence', runFlowSilenceCheck).catch((err) => {
      // eslint-disable-next-line no-console
      console.error('[flow-silence] check failed:', err);
    });
  }, BEAT_MS);

  registerWorkerTrigger('flowSilence', () => trackBeat('flowSilence', runFlowSilenceCheck), BEAT_MS);

  return () => {
    unregisterWorkerTrigger('flowSilence');
    clearInterval(timer);
  };
}
