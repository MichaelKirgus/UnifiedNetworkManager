import * as fs from 'fs';
import * as path from 'path';
import { reconcileRevokedSerials } from '../ca/revokeReconcile';
import { pool } from '../db';
import { getEffectiveSettingValue } from '../systemSettings';
import { emitNotification, resolveNotificationsByDedupeKeys } from '../notifications';
import { buildRejectBurstNotification, buildRejectNotification, enrichAuthRows } from '../radius/authEnrich';
import { PROBE_USERNAME, probeRadius } from '../radius/probe';
import { parseRejectBurstSettings, staleBurstKeys } from '../radius/rejectBurst';
import { RADIUS_CONFIG_PATH } from '../radius/radiusConfig';
import { LEADER_KEYS } from './leader';
import { initWorker, trackBeat } from './stats';
import { registerWorkerTrigger, unregisterWorkerTrigger, WorkerTriggerError } from './trigger';

/**
 * RADIUS self-monitoring worker (leader-gated).
 *
 * Five jobs on one coarse beat:
 *   1. PROBE — UNM checks its own FreeRADIUS sidecar the same way a device is
 *      checked: every cycle it sends ONE test Access-Request from the internal
 *      probe client (radius_probe_client, rendered into clients.conf by the API)
 *      and classifies the outcome. The EAP-only site answers PAP with
 *      Access-Reject — ANY well-formed reply proves radiusd is up, listening on
 *      1812, has loaded its config, and recognizes UNM's source IP (FreeRADIUS
 *      silently drops requests from unknown clients). Consecutive failures
 *      escalate to a notification (warning after WARN_STREAK, critical after
 *      CRIT_STREAK); recovery resolves it. While the probe is critical with a
 *      TIMEOUT (requests dropped entirely — e.g. a stale client table left by
 *      a bad HUP), the worker writes a restart marker into the shared render
 *      dir — re-written at most every ~6 min so a sustained outage keeps asking
 *      for restarts; the sidecar's entrypoint consumes it and gracefully
 *      restarts radiusd, which re-loads the correct on-disk config
 *      (auto-recovery).
 *      The latest outcome is stored in radius_monitor_state for GET /radius/status + the webapp.
 *   2. AUTH-FAIL AUDIT — rlm_sql writes one radpostauth row per completed auth
 *      attempt (ACCEPT and REJECT). This worker scans NEW rows past its cursor:
 *      a reject emits a warning notification deduped per username (re-fires only
 *      after the re-fire window, so a chatty attacker doesn't flood the bell);
 *      an accept for that username resolves it. Rows older than the retention
 *      setting are pruned in batches.
 *   3. SLAVE MONITORING (RADIUS failover) — every enabled PUSH replication
 *      target that carries the `radius` section is a potential failover slave.
 *      This job polls each one's GET /replication/slave-status with the same
 *      peer token used for inbound sync, stores probe outcome + 24h counters in
 *      radius_slave_monitor (for GET /radius/slaves + the webapp), and mirrors
 *      NEW auth attempts into radius_slave_auth_events — so a failed login on a
 *      failover slave alerts on the PRIMARY without any shared storage. The
 *      mirror is best-effort: the slave's own radpostauth stays authoritative.
 *      Consecutive poll failures escalate like the local probe; recovery
 *      resolves. Mirrored rows are pruned with the same retention setting.
 *   4. REVOCATION MIRROR — revoked_serials is the sidecar's ONLY per-auth
 *      enforcement list (step-ca exposes no CRL/OCSP), and its writer
 *      (ca/mutations.ts recordRevokedSerial) is deliberately fail-open: a
 *      transient DB error during a revocation would otherwise leave a revoked
 *      client authenticating forever. Every beat re-mirrors revoked serials
 *      from wifi_client_certs + ca_certificates (insert-only), so drift
 *      self-heals within one beat (~60s).
 *   5. REJECT-BURST ALERT — job 2 dedupes per username with a 15-min re-fire
 *      window, so "the same client keeps failing" is invisible there (and
 *      EAP-TLS failures often carry no username at all — the rows key on the
 *      client MAC). This job adds the AGGREGATED view: one SQL pass counts
 *      rejects per client (MAC-keyed, username fallback) inside a rolling
 *      window; a client at or above radiusRejectBurstThreshold gets an
 *      enriched "Repeated RADIUS login failures" notification that refreshes
 *      while the burst persists. A client with a recent ACCEPT in the window
 *      is suppressed; the alert resolves when the client succeeds or falls
 *      out of the window — reconciled against the DB every beat, so disabling
 *      the alert or restarting the worker also cleans up open rows.
 *
 * The worker is a no-op while `radiusEnabled` is off — nothing to monitor.
 */

const BEAT_MS = 60_000; // one probe + one scan per minute — coarse on purpose
const PROBE_TIMEOUT_MS = 5_000;
/** Consecutive failed probes before the condition escalates (warning / critical). */
const WARN_STREAK = 3;
const CRIT_STREAK = 6;
/** Marker file consumed by the sidecar entrypoint → graceful radiusd restart. */
const RADIUS_RESTART_MARKER = '.unm-restart-radius';
/**
 * Rate limit for the restart marker: while the probe STAYS critical the marker
 * is re-written no more often than this ("at most one forced restart per ~6
 * min" — 6 failed beats × BEAT_MS). Without it, a sustained outage gets exactly
 * one restart request per escalation episode.
 */
const RESTART_MARKER_MIN_INTERVAL_MS = 6 * 60_000;
/** A reject re-notifies only after this long — dedupe in between. */
const AUTH_FAIL_REFIRE_MS = 15 * 60_000;
/** Max radpostauth rows fetched per scan (a burst of failures must not stall the beat). */
const SCAN_LIMIT = 200;
/** Max clients alerted per burst beat (loudest bursts first — bounded work). */
const REJECT_BURST_LIMIT = 50;
/** Per-slave poll timeout — a hung peer must not stall the whole beat. */
const SLAVE_POLL_TIMEOUT_MS = 15_000;
/** Max mirrored events ingested per slave per beat (backlogs drain over beats). */
const SLAVE_EVENT_LIMIT = 500;

let failStreak = 0;
let probeConditionOpen = false;
/** When the restart marker was last written (0 = never; in-memory like failStreak — an API restart clears it, which is fine: the sidecar consumes whatever marker exists on boot). */
let lastRestartMarkerAt = 0;
/** username → last time a reject notification was emitted/refreshed. */
const lastFailNotifyAt = new Map<string, number>();
/** targetId → consecutive failed slave polls (in-memory, like failStreak). */
const slaveFailStreak = new Map<string, number>();
/** targetIds with an open "slave down" notification. */
const slaveDownOpen = new Set<string>();
/** `${targetId}:${username}` → last time a SLAVE reject was notified/refreshed. */
const lastSlaveFailNotifyAt = new Map<string, number>();

/** Shape of GET /replication/slave-status (served by the peer's API). */
interface SlaveStatusResponse {
  enabled?: boolean;
  probe?: {
    lastProbeAt: string | null;
    outcome: string | null; // ok | bad-auth | timeout
    packetType: string | null;
    latencyMs: number | null;
    detail: string | null;
  } | null;
  last24h?: { rejects: number; accepts: number; lastAttemptAt: string | null };
  events?: Array<{
    id: number;
    username: string;
    result: 'accept' | 'reject' | null;
    calledStationId: string | null;
    callingStationId: string | null;
    authdate: string; // ISO
  }>;
  /** Newest non-probe row on the peer — used to detect a radpostauth RESET. */
  latestEvent?: { id: number; authdate: string } | null;
}

/** If the peer's newest event is this far AHEAD of our cursor yet its id did not grow, the table was reset (ids restarted) → re-bootstrap. */
const SLAVE_RESET_MARGIN_MS = 10 * 60_000;

/** JSON string array → string[] (replication_targets.sections / excludeKeys). */
function parseStringArray(raw: unknown): string[] {
  if (typeof raw !== 'string' || !raw) return [];
  try {
    const v = JSON.parse(raw);
    return Array.isArray(v) ? v.filter((s): s is string => typeof s === 'string') : [];
  } catch {
    return [];
  }
}

/** A replication target that carries the `radius` section (explicitly, or via all-portable). */
function carriesRadiusSection(sections: unknown): boolean {
  if (sections == null) return true; // NULL/empty = ALL portable sections (incl. radius)
  const list = parseStringArray(sections);
  return list.length === 0 || list.includes('radius');
}

async function upsertSlaveMonitor(id: string, patch: Record<string, unknown>): Promise<void> {
  const keys = Object.keys(patch);
  await pool.query(
    `INSERT INTO radius_slave_monitor (id, ${keys.map((k) => `"${k}"`).join(', ')})
     VALUES ($1, ${keys.map((_, i) => `$${i + 2}`).join(', ')})
     ON CONFLICT (id) DO UPDATE SET ${keys.map((k, i) => `"${k}" = $${i + 2}`).join(', ')}`,
    [id, ...Object.values(patch)]
  );
}

/** Record a failed slave poll; escalate after WARN_STREAK / CRIT_STREAK. Never throws. */
async function recordSlavePollFailure(target: { id: string; name: string }, detail: string): Promise<void> {
  const streak = (slaveFailStreak.get(target.id) ?? 0) + 1;
  slaveFailStreak.set(target.id, streak);
  await upsertSlaveMonitor(target.id, { lastCheckAt: new Date().toISOString(), reachable: false, error: detail });
  if (streak < WARN_STREAK) return; // grace period across restarts / transient blips
  const severity = streak >= CRIT_STREAK ? 'critical' : 'warning';
  slaveDownOpen.add(target.id);
  await emitNotification({
    severity,
    source: 'system',
    title: `RADIUS failover slave "${target.name}" ${streak >= CRIT_STREAK ? 'unreachable' : 'degraded'} (${streak} failed polls)`,
    message: `${detail}. If the primary is down this slave may be serving authentication WITHOUT monitoring — check it directly.`,
    dedupeKey: `radius:slave-down:${target.id}`,
    context: { targetId: target.id, name: target.name, streak },
  });
}

/** Poll ONE failover slave: status + counters → monitor row; new events → mirror table + alerts. */
async function pollOneSlave(target: { id: string; name: string; baseUrl: string; token: string }): Promise<void> {
  // Cursor = newest ingested event (authdate + the SLAVE's local radpostauth id,
  // for a same-second tie-break). Corrupt/missing cursor → bootstrap (newest N).
  let cursor: { authdate: string; id: number } | null = null;
  const curRes = await pool.query(`SELECT "eventsCursor" FROM radius_slave_monitor WHERE id = $1`, [target.id]);
  const rawCursor = curRes.rows[0]?.['eventsCursor'];
  if (typeof rawCursor === 'string' && rawCursor) {
    try {
      const parsed = JSON.parse(rawCursor) as Record<string, unknown>;
      if (typeof parsed.authdate === 'string' && Number.isFinite(Number(parsed.id))) {
        cursor = { authdate: parsed.authdate, id: Number(parsed.id) };
      }
    } catch {
      /* corrupt cursor — fall through to bootstrap */
    }
  }

  // Cursor = the SLAVE's local radpostauth id (monotonic bigserial) — an exact,
  // precision-proof "newer than this" marker. authdate rides along ONLY for
  // reset detection below. No cursor → bootstrap (peer returns its newest N).
  const qs = new URLSearchParams();
  if (cursor) qs.set('cursorId', String(cursor.id));
  qs.set('limit', String(SLAVE_EVENT_LIMIT));

  let res: Response;
  try {
    res = await fetch(`${target.baseUrl}/v1/replication/slave-status?${qs.toString()}`, {
      headers: { authorization: `Bearer ${target.token}` },
      signal: AbortSignal.timeout(SLAVE_POLL_TIMEOUT_MS),
    });
  } catch (err) {
    const e = err as Error & { name?: string };
    await recordSlavePollFailure(target, e.name === 'TimeoutError' ? `Peer did not answer within ${SLAVE_POLL_TIMEOUT_MS / 1000}s` : e.message);
    return;
  }

  if (!res.ok) {
    const text = (await res.text().catch(() => '')).slice(0, 200);
    await recordSlavePollFailure(target, `Peer answered HTTP ${res.status}${text ? `: ${text}` : ''}`);
    return;
  }

  let body: SlaveStatusResponse;
  try {
    body = (await res.json()) as SlaveStatusResponse;
  } catch {
    await recordSlavePollFailure(target, 'Peer returned a non-JSON response');
    return;
  }

  // Success — clear any open down condition.
  slaveFailStreak.set(target.id, 0);
  if (slaveDownOpen.has(target.id)) {
    slaveDownOpen.delete(target.id);
    await resolveNotificationsByDedupeKeys([`radius:slave-down:${target.id}`]);
    console.log(`[radius-monitor] failover slave "${target.name}" recovered — notification resolved`);
  }

  const probe = body.probe ?? null;
  await upsertSlaveMonitor(target.id, {
    lastCheckAt: new Date().toISOString(),
    reachable: true,
    radiusEnabled: body.enabled === true,
    error: null,
    probeOutcome: probe?.outcome ?? null,
    packetType: probe?.packetType ?? null,
    latencyMs: probe?.latencyMs ?? null,
    detail: probe?.detail ?? null,
    accepts24h: Number(body.last24h?.accepts ?? 0),
    rejects24h: Number(body.last24h?.rejects ?? 0),
    lastAttemptAt: body.last24h?.lastAttemptAt ?? null,
  });

  const events = Array.isArray(body.events) ? body.events : [];
  if (events.length === 0) {
    // RESET detection: no new rows, yet the peer's newest event is far AHEAD of
    // our cursor in time while its id did not grow → the peer's radpostauth was
    // wiped and ids restarted. Clear the cursor so we re-bootstrap next beat
    // instead of silently missing every new event until ids overtake ours.
    const latest = body.latestEvent ?? null;
    if (cursor && latest && latest.id <= cursor.id) {
      const latestAt = Date.parse(latest.authdate);
      const cursorAt = Date.parse(cursor.authdate);
      if (Number.isFinite(latestAt) && Number.isFinite(cursorAt) && latestAt > cursorAt + SLAVE_RESET_MARGIN_MS) {
        console.log(
          `[radius-monitor] failover slave "${target.name}" appears to have RESET its auth log ` +
            `(newest id ${latest.id} <= cursor ${cursor.id}, but ~${Math.round((latestAt - cursorAt) / 60_000)}min newer) — re-bootstrapping next beat`,
        );
        await upsertSlaveMonitor(target.id, { eventsCursor: null });
      }
    }
    return;
  }

  // Mirror the new rows — one parameterized multi-row INSERT (id is a BIGSERIAL).
  const values: unknown[] = [];
  const rowSql = events
    .map((e, i) => {
      values.push(
        target.id,
        String(e.username ?? ''),
        e.result === 'accept' || e.result === 'reject' ? e.result : null,
        e.calledStationId ?? null,
        e.callingStationId ?? null,
        new Date(e.authdate),
      );
      const b = i * 6;
      return `($${b + 1}, $${b + 2}, $${b + 3}, $${b + 4}, $${b + 5}, $${b + 6})`;
    })
    .join(', ');
  await pool.query(
    `INSERT INTO radius_slave_auth_events ("targetId", "username", "result", "calledStationId", "callingStationId", "authdate") VALUES ${rowSql}`,
    values,
  );

  // Advance the cursor past the newest ingested row (events arrive oldest-first).
  const last = events[events.length - 1];
  await upsertSlaveMonitor(target.id, {
    eventsCursor: JSON.stringify({ authdate: String(last.authdate), id: Number(last.id) }),
  });

  // Security-critical: a REJECT on the slave is a failed login attempt against
  // this network — alert on the primary (deduped per target+username, same
  // re-fire window as local rejects). An accept clears that user's condition.
  // Rejects are collected past the refire filter (state updates stay in-loop)
  // and notified after ONE batched inventory-enrichment pass (authEnrich.ts) —
  // batched lookups only, never per-row queries.
  const toNotify: typeof events = [];
  for (const e of events) {
    const username = String(e.username ?? '');
    if (!username || username === PROBE_USERNAME) continue; // heartbeat rows never alert
    const dedupeKey = `radius:slave-auth-fail:${target.id}:${username}`;
    if (e.result === 'reject') {
      const now = Date.now();
      const lastAt = lastSlaveFailNotifyAt.get(dedupeKey) ?? 0;
      if (now - lastAt < AUTH_FAIL_REFIRE_MS) continue;
      lastSlaveFailNotifyAt.set(dedupeKey, now);
      toNotify.push(e);
    } else if (e.result === 'accept') {
      lastSlaveFailNotifyAt.delete(dedupeKey);
      await resolveNotificationsByDedupeKeys([dedupeKey]);
    }
  }
  if (toNotify.length > 0) {
    const enriched = await enrichAuthRows(
      toNotify.map((e) => ({
        username: String(e.username ?? ''),
        calledStationId: e.calledStationId,
        callingStationId: e.callingStationId,
      }))
    );
    for (let i = 0; i < toNotify.length; i++) {
      const e = toNotify[i];
      const username = String(e.username ?? '');
      const n = buildRejectNotification({
        username,
        calledStationId: e.calledStationId,
        callingStationId: e.callingStationId,
        authdateText: String(e.authdate),
        enrichment: enriched[i],
        slaveName: target.name,
      });
      await emitNotification({
        severity: 'warning',
        source: 'system',
        title: n.title,
        message: n.message,
        dedupeKey: `radius:slave-auth-fail:${target.id}:${username}`,
        kind: 'radius-auth-fail',
        context: { targetId: target.id, username, calledStationId: e.calledStationId ?? null, callingStationId: e.callingStationId ?? null },
      });
    }
  }
}

/** Job 3 — poll every RADIUS failover slave + prune mirrored events. */
async function pollSlaveTargets(): Promise<void> {
  // NOTE: quoted camelCase — unquoted identifiers fold to lowercase and the
  // query fails with "column does not exist".
  const res = await pool.query(
    `SELECT id, name, "baseUrl", token, sections FROM replication_targets WHERE enabled = true AND direction = 'push'`
  );
  for (const t of res.rows) {
    if (!carriesRadiusSection(t.sections)) continue;
    try {
      await pollOneSlave({ id: String(t.id), name: String(t.name), baseUrl: String(t.baseUrl), token: String(t.token) });
    } catch (err) {
      // One bad slave must not stop the others.
      console.error(`[radius-monitor] slave poll failed for target ${t.id}:`, err);
    }
  }

  // Retention — mirror rows are pruned with the same window as local radpostauth.
  const retentionDays = Math.max(1, Number(await getEffectiveSettingValue('radiusAuthLogRetentionDays')) || 30);
  const cutoff = new Date(Date.now() - retentionDays * 24 * 60 * 60 * 1000).toISOString();
  let deletedTotal = 0;
  for (let i = 0; i < 50; i++) {
    const del = await pool.query(
      `DELETE FROM radius_slave_auth_events WHERE id IN (SELECT id FROM radius_slave_auth_events WHERE "authdate" < $1 ORDER BY id ASC LIMIT 10000)`,
      [cutoff],
    );
    deletedTotal += del.rowCount ?? 0;
    if ((del.rowCount ?? 0) < 10000) break;
  }
  if (deletedTotal > 0) console.log(`[radius-monitor] pruned ${deletedTotal} mirrored slave auth event(s) older than ${retentionDays}d`);
}

async function upsertState(patch: Record<string, unknown>): Promise<void> {
  // $1 = the fixed row id; $2..$N are the patch values (the DO UPDATE SET must
  // reference the SAME positions as the VALUES list).
  const sets = Object.keys(patch)
    .map((k, i) => `"${k}" = $${i + 2}`)
    .join(', ');
  await pool.query(
    `INSERT INTO radius_monitor_state (id, ${Object.keys(patch).map((k) => `"${k}"`).join(', ')})
     VALUES ($1, ${Object.keys(patch)
       .map((_, i) => `$${i + 2}`)
       .join(', ')})
     ON CONFLICT (id) DO UPDATE SET ${sets}`,
    ['unm', ...Object.values(patch)]
  );
}

/** Job 1 — the liveness probe. Never throws; every outcome is stored. */
async function runProbe(): Promise<void> {
  const rows = await pool.query(`SELECT ip, secret FROM radius_probe_client WHERE id = $1`, ['unm']);
  if (rows.rows.length === 0) return; // bootstrap not done yet — nothing to probe with

  const host = process.env.UNM_RADIUS_HOST ?? 'unm-radius';
  const port = Number(process.env.UNM_RADIUS_PORT ?? 1812);
  const result = await probeRadius(host, port, rows.rows[0].secret, PROBE_USERNAME, PROBE_TIMEOUT_MS);

  await upsertState({
    lastProbeAt: new Date().toISOString(),
    probeOutcome: result.outcome,
    packetType: result.packetType,
    latencyMs: result.latencyMs,
    detail: result.detail,
  });

  const dedupeKey = 'radius:probe-down';
  if (result.outcome === 'ok') {
    failStreak = 0;
    if (probeConditionOpen) {
      await resolveNotificationsByDedupeKeys([dedupeKey]);
      probeConditionOpen = false;
      console.log('[radius-monitor] RADIUS sidecar recovered — notification resolved');
    }
    return;
  }

  failStreak += 1;
  if (failStreak < WARN_STREAK) return; // grace period across restarts / transient blips
  const severity = failStreak >= CRIT_STREAK ? 'critical' : 'warning';
  probeConditionOpen = true;
  await emitNotification({
    severity,
    source: 'system',
    title: `RADIUS server ${failStreak >= CRIT_STREAK ? 'unreachable' : 'degraded'} (${failStreak} failed probes)`,
    message: `${result.detail}. WiFi EAP-TLS authentication is ${failStreak >= CRIT_STREAK ? 'NOT working — clients cannot authenticate.' : 'at risk; the probe has been failing repeatedly.'}`,
    dedupeKey,
    context: { outcome: result.outcome, host, port, failStreak },
  });

  // Auto-recovery channel (sidecar entrypoint): a TIMEOUT means radiusd is
  // dropping UNM's requests entirely — most often a stale/corrupt in-memory
  // client table left behind by a bad HUP reconfiguration (observed live). The
  // on-disk config is correct, so a fresh full load fixes it. The entrypoint
  // consumes the marker once; while the probe STAYS critical the marker is
  // re-written at most once per RESTART_MARKER_MIN_INTERVAL_MS. The old
  // strict-equality gate only matched the transition INTO critical — during a
  // sustained outage (failStreak 6, 7, 8…) the sidecar got ONE restart request.
  if (
    failStreak >= CRIT_STREAK &&
    result.outcome === 'timeout' &&
    Date.now() - lastRestartMarkerAt >= RESTART_MARKER_MIN_INTERVAL_MS
  ) {
    // Stamp at attempt time: a failed write (non-docker layout) is rate-limited
    // too, so the warn below can't fire on every beat during an outage.
    lastRestartMarkerAt = Date.now();
    try {
      fs.writeFileSync(path.join(RADIUS_CONFIG_PATH, RADIUS_RESTART_MARKER), new Date().toISOString());
      console.log('[radius-monitor] probe critical — requested sidecar restart via marker file');
    } catch (err) {
      // Non-docker layout without the shared render dir — the notification above still fired.
      console.warn('[radius-monitor] could not write radius restart marker:', (err as Error).message);
    }
  }
}

/** Job 2 — scan new radpostauth rows → notifications + retention. */
async function scanAuthLog(): Promise<void> {
  const state = await pool.query(`SELECT "lastAuthLogId" FROM radius_monitor_state WHERE id = $1`, ['unm']);
  let cursor: number = Number(state.rows[0]?.['lastAuthLogId'] ?? 0);

  // First run after an upgrade: start at the NEWEST row so historical rejects
  // (from before monitoring existed) don't flood the bell on boot.
  if (cursor === 0) {
    const max = await pool.query(`SELECT COALESCE(MAX(id), 0) AS m FROM radpostauth`);
    cursor = Number(max.rows[0]?.['m'] ?? 0);
    if (cursor > 0) await upsertState({ lastAuthLogId: cursor });
    return;
  }

  // NOTE: unquoted identifiers in the DDL folded to lowercase — reference them
  // as such (or quoted-lowercase) or Postgres rejects the query.
  const res = await pool.query(
    `SELECT id, username, reply, calledstationid AS "CalledStationId", callingstationid AS "CallingStationId", authdate
     FROM radpostauth WHERE id > $1 ORDER BY id ASC LIMIT $2`,
    [cursor, SCAN_LIMIT]
  );
  // Rows to notify about — enriched + emitted after the scan loop closes (one
  // batched inventory pass; refire state updates stay in-loop below).
  const toNotify: typeof res.rows = [];
  for (const row of res.rows) {
    const id = Number(row.id);
    cursor = Math.max(cursor, id);
    const username = String(row.username ?? '');
    // The probe's own test requests land here as rejects too — they are
    // UNM's heartbeat, not real login attempts: never notify about them.
    if (!username || username === PROBE_USERNAME) continue;

      if (String(row.reply).startsWith('Access-Reject')) {
        const now = Date.now();
        const last = lastFailNotifyAt.get(username) ?? 0;
        // In-memory re-fire window: a brand-new process has no memory, so the
        // first reject after ANY restart notifies once (correct — it's new info),
        // then dedupes until the window elapses.
        if (now - last < AUTH_FAIL_REFIRE_MS) continue;
        lastFailNotifyAt.set(username, now);
        toNotify.push(row);
      } else if (String(row.reply).startsWith('Access-Accept')) {
        // A successful auth clears the user's open failure condition.
        await resolveNotificationsByDedupeKeys([`radius:auth-fail:${username}`]);
        lastFailNotifyAt.delete(username);
      }
    }

  if (toNotify.length > 0) {
    const enriched = await enrichAuthRows(
      toNotify.map((r) => ({
        username: r.username,
        calledStationId: r.CalledStationId,
        callingStationId: r.CallingStationId,
      }))
    );
    for (let i = 0; i < toNotify.length; i++) {
      const row = toNotify[i];
      const n = buildRejectNotification({
        username: row.username,
        calledStationId: row.CalledStationId,
        callingStationId: row.CallingStationId,
        authdateText: new Date(row.authdate).toISOString(),
        enrichment: enriched[i],
      });
      await emitNotification({
        severity: 'warning',
        source: 'system',
        title: n.title,
        message: n.message,
        dedupeKey: `radius:auth-fail:${row.username}`,
        kind: 'radius-auth-fail',
        context: { username: row.username, calledStationId: row.CalledStationId ?? null, callingStationId: row.CallingStationId ?? null },
      });
    }
  }

  if (cursor > Number(state.rows[0]?.['lastAuthLogId'] ?? 0)) {
    await upsertState({ lastAuthLogId: cursor });
  }

  // Retention — batched DELETE so a large backlog never holds the table lock.
  const retentionDays = Math.max(1, Number(await getEffectiveSettingValue('radiusAuthLogRetentionDays')) || 30);
  const cutoff = new Date(Date.now() - retentionDays * 24 * 60 * 60 * 1000).toISOString();
  let deletedTotal = 0;
  for (let i = 0; i < 50; i++) {
    // Postgres has no DELETE … LIMIT — delete via a bounded id subquery instead.
    const del = await pool.query(
      `DELETE FROM radpostauth WHERE id IN (SELECT id FROM radpostauth WHERE authdate < $1 ORDER BY id ASC LIMIT 10000)`,
      [cutoff],
    );
    deletedTotal += del.rowCount ?? 0;
    if ((del.rowCount ?? 0) < 10000) break;
  }
  if (deletedTotal > 0) console.log(`[radius-monitor] pruned ${deletedTotal} radpostauth row(s) older than ${retentionDays}d`);
}

/**
 * Job 5 — REJECT-BURST ALERT. Job 2's per-reject notification dedupes per
 * username (15-min re-fire), so a client that keeps failing bells once — and
 * EAP-TLS cert failures often carry no username at all (rows key on the
 * client MAC). This job aggregates radpostauth instead: per client (MAC,
 * else username) inside a rolling window, a client at/above the configured
 * threshold gets ONE enriched notification (dedupeKey
 * radius:reject-burst:<clientKey>) that emitNotification refreshes in place
 * while the burst persists. Clients with a recent ACCEPT in the window are
 * suppressed (they recovered); the alert resolves when the client succeeds or
 * the burst falls out of the window — reconciled from the DB every beat, so
 * disabling the alert or restarting the worker also cleans up open rows. All
 * three settings are read live; the probe client's by-design rejects never
 * count.
 */
async function scanRejectBursts(): Promise<void> {
  const enabled = String(await getEffectiveSettingValue('radiusRejectBurstEnabled')) !== 'false';
  // Full dedupeKeys currently bursting — the reconcile query below resolves
  // every OTHER open radius:reject-burst:* row (window slid, client succeeded,
  // alert disabled, worker restarted: the DB is the source of truth).
  const currentKeys = new Set<string>();

  if (enabled) {
    const settings = parseRejectBurstSettings({
      threshold: await getEffectiveSettingValue('radiusRejectBurstThreshold'),
      windowMinutes: await getEffectiveSettingValue('radiusRejectBurstWindowMinutes'),
    });
    const cutoff = new Date(Date.now() - settings.windowMinutes * 60_000).toISOString();
    // Client key mirrors burstClientKey() in radius/rejectBurst.ts EXACTLY
    // (both sides pinned by tests). Probe rows are excluded here — their
    // rejects are UNM's heartbeat by design. radpostauth columns are
    // unquoted-lowercase (same note as the scanAuthLog query above).
    const res = await pool.query(
      `WITH recent AS (
         SELECT reply, username, calledstationid, callingstationid, authdate,
                CASE
                  WHEN callingstationid IS NOT NULL AND trim(callingstationid) <> '' THEN 'mac:' || lower(trim(callingstationid))
                  WHEN username IS NOT NULL AND trim(username) <> '' THEN 'user:' || lower(trim(username))
                  ELSE NULL
                END AS client_key
         FROM radpostauth
         WHERE authdate >= $1 AND reply LIKE 'Access-%' AND username IS DISTINCT FROM $2
       )
       SELECT r.client_key,
              count(*)::int AS rejects,
              min(r.authdate) AS first_reject,
              max(r.authdate) AS last_reject,
              max(r.calledstationid) AS called_station_id,
              max(r.callingstationid) AS calling_station_id,
              max(r.username) FILTER (WHERE r.username IS NOT NULL AND trim(r.username) <> '') AS username
       FROM recent r
       WHERE r.client_key IS NOT NULL
         AND r.reply LIKE 'Access-Reject%'
         AND NOT EXISTS (
           SELECT 1 FROM recent a
           WHERE a.client_key = r.client_key AND a.reply LIKE 'Access-Accept%'
         )
       GROUP BY r.client_key
       HAVING count(*) >= $3
       ORDER BY count(*) DESC
       LIMIT $4`,
      [cutoff, PROBE_USERNAME, settings.threshold, REJECT_BURST_LIMIT],
    );

    if (res.rows.length > 0) {
      // One batched inventory pass for the whole burst set (same helper as job 2).
      const enriched = await enrichAuthRows(
        res.rows.map((r) => ({
          username: r.username,
          calledStationId: r.called_station_id,
          callingStationId: r.calling_station_id,
        })),
      );
      for (let i = 0; i < res.rows.length; i++) {
        const row = res.rows[i];
        const clientKey = String(row.client_key);
        const dedupeKey = `radius:reject-burst:${clientKey}`;
        currentKeys.add(dedupeKey);
        const firstRejectAt = new Date(row.first_reject).toISOString();
        const lastRejectAt = new Date(row.last_reject).toISOString();
        const n = buildRejectBurstNotification({
          clientKey,
          rejects: Number(row.rejects),
          windowMinutes: settings.windowMinutes,
          firstRejectAt,
          lastRejectAt,
          calledStationId: row.called_station_id ?? null,
          callingStationId: row.calling_station_id ?? null,
          username: row.username ?? null,
          enrichment: enriched[i],
        });
        await emitNotification({
          severity: 'warning',
          source: 'system',
          title: n.title,
          message: n.message,
          dedupeKey,
          kind: 'radius-auth-fail',
          context: {
            clientKey,
            rejects: Number(row.rejects),
            windowMinutes: settings.windowMinutes,
            firstRejectAt,
            lastRejectAt,
            calledStationId: row.called_station_id ?? null,
            callingStationId: row.calling_station_id ?? null,
            username: row.username ?? null,
          },
        });
      }
    }
  }

  // Reconcile: resolve open burst notifications whose client is no longer
  // bursting (also the cleanup path when the alert is disabled or this worker
  // restarted — an empty currentKeys resolves everything open).
  const open = await pool.query(
    `SELECT "dedupeKey" FROM notifications WHERE "dedupeKey" LIKE 'radius:reject-burst:%' AND status IN ('open', 'acknowledged')`,
  );
  const stale = staleBurstKeys(
    currentKeys,
    open.rows.map((r) => String(r.dedupeKey)),
  );
  if (stale.length > 0) {
    const resolved = await resolveNotificationsByDedupeKeys(stale);
    if (resolved > 0) {
      console.log(`[radius-monitor] resolved ${resolved} stale RADIUS reject-burst notification(s)`);
    }
  }
}

export function startRadiusMonitorWorker(): () => void {
  initWorker('radiusMonitor', LEADER_KEYS.radiusMonitor);
  // eslint-disable-next-line no-console
  console.log('[radius-monitor] worker started (probe + auth-fail audit + reject-burst alert + slave monitoring + revocation mirror every 60s, leader-gated)');

  let stopped = false;
  // Re-entrancy guard: a beat CAN outlast BEAT_MS (N slaves × 15s poll timeout,
  // sequential, plus bounded retention batches). workers/trigger.ts: "workers
  // are not re-entrant, and piling up copies of a slow beat is exactly what
  // saturated prod once" — skip the tick instead of stacking beats.
  let beatInFlight = false;

  const beat = async (): Promise<void> => {
    // No-op while RADIUS is off — the sidecar isn't running and there is no
    // rendered probe client to speak of.
    const enabled = String(await getEffectiveSettingValue('radiusEnabled')) !== 'false';
    if (!enabled) return;

    await runProbe();
    try {
      await scanAuthLog();
    } catch (err) {
      // A DB hiccup in the audit job must not kill the probe cadence.
      console.error('[radius-monitor] auth-log scan failed:', err);
    }
    try {
      await scanRejectBursts();
    } catch (err) {
      // Burst alerting is best-effort — it must never kill the probe cadence.
      console.error('[radius-monitor] reject-burst scan failed:', err);
    }
    try {
      await pollSlaveTargets();
    } catch (err) {
      // Slave monitoring is best-effort — it must never kill the probe cadence.
      console.error('[radius-monitor] slave polling failed:', err);
    }
    try {
      // Job 4 — heal drift in the revoked_serials enforcement list (its writer
      // is fail-open by design). Insert-only; a no-op in steady state.
      const healed = await reconcileRevokedSerials();
      if (healed > 0) {
        console.warn(`[radius-monitor] healed ${healed} revoked serial(s) missing from the enforcement list (revoked_serials)`);
      }
    } catch (err) {
      // Must never kill the probe cadence — the next beat retries.
      console.error('[radius-monitor] revocation reconciliation failed:', err);
    }
  };

  /** Runs one tracked beat — unless the previous one is still going (skip, never stack). */
  const runBeat = async (): Promise<void> => {
    if (beatInFlight) {
      // eslint-disable-next-line no-console
      console.warn('[radius-monitor] previous beat still running — skipping this cycle');
      return;
    }
    beatInFlight = true;
    try {
      await trackBeat('radiusMonitor', beat);
    } finally {
      beatInFlight = false;
    }
  };

  const timer = setInterval(() => {
    if (stopped) return;
    void runBeat().catch((err) => {
      // eslint-disable-next-line no-console
      console.error('[radius-monitor] cycle failed:', err);
    });
  }, BEAT_MS);

  // Manual "Run now" while a scheduled beat is in flight: same non-re-entrancy
  // contract as triggerWorker's own manual-vs-manual check → 409, not a pile-up.
  registerWorkerTrigger('radiusMonitor', async () => {
    if (beatInFlight) {
      throw new WorkerTriggerError(409, 'a scheduled beat is already running — try again shortly');
    }
    await runBeat();
  }, BEAT_MS);

  return () => {
    stopped = true;
    unregisterWorkerTrigger('radiusMonitor');
    clearInterval(timer);
  };
}
