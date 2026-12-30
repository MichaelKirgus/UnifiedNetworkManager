/**
 * App-log collect worker (app observability, Plan 3 Task 8).
 *
 * Leader-elected (runAsLeader in index.ts). Every cycle: select applications
 * that are not STALE, have a host (sourceDeviceId), a profile, and at least
 * one PULLABLE log source (docker stdout / file), then per source:
 *
 *  - docker channel → the deviceWorkload broker's POST /workload/logs
 *    (tail from the source's `tail` declaration, default 500; `sinceMs` =
 *    the persisted cursor's lastTsMs) → parse each line with the source's
 *    declared parser → map to a tier-2 row → enqueue for the ingest drain.
 *  - file channel → POST /workload/files (rotation-aware: the plugin stats
 *    inode+size and tails from the persisted offset; an inode mismatch makes
 *    it restart from byte 0 and report the new inode) → parse → enqueue →
 *    advance the cursor with the reported nextOffset/inode.
 *  - push channel → never pulled (the push ingest endpoint applies the
 *    parser; SD8 at-least-once, no dedupe key).
 *
 * Watermarks live in `app_log_cursors` — durable per-source state keyed on the
 * STABLE application identity, never on ephemeral inventory rows. Per-app
 * line cap 5000/cycle; per-source failures are logged and skipped (the cursor
 * does NOT advance, so the next cycle retries); they never abort the cycle.
 */

import { db } from '../db';
import * as schema from '../db/schema';
import { LEADER_KEYS } from '../workers/leader';
import { initWorker, trackBeat } from '../workers/stats';
import { registerWorkerTrigger, unregisterWorkerTrigger } from '../workers/trigger';
import { fetchWorkloadFiles, fetchWorkloadLogs } from '../deviceWorkload';
import { enqueueAppLogRows, mapParsedToRow, type AppLogRow } from './ingest';
import { PARSER_IDS, parseLogLine, type ParserId } from './parsers';

const APP_LOG_COLLECT_INTERVAL_MS = Math.max(
  1,
  Number(process.env.APP_LOG_COLLECT_INTERVAL_MS ?? 15_000) || 15_000,
); // effective cadence — env-overridable per the plan
const BEAT_MS = Math.min(5_000, APP_LOG_COLLECT_INTERVAL_MS);
/** Hard cap on ingested lines per application per cycle (plan Task 8). */
const MAX_LINES_PER_APP_PER_CYCLE = 5_000;
/** Docker-channel tail default when the profile source doesn't declare one. */
const DEFAULT_TAIL = 500;

// --- Pure core: logSources parsing ---------------------------------------------

export interface LogSourceDecl {
  channel: 'docker' | 'file' | 'push';
  /** Parser id for this source; unknown/missing → 'plain'. */
  parser: ParserId;
  /** File channel only — absolute path inside the container namespace. */
  path?: string;
  /** Docker channel — requested tail lines (the plugin clamps further). */
  tail?: number;
  /** File channel — read window ceiling (the plugin clamps further). */
  maxBytes?: number;
}

/**
 * Defensive parse of `app_profiles.logSources` (JSON text). Entries with an
 * unknown channel, a non-object shape, or (for file) a missing/non-absolute
 * path are DROPPED; unknown parser ids fall back to 'plain'. Never throws.
 */
export function parseLogSources(raw: string): LogSourceDecl[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return [];
  }
  if (!Array.isArray(parsed)) return [];
  const out: LogSourceDecl[] = [];
  for (const entry of parsed) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
    const e = entry as Record<string, unknown>;
    const channel =
      e.channel === 'docker' || e.channel === 'file' || e.channel === 'push' ? e.channel : null;
    if (!channel) continue;
    const parser =
      typeof e.parser === 'string' && (PARSER_IDS as readonly string[]).includes(e.parser)
        ? (e.parser as ParserId)
        : 'plain';
    const path =
      channel === 'file' && typeof e.path === 'string' && e.path.startsWith('/') ? e.path : undefined;
    if (channel === 'file' && !path) continue; // file source without a usable path
    const tail =
      typeof e.tail === 'number' && Number.isFinite(e.tail) && e.tail > 0 ? Math.floor(e.tail) : undefined;
    const maxBytes =
      typeof e.maxBytes === 'number' && Number.isFinite(e.maxBytes) && e.maxBytes > 0
        ? Math.floor(e.maxBytes)
        : undefined;
    out.push({
      channel,
      parser,
      ...(path ? { path } : {}),
      ...(tail ? { tail } : {}),
      ...(maxBytes ? { maxBytes } : {}),
    });
  }
  return out;
}

/**
 * Stable per-source cursor key within a profile: the docker stdout channel is
 * 'docker' (its locator is the application's own), file sources are keyed by
 * their path, push is 'push'. Profile edits that change a path orphan the old
 * cursor row (harmless — the selector only reads cursors for declared sources).
 */
export function sourceKeyOf(source: LogSourceDecl): string {
  return source.channel === 'file' ? `file:${source.path}` : source.channel;
}

// --- Pure core: candidate selection ----------------------------------------------

/** The slice of a persisted application the selector needs. */
export interface LogAppInput {
  id: string;
  status: string;
  profileId: string | null;
  sourceDeviceId: string | null;
  sourcePluginId: string;
  sourceLocator: string;
}

export interface LogProfileInput {
  id: string;
  logSources: string; // JSON column — parsed defensively by parseLogSources
}

/** A persisted app_log_cursors row as the selector needs it. */
export interface LogCursorInput {
  applicationId: string;
  sourceKey: string;
  inode: number | null;
  offset: number | null;
  lastTsMs: number | null;
}

export interface LogCursorState {
  inode: number | null;
  offset: number;
  lastTsMs: number | null;
}

/** An application ready for collection: pullable sources + per-source cursors. */
export interface LogCandidate {
  id: string;
  sourceDeviceId: string;
  sourcePluginId: string;
  sourceLocator: string;
  /** Only the PULLABLE channels (docker/file) — push sources are skipped. */
  sources: LogSourceDecl[];
  cursors: Map<string, LogCursorState>;
}

/**
 * Pure selection: applications that (a) are not STALE, (b) have a host and a
 * profile, (c) whose profile declares at least one PULLABLE log source. Push-
 * only sources don't qualify an app. Per-source cursor state is attached from
 * the app_log_cursors rows (missing → no entry; the cycle treats that as a
 * first read).
 */
export function selectLogCandidates(input: {
  apps: LogAppInput[];
  profiles: LogProfileInput[];
  cursors: LogCursorInput[];
}): LogCandidate[] {
  const pullableByProfile = new Map<string, LogSourceDecl[]>();
  for (const p of input.profiles) {
    pullableByProfile.set(
      p.id,
      parseLogSources(p.logSources).filter((s) => s.channel !== 'push'),
    );
  }
  const cursorsByApp = new Map<string, Map<string, LogCursorState>>();
  for (const c of input.cursors) {
    let perApp = cursorsByApp.get(c.applicationId);
    if (!perApp) {
      perApp = new Map();
      cursorsByApp.set(c.applicationId, perApp);
    }
    perApp.set(c.sourceKey, {
      inode: c.inode,
      offset: c.offset ?? 0,
      lastTsMs: c.lastTsMs,
    });
  }

  const candidates: LogCandidate[] = [];
  for (const a of input.apps) {
    if (a.status === 'STALE') continue;
    if (a.sourceDeviceId === null) continue; // host gone — the STALE sweep owns these
    if (a.profileId === null) continue;
    const sources = pullableByProfile.get(a.profileId);
    if (!sources || sources.length === 0) continue;
    candidates.push({
      id: a.id,
      sourceDeviceId: a.sourceDeviceId,
      sourcePluginId: a.sourcePluginId,
      sourceLocator: a.sourceLocator,
      sources,
      cursors: cursorsByApp.get(a.id) ?? new Map(),
    });
  }
  return candidates;
}

// --- Pure core: cursor advance ----------------------------------------------------

/** Max of two nullable timestamps (null-safe). */
function maxTs(prev: number | null, next: number | null): number | null {
  if (prev === null) return next;
  if (next === null) return prev;
  return Math.max(prev, next);
}

/**
 * Docker stdout channel: the cursor is the last ingested timestamp only (the
 * next pull passes it as `sinceMs`; the plugin returns newer lines when it can
 * honor the cursor). Inode/offset stay 0/null.
 */
export function advanceDockerCursor(prev: LogCursorState | null, maxParsedTsMs: number | null): LogCursorState {
  return { inode: null, offset: 0, lastTsMs: maxTs(prev?.lastTsMs ?? null, maxParsedTsMs) };
}

/**
 * File channel: adopt the plugin-reported inode + nextOffset verbatim (a
 * rotation was already resolved plugin-side — an inode mismatch made it
 * restart from byte 0 — so the offset simply follows nextOffset) and keep the
 * max ingested timestamp.
 */
export function advanceFileCursor(
  prev: LogCursorState | null,
  result: { inode: number; nextOffset: number },
  maxParsedTsMs: number | null,
): LogCursorState {
  return {
    inode: result.inode,
    offset: result.nextOffset,
    lastTsMs: maxTs(prev?.lastTsMs ?? null, maxParsedTsMs),
  };
}

/** Whether an advance would leave the persisted row unchanged (skip writes). */
export function cursorEquals(prev: LogCursorState | null, next: LogCursorState): boolean {
  if (!prev) return false;
  return prev.inode === next.inode && prev.offset === next.offset && prev.lastTsMs === next.lastTsMs;
}

// --- Worker shell -------------------------------------------------------------------

/**
 * One collection cycle. Exported for tests; the interval loop below is the
 * only production caller.
 */
export async function runAppLogCollectCycle(): Promise<void> {
  const now = new Date().toISOString();
  const cycleNowMs = Date.now(); // stable "now" for ts-less parsers within one cycle
  const apps: LogAppInput[] = (await db.query.applications.findMany()).map((a) => ({
    id: a.id,
    status: a.status,
    profileId: a.profileId,
    sourceDeviceId: a.sourceDeviceId,
    sourcePluginId: a.sourcePluginId,
    sourceLocator: a.sourceLocator,
  }));
  const candidates = selectLogCandidates({
    apps,
    profiles: (await db.query.appProfiles.findMany()).map((p) => ({ id: p.id, logSources: p.logSources })),
    cursors: (await db.query.appLogCursors.findMany()).map((c) => ({
      applicationId: c.applicationId,
      sourceKey: c.sourceKey,
      inode: c.inode,
      offset: c.offset,
      lastTsMs: c.lastTsMs,
    })),
  });
  if (candidates.length === 0) return;

  for (const c of candidates) {
    const rows: AppLogRow[] = [];
    const cursorUpdates: Array<{ sourceKey: string; state: LogCursorState }> = [];
    let capped = false;

    for (const source of c.sources) {
      const key = sourceKeyOf(source);
      const prev = c.cursors.get(key) ?? null;
      try {
        if (source.channel === 'docker') {
          const result = await fetchWorkloadLogs(
            c.sourceDeviceId,
            c.sourcePluginId,
            c.sourceLocator,
            {
              tail: source.tail ?? DEFAULT_TAIL,
              ...(prev?.lastTsMs != null ? { sinceMs: prev.lastTsMs } : {}),
            },
          );
          let maxTsSeen: number | null = null;
          for (const line of result.lines) {
            if (rows.length >= MAX_LINES_PER_APP_PER_CYCLE) {
              capped = true;
              break;
            }
            const parsed = parseLogLine(line, source.parser, { nowMs: cycleNowMs });
            if (!parsed) continue;
            rows.push(
              mapParsedToRow(parsed, {
                applicationId: c.id,
                deviceId: c.sourceDeviceId,
                pluginId: c.sourcePluginId,
              }),
            );
            maxTsSeen = maxTs(maxTsSeen, parsed.tsMs);
          }
          if (maxTsSeen !== null) {
            const next = advanceDockerCursor(prev, maxTsSeen);
            if (!cursorEquals(prev, next)) cursorUpdates.push({ sourceKey: key, state: next });
          }
        } else {
          // file channel — the plugin handles rotation (inode mismatch ⇒ read
          // from byte 0 + report the new inode); the cursor follows nextOffset.
          const result = await fetchWorkloadFiles(
            c.sourceDeviceId,
            c.sourcePluginId,
            c.sourceLocator,
            source.path!,
            {
              ...(prev ? { offset: prev.offset, ...(prev.inode != null ? { inode: prev.inode } : {}) } : {}),
              ...(source.maxBytes != null ? { maxBytes: source.maxBytes } : {}),
            },
          );
          let maxTsSeen: number | null = null;
          for (const line of result.content.split('\n')) {
            if (rows.length >= MAX_LINES_PER_APP_PER_CYCLE) {
              capped = true;
              break;
            }
            if (!line.trim()) continue;
            const parsed = parseLogLine(line, source.parser, { nowMs: cycleNowMs });
            if (!parsed) continue;
            rows.push(
              mapParsedToRow(parsed, {
                applicationId: c.id,
                deviceId: c.sourceDeviceId,
                pluginId: c.sourcePluginId,
              }),
            );
            maxTsSeen = maxTs(maxTsSeen, parsed.tsMs);
          }
          // The cursor ALWAYS advances on a successful read (even with zero
          // parseable lines) — otherwise the same bytes would be re-read
          // forever. The plugin's nextOffset is content-based: no gaps, no
          // duplicates regardless of file growth between stat and read.
          const next = advanceFileCursor(
            prev,
            {
              inode: result.inode ?? prev?.inode ?? 0,
              nextOffset: result.nextOffset ?? (prev?.offset ?? 0) + result.content.length,
            },
            maxTsSeen,
          );
          if (!cursorEquals(prev, next)) cursorUpdates.push({ sourceKey: key, state: next });
        }
      } catch (err) {
        // Per-source failure never aborts the app or the cycle, and the
        // cursor does NOT advance — the next cycle retries the same window.
        // eslint-disable-next-line no-console
        console.warn(`[app-log-collect] source ${key} of ${c.id} failed:`, err);
        continue;
      }
      if (capped) break; // per-app cap hit — stop pulling this app's sources
    }

    if (rows.length > 0) enqueueAppLogRows(rows);

    for (const u of cursorUpdates) {
      try {
        await db
          .insert(schema.appLogCursors)
          .values({
            id: `${c.id}\u0000${u.sourceKey}`,
            applicationId: c.id,
            sourceKey: u.sourceKey,
            inode: u.state.inode,
            offset: u.state.offset,
            lastTsMs: u.state.lastTsMs,
            updatedAt: now,
          })
          .onConflictDoUpdate({
            target: schema.appLogCursors.id,
            set: {
              inode: u.state.inode,
              offset: u.state.offset,
              lastTsMs: u.state.lastTsMs,
              updatedAt: now,
            },
          });
      } catch (err) {
        // One bad cursor write never aborts the cycle; the next cycle
        // re-reads the same window (at-least-once, SD8).
        // eslint-disable-next-line no-console
        console.warn(`[app-log-collect] failed to persist cursor ${u.sourceKey} of ${c.id}:`, err);
      }
    }
  }
}

/**
 * Starts the app-log collect loop. Must be called only after the API has
 * bound its port (same rule as every other worker — see index.ts app.listen).
 * Leader election is applied by the caller via runAsLeader (index.ts).
 */
export function startAppLogCollectWorker(): () => void {
  initWorker('appLogCollect', LEADER_KEYS.appLogCollect);
  // eslint-disable-next-line no-console
  console.log('[app-log-collect] worker started');

  let lastCycleAt = 0;
  const beat = async (): Promise<void> => {
    if (Date.now() - lastCycleAt < APP_LOG_COLLECT_INTERVAL_MS) return; // not due yet
    lastCycleAt = Date.now();
    await runAppLogCollectCycle();
  };

  void trackBeat('appLogCollect', beat).catch((err) => {
    // eslint-disable-next-line no-console
    console.error('[app-log-collect] initial cycle failed:', err);
  });

  const timer = setInterval(() => {
    void trackBeat('appLogCollect', beat).catch((err) => {
      // eslint-disable-next-line no-console
      console.error('[app-log-collect] collect cycle failed:', err);
    });
  }, BEAT_MS);

  registerWorkerTrigger('appLogCollect', () => trackBeat('appLogCollect', beat), BEAT_MS);

  return () => {
    unregisterWorkerTrigger('appLogCollect');
    clearInterval(timer);
  };
}