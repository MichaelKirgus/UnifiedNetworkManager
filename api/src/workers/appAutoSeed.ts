import { and, inArray, isNull } from 'drizzle-orm';
import { db } from '../db';
import * as schema from '../db/schema';
import { buildApplicationRow, type ApplicationRow } from '../applications/rows';
import {
  matchProfile,
  missingBuiltinProfiles,
  type AppProfile,
} from '../applications/catalog';
import { BUILTIN_PROFILES } from '../applications/presets';
import { LEADER_KEYS } from './leader';
import { initWorker, trackBeat } from './stats';
import { registerWorkerTrigger, unregisterWorkerTrigger } from './trigger';

// One workload observed on a host in the current sync, already matched to a
// profile (profileId) by the worker. sourceDeviceId is always set for seeded
// workloads (they come from a managed device's container/VM inventory).
export interface SeenWorkload {
  sourceKind: string;
  sourceDeviceId: string;
  sourcePluginId: string;
  sourceLocator: string;
  image: string | null;
  profileId: string | null;
}

// The slice of a persisted application the sync needs. createdAt is optional so
// unit tests that only track id/status/stale compile; the worker loads it from
// the row so an existing app's createdAt is preserved across syncs.
export interface ExistingApplication {
  id: string;
  sourceDeviceId: string;
  sourcePluginId: string;
  sourceLocator: string;
  status: string;
  staleSince: string | null;
  createdAt?: string;
}

// The v1 identity locator: (device, plugin, locator). Matches the
// uq_applications_source unique index.
function locatorKey(w: {
  sourceDeviceId: string;
  sourcePluginId: string;
  sourceLocator: string;
}): string {
  return `${w.sourceDeviceId}\u0000${w.sourcePluginId}\u0000${w.sourceLocator}`;
}

/**
 * Pure sync computation: match `seen` workloads against persisted `existing`
 * applications on the locator key. Seen → upsert rows (reviving STALE ones via
 * buildApplicationRow); existing not seen → staleIds (marked STALE by the
 * worker, never deleted). Returns the rows to upsert and the ids to stale.
 */
export function computeApplicationSync(input: {
  seen: SeenWorkload[];
  existing: ExistingApplication[];
  now: string;
}): { upserts: ApplicationRow[]; staleIds: string[] } {
  const { seen, existing, now } = input;

  const existingByKey = new Map<string, ExistingApplication>();
  for (const e of existing) existingByKey.set(locatorKey(e), e);

  const upserts: ApplicationRow[] = [];
  const matchedKeys = new Set<string>();
  for (const s of seen) {
    const k = locatorKey(s);
    matchedKeys.add(k);
    const matched = existingByKey.get(k) ?? null;
    // SeenWorkload carries the matched profile's id; buildApplicationRow only
    // reads profile?.id, so a minimal stub carries it through to the row.
    const profile = s.profileId ? ({ id: s.profileId } as AppProfile) : null;
    upserts.push(
      buildApplicationRow({
        workload: {
          sourceKind: s.sourceKind,
          sourceDeviceId: s.sourceDeviceId,
          sourcePluginId: s.sourcePluginId,
          sourceLocator: s.sourceLocator,
          image: s.image,
        },
        profile,
        now,
        existing: matched
          ? {
              id: matched.id,
              status: matched.status,
              staleSince: matched.staleSince,
              createdAt: matched.createdAt,
            }
          : null,
      }),
    );
  }

  const staleIds: string[] = [];
  for (const e of existing) {
    if (!matchedKeys.has(locatorKey(e))) staleIds.push(e.id);
  }

  return { upserts, staleIds };
}

// --- Worker (thin DB I/O around the pure sync) -------------------------------

const BEAT_MS = 60_000; // timer resolution
const APP_SEED_INTERVAL_MS = 300_000; // effective cadence — container inventory changes slowly

/** Tolerant JSON-array parse (a malformed column must not wedge the cycle). */
function parseJsonArray(raw: string): unknown[] {
  try {
    const v = JSON.parse(raw);
    return Array.isArray(v) ? v : [];
  } catch {
    return [];
  }
}

/** Map an app_profiles row to the AppProfile shape matchProfile expects. */
function parseProfileRow(row: typeof schema.appProfiles.$inferSelect): AppProfile {
  return {
    id: row.id,
    name: row.name,
    kind: row.kind as AppProfile['kind'],
    imageMatchers: parseJsonArray(row.imageMatchers) as string[],
    healthChecks: parseJsonArray(row.healthChecks),
    logSources: parseJsonArray(row.logSources),
    metrics: parseJsonArray(row.metrics),
    credentialSchema: parseJsonArray(row.credentialSchema),
    builtin: row.builtin,
  };
}

/**
 * One seed cycle: ensure builtin profiles exist, then reconcile the
 * `applications` table against the current container inventory. Containers are
 * the only v1 source (VMs carry no image to match — VM seeding needs a
 * different matcher and lands later). Existing applications are NEVER deleted;
 * ones whose container disappears are marked STALE.
 */
async function syncApplications(): Promise<void> {
  const now = new Date().toISOString();

  // 1. Seed any missing builtin profiles (idempotent).
  const existingProfileIds = new Set(
    (await db.query.appProfiles.findMany()).map((p) => p.id),
  );
  for (const p of missingBuiltinProfiles(existingProfileIds, BUILTIN_PROFILES)) {
    await db.insert(schema.appProfiles).values({
      id: p.id,
      name: p.name,
      kind: p.kind,
      imageMatchers: JSON.stringify(p.imageMatchers),
      healthChecks: JSON.stringify(p.healthChecks),
      logSources: '[]',
      metrics: '[]',
      credentialSchema: '[]',
      builtin: true,
      createdAt: now,
      updatedAt: now,
    });
  }

  // 2. Load all profiles (builtin + user-created) for matching.
  const profiles: AppProfile[] = (await db.query.appProfiles.findMany()).map(parseProfileRow);

  // 3. Build SeenWorkload[] from the container inventory (matched only).
  const seen: SeenWorkload[] = [];
  for (const c of await db.query.containers.findMany()) {
    if (!c.image) continue;
    const profile = matchProfile(c.image, profiles);
    if (!profile) continue; // v1 seeds only catalog-matched workloads
    seen.push({
      sourceKind: 'container',
      sourceDeviceId: c.deviceId,
      sourcePluginId: c.pluginId,
      sourceLocator: c.name,
      image: c.image,
      profileId: profile.id,
    });
  }

  // 4. Load existing container-sourced applications (the only kind this sync
  //    manages — VM/service/manual apps are left untouched for later plans).
  const existing: ExistingApplication[] = (await db.query.applications.findMany())
    .filter((a) => a.sourceKind === 'container')
    .map((a) => ({
      id: a.id,
      sourceDeviceId: a.sourceDeviceId ?? '',
      sourcePluginId: a.sourcePluginId,
      sourceLocator: a.sourceLocator,
      status: a.status,
      staleSince: a.staleSince,
      createdAt: a.createdAt,
    }));

  // 5. Pure sync.
  const { upserts, staleIds } = computeApplicationSync({ seen, existing, now });

  // 6. Upsert each row (identity columns + createdAt are never overwritten).
  for (const row of upserts) {
    await db
      .insert(schema.applications)
      .values(row)
      .onConflictDoUpdate({
        target: [
          schema.applications.sourceDeviceId,
          schema.applications.sourcePluginId,
          schema.applications.sourceLocator,
        ],
        set: {
          name: row.name,
          profileId: row.profileId,
          image: row.image,
          status: row.status,
          healthReasons: row.healthReasons,
          lastSeenAt: row.lastSeenAt,
          staleSince: row.staleSince,
          extra: row.extra,
          updatedAt: row.updatedAt,
        },
      });
  }

  // 7. Mark newly-absent applications STALE. Already-STALE rows keep their
  //    original staleSince (isNull guard), so the STALE clock is not reset.
  if (staleIds.length > 0) {
    await db
      .update(schema.applications)
      .set({ status: 'STALE', staleSince: now, updatedAt: now })
      .where(
        and(
          inArray(schema.applications.id, staleIds),
          isNull(schema.applications.staleSince),
        ),
      );
  }
}

/**
 * Starts the application auto-seed loop. Must be called only after the API has
 * bound its port (same rule as every other worker — see index.ts app.listen).
 * Leader election is applied by the caller via runAsLeader (index.ts).
 */
export function startAppAutoSeedWorker(): () => void {
  initWorker('appAutoSeed', LEADER_KEYS.appAutoSeed);
  // eslint-disable-next-line no-console
  console.log('[app-auto-seed] worker started');

  let lastCycleAt = 0;
  const beat = async (): Promise<void> => {
    if (Date.now() - lastCycleAt < APP_SEED_INTERVAL_MS) return; // not due yet
    lastCycleAt = Date.now();
    await syncApplications();
  };

  void trackBeat('appAutoSeed', beat).catch((err) => {
    // eslint-disable-next-line no-console
    console.error('[app-auto-seed] initial cycle failed:', err);
  });

  const timer = setInterval(() => {
    void trackBeat('appAutoSeed', beat).catch((err) => {
      // eslint-disable-next-line no-console
      console.error('[app-auto-seed] sync cycle failed:', err);
    });
  }, BEAT_MS);

  registerWorkerTrigger('appAutoSeed', () => trackBeat('appAutoSeed', beat), BEAT_MS);

  return () => {
    unregisterWorkerTrigger('appAutoSeed');
    clearInterval(timer);
  };
}
