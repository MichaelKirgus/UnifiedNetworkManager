import { randomUUID } from 'crypto';
import type { HealthReason } from '@unm/plugin-sdk';
import type { AppProfile } from './catalog';

// A durable application identity (spec §6.1). Unlike the ephemeral `containers`/
// `vms` inventory rows (delete-on-absent per poll), an application row PERSISTS:
// when its workload disappears it is marked STALE, never deleted — so per-app
// credentials, history, and health state survive a restart or a temporary absence.
// All columns are text per the repo convention (ISO-8601 timestamps, JSON arrays
// as text). Nullable columns model "not yet known" (profileId before a match,
// sourceDeviceId for a workload not tied to a managed device, staleSince while live).
export interface ApplicationRow {
  id: string;
  name: string;
  profileId: string | null;
  sourceKind: string;
  sourceDeviceId: string | null;
  sourcePluginId: string;
  sourceLocator: string;
  image: string | null;
  status: string;
  healthReasons: string;
  lastSeenAt: string | null;
  staleSince: string | null;
  extra: string;
  createdAt: string;
  updatedAt: string;
}

export interface ApplicationWorkload {
  sourceKind: string;
  sourceDeviceId: string;
  sourcePluginId: string;
  sourceLocator: string;
  image: string | null;
}

// The slice of an existing row the sync needs to preserve identity/createdAt.
// createdAt is optional so callers (and tests) that only track id/status/stale
// still compile; the worker passes the full existing row.
export interface ExistingApplication {
  id: string;
  status: string;
  staleSince: string | null;
  createdAt?: string;
}

/**
 * Build the application row for a freshly observed workload. Identity is keyed
 * on (sourceDeviceId, sourcePluginId, sourceLocator) — the v1 locator: a rename
 * or move produces a NEW row and the old one goes STALE (no cross-host stable
 * identity in v1). Status starts UNKNOWN (health checks land in Plan 2); an
 * existing STALE row that reappears is revived (staleSince cleared, status reset).
 */
export function buildApplicationRow(input: {
  workload: ApplicationWorkload;
  profile: AppProfile | null;
  now: string;
  existing?: ExistingApplication | null;
}): ApplicationRow {
  const { workload, profile, now, existing } = input;
  return {
    id: existing?.id ?? randomUUID(),
    name: workload.sourceLocator,
    profileId: profile?.id ?? null,
    sourceKind: workload.sourceKind,
    sourceDeviceId: workload.sourceDeviceId,
    sourcePluginId: workload.sourcePluginId,
    sourceLocator: workload.sourceLocator,
    image: workload.image,
    status: 'UNKNOWN',
    healthReasons: '[]',
    lastSeenAt: now,
    staleSince: null,
    extra: '{}',
    createdAt: existing?.createdAt ?? now,
    updatedAt: now,
  };
}

export interface SerializedApplication {
  id: string;
  name: string;
  profileId: string | null;
  profileName: string | null;
  deviceName: string | null;
  sourceKind: string;
  status: string;
  // Parsed from the healthReasons text column (defensive — malformed data
  // degrades to []). Plan 2 Task 8; written by the appObservability worker.
  healthReasons: HealthReason[];
  image: string | null;
  lastSeenAt: string | null;
  staleSince: string | null;
  /** Live-inventory target (containers join, keyed deviceId/pluginId/name) —
   *  RAW lists as stored: `ports` = published host ports, `exposedPorts` =
   *  container-side image-EXPOSE ports. The health engine folds
   *  `ports[0] ?? exposedPorts[0]` for `{port}` profiles; the UI shows the
   *  same fallback. Empty when no container row matches the app's source. */
  ips: string[];
  ports: string[];
  exposedPorts: string[];
  /** Container state at collection time ('RUNNING' | 'STOPPED' | …); null
   *  when no container row matches. */
  containerState: string | null;
}

/**
 * Defensive parse of the healthReasons text column: non-array or malformed
 * payloads → []; entries that aren't {severity: warning|critical, message:
 * string} are dropped individually.
 */
function parseHealthReasons(raw: string | null | undefined): HealthReason[] {
  if (!raw) return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return [];
  }
  if (!Array.isArray(parsed)) return [];
  return parsed.filter((r): r is HealthReason => {
    if (!r || typeof r !== 'object') return false;
    const e = r as Record<string, unknown>;
    return (
      (e.severity === 'warning' || e.severity === 'critical') && typeof e.message === 'string'
    );
  });
}

/** Map a row to the API/webapp shape, joining display names resolved by the caller. */
export function serializeApplication(
  row: ApplicationRow,
  opts: {
    deviceName?: string | null;
    profileName?: string | null;
    ips?: string[];
    ports?: string[];
    exposedPorts?: string[];
    containerState?: string | null;
  } = {},
): SerializedApplication {
  return {
    id: row.id,
    name: row.name,
    profileId: row.profileId,
    profileName: opts.profileName ?? null,
    deviceName: opts.deviceName ?? null,
    sourceKind: row.sourceKind,
    status: row.status,
    healthReasons: parseHealthReasons(row.healthReasons),
    image: row.image,
    lastSeenAt: row.lastSeenAt,
    staleSince: row.staleSince,
    ips: opts.ips ?? [],
    ports: opts.ports ?? [],
    exposedPorts: opts.exposedPorts ?? [],
    containerState: opts.containerState ?? null,
  };
}