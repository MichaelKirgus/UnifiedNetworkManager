import { eq } from 'drizzle-orm';
import { db } from '../db';
import * as schema from '../db/schema';
import { LEADER_KEYS } from './leader';
import { initWorker, trackBeat } from './stats';
import { registerWorkerTrigger, unregisterWorkerTrigger } from './trigger';
import { getEffectiveSettingValue } from '../systemSettings';
import { fetchWorkloadExec } from '../deviceWorkload';
import { matchProfile, type AppProfile } from '../applications/catalog';
import {
  evaluateHealthChecks,
  parseHealthChecks,
  type AppHealthCheck,
  type HealthExecGate,
  type HealthEvalResult,
  type HealthTarget,
} from '../applications/health';
import type { HealthReason } from '@unm/plugin-sdk';

/**
 * App observability worker (app observability, Plan 2 Task 7).
 *
 * Leader-elected (runAsLeader in index.ts). Each cycle: select applications
 * that have a profile with health checks and a live container-inventory match,
 * resolve their network target from `containers.extra`, run the pure engine
 * (`evaluateHealthChecks` from Task 6) and persist status/healthReasons on the
 * application row — WRITE-ONLY-ON-CHANGE. Exec checks run only when the
 * `appExecHealthEnabled` system setting is on (default off; exec is opt-in and
 * read-only, bound through the deviceWorkload broker). Per-app failures are
 * logged and skipped; they never abort the cycle.
 */

const BEAT_MS = 60_000; // timer resolution
const APP_HEALTH_INTERVAL_MS = Math.max(
  1,
  Number(process.env.APP_HEALTH_INTERVAL_MS ?? 60_000) || 60_000,
); // effective cadence — env-overridable per the plan

// --- Pure core: candidate selection -----------------------------------------

/** The slice of a persisted application the selector needs. */
export interface HealthAppInput {
  id: string;
  status: string;
  profileId: string | null;
  sourceDeviceId: string | null;
  sourcePluginId: string;
  sourceLocator: string;
}

export interface HealthProfileInput {
  id: string;
  healthChecks: string; // JSON column — parsed defensively by the selector
  /** JSON column — image matchers for member targeting (D2b); parsed defensively. */
  imageMatchers: string;
}

export interface HealthContainerInput {
  deviceId: string;
  pluginId: string;
  name: string;
  /** Container state at collection time ('RUNNING' | 'STOPPED' | …). Only
   *  RUNNING containers are probed; anything else yields a skip delta. */
  state: string;
  extra: string; // JSON column — parsed defensively by the selector
}

/** An application ready for evaluation: profile checks + resolved target. */
export interface HealthCandidate {
  id: string;
  sourceDeviceId: string;
  sourcePluginId: string;
  sourceLocator: string;
  checks: AppHealthCheck[];
  target: HealthTarget;
}

/** The three raw lists parsed out of `containers.extra` (ports stringified). */
export interface ContainerExtraTarget {
  ips: string[];
  ports: string[];
  exposedPorts: string[];
}

/**
 * Defensive parse of `containers.extra` into its three target lists: container
 * IPs, published host ports, and image-EXPOSE container-side ports
 * (`exposedPorts`). Malformed JSON or non-object payloads yield EMPTY lists
 * (the app's checks then evaluate as unrunnable → UNKNOWN); this never throws.
 * Numeric ports (what the plugins emit) are stringified; non-string ip/port
 * entries are dropped.
 */
export function parseContainerExtraRaw(raw: string | null | undefined): ContainerExtraTarget {
  const empty: ContainerExtraTarget = { ips: [], ports: [], exposedPorts: [] };
  if (raw == null) return empty;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return empty;
  }
  if (!parsed || typeof parsed !== 'object') return empty;
  const e = parsed as Record<string, unknown>;
  const portList = (v: unknown): string[] =>
    Array.isArray(v)
      ? v
          .map((x) => (typeof x === 'number' && Number.isFinite(x) ? String(x) : typeof x === 'string' ? x : null))
          .filter((x): x is string => x !== null)
      : [];
  return {
    ips: Array.isArray(e.ips) ? e.ips.filter((x): x is string => typeof x === 'string') : [],
    ports: portList(e.ports),
    exposedPorts: portList(e.exposedPorts),
  };
}

/**
 * Health/metric target resolution: published ports win; when the workload
 * publishes none (the common macvlan case) the image-EXPOSE ports are the
 * only discoverable listen ports and feed `{port}`. Vantage caveat: for
 * bridge + published workloads this still pairs a container IP with a
 * host-published port — the reachable-endpoint model (managementAddress +
 * portMappings) is a later phase; the fold only fills the empty case.
 */
export function parseContainerExtra(raw: string): HealthTarget {
  const { ips, ports, exposedPorts } = parseContainerExtraRaw(raw);
  return { ips, ports: ports.length > 0 ? ports : exposedPorts };
}

/** A member entry from a container row's extra (`containers[]`) — only the
 *  fields member targeting reads, all defensively typed. */
interface MemberContainerEntry {
  image?: unknown;
  ip?: unknown;
  exposedPorts?: unknown;
}

/** Member entries from a container row's extra JSON, defensively. */
function parseMemberContainers(extraRaw: string | null | undefined): MemberContainerEntry[] {
  if (!extraRaw) return [];
  try {
    const parsed = JSON.parse(extraRaw);
    if (typeof parsed !== 'object' || parsed === null) return [];
    const containers = (parsed as { containers?: unknown }).containers;
    if (!Array.isArray(containers)) return [];
    return containers.filter(
      (c): c is MemberContainerEntry => typeof c === 'object' && c !== null,
    );
  } catch {
    return [];
  }
}

/** Defensive JSON-array parse for the imageMatchers column. */
function parseImageMatchers(raw: string): string[] {
  try {
    const v = JSON.parse(raw);
    if (!Array.isArray(v)) return [];
    return v.filter((m): m is string => typeof m === 'string');
  } catch {
    return [];
  }
}

/** Delta for an app whose container is not RUNNING: status forced to UNKNOWN
 *  with a reason naming the state. Rides the same write-only-on-change path
 *  as evaluated deltas (the status domain is unchanged). */
export interface HealthSkipDelta {
  id: string;
  status: 'UNKNOWN';
  reasons: HealthReason[];
}

/** Result of the pure selection: evaluable candidates + skip deltas for apps
 *  whose container exists but is not RUNNING. */
export interface HealthSelection {
  candidates: HealthCandidate[];
  skipped: HealthSkipDelta[];
}

/**
 * Pure selection: applications that (a) are not STALE, (b) have a profile with
 * at least one declared health check, (c) have a live container-inventory row
 * matching the v1 identity locator (device, plugin, name), and (d) whose
 * container is RUNNING. STALE apps, apps without a profile, profiles without
 * checks, and apps without an inventory match are skipped — their persisted
 * status is left untouched. Non-RUNNING containers yield a skip delta naming
 * the state (UNKNOWN) instead of a probe against a dead endpoint.
 */
export function selectHealthCandidates(input: {
  apps: HealthAppInput[];
  profiles: HealthProfileInput[];
  containers: HealthContainerInput[];
}): HealthSelection {
  const profileById = new Map<string, HealthProfileInput>();
  const checksByProfile = new Map<string, AppHealthCheck[]>();
  for (const p of input.profiles) {
    profileById.set(p.id, p);
    checksByProfile.set(p.id, parseHealthChecks(p.healthChecks));
  }

  const containerByLocator = new Map<string, HealthContainerInput>();
  for (const c of input.containers) {
    containerByLocator.set(`${c.deviceId}\u0000${c.pluginId}\u0000${c.name}`, c);
  }

  const candidates: HealthCandidate[] = [];
  const skipped: HealthSkipDelta[] = [];
  for (const a of input.apps) {
    if (a.status === 'STALE') continue;
    if (a.sourceDeviceId === null) continue; // host gone — the STALE sweep owns these
    if (a.profileId === null) continue;
    const p = profileById.get(a.profileId);
    const checks = checksByProfile.get(a.profileId);
    if (!p || !checks || checks.length === 0) continue;
    const container = containerByLocator.get(
      `${a.sourceDeviceId}\u0000${a.sourcePluginId}\u0000${a.sourceLocator}`,
    );
    if (!container) continue; // no live inventory match — leave status untouched
    if (container.state !== 'RUNNING') {
      skipped.push({
        id: a.id,
        status: 'UNKNOWN',
        reasons: [
          { severity: 'warning', message: `container state ${container.state} — health checks skipped` },
        ],
      });
      continue;
    }
    // Member targeting (D2b): multi-member rows carry per-service
    // ip/exposedPorts — aim the probe at the member whose image matches the
    // app's profile. Any miss keeps the app-level target.
    let target = parseContainerExtra(container.extra);
    const members = parseMemberContainers(container.extra);
    if (members.length > 1) {
      const matchers = parseImageMatchers(p.imageMatchers);
      // matchProfile only reads imageMatchers — the shim carries the rest as
      // inert placeholders so matching semantics live in exactly one place.
      const shim: AppProfile = {
        id: p.id,
        name: p.id,
        kind: 'container',
        imageMatchers: matchers,
        healthChecks: [],
        logSources: [],
        metrics: [],
        credentialSchema: [],
        builtin: true,
      };
      for (const m of members) {
        if (typeof m.image !== 'string' || m.image === '') continue;
        if (!matchProfile(m.image, [shim])) continue;
        // matched member without an ip → keep looking (app-level fallback)
        if (typeof m.ip !== 'string' || m.ip === '') continue;
        const memberPorts = Array.isArray(m.exposedPorts)
          ? m.exposedPorts
              .filter((x): x is string | number => typeof x === 'string' || typeof x === 'number')
              .map(String)
              .filter((s) => s !== '')
          : [];
        target = { ips: [m.ip], ports: memberPorts.length > 0 ? memberPorts : target.ports };
        break;
      }
    }
    candidates.push({
      id: a.id,
      sourceDeviceId: a.sourceDeviceId,
      sourcePluginId: a.sourcePluginId,
      sourceLocator: a.sourceLocator,
      checks,
      target,
    });
  }
  return { candidates, skipped };
}

// --- Pure core: evaluation ---------------------------------------------------

/** Injectable evaluator — defaults to the Task-6 engine; tests inject fakes. */
export type HealthEvaluateFn = (
  checks: AppHealthCheck[],
  target: HealthTarget,
  execGate: HealthExecGate,
) => Promise<HealthEvalResult>;

export interface HealthEvalCandidate {
  id: string;
  checks: AppHealthCheck[];
  target: HealthTarget;
  execGate: HealthExecGate;
}

export interface ApplicationHealthDelta {
  id: string;
  status: 'HEALTHY' | 'UNHEALTHY' | 'UNKNOWN';
  reasons: HealthReason[];
}

/**
 * Evaluate every candidate with the injected evaluator. An app whose evaluation
 * throws is logged and SKIPPED (never fatal to the cycle, never latched).
 */
export async function computeApplicationHealth(
  candidates: HealthEvalCandidate[],
  evaluate: HealthEvaluateFn = evaluateHealthChecks,
): Promise<ApplicationHealthDelta[]> {
  const deltas: ApplicationHealthDelta[] = [];
  for (const c of candidates) {
    try {
      const result = await evaluate(c.checks, c.target, c.execGate);
      deltas.push({ id: c.id, status: result.status, reasons: result.reasons });
    } catch (err) {
      // eslint-disable-next-line no-console
      console.warn(`[app-observability] health evaluation failed for ${c.id}:`, err);
    }
  }
  return deltas;
}

// --- Pure core: write-only-on-change ------------------------------------------

/**
 * Whether the persisted row needs a write: the status differs, or the reasons
 * differ (compared field-by-field so the persisted JSON's key order is
 * irrelevant). Malformed persisted reasons JSON counts as changed.
 */
export function healthWriteNeeded(
  persisted: { status: string; healthReasons: string },
  delta: { status: string; reasons: HealthReason[] },
): boolean {
  if (delta.status !== persisted.status) return true;
  let parsed: unknown;
  try {
    parsed = JSON.parse(persisted.healthReasons);
  } catch {
    return true;
  }
  if (!Array.isArray(parsed) || parsed.length !== delta.reasons.length) return true;
  return delta.reasons.some((reason, i) => {
    const p = parsed[i] as { severity?: unknown; message?: unknown } | null;
    return !p || p.severity !== reason.severity || p.message !== reason.message;
  });
}

// --- Worker shell -------------------------------------------------------------

async function runAppHealthCycle(): Promise<void> {
  const now = new Date().toISOString();
  // The exec gate is read per cycle (short-TTL cache semantics: settings are
  // read live here; no separate cache layer needed for a 60 s cadence).
  const execEnabled = (await getEffectiveSettingValue('appExecHealthEnabled')) === true;

  const apps: (HealthAppInput & { healthReasons: string })[] = (
    await db.query.applications.findMany()
  ).map((a) => ({
    id: a.id,
    status: a.status,
    profileId: a.profileId,
    sourceDeviceId: a.sourceDeviceId,
    sourcePluginId: a.sourcePluginId,
    sourceLocator: a.sourceLocator,
    healthReasons: a.healthReasons,
  }));

  const { candidates, skipped } = selectHealthCandidates({
    apps,
    profiles: await db.query.appProfiles.findMany(),
    containers: await db.query.containers.findMany(),
  });
  if (candidates.length === 0 && skipped.length === 0) return;

  // Bind the broker per app: exec runs through the assigned plugin's
  // POST /workload/exec, gated by the system setting.
  const withGates: HealthEvalCandidate[] = candidates.map((c) => ({
    ...c,
    execGate: {
      enabled: execEnabled,
      run: (command: string[], timeoutMs: number) =>
        fetchWorkloadExec(c.sourceDeviceId, c.sourcePluginId, c.sourceLocator, command, timeoutMs),
    },
  }));

  // Skip deltas (non-RUNNING containers) ride the same write-only-on-change
  // path as evaluated ones — one UNKNOWN write on the flip, none after.
  const evaluated = candidates.length > 0 ? await computeApplicationHealth(withGates) : [];
  const deltas: ApplicationHealthDelta[] = [...evaluated, ...skipped];

  const persistedById = new Map(apps.map((a) => [a.id, a]));
  let writes = 0;
  for (const delta of deltas) {
    const persisted = persistedById.get(delta.id);
    if (!persisted) continue;
    if (
      !healthWriteNeeded(
        { status: persisted.status, healthReasons: persisted.healthReasons },
        delta,
      )
    ) {
      continue; // write-only-on-change
    }
    try {
      await db
        .update(schema.applications)
        .set({
          status: delta.status,
          healthReasons: JSON.stringify(delta.reasons),
          updatedAt: now,
        })
        .where(eq(schema.applications.id, delta.id));
      writes += 1;
    } catch (err) {
      // One bad write never aborts the cycle (the next cycle retries it —
      // the state is unchanged, so healthWriteNeeded still fires).
      // eslint-disable-next-line no-console
      console.warn(`[app-observability] failed to persist health for ${delta.id}:`, err);
    }
  }

  if (writes > 0) {
    // eslint-disable-next-line no-console
    console.log(`[app-observability] evaluated ${deltas.length} apps, ${writes} state writes`);
  }
}

/**
 * Starts the app observability loop. Must be called only after the API has
 * bound its port (same rule as every other worker — see index.ts app.listen).
 * Leader election is applied by the caller via runAsLeader (index.ts).
 */
export function startAppObservabilityWorker(): () => void {
  initWorker('appObservability', LEADER_KEYS.appObservability);
  // eslint-disable-next-line no-console
  console.log('[app-observability] worker started');

  let lastCycleAt = 0;
  const beat = async (): Promise<void> => {
    if (Date.now() - lastCycleAt < APP_HEALTH_INTERVAL_MS) return; // not due yet
    lastCycleAt = Date.now();
    await runAppHealthCycle();
  };

  void trackBeat('appObservability', beat).catch((err) => {
    // eslint-disable-next-line no-console
    console.error('[app-observability] initial cycle failed:', err);
  });

  const timer = setInterval(() => {
    void trackBeat('appObservability', beat).catch((err) => {
      // eslint-disable-next-line no-console
      console.error('[app-observability] health cycle failed:', err);
    });
  }, BEAT_MS);

  registerWorkerTrigger('appObservability', () => trackBeat('appObservability', beat), BEAT_MS);

  return () => {
    unregisterWorkerTrigger('appObservability');
    clearInterval(timer);
  };
}