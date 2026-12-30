/**
 * appMetricCollect worker (Plan 3b Task 4) — leader-gated metric scraper.
 *
 * House pattern: appObservability.ts. Each cycle (default 60s,
 * APP_METRIC_INTERVAL_MS):
 *   1. read applications + app_profiles, select candidates via the pure
 *      selectMetricCandidates() — profile metrics declarations are the ONLY
 *      per-app input (zero per-app code paths; preset rows ship metrics: []
 *      so nothing scrapes until an operator declares a metric URL/command),
 *   2. collect via the Task-3 engine: http decls through defaultMetricHttpGet,
 *      exec decls through fetchWorkloadExec behind the appExecHealthEnabled
 *      gate (SD3 — exec stays opt-in; a host-less app runs http only),
 *   3. insert one row per app into app_metric_samples (core pool — SD1:
 *      metric volume is apps × 60s, orders below log tier-2; no partitioning),
 *   4. hourly retention sweep (batched delete by collectedAt cutoff,
 *      appMetricRetentionDays, default 30).
 *
 * Pure cores (selectMetricCandidates, buildMetricSampleRows,
 * sweepMetricRetention) are exported and unit-tested; the DB/broker/settings
 * shells are thin wrappers kept deliberately untested (appObservability
 * precedent — db:{} mock keeps ESM-only deps out of Jest-CommonJS).
 */
import { randomUUID } from 'node:crypto';
import { db, pool } from '../db';
import * as schema from '../db/schema';
import { getEffectiveSettingValue } from '../systemSettings';
import { fetchWorkloadExec } from '../deviceWorkload';
import { BusyGuard, batchedDelete, DEFAULT_RETENTION_SWEEP_BATCH_ROWS } from './retentionSweep';
import { LEADER_KEYS } from './leader';
import { initWorker, trackBeat } from './stats';
import { registerWorkerTrigger, unregisterWorkerTrigger } from './trigger';
import {
  collectAppMetrics,
  defaultMetricHttpGet,
  type MetricCandidate,
  type MetricExecGate,
  type MetricSample,
} from '../applications/metricCollect';
import { expandMetricDecls, parseMetricDecls, type AppMetricDecl } from '../applications/metrics';
import { parseContainerExtra } from './appObservability';
import type { HealthTarget } from '../applications/health';

const BEAT_MS = 60_000;
const RETENTION_INTERVAL_MS = 3_600_000; // hourly — a 60s sweep cadence would be pointless load
const DEFAULT_METRIC_RETENTION_DAYS = 30;

function cycleIntervalMs(): number {
  const raw = Number(process.env.APP_METRIC_INTERVAL_MS);
  return Number.isFinite(raw) && raw > 0 ? raw : BEAT_MS;
}

// ---------------------------------------------------------------------------
// Pure cores (unit-tested)
// ---------------------------------------------------------------------------

export interface MetricAppInput {
  id: string;
  status: string;
  profileId: string | null;
  sourceDeviceId: string | null;
  sourcePluginId: string;
  sourceLocator: string;
}

export interface MetricProfileInput {
  id: string;
  metrics: string;
}

export interface MetricCollectCandidate {
  applicationId: string;
  decls: AppMetricDecl[];
  /** null when the app has no host — only http decls can run for it. */
  execTarget: { deviceId: string; pluginId: string; locator: string } | null;
}

/**
 * Select applications that have at least one usable metric declaration:
 *   - STALE rows are skipped (identity moved — never scrape a stale locator),
 *   - profile-less apps and profiles whose metrics parse to zero declarations
 *     are skipped (covers preset `metrics: []` rows and malformed JSON),
 *   - a host-less app is kept only when it has ≥1 http decl — exec decls
 *     need a workload locator; an exec-only host-less app can never run,
 *   - application order is preserved (deterministic cycles/logs).
 */
export function selectMetricCandidates(input: {
  apps: MetricAppInput[];
  profiles: MetricProfileInput[];
}): MetricCollectCandidate[] {
  const declsByProfile = new Map<string, AppMetricDecl[]>();
  for (const profile of input.profiles) {
    const decls = parseMetricDecls(profile.metrics);
    if (decls.length > 0) declsByProfile.set(profile.id, decls);
  }
  const out: MetricCollectCandidate[] = [];
  for (const app of input.apps) {
    if (app.status === 'STALE') continue;
    if (app.profileId === null) continue;
    const decls = declsByProfile.get(app.profileId);
    if (!decls) continue;
    const execTarget =
      app.sourceDeviceId !== null
        ? { deviceId: app.sourceDeviceId, pluginId: app.sourcePluginId, locator: app.sourceLocator }
        : null;
    if (execTarget === null && !decls.some((d) => d.type === 'http')) continue;
    out.push({ applicationId: app.id, decls, execTarget });
  }
  return out;
}

/** A container-inventory row for target resolution (same shape the health worker selects). */
export interface MetricContainerInput {
  deviceId: string;
  pluginId: string;
  name: string;
  extra: string; // JSON — parsed defensively by parseContainerExtra
}

/**
 * Resolve each selected candidate's network target from the container
 * inventory — same locator key + parse as the health worker
 * (deviceId/pluginId/name; appObservability.ts precedent). Host-less apps
 * (execTarget null) and apps without a live inventory row get null —
 * placeholder decls then drop at expansion (expandMetricDecls); static-url
 * decls are unaffected. Last row wins on duplicate locators (bare Map.set
 * semantics — pinned in appMetricCollect.test.ts).
 */
export function resolveMetricTargets(
  selected: MetricCollectCandidate[],
  containers: MetricContainerInput[],
): Map<string, HealthTarget | null> {
  const containerByLocator = new Map<string, MetricContainerInput>();
  for (const c of containers) {
    containerByLocator.set(`${c.deviceId}\u0000${c.pluginId}\u0000${c.name}`, c);
  }
  const out = new Map<string, HealthTarget | null>();
  for (const c of selected) {
    if (c.execTarget === null) {
      out.set(c.applicationId, null);
      continue;
    }
    const container = containerByLocator.get(
      `${c.execTarget.deviceId}\u0000${c.execTarget.pluginId}\u0000${c.execTarget.locator}`,
    );
    out.set(c.applicationId, container ? parseContainerExtra(container.extra) : null);
  }
  return out;
}

export interface MetricSampleRow {
  id: string;
  applicationId: string;
  collectedAt: string;
  metrics: string; // JSON { name: number }
}

/** Shape engine samples into insert rows — fresh uuid per row. */
export function buildMetricSampleRows(samples: MetricSample[]): MetricSampleRow[] {
  return samples.map((sample) => ({
    id: randomUUID(),
    applicationId: sample.applicationId,
    collectedAt: sample.collectedAt,
    metrics: JSON.stringify(sample.metrics),
  }));
}

/**
 * Batched retention sweep for app_metric_samples (text-ISO collectedAt,
 * lexicographic compare — house pattern from appLogIngest). Core pool always
 * (SD1 — the table is never tier-2). Returns the deleted-row count.
 */
export async function sweepMetricRetention(nowMs: number, retentionDays: number): Promise<number> {
  const cutoff = new Date(nowMs - retentionDays * 86_400_000).toISOString();
  return batchedDelete(
    'app_metric_samples',
    '"collectedAt" < $1',
    [cutoff],
    DEFAULT_RETENTION_SWEEP_BATCH_ROWS,
    pool,
  );
}

// ---------------------------------------------------------------------------
// DB shells (thin wrappers — deliberately untested, appObservability precedent)
// ---------------------------------------------------------------------------

async function insertMetricSamples(rows: MetricSampleRow[]): Promise<void> {
  await db.insert(schema.appMetricSamples).values(rows);
}

async function runAppMetricCycle(): Promise<void> {
  const nowMs = Date.now();
  // SD3: exec declarations ride the appExecHealthEnabled gate — no new switch.
  const execEnabled = (await getEffectiveSettingValue('appExecHealthEnabled')) === true;
  const rawRetention = Number(await getEffectiveSettingValue('appMetricRetentionDays'));
  const retentionDays =
    Number.isFinite(rawRetention) && rawRetention > 0
      ? Math.min(365, Math.max(1, Math.floor(rawRetention)))
      : DEFAULT_METRIC_RETENTION_DAYS;

  const apps: MetricAppInput[] = (await db.query.applications.findMany()).map((a) => ({
    id: a.id,
    status: a.status,
    profileId: a.profileId,
    sourceDeviceId: a.sourceDeviceId,
    sourcePluginId: a.sourcePluginId,
    sourceLocator: a.sourceLocator,
  }));
  const profiles: MetricProfileInput[] = await db.query.appProfiles.findMany();
  const containers: MetricContainerInput[] = (await db.query.containers.findMany()).map((c) => ({
    deviceId: c.deviceId,
    pluginId: c.pluginId,
    name: c.name,
    extra: c.extra,
  }));

  const selected = selectMetricCandidates({ apps, profiles });
  const targets = resolveMetricTargets(selected, containers);

  const candidates: MetricCandidate[] = selected.map((c) => ({
    applicationId: c.applicationId,
    decls: expandMetricDecls(c.decls, targets.get(c.applicationId) ?? null),
    execGate: {
      enabled: execEnabled && c.execTarget !== null,
      run: async (command: string[], timeoutMs: number) => {
        if (c.execTarget === null) return { stdout: '', exitCode: 1, stderr: 'no host', truncated: false };
        return fetchWorkloadExec(
          c.execTarget.deviceId,
          c.execTarget.pluginId,
          c.execTarget.locator,
          command,
          timeoutMs,
        );
      },
    } satisfies MetricExecGate,
  }));

  if (candidates.length > 0) {
    try {
      const samples = await collectAppMetrics({ candidates, httpGet: defaultMetricHttpGet, nowMs });
      if (samples.length > 0) {
        await insertMetricSamples(buildMetricSampleRows(samples));
      }
    } catch (err) {
      console.error('[app-metric-collect] cycle failed:', err);
    }
  }

  // Hourly retention sweep — outside the per-app loop so a collection storm
  // never starves retention and retention never blocks collection.
  if (nowMs - lastRetentionAtMs >= RETENTION_INTERVAL_MS) {
    lastRetentionAtMs = nowMs;
    try {
      const deleted = await sweepMetricRetention(nowMs, retentionDays);
      if (deleted > 0) console.log(`[app-metric-collect] retention sweep deleted ${deleted} row(s)`);
    } catch (err) {
      console.error('[app-metric-collect] retention sweep failed:', err);
    }
  }
}

// ---------------------------------------------------------------------------
// Worker lifecycle (leader-gated, house pattern — appObservability.ts:289)
// ---------------------------------------------------------------------------

let lastRetentionAtMs = 0;
const cycleGuard = new BusyGuard();

export function startAppMetricCollectWorker(): () => void {
  initWorker('appMetricCollect', LEADER_KEYS.appMetricCollect);
  // eslint-disable-next-line no-console
  console.log('[app-metric-collect] worker started');

  let lastCycleAt = 0;
  const beat = async (): Promise<void> => {
    if (!cycleGuard.tryStart()) return; // BusyGuard overlap skip — a slow cycle never stacks
    try {
      if (Date.now() - lastCycleAt < cycleIntervalMs()) return; // not due yet
      lastCycleAt = Date.now();
      await runAppMetricCycle();
    } finally {
      cycleGuard.end();
    }
  };

  void trackBeat('appMetricCollect', beat).catch((err) => {
    // eslint-disable-next-line no-console
    console.error('[app-metric-collect] initial cycle failed:', err);
  });

  const timer = setInterval(() => {
    void trackBeat('appMetricCollect', beat).catch((err) => {
      // eslint-disable-next-line no-console
      console.error('[app-metric-collect] metric cycle failed:', err);
    });
  }, BEAT_MS);

  registerWorkerTrigger('appMetricCollect', () => trackBeat('appMetricCollect', beat), cycleIntervalMs());

  return () => {
    unregisterWorkerTrigger('appMetricCollect');
    clearInterval(timer);
  };
}