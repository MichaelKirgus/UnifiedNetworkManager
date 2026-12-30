import { Router, type Request, type Response } from 'express';
import { eq } from 'drizzle-orm';
import { db, isTelemetrySplit, pool, poolTelemetry } from '../db';
import { applications, devices, appProfiles } from '../db/schema';
import { serializeApplication, type ApplicationRow } from '../applications/rows';
import { BUILTIN_PROFILES } from '../applications/presets';
import type { AppProfile } from '../applications/catalog';
import { requireAuth, requirePermission } from '../auth/middleware';
import { parseContainerExtraRaw } from '../workers/appObservability';
import {
  ApplicationBindingError,
  addBinding,
  listBindings,
  removeBinding,
  updateBinding,
} from '../applicationPlugins';
import { AssignmentError } from '../utils/credentialBinding';

// Read API for the durable Applications entity (Plan 1 Task 4). Plugin
// binding mutations (per-app-bindings Task 2) are the only writes here —
// everything else goes through the plan/2FA write path (spec §read-write
// boundary). Name resolution (device/profile) uses findMany maps rather than a
// SQL JOIN so the handlers stay trivially mockable at the seam; fetching the
// full devices table for names is a deliberate v1 simplicity trade — a targeted
// lookup can replace it once the inventory grows large.

/** Live-inventory target for one application (containers row join). */
interface ContainerTarget {
  ips: string[];
  ports: string[];
  exposedPorts: string[];
  containerState: string | null;
}

/** id→name maps for the devices and profiles referenced by applications, plus
 *  the live-inventory target lookup — containers rows keyed
 *  `deviceId\u0000pluginId\u0000name` (same convention as the health/metrics
 *  workers). Values come through parseContainerExtraRaw so malformed `extra`
 *  degrades to empty lists instead of throwing. */
async function nameMaps(): Promise<{
  deviceNames: Map<string, string>;
  profileNames: Map<string, string>;
  containerTargets: Map<string, ContainerTarget>;
}> {
  const [deviceRows, profileRows, containerRows] = await Promise.all([
    db.query.devices.findMany(),
    db.query.appProfiles.findMany(),
    db.query.containers.findMany(),
  ]);
  const containerTargets = new Map<string, ContainerTarget>();
  for (const c of containerRows) {
    const raw = parseContainerExtraRaw(c.extra);
    containerTargets.set(`${c.deviceId}\u0000${c.pluginId}\u0000${c.name}`, {
      ips: raw.ips,
      ports: raw.ports,
      exposedPorts: raw.exposedPorts,
      containerState: c.state ?? null,
    });
  }
  return {
    deviceNames: new Map(deviceRows.map((d) => [d.id, d.name] as const)),
    profileNames: new Map(profileRows.map((p) => [p.id, p.name] as const)),
    containerTargets,
  };
}

function serializeWith(row: ApplicationRow, names: Awaited<ReturnType<typeof nameMaps>>) {
  const target =
    row.sourceDeviceId && row.sourcePluginId && row.sourceLocator
      ? names.containerTargets.get(
          `${row.sourceDeviceId}\u0000${row.sourcePluginId}\u0000${row.sourceLocator}`,
        )
      : undefined;
  return serializeApplication(row, {
    deviceName: row.sourceDeviceId ? names.deviceNames.get(row.sourceDeviceId) ?? null : null,
    profileName: row.profileId ? names.profileNames.get(row.profileId) ?? null : null,
    ips: target?.ips,
    ports: target?.ports,
    exposedPorts: target?.exposedPorts,
    containerState: target?.containerState ?? null,
  });
}

export async function listApplications(_req: Request, res: Response): Promise<void> {
  const rows = (await db.query.applications.findMany()) as ApplicationRow[];
  const names = await nameMaps();
  res.json(rows.map((r) => serializeWith(r, names)));
}

export async function getApplication(req: Request, res: Response): Promise<void> {
  // Express 5 types params as string | string[] — coerce to a single id.
  const id = String(req.params.id ?? '');
  const row = (await db.query.applications.findFirst({
    where: eq(applications.id, id),
  })) as ApplicationRow | undefined;
  if (!row) {
    res.status(404).json({ error: 'Application not found' });
    return;
  }
  const names = await nameMaps();
  res.json(serializeWith(row, names));
}

/** Parse a JSON-array text column into a string[]/unknown[], tolerating bad data. */
function parseArray(text: string | null | undefined): unknown[] {
  if (!text) return [];
  try {
    const value = JSON.parse(text);
    return Array.isArray(value) ? value : [];
  } catch {
    return [];
  }
}

export async function listAppProfiles(_req: Request, res: Response): Promise<void> {
  // Builtin presets are the baseline (so the catalog is complete even before the
  // auto-seed worker has run on a fresh install); DB rows win by id so user
  // edits to a builtin and user-created profiles both surface.
  const byId = new Map<string, AppProfile>();
  for (const preset of BUILTIN_PROFILES) byId.set(preset.id, preset);
  const dbRows = await db.query.appProfiles.findMany();
  for (const row of dbRows) {
    byId.set(row.id, {
      id: row.id,
      name: row.name,
      kind: (row.kind as AppProfile['kind']) ?? 'container',
      imageMatchers: parseArray(row.imageMatchers) as string[],
      healthChecks: parseArray(row.healthChecks),
      logSources: parseArray(row.logSources),
      metrics: parseArray(row.metrics),
      credentialSchema: parseArray(row.credentialSchema),
      builtin: row.builtin,
    });
  }
  res.json([...byId.values()]);
}

// --- Plan 3 Task 10: GET /applications/:id/logs ---------------------------------
// Raw-SQL read over app_log_micro. The tier-2 log tables are raw DDL
// (appLogPartitioning.ts), deliberately NOT in the Drizzle schema — so this
// route queries the pool directly, mirroring ingest.ts's active-pool selection
// (telemetry instance when the split is enabled, core otherwise).

const APP_LOG_LEVELS = ['debug', 'info', 'warn', 'error'] as const;
const APP_LOGS_DEFAULT_LIMIT = 100;
const APP_LOGS_MAX_LIMIT = 1000;

/** Parse a timestamp query param: epoch ms number, or anything Date.parse accepts. */
function parseTsParam(v: unknown): number | null {
  if (v === undefined || v === null || v === '') return null;
  const n = Number(v);
  if (Number.isFinite(n)) return Math.floor(n);
  const t = Date.parse(String(v));
  return Number.isFinite(t) ? t : null;
}

/** Escape LIKE/ILIKE metacharacters so user text matches literally. */
function escapeLike(s: string): string {
  return s.replace(/[\\%_]/g, (c) => `\\${c}`);
}

/** pg returns BIGINT columns as strings; coerce the numeric ones for the wire. */
function coerceAppLogRow(r: Record<string, unknown>): Record<string, unknown> {
  return {
    ...r,
    tsMs: r.tsMs !== null && r.tsMs !== undefined ? Number(r.tsMs) : r.tsMs,
    status: r.status !== null && r.status !== undefined ? Number(r.status) : null,
    bytes: r.bytes !== null && r.bytes !== undefined ? Number(r.bytes) : null,
  };
}

export async function getApplicationLogs(req: Request, res: Response): Promise<void> {
  const id = String(req.params.id ?? '');
  const app = await db.query.applications.findFirst({
    where: (applications, { eq }) => eq(applications.id, id),
  });
  if (!app) {
    res.status(404).json({ error: 'Application not found' });
    return;
  }

  const query = req.query ?? {};
  const from = parseTsParam(query.from);
  const to = parseTsParam(query.to);
  const before = parseTsParam(query.before);
  const levelRaw = typeof query.level === 'string' ? query.level : '';
  const level = (APP_LOG_LEVELS as readonly string[]).includes(levelRaw) ? levelRaw : null;
  const qText = typeof query.q === 'string' && query.q ? query.q : null;
  const limitRaw = Number(query.limit);
  const limit =
    Number.isFinite(limitRaw) && limitRaw > 0
      ? Math.min(Math.floor(limitRaw), APP_LOGS_MAX_LIMIT)
      : APP_LOGS_DEFAULT_LIMIT;

  // Bound-parameter SQL with dynamic placeholders — never string-interpolate
  // user input. Keyset pagination on tsMs DESC; the cursor (`before`) is the
  // last row's tsMs. Rows sharing the exact boundary tsMs may repeat across
  // pages — acceptable for a log viewer (documented v1 limitation).
  const conditions: string[] = ['"applicationId" = $1'];
  const params: unknown[] = [id];
  let p = 2;
  if (from !== null) {
    conditions.push(`"tsMs" >= $${p}`);
    params.push(from);
    p += 1;
  }
  if (to !== null) {
    conditions.push(`"tsMs" <= $${p}`);
    params.push(to);
    p += 1;
  }
  if (level !== null) {
    conditions.push(`level = $${p}`);
    params.push(level);
    p += 1;
  }
  if (qText !== null) {
    conditions.push(`message ILIKE $${p}`);
    params.push(`%${escapeLike(qText)}%`);
    p += 1;
  }
  if (before !== null) {
    conditions.push(`"tsMs" < $${p}`);
    params.push(before);
    p += 1;
  }

  const sql =
    `SELECT id, "tsMs", "applicationId", "deviceId", "pluginId", level, ` +
    `"srcIp", "user", method, path, status, bytes, message, extra ` +
    `FROM app_log_micro WHERE ${conditions.join(' AND ')} ` +
    `ORDER BY "tsMs" DESC LIMIT $${p}`;
  params.push(limit + 1); // probe row → hasMore

  try {
    const activePool = isTelemetrySplit ? poolTelemetry : pool;
    const result = await activePool.query(sql, params);
    const fetched = (result.rows as Array<Record<string, unknown>>).map(coerceAppLogRow);
    const hasMore = fetched.length > limit;
    const page = hasMore ? fetched.slice(0, limit) : fetched;
    res.json({
      rows: page,
      nextBefore: page.length > 0 ? page[page.length - 1]!.tsMs : null,
      hasMore,
    });
  } catch (error) {
    console.error('Error reading application logs:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
}

// ---------------------------------------------------------------------------
// Metric samples read (Plan 3b Task 5)
// ---------------------------------------------------------------------------

const APP_METRICS_DEFAULT_LIMIT = 120; // ~2h of 60s samples — the chart window
const APP_METRICS_MAX_LIMIT = 1000;

/**
 * Parse a timestamp query param into a normalized ISO-8601 UTC string.
 * app_metric_samples.collectedAt is TEXT (fixed-width ISO sorts correctly),
 * so range filters compare as ISO strings, not epoch ms.
 */
function parseIsoParam(v: unknown): string | null {
  if (v === undefined || v === null || v === '') return null;
  const n = Number(v);
  if (Number.isFinite(n)) return new Date(Math.floor(n)).toISOString();
  const t = Date.parse(String(v));
  return Number.isFinite(t) ? new Date(t).toISOString() : null;
}

export interface AppMetricRow {
  collectedAt: string;
  metrics: Record<string, number>;
}

/**
 * GET /applications/:id/metrics — newest-first metric samples for one app.
 * Bound-parameter SQL against the CORE pool (app_metric_samples is a core
 * Drizzle table — SD1, never tier-2). Malformed metrics JSON in a row skips
 * that row instead of failing the page.
 */
export async function getApplicationMetrics(req: Request, res: Response): Promise<void> {
  const id = String(req.params.id ?? '');
  const app = await db.query.applications.findFirst({
    where: (applications, { eq }) => eq(applications.id, id),
  });
  if (!app) {
    res.status(404).json({ error: 'Application not found' });
    return;
  }

  const query = req.query ?? {};
  const from = parseIsoParam(query.from);
  const to = parseIsoParam(query.to);
  const limitRaw = Number(query.limit);
  const limit =
    Number.isFinite(limitRaw) && limitRaw > 0
      ? Math.min(Math.floor(limitRaw), APP_METRICS_MAX_LIMIT)
      : APP_METRICS_DEFAULT_LIMIT;

  const conditions: string[] = ['"applicationId" = $1'];
  const params: unknown[] = [id];
  let p = 2;
  if (from !== null) {
    conditions.push(`"collectedAt" >= $${p}`);
    params.push(from);
    p += 1;
  }
  if (to !== null) {
    conditions.push(`"collectedAt" <= $${p}`);
    params.push(to);
    p += 1;
  }

  const sql =
    `SELECT "collectedAt", metrics FROM app_metric_samples ` +
    `WHERE ${conditions.join(' AND ')} ` +
    `ORDER BY "collectedAt" DESC LIMIT $${p}`;
  params.push(limit + 1); // probe row → hasMore

  try {
    const result = await pool.query(sql, params);
    const rawRows = result.rows as Array<Record<string, unknown>>;
    const hasMore = rawRows.length > limit;
    const page = hasMore ? rawRows.slice(0, limit) : rawRows;
    const rows: AppMetricRow[] = [];
    for (const r of page) {
      let metrics: unknown;
      try {
        metrics = JSON.parse(String(r.metrics ?? '{}'));
      } catch {
        continue; // malformed row — skip, never fail the page
      }
      if (!metrics || typeof metrics !== 'object' || Array.isArray(metrics)) continue;
      rows.push({ collectedAt: String(r.collectedAt), metrics: metrics as Record<string, number> });
    }
    res.json({ rows, hasMore });
  } catch (error) {
    console.error('Error reading application metrics:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
}

// --- Per-application plugin bindings (per-app-bindings Task 2) ---------------
// Thin HTTP shell over the applicationPlugins broker: it owns all validation
// and error semantics; these handlers only coerce params, forward the body,
// and map errors. Both broker error classes carry `.status` (Application-
// BindingError: 404/409; AssignmentError from the shared slot validator:
// 400/404), mirroring sendAssignmentError in devices.ts.

/** Maps binding/slot errors to an HTTP response; returns true when handled. */
function sendBindingError(res: Response, err: unknown): boolean {
  if (err instanceof ApplicationBindingError || err instanceof AssignmentError) {
    res.status(err.status).json({ error: err.message });
    return true;
  }
  return false;
}

export async function listApplicationBindings(req: Request, res: Response): Promise<void> {
  const id = String(req.params.id ?? '');
  try {
    const bindings = await listBindings(id);
    res.status(200).json(bindings);
  } catch (err) {
    if (sendBindingError(res, err)) return;
    throw err;
  }
}

export async function addApplicationBinding(req: Request, res: Response): Promise<void> {
  const id = String(req.params.id ?? '');
  const body = (req.body ?? {}) as Record<string, unknown>;
  const pluginId = body.pluginId;
  if (!pluginId || typeof pluginId !== 'string') {
    res.status(400).json({ error: '"pluginId" is required' });
    return;
  }
  const input: { secretId?: string | null; extraCredentials?: Record<string, string | null> } = {};
  // '' is forwarded as-is: the broker normalizes it to NULL (no secret lookup).
  if (typeof body.secretId === 'string' || body.secretId === null) {
    input.secretId = body.secretId as string | null;
  }
  if (body.extraCredentials && typeof body.extraCredentials === 'object') {
    input.extraCredentials = body.extraCredentials as Record<string, string | null>;
  }
  try {
    const binding = await addBinding(id, pluginId, input);
    res.status(201).json(binding);
  } catch (err) {
    if (sendBindingError(res, err)) return;
    throw err;
  }
}

export async function updateApplicationBinding(req: Request, res: Response): Promise<void> {
  const id = String(req.params.id ?? '');
  const pluginId = String(req.params.pluginId ?? '');
  const body = (req.body ?? {}) as Record<string, unknown>;
  const input: { secretId?: string | null; extraCredentials?: Record<string, string | null> } = {};
  if (typeof body.secretId === 'string' || body.secretId === null) {
    input.secretId = body.secretId as string | null;
  }
  if (body.extraCredentials && typeof body.extraCredentials === 'object') {
    input.extraCredentials = body.extraCredentials as Record<string, string | null>;
  }
  try {
    const binding = await updateBinding(id, pluginId, input);
    res.status(200).json(binding);
  } catch (err) {
    if (sendBindingError(res, err)) return;
    throw err;
  }
}

export async function removeApplicationBinding(req: Request, res: Response): Promise<void> {
  const id = String(req.params.id ?? '');
  const pluginId = String(req.params.pluginId ?? '');
  try {
    await removeBinding(id, pluginId);
    res.status(204).send();
  } catch (err) {
    if (sendBindingError(res, err)) return;
    throw err;
  }
}

const router = Router();
// Full resource paths + root mount (the dominant convention: devices/plugins/
// flows) so the URLs are exactly /applications, /applications/:id and
// /app-profiles — and /app-profiles can never be swallowed by /applications/:id.
router.get('/applications', requireAuth, requirePermission('apps:read'), listApplications);
router.get('/applications/:id', requireAuth, requirePermission('apps:read'), getApplication);
// Log reads gate on the dedicated applogs:read permission (Plan 3) — distinct
// from apps:read so log access can be granted without workload-management UI.
router.get('/applications/:id/logs', requireAuth, requirePermission('applogs:read'), getApplicationLogs);
// Metric reads gate on the dedicated appmetrics:read permission (Plan 3b),
// mirroring applogs:read.
router.get(
  '/applications/:id/metrics',
  requireAuth,
  requirePermission('appmetrics:read'),
  getApplicationMetrics,
);
// Plugin bindings (per-app-bindings Task 2): reads gate on apps:read; every
// mutation gates on apps:write — the first real consumer of that permission
// (declared in auth/permissions.ts, previously unused).
router.get('/applications/:id/plugins', requireAuth, requirePermission('apps:read'), listApplicationBindings);
router.post('/applications/:id/plugins', requireAuth, requirePermission('apps:write'), addApplicationBinding);
router.patch('/applications/:id/plugins/:pluginId', requireAuth, requirePermission('apps:write'), updateApplicationBinding);
router.delete('/applications/:id/plugins/:pluginId', requireAuth, requirePermission('apps:write'), removeApplicationBinding);
router.get('/app-profiles', requireAuth, requirePermission('apps:read'), listAppProfiles);

export default router;