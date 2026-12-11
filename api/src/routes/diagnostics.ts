/**
 * Diagnostics routes (Plan 2 — network diagnostics, unified API layer).
 *
 * All paths are mounted under /v1 (see index.ts) and MUST stay in the OpenAPI
 * spec — the API runs express-openapi-validator, so an unknown path 404s even
 * if this router defines it. Task 3 lands the five probe endpoints; Task 4
 * appends capture + artifact, Task 5 the history endpoints. Every gate is
 * built from DIAGNOSTIC_ROUTE_PERMISSIONS so its unit test pins the
 * execute-vs-capture distinction (spec §7): probes and history reads need
 * `diagnostics:execute`; captures and their artifacts need the separate, more
 * sensitive `diagnostics:capture` (captures can contain plaintext
 * credentials). All runs go through the broker (deviceDiagnostics.ts).
 */
import { Router, Request, Response } from 'express';
import { and, desc, eq, gte, inArray, lt, sql, type SQL } from 'drizzle-orm';
import { requireAuth, requirePermission } from '../auth/middleware';
import { allowedDeviceIds, canAccessDevice } from '../deviceAccess';
import { runDeviceDiagnostic, DiagnosticsError } from '../deviceDiagnostics';
import { db } from '../db';
import * as schema from '../db/schema';
import { openRepoFile, recordRepoFileUse } from '../fileRepo';
import { envelopePage, limitOffset, parsePagination } from '../utils/pagination';

/**
 * Load-bearing permission map — the router builds every route's gate from it.
 * Probes and history read paths need `diagnostics:execute`; captures and their
 * artifacts need the separate, more sensitive `diagnostics:capture` (captures
 * can contain plaintext credentials — spec §7). Declared complete here so its
 * gate test lands in Task 3 even though the capture/history routes arrive in
 * Tasks 4-5.
 */
export const DIAGNOSTIC_ROUTE_PERMISSIONS: Record<string, string> = {
  ping: 'diagnostics:execute',
  'port-check': 'diagnostics:execute',
  traceroute: 'diagnostics:execute',
  'dns-check': 'diagnostics:execute',
  'route-lookup': 'diagnostics:execute',
  capture: 'diagnostics:capture',
  artifact: 'diagnostics:capture',
  runs: 'diagnostics:execute',
  'run-detail': 'diagnostics:execute',
};

/** The five probe types Task 3 exposes. Capture gets its own route below
 *  (Task 4) because its 200 WRAPS the result ({ summary, error?, artifactId },
 *  spec's DiagnosticCaptureSummary + artifactId) instead of answering the
 *  bare result component. */
const PROBE_TEST_TYPES = ['ping', 'port-check', 'traceroute', 'dns-check', 'route-lookup'] as const;

/**
 * Streams a run's capture artifact (Plan 2, Task 4). Exported for unit tests:
 * the repo has no supertest (the plan's test doctrine), so the route's
 * behavior is pinned through this exported seam with fake req/res.
 *
 * Mirrors routes/files.ts GET /files/:id (octet-stream attachment + usage
 * audit). Unknown run, out-of-scope device, and runs without an artifact all
 * answer the SAME 404 'run not found' (spec: "Run not found, or the run has
 * no artifact") — run and device existence are never leaked.
 */
export async function artifactDownloadHandler(req: Request, res: Response): Promise<void> {
  try {
    const runId = String(req.params.id ?? '');
    const run = await db.query.diagnosticRuns.findFirst({
      where: eq(schema.diagnosticRuns.id, runId),
    });
    if (!run || !(await canAccessDevice(req, run.deviceId)) || !run.artifactFileId) {
      res.status(404).json({ error: 'run not found' });
      return;
    }
    const opened = await openRepoFile(run.artifactFileId);
    if (!opened) {
      res.status(404).json({ error: 'artifact missing' });
      return;
    }
    // Usage row for the audit trail — fire-and-forget, exactly like files.ts.
    void recordRepoFileUse(opened.entry.id, { usedBy: req.user?.sub ?? null }).catch(() => undefined);
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Content-Disposition', `attachment; filename="${opened.entry.name.replace(/"/g, '')}"`);
    if (opened.entry.sizeBytes > 0) res.setHeader('Content-Length', String(opened.entry.sizeBytes));
    opened.stream.pipe(res);
    opened.stream.on('error', () => {
      if (!res.headersSent) res.status(502).json({ error: 'Failed to stream the file' });
      else res.destroy();
    });
  } catch (err) {
    // eslint-disable-next-line no-console
    console.error('[diagnostics] artifact download failed', { runId: req.params.id, err });
    res.status(500).json({ error: 'Internal server error' });
  }
}

// ---------------------------------------------------------------------------
// History (Plan 2, Task 5) — GET /diagnostics/runs + GET /diagnostics/runs/:id.
// The query-composition and scope helpers are EXPORTED so they are
// unit-testable without supertest (the repo has no HTTP test layer — the plan's
// test doctrine); diagnostics.runs.test.ts pins them through these seams and
// by rendering the composed WHERE with drizzle's PgDialect.
// ---------------------------------------------------------------------------

/** Every testType the history can hold (the five probes + capture). */
const RUN_TEST_TYPES = [...PROBE_TEST_TYPES, 'capture'] as const;
/** The diagnostic_runs status enum (schema.ts). */
const RUN_STATUSES = ['ok', 'error', 'timeout', 'rejected'] as const;

/** Parsed query-string filters for GET /diagnostics/runs. */
export interface RunsQueryFilters {
  deviceId?: string;
  testType?: string;
  status?: string;
  /** Inclusive window start on startedAt (ISO-8601). */
  from?: string;
  /** Exclusive window end on startedAt (ISO-8601). */
  to?: string;
}

/**
 * Composes the drizzle WHERE for the history list — pure (no db, no req), so
 * the filter set + device-scope composition is unit-testable. `allowed` is the
 * caller's device scope from allowedDeviceIds(): null = unrestricted (no
 * clause), a Set = an IN filter on deviceId.
 *
 * startedAt/finishedAt are ISO-8601 TEXT, so the >= / < window compares
 * lexicographically — the house convention (workers/logRetention.ts relies on
 * the same fact for its cutoff DELETE).
 *
 * Callers must NOT pass an empty Set: drizzle rejects inArray([]). The handler
 * answers an empty envelope before reaching here when the scope is empty.
 */
export function buildRunsWhere(filters: RunsQueryFilters, allowed: Set<string> | null): SQL | undefined {
  const clauses: SQL[] = [];
  if (filters.deviceId) clauses.push(eq(schema.diagnosticRuns.deviceId, filters.deviceId));
  if (filters.testType) clauses.push(eq(schema.diagnosticRuns.testType, filters.testType));
  if (filters.status) clauses.push(eq(schema.diagnosticRuns.status, filters.status));
  if (filters.from) clauses.push(gte(schema.diagnosticRuns.startedAt, filters.from));
  if (filters.to) clauses.push(lt(schema.diagnosticRuns.startedAt, filters.to));
  if (allowed !== null) clauses.push(inArray(schema.diagnosticRuns.deviceId, [...allowed]));
  return clauses.length > 0 ? and(...clauses) : undefined;
}

/**
 * Resolves executedBy values to usernames — the plans.ts pattern: ONE extra
 * query per list call; unknown values (deleted users, token/automation labels)
 * fall back to the raw value so the audit column never renders empty.
 */
async function resolveExecutedNames(rows: Array<{ executedBy: string | null }>): Promise<Map<string, string>> {
  const ids = new Set<string>();
  for (const r of rows) {
    if (r.executedBy) ids.add(r.executedBy);
  }
  const map = new Map<string, string>();
  if (ids.size > 0) {
    const users = await db.query.users.findMany({ where: inArray(schema.users.id, [...ids]) });
    for (const u of users) map.set(u.id, u.username);
  }
  return map;
}

/** Batch-loads device names for run rows — LEFT JOIN semantics: a deleted
 *  device simply misses the map and its rows render deviceName null (runs
 *  outlive devices; no FKs by house convention). */
async function loadDeviceNames(deviceIds: string[]): Promise<Map<string, string>> {
  const ids = Array.from(new Set(deviceIds));
  if (ids.length === 0) return new Map();
  const devices = await db.query.devices.findMany({ where: inArray(schema.devices.id, ids) });
  return new Map(devices.map((d) => [d.id, d.name]));
}

type RunRow = typeof schema.diagnosticRuns.$inferSelect;

/**
 * Serializes a run row to the spec's DiagnosticRunSummary shape — shared by
 * the list and detail routes so both answer identical summary fields.
 * Optional fields are OMITTED (not nulled) when absent, per the spec's
 * "absent on clean runs" descriptions. deviceName is the exception: it is
 * REQUIRED by the spec and renders null for deleted devices.
 */
function serializeRunSummary(row: RunRow, deviceNameById: Map<string, string>, usernames: Map<string, string>) {
  return {
    id: row.id,
    deviceId: row.deviceId,
    deviceName: deviceNameById.get(row.deviceId) ?? null,
    pluginId: row.pluginId,
    testType: row.testType,
    status: row.status,
    ...(row.error !== null ? { error: row.error } : {}),
    startedAt: row.startedAt,
    ...(row.finishedAt !== null ? { finishedAt: row.finishedAt } : {}),
    ...(row.durationMs !== null ? { durationMs: row.durationMs } : {}),
    // Resolved username when the executor is a user account, raw value
    // otherwise (token/automation label or deleted user) — spec: "Username or
    // token label that triggered the run (audit)".
    ...(row.executedBy !== null ? { executedBy: usernames.get(row.executedBy) ?? row.executedBy } : {}),
    artifactAvailable: row.artifactFileId !== null,
  };
}

/**
 * GET /diagnostics/runs — paged, filtered, device-scoped history, newest
 * first. Exported handler seam (no supertest in the repo). Pagination rides
 * the house utils/pagination.ts (page/pageSize/all → the
 * {rows,total,page,pageSize} envelope useServerTable consumes); the spec pins
 * the paged response for this route, so there is no legacy plain-array mode.
 */
export async function runsListHandler(req: Request, res: Response): Promise<void> {
  try {
    const q = req.query as Record<string, unknown>;

    const pg = parsePagination(q, { defaultPageSize: 50, maxPageSize: 200 });
    if ('error' in pg) {
      res.status(400).json({ error: pg.error });
      return;
    }

    // Filter validation — express-openapi-validator rejects unknown enum
    // values upstream; these gates keep the handler honest when tested
    // directly (and for string form of coerced params).
    const str = (v: unknown): string | undefined => (typeof v === 'string' && v !== '' ? v : undefined);
    const deviceId = str(q.deviceId);
    const testType = str(q.testType);
    const status = str(q.status);
    const from = str(q.from);
    const to = str(q.to);
    if (testType !== undefined && !(RUN_TEST_TYPES as readonly string[]).includes(testType)) {
      res.status(400).json({ error: `"testType" must be one of: ${RUN_TEST_TYPES.join(', ')}` });
      return;
    }
    if (status !== undefined && !(RUN_STATUSES as readonly string[]).includes(status)) {
      res.status(400).json({ error: `"status" must be one of: ${RUN_STATUSES.join(', ')}` });
      return;
    }

    // Device-level access control — scoped callers only see their devices'
    // runs (null = unrestricted keeps the full view). An EMPTY scope answers
    // an empty envelope: drizzle rejects inArray([]) and there is nothing to
    // show anyway. Same early-return shape as routes/logs.ts.
    const allowed = await allowedDeviceIds(req);
    if (allowed !== null && (allowed.size === 0 || (deviceId !== undefined && !allowed.has(deviceId)))) {
      res.status(200).json({ rows: [], total: 0, ...envelopePage(pg, 0) });
      return;
    }

    const where = buildRunsWhere({ deviceId, testType, status, from, to }, allowed);
    const lo = limitOffset(pg);
    const [rows, countRow] = await Promise.all([
      db.query.diagnosticRuns.findMany({
        ...(where ? { where } : {}),
        // Newest first (spec: DiagnosticRunsPagedResponse) — startedAt is
        // ISO-8601 TEXT, so a plain DESC is a correct chronological order.
        orderBy: [desc(schema.diagnosticRuns.startedAt)],
        ...(lo ? { limit: lo.limit, offset: lo.offset } : {}),
      }),
      db.select({ n: sql<number>`count(*)::int` }).from(schema.diagnosticRuns).where(where),
    ]);
    const total = Number(countRow[0]?.n ?? 0);

    const [deviceNameById, usernames] = await Promise.all([
      loadDeviceNames(rows.map((r) => r.deviceId)),
      resolveExecutedNames(rows),
    ]);
    res.status(200).json({
      rows: rows.map((r) => serializeRunSummary(r, deviceNameById, usernames)),
      total,
      ...envelopePage(pg, total),
    });
  } catch (err) {
    // eslint-disable-next-line no-console
    console.error(`[diagnostics] run history list failed:`, err);
    res.status(500).json({ error: 'Internal server error' });
  }
}

/**
 * GET /diagnostics/runs/:id — the full run row (summary + params + result +
 * executedByName). Exported handler seam. Unknown id AND out-of-scope device
 * answer the SAME 404 'run not found' as the artifact route — run and device
 * existence are never leaked (no existence leak).
 */
export async function runDetailHandler(req: Request, res: Response): Promise<void> {
  try {
    const runId = String(req.params.id ?? '');
    const run = await db.query.diagnosticRuns.findFirst({
      where: eq(schema.diagnosticRuns.id, runId),
    });
    if (!run || !(await canAccessDevice(req, run.deviceId))) {
      res.status(404).json({ error: 'run not found' });
      return;
    }
    const [deviceNameById, usernames] = await Promise.all([
      loadDeviceNames([run.deviceId]),
      resolveExecutedNames([run]),
    ]);
    res.status(200).json({
      ...serializeRunSummary(run, deviceNameById, usernames),
      params: run.params,
      // Null on error/rejected runs (the error field carries the text); the
      // key is always present — the spec pins result as required.
      result: run.result ?? null,
      // Display name when the executor resolves to a user account; absent for
      // token/automation labels or deleted users (spec).
      ...(run.executedBy !== null && usernames.has(run.executedBy)
        ? { executedByName: usernames.get(run.executedBy) }
        : {}),
    });
  } catch (err) {
    // eslint-disable-next-line no-console
    console.error('[diagnostics] run detail failed', { runId: req.params.id, err });
    res.status(500).json({ error: 'Internal server error' });
  }
}

export function diagnosticsRouter(): Router {
  const router = Router();

  for (const testType of PROBE_TEST_TYPES) {
    router.post(
      `/devices/:id/diagnostics/${testType}`,
      requireAuth,
      requirePermission(DIAGNOSTIC_ROUTE_PERMISSIONS[testType]),
      async (req: Request, res: Response) => {
        try {
          // Device scope is enforced in-handler via canAccessDevice: the
          // requireDeviceAccess middleware reads req.params.deviceId while
          // house device routes parameterize as :id (see Plan 2 Task 3).
          // Out-of-scope answers 404 — device existence is never leaked.
          const deviceId = String(req.params.id ?? '');
          if (!(await canAccessDevice(req, deviceId))) {
            res.status(404).json({ error: 'Device not found' });
            return;
          }
          const pluginId =
            typeof req.query.pluginId === 'string' && req.query.pluginId !== '' ? req.query.pluginId : undefined;
          const params =
            req.body && typeof req.body === 'object' && !Array.isArray(req.body)
              ? (req.body as Record<string, unknown>)
              : {};
          const outcome = await runDeviceDiagnostic({
            deviceId,
            pluginId,
            testType,
            params,
            actor: req.user?.sub ?? null,
          });
          // Spec: 200 answers the bare typed result component (a device-side
          // failure passes through as 200 with the `error` field set); the run
          // row is retrievable via GET /diagnostics/runs (Task 5).
          res.json(outcome.result ?? {});
        } catch (err) {
          if (err instanceof DiagnosticsError) {
            res.status(err.status).json({ error: err.message });
            return;
          }
          // eslint-disable-next-line no-console
          console.error('[diagnostics] probe run failed', { testType, deviceId: req.params.id, err });
          res.status(500).json({ error: 'Internal server error' });
        }
      }
    );
  }

  // -------------------------------------------------------------------------
  // Capture (Plan 2, Task 4) — gated by diagnostics:capture, NOT :execute:
  // captures can contain plaintext credentials, so running AND viewing them
  // is capture-level sensitivity (spec §7). The pcap never travels inline:
  // the broker strips pcapBase64 and uploads it to the file repo as an
  // artifact; this response is the stripped result + artifactId.
  // -------------------------------------------------------------------------
  router.post(
    '/devices/:id/diagnostics/capture',
    requireAuth,
    requirePermission(DIAGNOSTIC_ROUTE_PERMISSIONS.capture),
    async (req: Request, res: Response) => {
      try {
        // Device scope enforced in-handler — same reason as the probes above.
        const deviceId = String(req.params.id ?? '');
        if (!(await canAccessDevice(req, deviceId))) {
          res.status(404).json({ error: 'Device not found' });
          return;
        }
        const pluginId =
          typeof req.query.pluginId === 'string' && req.query.pluginId !== '' ? req.query.pluginId : undefined;
        const params =
          req.body && typeof req.body === 'object' && !Array.isArray(req.body)
            ? (req.body as Record<string, unknown>)
            : {};
        const outcome = await runDeviceDiagnostic({
          deviceId,
          pluginId,
          testType: 'capture',
          params,
          actor: req.user?.sub ?? null,
        });
        // Spec 200: { summary, error?, artifactId } — the STRIPPED plugin
        // result (the pcap is a file-repo artifact downloadable via
        // GET /diagnostics/runs/:id/artifact) plus the artifact id (null when
        // the capture produced no file).
        res.json({ ...(outcome.result ?? {}), artifactId: outcome.artifactFileId });
      } catch (err) {
        if (err instanceof DiagnosticsError) {
          res.status(err.status).json({ error: err.message });
          return;
        }
        // eslint-disable-next-line no-console
        console.error('[diagnostics] capture run failed', { deviceId: req.params.id, err });
        res.status(500).json({ error: 'Internal server error' });
      }
    }
  );

  // Artifact download (Plan 2, Task 4) — gated by diagnostics:capture.
  router.get(
    '/diagnostics/runs/:id/artifact',
    requireAuth,
    requirePermission(DIAGNOSTIC_ROUTE_PERMISSIONS.artifact),
    artifactDownloadHandler
  );

  // -------------------------------------------------------------------------
  // History (Plan 2, Task 5) — gated by diagnostics:execute via the existing
  // 'runs' / 'run-detail' map keys. '/diagnostics/runs/:id' coexists with the
  // artifact route above: express matches on full segment count, so the :id
  // route can never shadow '/diagnostics/runs/:id/artifact' (pinned in
  // diagnostics.runs.test.ts).
  // -------------------------------------------------------------------------
  router.get(
    '/diagnostics/runs',
    requireAuth,
    requirePermission(DIAGNOSTIC_ROUTE_PERMISSIONS.runs),
    runsListHandler
  );
  router.get(
    '/diagnostics/runs/:id',
    requireAuth,
    requirePermission(DIAGNOSTIC_ROUTE_PERMISSIONS['run-detail']),
    runDetailHandler
  );

  return router;
}