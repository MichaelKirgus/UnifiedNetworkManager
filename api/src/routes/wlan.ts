/**
 * WLAN routes (Task 6 — plan 2026-12-18 wlan-ssid-surface-phase0).
 *
 * Per-device reads of the canonical wlan_* mirror tables (populated by the
 * read-only import service, api/src/wlan/import.ts) plus the import trigger
 * for the Managed WLAN tab. Phase 0 is READ-ONLY against devices: the routes
 * trigger the read-only `wlan.wlc.read` import; no route writes device
 * config. NO 2FA on any /wlan route (Global Constraint verbatim: "No 2FA in
 * this phase (no device mutation); import is still permission-gated").
 *
 * All paths are mounted under /v1 (see index.ts) and MUST stay in the OpenAPI
 * spec — the API runs express-openapi-validator, so an unknown path 404s even
 * if this router defines it. Every gate is built from WLAN_ROUTE_PERMISSIONS
 * so its unit test pins the gates (DIAGNOSTIC_ROUTE_PERMISSIONS pattern):
 * reads need `wifi:read`; the import trigger needs `wifi:write`.
 *
 * Device scoping mirrors GET /wifi (routes/networks.ts): allowedDeviceIds()
 * null = unrestricted; a scoped caller may only read/import their own devices.
 * Logs carry ids/counts only — never payloads or credential material (repo
 * rule); error responses never embed row payloads (class-only logging).
 */
import { Router, Request, Response } from 'express';
import { desc, eq } from 'drizzle-orm';

import { requireAuth, requirePermission } from '../auth/middleware';
import { allowedDeviceIds } from '../deviceAccess';
import { db } from '../db';
import * as schema from '../db/schema';
import { runWlanImport } from '../wlan/import';

/**
 * Load-bearing permission map — the router builds every route's gate from it.
 * Reads need `wifi:read`; the import trigger needs `wifi:write` (phase 0 is
 * read-only against the device, but the import writes the UNM registry).
 * Declared complete here so its gate test pins all four routes.
 */
export const WLAN_ROUTE_PERMISSIONS = {
  overview: 'wifi:read',
  imports: 'wifi:read',
  drift: 'wifi:read',
  import: 'wifi:write',
} as const;

const router = Router();

const DEFAULT_IMPORTS_LIMIT = 10;
const DEFAULT_DRIFT_LIMIT = 50;
/** Hard cap — unbounded history/drift pages are exactly what limits prevent. */
const MAX_LIMIT = 200;

type WlanImportRow = typeof schema.wlanImports.$inferSelect;

/** One wlanImports row as surfaced by the routes (see importRowView). */
interface WlanImportRowView {
  id: string;
  importedAt: number;
  importedBy: string | null;
  status: string;
  counts: { ssids: number; radioProfiles: number; assignments: number } | null;
  /** Drift total vs. the previous import; null when the row has no drift. */
  driftTotal: number | null;
  error: string | null;
}

/** Drift counts between two consecutive snapshots (the wlan_imports.drift
 *  column's schema-facing shape — read from the ARRAY shape, see below). */
interface WlanDriftCounts {
  added: number;
  removed: number;
  changed: number;
  total: number;
}

/** Read ?deviceId= — a non-empty trimmed string, else null. */
function parseDeviceId(query: Request['query']): string | null {
  const raw = query.deviceId;
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  return trimmed === '' ? null : trimmed;
}

/** Parse + clamp a ?limit= param (fallback when absent/invalid). Accepts the
 *  string form AND the number form (express-openapi-validator coerces query
 *  params against the OpenAPI integer schema before the handler runs). */
function parseLimit(raw: unknown, fallback: number): number {
  let n = NaN;
  if (typeof raw === 'number') n = raw;
  else if (typeof raw === 'string' && raw.trim() !== '') n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(Math.max(Math.floor(n), 1), MAX_LIMIT);
}

/**
 * Device-scope gate — the same allowedDeviceIds() scoping GET /wifi applies
 * (Global Constraint). null = unrestricted; a scoped caller may only touch
 * devices in their allowed set. Returns an error descriptor when the caller
 * may NOT touch the device, null when the request may proceed.
 */
async function scopeDenial(
  req: Request,
  deviceId: string,
): Promise<{ status: number; error: string } | null> {
  const allowed = await allowedDeviceIds(req);
  if (allowed !== null && !allowed.has(deviceId)) {
    return { status: 403, error: 'Device is outside your access scope' };
  }
  return null;
}

/**
 * Read the wlan_imports.drift column as COUNTS. Task 5 review ruling: the
 * column stores the WlanDriftDiff ARRAY shape (added[]/removed[]/changed[] +
 * total — import.ts casts locally past the count-shaped schema TS type), so
 * the counts come from the array lengths; `total` wins when present.
 */
function driftCountsOf(raw: unknown): WlanDriftCounts | null {
  if (!raw || typeof raw !== 'object') return null;
  const d = raw as { added?: unknown; removed?: unknown; changed?: unknown; total?: unknown };
  const added = Array.isArray(d.added) ? d.added.length : 0;
  const removed = Array.isArray(d.removed) ? d.removed.length : 0;
  const changed = Array.isArray(d.changed) ? d.changed.length : 0;
  const total = typeof d.total === 'number' && Number.isFinite(d.total) ? d.total : added + removed + changed;
  return { added, removed, changed, total };
}

/** Read the wlan_imports.counts jsonb as the per-family counts, or null. */
function countsOf(raw: unknown): { ssids: number; radioProfiles: number; assignments: number } | null {
  if (!raw || typeof raw !== 'object') return null;
  const c = raw as Record<string, unknown>;
  const num = (v: unknown): number | null =>
    typeof v === 'number' && Number.isFinite(v) ? v : null;
  const ssids = num(c.ssids);
  const radioProfiles = num(c.radioProfiles);
  const assignments = num(c.assignments);
  if (ssids === null && radioProfiles === null && assignments === null) return null;
  return { ssids: ssids ?? 0, radioProfiles: radioProfiles ?? 0, assignments: assignments ?? 0 };
}

/** Shape one wlan_imports row for the wire (ids/counts only — never the
 *  snapshot payload; the drift ARRAY shape is reduced to its total). */
function importRowView(row: WlanImportRow): WlanImportRowView {
  return {
    id: row.id,
    importedAt: row.importedAt,
    importedBy: row.importedBy,
    status: row.status,
    counts: countsOf(row.counts),
    driftTotal: driftCountsOf(row.drift)?.total ?? null,
    error: row.error,
  };
}

function errorClassOf(err: unknown): string {
  if (err instanceof Error) return err.name || 'Error';
  return 'unknown';
}

// GET /wlan/overview?deviceId= — per-device WLAN configuration mirror view:
// the canonical wlan_* rows, the latest import row and the drift summary
// (counts vs. the previous import). Phase 0: read-only against the registry.
router.get(
  '/wlan/overview',
  requireAuth,
  requirePermission(WLAN_ROUTE_PERMISSIONS.overview),
  async (req, res: Response) => {
    const deviceId = parseDeviceId(req.query);
    if (!deviceId) {
      res.status(400).json({ error: 'deviceId query parameter is required' });
      return;
    }
    const denial = await scopeDenial(req, deviceId);
    if (denial) {
      res.status(denial.status).json({ error: denial.error });
      return;
    }

    try {
      const [ssidRows, radioProfileRows, assignmentRows, importRows] = await Promise.all([
        db.query.wlanSsids.findMany({ where: eq(schema.wlanSsids.deviceId, deviceId) }),
        db.query.wlanRadioProfiles.findMany({ where: eq(schema.wlanRadioProfiles.deviceId, deviceId) }),
        db.query.wlanAssignments.findMany({ where: eq(schema.wlanAssignments.deviceId, deviceId) }),
        db.query.wlanImports.findMany({
          where: eq(schema.wlanImports.deviceId, deviceId),
          orderBy: [desc(schema.wlanImports.importedAt)],
        }),
      ]);

      // lastImport = the newest row of ANY status (a failed import is part of
      // the history); driftSummary comes from the newest SUCCESSFUL import.
      const lastImportRow = importRows[0] ?? null;
      const lastOkRow = importRows.find((r) => r.status === 'ok') ?? null;

      res.status(200).json({
        ssids: ssidRows,
        radioProfiles: radioProfileRows,
        assignments: assignmentRows,
        lastImport: lastImportRow ? importRowView(lastImportRow) : null,
        driftSummary: lastOkRow ? driftCountsOf(lastOkRow.drift) : null,
      });
    } catch (err) {
      // Class/ids only — never embed the raw message (DB errors can echo row
      // values) and never payload material.
      console.error(`[wlan-routes] overview failed device=${deviceId}: ${errorClassOf(err)}`);
      res.status(500).json({ error: 'Internal server error' });
    }
  },
);

// GET /wlan/imports?deviceId=&limit= — import history, newest first.
router.get(
  '/wlan/imports',
  requireAuth,
  requirePermission(WLAN_ROUTE_PERMISSIONS.imports),
  async (req, res: Response) => {
    const deviceId = parseDeviceId(req.query);
    if (!deviceId) {
      res.status(400).json({ error: 'deviceId query parameter is required' });
      return;
    }
    const denial = await scopeDenial(req, deviceId);
    if (denial) {
      res.status(denial.status).json({ error: denial.error });
      return;
    }
    const limit = parseLimit(req.query.limit, DEFAULT_IMPORTS_LIMIT);

    try {
      const rows = await db.query.wlanImports.findMany({
        where: eq(schema.wlanImports.deviceId, deviceId),
        orderBy: [desc(schema.wlanImports.importedAt)],
        limit,
      });
      res.status(200).json(rows.map(importRowView));
    } catch (err) {
      console.error(`[wlan-routes] imports failed device=${deviceId}: ${errorClassOf(err)}`);
      res.status(500).json({ error: 'Internal server error' });
    }
  },
);

// GET /wlan/drift?deviceId=&limit= — drift events, newest first.
router.get(
  '/wlan/drift',
  requireAuth,
  requirePermission(WLAN_ROUTE_PERMISSIONS.drift),
  async (req, res: Response) => {
    const deviceId = parseDeviceId(req.query);
    if (!deviceId) {
      res.status(400).json({ error: 'deviceId query parameter is required' });
      return;
    }
    const denial = await scopeDenial(req, deviceId);
    if (denial) {
      res.status(denial.status).json({ error: denial.error });
      return;
    }
    const limit = parseLimit(req.query.limit, DEFAULT_DRIFT_LIMIT);

    try {
      const rows = await db.query.wlanDriftEvents.findMany({
        where: eq(schema.wlanDriftEvents.deviceId, deviceId),
        orderBy: [desc(schema.wlanDriftEvents.tsMs)],
        limit,
      });
      res.status(200).json(rows);
    } catch (err) {
      console.error(`[wlan-routes] drift failed device=${deviceId}: ${errorClassOf(err)}`);
      res.status(500).json({ error: 'Internal server error' });
    }
  },
);

// POST /wlan/import { deviceId } — trigger the read-only WLAN config import
// from the device's controller (runWlanImport). Requires wifi:write.
router.post(
  '/wlan/import',
  requireAuth,
  requirePermission(WLAN_ROUTE_PERMISSIONS.import),
  async (req, res: Response) => {
    const body = req.body as { deviceId?: unknown } | undefined;
    const rawDeviceId = typeof body?.deviceId === 'string' ? body.deviceId.trim() : '';
    if (rawDeviceId === '') {
      res.status(400).json({ error: 'deviceId is required' });
      return;
    }
    const denial = await scopeDenial(req, rawDeviceId);
    if (denial) {
      res.status(denial.status).json({ error: denial.error });
      return;
    }

    try {
      // runWlanImport REJECTS only when an import for this device is already
      // in flight (every other failure resolves with status 'failed') — so
      // the rejection maps to a 409-shaped error. NOTE: the in-flight guard is
      // module-level (same-process only); cross-worker races are accepted for
      // phase 0 (Task 5 review ruling — the plan does not require locking).
      const summary = await runWlanImport({
        deviceId: rawDeviceId,
        actor: req.user?.username ?? null,
      });
      // ids/counts only — never payloads.
      console.log(
        `[wlan-routes] import triggered device=${rawDeviceId} import=${summary.importId} status=${summary.status}`,
      );
      res.status(200).json(summary);
    } catch (err) {
      console.error(
        `[wlan-routes] import rejected device=${rawDeviceId}: ${errorClassOf(err)}`,
      );
      res.status(409).json({ error: 'A WLAN import for this device is already in flight' });
    }
  },
);

export default router;