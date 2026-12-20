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
import { desc, eq, inArray } from 'drizzle-orm';
import { v4 as uuidv4 } from 'uuid';

import { requireAuth, requirePermission } from '../auth/middleware';
import { allowedDeviceIds } from '../deviceAccess';
import { db } from '../db';
import * as schema from '../db/schema';
import { listSecrets } from '../secretsProvider';
import { runWlanImport } from '../wlan/import';
import { detectSsidGroups, type SsidGroup } from '../wlan/mobileconfig';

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

/**
 * Permission map for the SSID→secret credential binding routes (Task 4, plan
 * 2026-12-18-wifi-mobileconfig). Declared separately from WLAN_ROUTE_PERMISSIONS
 * so wlan.permissions.test.ts keeps pinning the phase-0 map while
 * wlan.credentials.test.ts pins this one. Reads need `wifi:read`; binding
 * mutations need `wifi:write`.
 */
export const WLAN_CREDENTIAL_ROUTE_PERMISSIONS = {
  list: 'wifi:read',
  upsert: 'wifi:write',
  remove: 'wifi:write',
} as const;

/**
 * Permission map for the mobileconfig discovery route (Task 6, plan
 * 2026-12-18-wifi-mobileconfig). Declared separately (same pattern as the
 * credential map above) so wlan.permissions.test.ts keeps pinning the
 * phase-0 map. Discovery reads need `wifi:read`.
 */
export const WLAN_MOBILECONFIG_ROUTE_PERMISSIONS = {
  options: 'wifi:read',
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

// ---------------------------------------------------------------------------
// SSID→secret credential bindings (Task 4, plan 2026-12-18-wifi-mobileconfig).
//
// The secrets themselves live ONLY in the secrets-provider plugin (created via
// POST /secrets); these routes store/serve the SSID→secretId binding plus the
// secret's LABEL metadata. Nothing here decrypts a secret or type-checks it —
// the psk↔apiKeyNoSecret / peap↔usernamePassword mapping is consumed at
// assembly time in Task 5. secretId is validated for EXISTENCE at write time
// (404 when the broker does not know it). The three handlers are exported
// seams so wlan.credentials.test.ts can drive them with fake req/res (house
// pattern); the router builds each gate from WLAN_CREDENTIAL_ROUTE_PERMISSIONS.
// ---------------------------------------------------------------------------

/** Minimal secret-metadata shape the binding routes read (the broker's
 *  listSecrets() returns unknown[]; only id + label are consumed). */
interface SsidCredentialSecretMeta {
  id: string;
  label: string | null;
}

/** PUT /wlan/ssid-credentials { ssidKey, secretId, credentialType } — upsert
 *  the binding. The unique ssidKey index makes a repeat PUT update in place. */
export async function ssidCredentialUpsertHandler(
  req: Request,
  res: Response,
): Promise<void> {
  const body = req.body as
    | { ssidKey?: unknown; secretId?: unknown; credentialType?: unknown }
    | undefined;
  const ssidKey = body?.ssidKey;
  const secretId = body?.secretId;
  const credentialType = body?.credentialType;
  if (
    typeof ssidKey !== 'string' ||
    ssidKey.trim() === '' ||
    typeof secretId !== 'string' ||
    secretId.trim() === '' ||
    (credentialType !== 'psk' && credentialType !== 'peap')
  ) {
    res.status(400).json({
      error: 'ssidKey, secretId and credentialType (psk|peap) are required',
    });
    return;
  }

  let secrets: SsidCredentialSecretMeta[];
  try {
    secrets = (await listSecrets()) as SsidCredentialSecretMeta[];
  } catch (err) {
    // Class only — never embed the broker message (it can echo material).
    console.error(
      `[wlan-routes] ssid-credentials upsert secret lookup failed: ${errorClassOf(err)}`,
    );
    res.status(500).json({ error: 'Internal server error' });
    return;
  }

  const secret = secrets.find((s) => s.id === secretId);
  if (!secret) {
    res.status(404).json({ error: 'Secret not found' });
    return;
  }

  const now = new Date().toISOString();
  try {
    await db
      .insert(schema.wlanSsidCredentials)
      .values({
        id: uuidv4(),
        ssidKey,
        secretId,
        credentialType,
        createdAt: now,
        updatedAt: now,
      })
      .onConflictDoUpdate({
        target: schema.wlanSsidCredentials.ssidKey,
        set: { secretId, credentialType, updatedAt: now },
      });
  } catch (err) {
    console.error(
      `[wlan-routes] ssid-credentials upsert failed ssidKey=${ssidKey}: ${errorClassOf(err)}`,
    );
    res.status(500).json({ error: 'Internal server error' });
    return;
  }

  // Metadata only — the binding plus the secret's label, never its value.
  res.status(200).json({
    ssidKey,
    credentialType,
    secretId,
    secretLabel: secret.label ?? null,
  });
}

/** GET /wlan/ssid-credentials?deviceId= — list every binding as metadata
 *  (ssidKey/credentialType/secretId + the secret label). deviceId is an access
 *  gate (the binding table is not per-device); never decrypted values. */
export async function ssidCredentialListHandler(
  req: Request,
  res: Response,
): Promise<void> {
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
    const rows = await db.query.wlanSsidCredentials.findMany();
    let secrets: SsidCredentialSecretMeta[];
    try {
      secrets = (await listSecrets()) as SsidCredentialSecretMeta[];
    } catch (err) {
      console.error(
        `[wlan-routes] ssid-credentials list secret lookup failed: ${errorClassOf(err)}`,
      );
      res.status(500).json({ error: 'Internal server error' });
      return;
    }
    const labelBySecretId = new Map(secrets.map((s) => [s.id, s.label ?? null]));
    res.status(200).json(
      rows.map((row) => ({
        ssidKey: row.ssidKey,
        credentialType: row.credentialType,
        secretId: row.secretId,
        secretLabel: labelBySecretId.get(row.secretId) ?? null,
      })),
    );
  } catch (err) {
    console.error(
      `[wlan-routes] ssid-credentials list failed device=${deviceId}: ${errorClassOf(err)}`,
    );
    res.status(500).json({ error: 'Internal server error' });
  }
}

/** DELETE /wlan/ssid-credentials?ssidKey= — remove the binding (404 when the
 *  ssidKey has no binding). */
export async function ssidCredentialDeleteHandler(
  req: Request,
  res: Response,
): Promise<void> {
  const raw = req.query.ssidKey;
  const ssidKey = typeof raw === 'string' ? raw : '';
  if (ssidKey.trim() === '') {
    res.status(400).json({ error: 'ssidKey query parameter is required' });
    return;
  }

  try {
    const existing = await db.query.wlanSsidCredentials.findFirst({
      where: eq(schema.wlanSsidCredentials.ssidKey, ssidKey),
    });
    if (!existing) {
      res.status(404).json({ error: 'SSID credential binding not found' });
      return;
    }
    await db
      .delete(schema.wlanSsidCredentials)
      .where(eq(schema.wlanSsidCredentials.ssidKey, ssidKey));
    res.status(204).send();
  } catch (err) {
    console.error(
      `[wlan-routes] ssid-credentials delete failed ssidKey=${ssidKey}: ${errorClassOf(err)}`,
    );
    res.status(500).json({ error: 'Internal server error' });
  }
}

/** One SSID group as surfaced by GET /wlan/mobileconfig-options (Task 6):
 *  the detected group (Task 5) plus binding metadata — credentialConfigured
 *  and credentialType (ruling C8: 'psk' | 'peap' only; eap-tls/open groups
 *  need no credential and never surface one, not even a stray binding).
 *  NEVER carries secret values or secret references (ruling C4). */
interface MobileconfigOptionSsid extends SsidGroup {
  credentialConfigured: boolean;
  credentialType?: 'psk' | 'peap';
}

/** GET /wlan/mobileconfig-options?deviceId= — SSID discovery for the
 *  .mobileconfig generator (Task 6, plan 2026-12-18-wifi-mobileconfig):
 *  the device's SSID groups (Task 5 detection, grouped by broadcast rawName)
 *  augmented with credential-binding metadata. NEVER returns secret values
 *  (ruling C4) — only whether a binding exists and of what kind.
 *  trustedServerNames is always [] here: RADIUS trust anchors are resolved
 *  server-side at generation time (ruling C3 — the resolver is internal and
 *  hard-fails; discovery must never hard-fail). deviceId is an access gate:
 *  400 when missing, 403 when outside the caller's scope. */
export async function mobileconfigOptionsHandler(
  req: Request,
  res: Response,
): Promise<void> {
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
    const groups = await detectSsidGroups({ deviceId });
    const rawNames = groups.map((g) => g.rawName);
    // Binding metadata only (C4): which SSIDs have a credential bound and of
    // what kind — never the secret itself, never its id or label.
    const bindings =
      rawNames.length === 0
        ? []
        : await db.query.wlanSsidCredentials.findMany({
            where: inArray(schema.wlanSsidCredentials.ssidKey, rawNames),
          });
    const bindingBySsidKey = new Map(bindings.map((b) => [b.ssidKey, b]));
    const ssids: MobileconfigOptionSsid[] = groups.map((group) => {
      // C8: only psk/eap-peap groups consume a credential; eap-tls/open
      // report unconfigured even when a stray binding exists.
      const needsCredential = group.type === 'psk' || group.type === 'eap-peap';
      const binding = bindingBySsidKey.get(group.rawName);
      const stored = binding?.credentialType;
      const credentialType =
        needsCredential && (stored === 'psk' || stored === 'peap')
          ? stored
          : undefined;
      return {
        ...group,
        credentialConfigured: needsCredential && binding !== undefined,
        credentialType,
      };
    });
    // C3: trust anchors are resolved server-side at generation time — this
    // route never hard-fails on trust resolution and always reports [].
    res.status(200).json({ ssids, trustedServerNames: [] });
  } catch (err) {
    console.error(
      `[wlan-routes] mobileconfig-options failed device=${deviceId}: ${errorClassOf(err)}`,
    );
    res.status(500).json({ error: 'Internal server error' });
  }
}

router.get(
  '/wlan/ssid-credentials',
  requireAuth,
  requirePermission(WLAN_CREDENTIAL_ROUTE_PERMISSIONS.list),
  ssidCredentialListHandler,
);
router.put(
  '/wlan/ssid-credentials',
  requireAuth,
  requirePermission(WLAN_CREDENTIAL_ROUTE_PERMISSIONS.upsert),
  ssidCredentialUpsertHandler,
);
router.delete(
  '/wlan/ssid-credentials',
  requireAuth,
  requirePermission(WLAN_CREDENTIAL_ROUTE_PERMISSIONS.remove),
  ssidCredentialDeleteHandler,
);
router.get(
  '/wlan/mobileconfig-options',
  requireAuth,
  requirePermission(WLAN_MOBILECONFIG_ROUTE_PERMISSIONS.options),
  mobileconfigOptionsHandler,
);

export default router;