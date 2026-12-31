/**
 * Per-device health-check overrides + composite health read
 * (device-health-catalog design §4, plan Task 5).
 *
 * Three routes under /devices/:id/health…:
 *  - GET    …/health                    composite read for the Health tab
 *  - PUT    …/health/overrides          upsert one override rule (NULL-safe)
 *  - DELETE …/health/overrides/:id      remove one override rule
 *
 * Rule semantics live in ../deviceHealthRules (single source of truth):
 * validateOverrideInput for the house 400 shape, applyOverrides for the
 * effective view. This module is raw-SQL CRUD in the securitySuppressions
 * idiom — parameterized queries, uuidv4 ids, snake_case rows mapped to
 * camelCase API shapes (device_health_overrides / device_health_check_state
 * have NO drizzle entries; the TS layer exposes camelCase).
 *
 * Import direction rule: this module imports ../deviceHealthRules; the rules
 * module never imports this one (cycle).
 */
import { Router } from 'express';
import { v4 as uuidv4 } from 'uuid';
import { and, desc, eq } from 'drizzle-orm';
import { db, dbTelemetry, pool } from '../db';
import * as schema from '../db/schema';
import { requireAuth, requirePermission, requireDeviceAccess } from '../auth/middleware';
import { canAccessDevice } from '../deviceAccess';
import {
  applyOverrides,
  parseHealthCheckDescriptors,
  validateOverrideInput,
  type HealthCheckDescriptorShape,
  type HealthOutcome,
  type OverrideRule,
  type ReasonLike,
} from '../deviceHealthRules';

const router = Router();

// ── Raw-SQL row mapping (device_health_overrides, snake_case → camelCase) ──

const OVERRIDE_COLUMNS =
  'id, device_id, plugin_id, check_id, match_pattern, action, severity_override, enabled, note, "createdAt", "updatedAt"';

function mapOverrideRow(r: Record<string, unknown>): OverrideRule {
  return {
    id: String(r.id),
    deviceId: String(r.device_id),
    pluginId: String(r.plugin_id),
    checkId: typeof r.check_id === 'string' ? r.check_id : null,
    matchPattern: typeof r.match_pattern === 'string' ? r.match_pattern : null,
    action: r.action === 'severity' ? 'severity' : 'ignore',
    severityOverride:
      r.severity_override === 'warning' || r.severity_override === 'critical' ? r.severity_override : null,
    enabled: Boolean(r.enabled),
    note: typeof r.note === 'string' ? r.note : '',
    createdAt: String(r['createdAt'] ?? ''),
    updatedAt: String(r['updatedAt'] ?? ''),
  };
}

/** All rules for one (device, plugin) — the matcher's deterministic load order (createdAt ASC, id). */
async function listOverrides(deviceId: string, pluginId: string): Promise<OverrideRule[]> {
  const { rows } = await pool.query(
    `SELECT ${OVERRIDE_COLUMNS} FROM device_health_overrides
      WHERE device_id = $1 AND plugin_id = $2
      ORDER BY "createdAt" ASC, id`,
    [deviceId, pluginId],
  );
  return (rows as Record<string, unknown>[]).map(mapOverrideRow);
}

/** Tolerant parse of a telemetry healthReasons JSON column → ReasonLike[] (checkId passed through). */
function parseSnapshotReasons(raw: unknown): ReasonLike[] {
  if (typeof raw !== 'string' || raw.length === 0) return [];
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return []; // corrupt JSON must never break the health read
  }
  if (!Array.isArray(parsed)) return [];
  const out: ReasonLike[] = [];
  for (const item of parsed) {
    if (!item || typeof item !== 'object') continue;
    const o = item as Record<string, unknown>;
    const severity = o.severity === 'critical' ? 'critical' : o.severity === 'warning' ? 'warning' : null;
    if (!severity) continue;
    const message = typeof o.message === 'string' ? o.message.trim() : '';
    if (!message) continue;
    const reason: ReasonLike = { severity, message };
    if (typeof o.checkId === 'string' && o.checkId !== '') reason.checkId = o.checkId;
    out.push(reason);
  }
  return out;
}

// ── Composite read model (GET /devices/:id/health) ──────────────────────────

/** One per-check observation (device_health_check_state), camelCased. */
interface DeviceHealthCheckObservation {
  checkId: string;
  status: string;
  message: string | null;
  observedAt: string;
}

/** One assignment's composite health view. */
interface DeviceHealthAssignmentView {
  pluginId: string;
  pluginName: string | null;
  catalog: HealthCheckDescriptorShape[];
  checks: DeviceHealthCheckObservation[];
  latestSnapshot: { collectedAt: string; health: string; healthReasons: ReasonLike[] } | null;
  effective: { health: string; reasons: (ReasonLike & { muted?: boolean; overrideId?: string })[] };
  overrides: OverrideRule[];
  uncategorized: ReasonLike[];
}

/**
 * Build one assignment's view. Pinned read model: when the assignment has
 * device_health_check_state rows the outcome is built from them (worst-status
 * wins; one ReasonLike per warning/critical check carrying checkId +
 * message); otherwise from the latest snapshot's healthReasons (legacy
 * aggregate channel, checkId passed through). applyOverrides then produces
 * the effective view — muted conditions stay visible (muted: true +
 * overrideId) but stop driving health. `uncategorized` = parsed snapshot
 * reasons WITHOUT a checkId.
 */
async function buildAssignmentView(deviceId: string, pluginId: string): Promise<DeviceHealthAssignmentView> {
  const plugin = await db.query.plugins.findFirst({
    where: (plugins, { eq }) => eq(plugins.id, pluginId),
  });
  const catalog = parseHealthCheckDescriptors(plugin?.healthChecks);

  const overrides = await listOverrides(deviceId, pluginId);

  // Latest per-check observations (upserted on every /monitoring by the telemetry worker).
  const { rows: checkRows } = await pool.query(
    `SELECT check_id, status, message, "observedAt" FROM device_health_check_state
      WHERE device_id = $1 AND plugin_id = $2
      ORDER BY check_id`,
    [deviceId, pluginId],
  );
  const checks: DeviceHealthCheckObservation[] = (checkRows as Record<string, unknown>[]).map((r) => ({
    checkId: String(r.check_id),
    status: String(r.status),
    message: typeof r.message === 'string' ? r.message : null,
    observedAt: String(r['observedAt'] ?? ''),
  }));

  // Latest telemetry snapshot for this (device, plugin).
  const telemetry = await dbTelemetry.query.telemetry.findFirst({
    where: and(eq(schema.telemetry.deviceId, deviceId), eq(schema.telemetry.pluginId, pluginId)),
    orderBy: [desc(schema.telemetry.collectedAt)],
  });
  const snapshotReasons = parseSnapshotReasons(telemetry?.healthReasons);
  const latestSnapshot = telemetry
    ? { collectedAt: telemetry.collectedAt, health: telemetry.health, healthReasons: snapshotReasons }
    : null;

  let outcome: HealthOutcome;
  if (checks.length > 0) {
    const health = checks.some((c) => c.status === 'critical')
      ? 'critical'
      : checks.some((c) => c.status === 'warning')
        ? 'warning'
        : checks.some((c) => c.status === 'unknown')
          ? 'unknown'
          : 'ok';
    const healthReasons: ReasonLike[] = checks
      .filter((c) => c.status === 'warning' || c.status === 'critical')
      .map((c) => ({
        severity: c.status === 'critical' ? 'critical' : 'warning',
        message: c.message ?? c.checkId,
        checkId: c.checkId,
      }));
    outcome = { reachable: true, health, healthReasons };
  } else {
    outcome = {
      reachable: latestSnapshot !== null,
      health: latestSnapshot?.health ?? 'unknown',
      healthReasons: snapshotReasons,
    };
  }

  const applied = applyOverrides(outcome, pluginId, overrides);

  return {
    pluginId,
    pluginName: plugin?.name ?? null,
    catalog,
    checks,
    latestSnapshot,
    effective: {
      health: applied.health,
      reasons: [...applied.reasons, ...applied.muted.map((m) => ({ ...m, muted: true }))],
    },
    overrides,
    uncategorized: snapshotReasons.filter((r) => !r.checkId),
  };
}

// ── Routes ──────────────────────────────────────────────────────────────────

// GET /devices/:id/health - composite Health-tab read: one entry per assigned
// plugin (catalog + latest per-check observations + latest snapshot + the
// effective post-override view + the device's rules for that plugin).
router.get('/devices/:id/health', requireAuth, requirePermission('devices:read'), requireDeviceAccess, async (req, res) => {
  const deviceId = String(req.params.id ?? '');
  try {
    // Device scope is enforced in-handler via canAccessDevice: the
    // requireDeviceAccess middleware reads req.params.deviceId while house
    // device routes parameterize as :id (see diagnostics.ts). Out-of-scope
    // answers 404 — device existence is never leaked.
    if (!(await canAccessDevice(req, deviceId))) {
      res.status(404).json({ error: 'Device not found' });
      return;
    }
    const device = await db.query.devices.findFirst({
      where: (devices, { eq }) => eq(devices.id, deviceId),
    });
    if (!device) {
      res.status(404).json({ error: 'Device not found' });
      return;
    }

    const assignments = await db.query.devicePlugins.findMany({
      where: (rows, { eq }) => eq(rows.deviceId, deviceId),
      orderBy: [desc(schema.devicePlugins.createdAt)],
    });

    const views = await Promise.all(assignments.map((a) => buildAssignmentView(deviceId, a.pluginId)));
    res.status(200).json({ deviceId, assignments: views });
  } catch (err) {
    console.error('Error building device health view:', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// PUT /devices/:id/health/overrides - upsert one override rule. The upsert key
// is (device, plugin, check_id, match_pattern) compared NULL-safely: a NULL
// dimension must match itself (plain `= NULL` never matches). Existing rule →
// UPDATE the mutable fields; otherwise INSERT with a fresh uuid.
router.put('/devices/:id/health/overrides', requireAuth, requirePermission('devices:write'), requireDeviceAccess, async (req, res) => {
  const deviceId = String(req.params.id ?? '');
  try {
    // Device scope is enforced in-handler via canAccessDevice: the
    // requireDeviceAccess middleware reads req.params.deviceId while house
    // device routes parameterize as :id (see diagnostics.ts). Out-of-scope
    // answers 404 — device existence is never leaked. Checked BEFORE body
    // validation so an out-of-scope caller learns nothing about the device.
    if (!(await canAccessDevice(req, deviceId))) {
      res.status(404).json({ error: 'Device not found' });
      return;
    }
    const validation = validateOverrideInput(req.body);
    if (!validation.ok) {
      res.status(400).json({ error: validation.error });
      return;
    }
    const input = validation.value;
    const nowIso = new Date().toISOString();
    const { rows: existing } = await pool.query(
      `SELECT id FROM device_health_overrides
        WHERE device_id = $1 AND plugin_id = $2
          AND check_id IS NOT DISTINCT FROM $3
          AND match_pattern IS NOT DISTINCT FROM $4`,
      [deviceId, input.pluginId, input.checkId, input.matchPattern],
    );
    if (existing.length > 0) {
      const { rows } = await pool.query(
        `UPDATE device_health_overrides
            SET action = $2, severity_override = $3, enabled = $4, note = $5, "updatedAt" = $6
          WHERE id = $1
          RETURNING ${OVERRIDE_COLUMNS}`,
        [String(existing[0].id), input.action, input.severityOverride, input.enabled, input.note, nowIso],
      );
      res.status(200).json(mapOverrideRow(rows[0] as Record<string, unknown>));
      return;
    }
    const id = uuidv4();
    const { rows } = await pool.query(
      `INSERT INTO device_health_overrides
         (id, device_id, plugin_id, check_id, match_pattern, action, severity_override, enabled, note, "createdAt", "updatedAt")
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10)
       RETURNING ${OVERRIDE_COLUMNS}`,
      [id, deviceId, input.pluginId, input.checkId, input.matchPattern, input.action, input.severityOverride, input.enabled, input.note, nowIso],
    );
    res.status(200).json(mapOverrideRow(rows[0] as Record<string, unknown>));
  } catch (err) {
    console.error('Error upserting device health override:', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// DELETE /devices/:id/health/overrides/:overrideId - remove one rule, scoped
// to the device in the path (a rule belonging to another device answers
// 404 — device existence is never leaked across scopes).
router.delete('/devices/:id/health/overrides/:overrideId', requireAuth, requirePermission('devices:write'), requireDeviceAccess, async (req, res) => {
  const deviceId = String(req.params.id ?? '');
  const overrideId = String(req.params.overrideId ?? '');
  try {
    // Device scope is enforced in-handler via canAccessDevice: the
    // requireDeviceAccess middleware reads req.params.deviceId while house
    // device routes parameterize as :id (see diagnostics.ts). Out-of-scope
    // answers 404 — device existence is never leaked.
    if (!(await canAccessDevice(req, deviceId))) {
      res.status(404).json({ error: 'Device not found' });
      return;
    }
    const { rowCount } = await pool.query(
      `DELETE FROM device_health_overrides WHERE id = $1 AND device_id = $2`,
      [overrideId, deviceId],
    );
    if ((rowCount ?? 0) === 0) {
      res.status(404).json({ error: 'override not found' });
      return;
    }
    res.status(204).send();
  } catch (err) {
    console.error('Error deleting device health override:', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

export default router;