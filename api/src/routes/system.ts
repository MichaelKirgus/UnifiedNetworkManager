import { Router, Response } from 'express';
import { requireAuth, requirePermission } from '../auth/middleware';
import { getWorkerRuntimes, getEvents, telemetryStats, getPostgresStats } from '../workers/stats';
import { getWorkerTriggerState, triggerWorker, WorkerTriggerError } from '../workers/trigger';
import { getRdnsStats } from '../utils/reverseDns';
import {
  getSystemSettings,
  saveSystemSettings,
  validateSettingsUpdate,
  SETTINGS_LIMITS,
} from '../systemSettings';

/**
 * System/HA observability + runtime tuning (Workers page). Gated by
 * `system:read` — the status view exposes internal topology (worker roles,
 * leadership, DB internals) that regular operators should not see.
 *
 *   GET /system/status    -> this instance's worker runtimes, telemetry cycle
 *                            stats, recent events, and a Postgres snapshot
 *   GET /system/settings  -> effective HA/worker settings + allowed limits
 *   PUT /system/settings  -> persist new values (validated; live effect)
 *   POST /system/workers/:name/trigger
 *                          -> fire one manual beat of a running worker
 *                             (troubleshooting; gated by system:write)
 */

const router = Router();

// GET /system/status - worker infrastructure + database health.
router.get(
  '/system/status',
  requireAuth,
  requirePermission('system:read'),
  async (_req, res: Response) => {
    try {
      const [postgres] = await Promise.all([getPostgresStats()]);
      res.status(200).json({
        instance: {
          hostname: process.env.HOSTNAME ?? 'api',
          pid: process.pid,
          uptimeSeconds: Math.round(process.uptime()),
          nodeVersion: process.version,
        },
        workers: getWorkerRuntimes().map((w) => ({
          ...w,
          /** Manual re-trigger availability (Workers page "Run now" button). */
          manualTrigger: getWorkerTriggerState(w.name),
        })),
        telemetry: telemetryStats,
        rdns: getRdnsStats(),
        events: getEvents(50),
        postgres,
      });
    } catch (err) {
      const e = err as { status?: number; message?: string };
      res.status(e.status ?? 500).json({ error: e.message ?? 'Failed to collect system status' });
    }
  }
);

// GET /system/settings - effective values + the allowed ranges (for form UIs).
router.get(
  '/system/settings',
  requireAuth,
  requirePermission('system:read'),
  async (_req, res: Response) => {
    try {
      const settings = await getSystemSettings();
      res.status(200).json({ ...settings, limits: SETTINGS_LIMITS });
    } catch (err) {
      const e = err as { status?: number; message?: string };
      res.status(e.status ?? 500).json({ error: e.message ?? 'Failed to load system settings' });
    }
  }
);

// PUT /system/settings - persist new values. All-or-nothing, validated +
// clamped server-side. Takes effect on the next worker beat (no restart).
router.put(
  '/system/settings',
  requireAuth,
  requirePermission('system:write'),
  async (req, res: Response) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      // Unsent fields keep their current effective value — a one-field PUT must
      // not reset the other knob to its env default.
      const base = await getSystemSettings();
      const values = validateSettingsUpdate(body, base);
      await saveSystemSettings(values);
      res.status(200).json({ ...values, limits: SETTINGS_LIMITS });
    } catch (err) {
      const e = err as { status?: number; message?: string };
      // Validation errors are client errors — the route maps them to 400.
      res.status(e.status ?? 400).json({ error: e.message ?? 'Invalid settings' });
    }
  }
);

// POST /system/workers/:name/trigger - fire ONE manual beat of a running
// worker (troubleshooting escape hatch from the Workers & HA page). The beat
// is async and can be long (e.g. the GeoIP backfill), so this answers 202
// immediately; progress shows up in the worker row + the Events tab.
router.post(
  '/system/workers/:name/trigger',
  requireAuth,
  requirePermission('system:write'),
  async (req, res: Response) => {
    const name = String(req.params.name ?? '');
    try {
      // Pre-checks (unknown worker / not leader here / already running) map to
      // clean client errors; the beat itself is fired fire-and-forget below.
      const known = getWorkerRuntimes().some((w) => w.name === name);
      if (!known) {
        res.status(404).json({ error: `unknown worker "${name}"` });
        return;
      }
      const state = getWorkerTriggerState(name);
      if (!state.registered) {
        res
          .status(409)
          .json({ error: `worker "${name}" is not running on this instance (no leadership)` });
        return;
      }
      if (state.inFlight) {
        res.status(409).json({ error: `a manual trigger for "${name}" is already running` });
        return;
      }

      // Fire and answer immediately — do NOT await the beat (it may run for
      // minutes). Failures are recorded as events + on the worker row.
      void triggerWorker(name).catch((err) => {
        if (err instanceof WorkerTriggerError) {
          // Lost a race against the pre-checks above (e.g. leadership flipped);
          // nothing to do — the next poll shows the true state.
          return;
        }
        console.error(`[system] manual trigger for "${name}" failed:`, err);
      });

      res.status(202).json({ status: 'started', worker: name });
    } catch (err) {
      const e = err as { status?: number; message?: string };
      res.status(e.status ?? 500).json({ error: e.message ?? 'Failed to trigger worker' });
    }
  }
);

export default router;
