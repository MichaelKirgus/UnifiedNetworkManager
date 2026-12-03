import { Router, Response } from 'express';
import { requireAuth, requirePermission } from '../auth/middleware';
import { listAllSettings, updateSetting, resetSetting, listProfiles, applyProfile, exportSettings, importSettings } from '../systemSettings';
import { listFileRepoProviders } from '../fileRepoBroker';
import { listWebFetchProviders } from '../webFetchBroker';

/**
 * Central system settings (the Settings page). These are the app-wide knobs that
 * are NOT plugin- or device-specific — data retention windows, session/timeout
 * behaviour, worker cadence and execution budgets. The registry in
 * `systemSettings.ts` is the single source of truth for labels, help text, types
 * and allowed ranges; this router only exposes it over HTTP.
 *
 *   GET    /settings      -> every setting with its effective value + metadata
 *   PUT    /settings/:key -> update one (validated + clamped server-side)
 *   DELETE /settings/:key -> reset one to its env/default baseline
 *   GET    /settings/plugin-providers?capability=fileRepo|webFetch
 *          -> registered plugin instances advertising the capability, for the
 *             comboboxes of settings flagged `pluginCapability` in the registry
 *
 * Reading requires `system:read`; writing requires `system:write`. Changes take
 * effect on the next worker beat — no restart.
 */

const router = Router();

// GET /settings/plugin-providers - registered plugin instances advertising one
// capability + their online state (the Settings page's provider comboboxes).
// Gated by system:read like the rest of this router so a settings-only user can
// fill in the pickers without needing plugins:read.
router.get(
  '/settings/plugin-providers',
  requireAuth,
  requirePermission('system:read'),
  async (req, res: Response) => {
    try {
      const capability = String(req.query.capability ?? '');
      if (capability !== 'fileRepo' && capability !== 'webFetch') {
        res.status(400).json({ error: "capability must be 'fileRepo' or 'webFetch'" });
        return;
      }
      const providers = capability === 'fileRepo' ? await listFileRepoProviders() : await listWebFetchProviders();
      res.status(200).json({ capability, providers });
    } catch (err) {
      const e = err as { status?: number; message?: string };
      res.status(e.status ?? 500).json({ error: e.message ?? 'Failed to list plugin providers' });
    }
  }
);

// GET /settings/profiles - built-in profiles (from the shipped JSON file).
router.get(
  '/settings/profiles',
  requireAuth,
  requirePermission('system:read'),
  async (_req, res: Response) => {
    try {
      res.status(200).json({ profiles: listProfiles() });
    } catch (err) {
      const e = err as { status?: number; message?: string };
      res.status(e.status ?? 500).json({ error: e.message ?? 'Failed to list profiles' });
    }
  }
);

// POST /settings/profiles/apply - applies one built-in profile. Replaces every
// stored override with the profile's values (all-or-nothing, transactional).
router.post(
  '/settings/profiles/apply',
  requireAuth,
  requirePermission('system:write'),
  async (req, res: Response) => {
    try {
      const name = typeof req.body?.name === 'string' ? req.body.name : '';
      const out = await applyProfile(name);
      res.status(200).json(out);
    } catch (err) {
      const e = err as { status?: number; message?: string };
      res.status(e.status ?? 500).json({ error: e.message ?? 'Failed to apply profile' });
    }
  }
);

// GET /settings/export?mode=all|non-default - downloads the settings as JSON.
// Export is read-only; any authenticated system:read user may download it.
router.get(
  '/settings/export',
  requireAuth,
  requirePermission('system:read'),
  async (req, res: Response) => {
    try {
      const mode = req.query.mode === 'all' ? 'all' : 'non-default';
      const doc = await exportSettings(mode);
      const stamp = new Date().toISOString().slice(0, 10);
      res.setHeader('Content-Disposition', `attachment; filename="unm-settings-${mode}-${stamp}.json"`);
      res.setHeader('Content-Type', 'application/json');
      res.setHeader('Cache-Control', 'no-store');
      res.status(200).json(doc);
    } catch (err) {
      const e = err as { status?: number; message?: string };
      res.status(e.status ?? 500).json({ error: e.message ?? 'Failed to export settings' });
    }
  }
);

// POST /settings/import - imports settings from a JSON document (export shape
// or flat { key: value, ... }). All-or-nothing: any invalid entry rejects the
// whole import with the failure list. Imported keys are overwritten; stored rows
// for keys absent from the document are left untouched.
router.post(
  '/settings/import',
  requireAuth,
  requirePermission('system:write'),
  async (req, res: Response) => {
    try {
      const out = await importSettings(req.body);
      res.status(200).json(out);
    } catch (err) {
      const e = err as { status?: number; message?: string; failures?: Array<{ key: string; reason: string }> };
      res.status(e.status ?? 500).json({ error: e.message ?? 'Failed to import settings', failures: e.failures });
    }
  }
);

// GET /settings - all settings with effective values + metadata for the UI.
router.get(
  '/settings',
  requireAuth,
  requirePermission('system:read'),
  async (_req, res: Response) => {
    try {
      const settings = await listAllSettings();
      res.status(200).json({ settings });
    } catch (err) {
      const e = err as { status?: number; message?: string };
      res.status(e.status ?? 500).json({ error: e.message ?? 'Failed to load settings' });
    }
  }
);

// PUT /settings/:key - update one setting. Body carries the raw value under `value`.
router.put(
  '/settings/:key',
  requireAuth,
  requirePermission('system:write'),
  async (req, res: Response) => {
    try {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const view = await updateSetting(String(req.params.key ?? ''), body.value);
      res.status(200).json({ setting: view });
    } catch (err) {
      const e = err as { status?: number; message?: string };
      // Validation errors are client errors — the route maps them to 400.
      res.status(e.status ?? 400).json({ error: e.message ?? 'Invalid setting value' });
    }
  }
);

// DELETE /settings/:key - reset one setting to its env/default baseline.
router.delete(
  '/settings/:key',
  requireAuth,
  requirePermission('system:write'),
  async (req, res: Response) => {
    try {
      const view = await resetSetting(String(req.params.key ?? ''));
      res.status(200).json({ setting: view });
    } catch (err) {
      const e = err as { status?: number; message?: string };
      res.status(e.status ?? 400).json({ error: e.message ?? 'Failed to reset setting' });
    }
  }
);

export default router;
