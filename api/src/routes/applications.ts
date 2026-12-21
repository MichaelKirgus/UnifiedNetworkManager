import { Router, type Request, type Response } from 'express';
import { eq } from 'drizzle-orm';
import { db } from '../db';
import { applications, devices, appProfiles } from '../db/schema';
import { serializeApplication, type ApplicationRow } from '../applications/rows';
import { BUILTIN_PROFILES } from '../applications/presets';
import type { AppProfile } from '../applications/catalog';
import { requireAuth, requirePermission } from '../auth/middleware';

// Read API for the durable Applications entity (Plan 1 Task 4). Reads only —
// every mutation goes through the plan/2FA write path (spec §read-write
// boundary). Name resolution (device/profile) uses findMany maps rather than a
// SQL JOIN so the handlers stay trivially mockable at the seam; fetching the
// full devices table for names is a deliberate v1 simplicity trade — a targeted
// lookup can replace it once the inventory grows large.

/** id→name maps for the devices and profiles referenced by applications. */
async function nameMaps(): Promise<{
  deviceNames: Map<string, string>;
  profileNames: Map<string, string>;
}> {
  const [deviceRows, profileRows] = await Promise.all([
    db.query.devices.findMany(),
    db.query.appProfiles.findMany(),
  ]);
  return {
    deviceNames: new Map(deviceRows.map((d) => [d.id, d.name] as const)),
    profileNames: new Map(profileRows.map((p) => [p.id, p.name] as const)),
  };
}

function serializeWith(row: ApplicationRow, names: { deviceNames: Map<string, string>; profileNames: Map<string, string> }) {
  return serializeApplication(row, {
    deviceName: row.sourceDeviceId ? names.deviceNames.get(row.sourceDeviceId) ?? null : null,
    profileName: row.profileId ? names.profileNames.get(row.profileId) ?? null : null,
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

const router = Router();
// Full resource paths + root mount (the dominant convention: devices/plugins/
// flows) so the URLs are exactly /applications, /applications/:id and
// /app-profiles — and /app-profiles can never be swallowed by /applications/:id.
router.get('/applications', requireAuth, requirePermission('apps:read'), listApplications);
router.get('/applications/:id', requireAuth, requirePermission('apps:read'), getApplication);
router.get('/app-profiles', requireAuth, requirePermission('apps:read'), listAppProfiles);

export default router;