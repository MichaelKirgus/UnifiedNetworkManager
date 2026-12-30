/**
 * Device groups (Phase 3) — named membership of devices, independent of sites.
 *
 * Endpoints:
 *   GET    /device-groups              — list (with member count + source device)
 *   POST   /device-groups              — create (name required, unique, case-insensitive)
 *   GET    /device-groups/:id          — detail (with member device list + drift anchor)
 *   PATCH  /device-groups/:id          — rename / re-describe / re-anchor source / re-site
 *   DELETE /device-groups/:id          — delete (409 while devices reference it)
 */
import { Router, Request, Response } from 'express';
import { v4 as uuidv4 } from 'uuid';
import { eq, inArray } from 'drizzle-orm';
import { db, pool } from '../db';
import type { Device } from '../db';
import * as schema from '../db/schema';
import { requireAuth, requirePermission } from '../auth/middleware';
import { invalidateDeviceAccessCache } from '../deviceAccess';

const router = Router();

const MAX_NAME_LEN = 200;
const MAX_DESC_LEN = 1000;

interface DeviceGroupInput {
  name?: unknown;
  description?: unknown;
  siteId?: unknown;
  sourceDeviceId?: unknown;
}

function trimmed(value: unknown, field: string): { value?: string | null; error?: string } {
  if (value === undefined) return {};
  if (value === null) return { value: null };
  if (typeof value !== 'string') return { error: `"${field}" must be a string or null` };
  const v = value.trim();
  if (v.length === 0) return { value: null };
  return { value: v };
}

async function validateSiteRef(siteId: unknown): Promise<{ value?: string | null; error?: string }> {
  if (siteId === undefined) return {};
  if (siteId === null) return { value: null };
  if (typeof siteId !== 'string' || siteId.trim().length === 0) {
    return { error: '"siteId" must be a non-empty string or null' };
  }
  const found = await db.query.sites.findFirst({ where: eq(schema.sites.id, siteId.trim()) });
  if (!found) return { error: `Unknown site: ${siteId}` };
  return { value: siteId.trim() };
}

async function validateSourceRef(
  sourceDeviceId: unknown,
  groupId: string,
): Promise<{ value?: string | null; error?: string }> {
  if (sourceDeviceId === undefined) return {};
  if (sourceDeviceId === null) return { value: null };
  if (typeof sourceDeviceId !== 'string' || sourceDeviceId.trim().length === 0) {
    return { error: '"sourceDeviceId" must be a non-empty string or null' };
  }
  const id = sourceDeviceId.trim();
  const device = await db.query.devices.findFirst({ where: eq(schema.devices.id, id) });
  if (!device) return { error: `Unknown device: ${id}` };
  // The elected source member must belong to the group it anchors.
  if (device.groupId !== groupId) {
    return { error: `Device "${device.name}" does not belong to this group` };
  }
  return { value: id };
}

async function groupMembers(groupId: string): Promise<Device[]> {
  return db.query.devices.findMany({ where: eq(schema.devices.groupId, groupId) });
}

async function siteNameLookup(rows: Array<{ siteId: string | null }>): Promise<Map<string, string>> {
  const ids = [...new Set(rows.map((r) => r.siteId).filter((v): v is string => !!v))];
  if (ids.length === 0) return new Map();
  const siteRows = await db.query.sites.findMany({ where: inArray(schema.sites.id, ids) });
  return new Map(siteRows.map((s) => [s.id, s.name]));
}


function memberRow(m: Device) {
  return { id: m.id, name: m.name, vendor: m.vendor, status: m.status, managementAddress: m.managementAddress };
}

function serializeGroup(row: { id: string; name: string; description: string | null; siteId: string | null; sourceDeviceId: string | null; createdAt: string; updatedAt: string }, opts: { siteName?: string | null; memberCount?: number; sourceDeviceName?: string | null; members?: Device[] }) {
  return {
    id: row.id,
    name: row.name,
    description: row.description ?? null,
    siteId: row.siteId ?? null,
    siteName: opts.siteName ?? null,
    sourceDeviceId: row.sourceDeviceId ?? null,
    sourceDeviceName: opts.sourceDeviceName ?? null,
    memberCount: opts.memberCount ?? 0,
    // Member rows ride along whenever the caller has them (list + detail +
    // member updates). The webapp manage-members panel seeds its selection
    // from the LIST payload's `members` — omitting them silently empties the
    // panel, and saving from there ungroups every member.
    ...(opts.members ? { members: opts.members.map((m) => memberRow(m)) } : {}),
    createdAt: row.createdAt,
    updatedAt: row.updatedAt,
  };
}

// GET /device-groups — list with member count + source device.
router.get('/device-groups', requireAuth, requirePermission('groups:read'), async (req, res) => {
  const all = await db.query.deviceGroups.findMany();
  const siteNames = await siteNameLookup(all);
  const out: ReturnType<typeof serializeGroup>[] = [];
  for (const g of all) {
    const members = await groupMembers(g.id);
    const source = g.sourceDeviceId ? await db.query.devices.findFirst({ where: eq(schema.devices.id, g.sourceDeviceId) }) : null;
    out.push(serializeGroup(g, {
      siteName: g.siteId ? siteNames.get(g.siteId) ?? null : null,
      memberCount: members.length,
      sourceDeviceName: source?.name ?? null,
      members,
    }));
  }
  out.sort((a, b) => a.name.localeCompare(b.name));
  res.status(200).json(out);
});

// POST /device-groups — create.
router.post('/device-groups', requireAuth, requirePermission('groups:write'), async (req: Request, res: Response) => {
  const body = (req.body ?? {}) as DeviceGroupInput;
  if ('sourceDeviceId' in body && body.sourceDeviceId !== undefined && body.sourceDeviceId !== null) {
    res.status(400).json({ error: '"sourceDeviceId" cannot be set at create time — add devices to the group first, then elect the source member on the group' });
    return;
  }
  const nameRef = trimmed(body.name, 'name');
  if (nameRef.error) { res.status(400).json({ error: nameRef.error }); return; }
  if (!nameRef.value) { res.status(400).json({ error: '"name" is required' }); return; }
  if (nameRef.value.length > MAX_NAME_LEN) { res.status(400).json({ error: `"name" must be at most ${MAX_NAME_LEN} characters` }); return; }

  const desc = trimmed(body.description, 'description');
  if (desc.error) { res.status(400).json({ error: desc.error }); return; }
  if (desc.value && desc.value.length > MAX_DESC_LEN) { res.status(400).json({ error: `"description" must be at most ${MAX_DESC_LEN} characters` }); return; }

  const site = await validateSiteRef(body.siteId);
  if (site.error) { res.status(400).json({ error: site.error }); return; }

  // Case-insensitive name uniqueness — same rule as sites.
  const existing = await db.query.deviceGroups.findMany();
  const norm = nameRef.value.toLowerCase();
  if (existing.some((g) => g.name.toLowerCase() === norm)) {
    res.status(409).json({ error: `A group named "${nameRef.value}" already exists` });
    return;
  }

  const id = uuidv4();
  const now = new Date().toISOString();
  const row = await db.insert(schema.deviceGroups).values({
    id,
    name: nameRef.value!,
    description: desc.value ?? null,
    siteId: site.value ?? null,
    sourceDeviceId: null,
    createdAt: now,
    updatedAt: now,
  }).returning().then((r) => r[0]);

  const created = await db.query.deviceGroups.findFirst({ where: eq(schema.deviceGroups.id, id) });
  if (!created) { res.status(500).json({ error: 'Failed to retrieve created group' }); return; }
  const siteNames = await siteNameLookup([created]);
  res.status(201).json(serializeGroup(created, {
    siteName: created.siteId ? siteNames.get(created.siteId) ?? null : null,
    memberCount: 0,
    sourceDeviceName: null,
  }));
});

// GET /device-groups/:id — detail with members.
router.get('/device-groups/:id', requireAuth, requirePermission('groups:read'), async (req: Request, res: Response) => {
  const id = String(req.params.id ?? '');
  const group = await db.query.deviceGroups.findFirst({ where: eq(schema.deviceGroups.id, id) });
  if (!group) { res.status(404).json({ error: 'Device group not found' }); return; }
  const members = await groupMembers(id);
  const siteNames = await siteNameLookup([group]);
  const sourceDevice = group.sourceDeviceId ? await db.query.devices.findFirst({ where: eq(schema.devices.id, group.sourceDeviceId) }) : null;
  res.status(200).json(serializeGroup(group, {
    siteName: group.siteId ? siteNames.get(group.siteId) ?? null : null,
    memberCount: members.length,
    sourceDeviceName: sourceDevice?.name ?? null,
    members,
  }));
});

// PATCH /device-groups/:id — partial update.
router.patch('/device-groups/:id', requireAuth, requirePermission('groups:write'), async (req: Request, res: Response) => {
  const id = String(req.params.id ?? '');
  const existing = await db.query.deviceGroups.findFirst({ where: eq(schema.deviceGroups.id, id) });
  if (!existing) { res.status(404).json({ error: 'Device group not found' }); return; }

  const body = (req.body ?? {}) as DeviceGroupInput;
  const updates: Partial<typeof existing> = {};

  if ('name' in body) {
    const ref = trimmed(body.name, 'name');
    if (ref.error) { res.status(400).json({ error: ref.error }); return; }
    if (!ref.value) { res.status(400).json({ error: '"name" cannot be empty' }); return; }
    if (ref.value.length > MAX_NAME_LEN) { res.status(400).json({ error: `"name" must be at most ${MAX_NAME_LEN} characters` }); return; }
    const all = await db.query.deviceGroups.findMany();
    const norm = ref.value.toLowerCase();
    if (all.some((g) => g.name.toLowerCase() === norm && g.id !== id)) {
      res.status(409).json({ error: `A group named "${ref.value}" already exists` });
      return;
    }
    updates.name = ref.value;
  }

  if ('description' in body) {
    const ref = trimmed(body.description, 'description');
    if (ref.error) { res.status(400).json({ error: ref.error }); return; }
    if (ref.value && ref.value.length > MAX_DESC_LEN) { res.status(400).json({ error: `"description" must be at most ${MAX_DESC_LEN} characters` }); return; }
    updates.description = ref.value ?? null;
  }

  if ('siteId' in body) {
    const ref = await validateSiteRef(body.siteId);
    if (ref.error) { res.status(400).json({ error: ref.error }); return; }
    updates.siteId = ref.value ?? null;
  }

  if ('sourceDeviceId' in body) {
    const ref = await validateSourceRef(body.sourceDeviceId, id);
    if (ref.error) { res.status(400).json({ error: ref.error }); return; }
    updates.sourceDeviceId = ref.value ?? null;
  }

  if (Object.keys(updates).length === 0) {
    res.status(400).json({ error: 'No updatable fields provided (name, description, siteId, sourceDeviceId)' });
    return;
  }

  updates.updatedAt = new Date().toISOString();
  await db.update(schema.deviceGroups).set(updates).where(eq(schema.deviceGroups.id, id));
  const updated = await db.query.deviceGroups.findFirst({ where: eq(schema.deviceGroups.id, id) });
  if (!updated) { res.status(500).json({ error: 'Failed to retrieve updated group' }); return; }
  const members = await groupMembers(id);
  const source = updated.sourceDeviceId ? members.find((m) => m.id === updated.sourceDeviceId) ?? null : null;
  const siteNames = await siteNameLookup([updated]);
  res.status(200).json(serializeGroup(updated, {
    siteName: updated.siteId ? siteNames.get(updated.siteId) ?? null : null,
    memberCount: members.length,
    sourceDeviceName: source?.name ?? null,
    members,
  }));
});

// PUT /device-groups/:id/members — replace the group's membership set.
// Devices listed here are assigned to the group (reassigning ones that were in
// another group); devices previously in the group that are not listed are
// ungrouped. Returns the updated group with the full member list.
router.put('/device-groups/:id/members', requireAuth, requirePermission('groups:write'), async (req: Request, res: Response) => {
  const id = String(req.params.id ?? '');
  const group = await db.query.deviceGroups.findFirst({ where: eq(schema.deviceGroups.id, id) });
  if (!group) { res.status(404).json({ error: 'Device group not found' }); return; }

  const body = (req.body ?? {}) as { deviceIds?: unknown };
  const deviceIds = Array.isArray(body.deviceIds) ? body.deviceIds.filter((x): x is string => typeof x === 'string' && x.trim().length > 0).map((x) => x.trim()) : [];
  if (!Array.isArray(body.deviceIds)) {
    res.status(400).json({ error: '"deviceIds" must be an array of device ids' });
    return;
  }
  const unique = Array.from(new Set(deviceIds));

  const existing = await db.query.devices.findMany({ where: inArray(schema.devices.id, unique) });
  const found = new Set(existing.map((d) => d.id));
  const missing = unique.filter((d) => !found.has(d));
  if (missing.length > 0) {
    res.status(400).json({ error: `Unknown device(s): ${missing.join(', ')}` });
    return;
  }

  // Currently-grouped devices not in the new set → ungrouped.
  const current = await groupMembers(id);
  const toUngroup = current.filter((d) => !found.has(d.id));
  for (const d of toUngroup) {
    await db.update(schema.devices).set({ groupId: null }).where(eq(schema.devices.id, d.id));
  }
  for (const d of existing) {
    if (d.groupId !== id) {
      await db.update(schema.devices).set({ groupId: id }).where(eq(schema.devices.id, d.id));
    }
  }

  // Membership moved — drop the device-access snapshot + per-user caches so
  // group-scoped callers see the change immediately (devices.ts precedent).
  invalidateDeviceAccessCache();

  const members = await groupMembers(id);
  // If the elected source member left the group, clear the election.
  let updated = group;
  if (group.sourceDeviceId && !found.has(group.sourceDeviceId)) {
    await db.update(schema.deviceGroups).set({ sourceDeviceId: null, updatedAt: new Date().toISOString() }).where(eq(schema.deviceGroups.id, id));
    const ref = await db.query.deviceGroups.findFirst({ where: eq(schema.deviceGroups.id, id) });
    if (!ref) { res.status(500).json({ error: 'Failed to retrieve updated group' }); return; }
    updated = ref;
  }
  const siteNames = await siteNameLookup([updated]);
  const sourceDevice = updated.sourceDeviceId ? members.find((m) => m.id === updated.sourceDeviceId) ?? null : null;
  res.status(200).json(serializeGroup(updated, {
    siteName: updated.siteId ? siteNames.get(updated.siteId) ?? null : null,
    memberCount: members.length,
    sourceDeviceName: sourceDevice?.name ?? null,
    members,
  }));
});

// DELETE /device-groups/:id — refuse while any device still references the group.
router.delete('/device-groups/:id', requireAuth, requirePermission('groups:write'), async (req: Request, res: Response) => {
  const id = String(req.params.id ?? '');
  const group = await db.query.deviceGroups.findFirst({ where: eq(schema.deviceGroups.id, id) });
  if (!group) { res.status(404).json({ error: 'Device group not found' }); return; }

  const { rows } = await pool.query(
    'SELECT COUNT(*)::int AS n FROM devices WHERE "groupId" = $1',
    [id]
  );
  const referencing = Number(rows[0]?.n ?? 0);
  if (referencing > 0) {
    res.status(409).json({
      error: `Cannot delete group "${group.name}": ${referencing} device(s) still reference it. Move them out first.`,
    });
    return;
  }

  await db.delete(schema.deviceGroups).where(eq(schema.deviceGroups.id, id));
  res.status(204).send();
});

export default router;
