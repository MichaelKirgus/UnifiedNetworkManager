import { Router } from 'express';
import { v4 as uuidv4 } from 'uuid';
import {db, Device, Plugin, Telemetry, dbTelemetry, pool} from '../db';
import { requireAuth, requirePermission, requireDeviceAccess } from '../auth/middleware';
import { allowedDeviceIds, invalidateDeviceAccessCache } from '../deviceAccess';
import { cachedResponse, devicesListCache, devicesListCacheBust, scopeKey, settingTtlMs } from '../responseCache';
import { mintConsoleTicket } from '../consoleTickets';
import { DeviceConsoleError, resolveConsoleTarget } from '../deviceConsole';
import { asc, eq, and, desc, inArray } from 'drizzle-orm';
import * as schema from '../db/schema';
import { DeviceStateError, fetchDeviceState } from '../deviceState';
import { DeviceProbeError, fetchDeviceProbe } from '../deviceProbe';
import { resolveDeviceQuickActionUrl } from '../deviceQuickAction';
import { DeviceFilesystemError, performFilesystemOp, type FilesystemOp } from '../deviceFilesystem';
import {
  SessionCredentialError,
  getSessionCredentialOptions,
  resolveSessionCredential,
  setSessionCredentialPreference,
  type SessionPurpose,
} from '../sessionCredentials';
import {
  AssignmentError,
  addAssignment,
  listAssignmentViews,
  listAssignmentViewsForDevices,
  removeAssignment,
  reorderAssignments,
  resolvePrimaryAssignment,
  setPrimary,
  updateAssignment,
} from '../devicePlugins';
import {
  SettingsValidationError,
  getDevicePluginOptions,
  resetDevicePluginSettings,
  upsertDevicePluginSettings,
} from '../pluginSettings';
import {
  IpError,
  addDeviceIp,
  buildDeviceAddressViews,
  findAddressClash,
  listDeviceAddresses,
  listDeviceIpsForMany,
  removeDeviceIp,
} from '../deviceIps';
import { parseExtraCredentials } from '../types/credentialSlots';
import { isValidAddress, addressError } from '../utils/address';
import { readStringArray, parseStringArrayField } from '../utils/stringArrays';
import { forceRefreshDevices } from '../workers/telemetry';
import { parseBulkIds } from '../utils/bulkIds';

const router = Router();

// Any device write (create/edit/delete/clone/bulk/IPs/plugins/refresh/…) busts
// the GET /devices response cache, so the UI's invalidate-refetch after a
// mutation lands on fresh data instead of a ≤TTL-old entry (2026-12-19 fix).
// Pinned by routes/devices.cacheBust.test.ts — keep this BEFORE any route.
router.use(devicesListCacheBust);

// readStringArray / parseStringArrayField come from utils/stringArrays (shared).

/** One line of a device's status tooltip (see devices.healthReasons). */
export interface DeviceHealthReason {
  pluginId: string;
  pluginName: string | null;
  severity: 'warning' | 'critical';
  message: string;
  /** Binds the reason to a catalog check id; absent = uncategorized. */
  checkId?: string;
  /** True when a health-override rule muted this reason. */
  muted?: boolean;
  /** The override rule that muted/re-graded this reason. */
  overrideId?: string;
}

/** Tolerant parser for the persisted healthReasons JSON column. Exported as
 * the serializer seam for devices.healthReasons.test.ts (the list endpoint and
 * the per-assignment telemetry snapshot both route through it). */
export function parseHealthReasonsField(raw: unknown): DeviceHealthReason[] {
  if (typeof raw !== 'string' || raw.length === 0) return [];
  try {
    const parsed: unknown = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    const out: DeviceHealthReason[] = [];
    for (const item of parsed) {
      if (!item || typeof item !== 'object') continue;
      const o = item as Record<string, unknown>;
      const pluginIdRaw = o['pluginId'];
      const pluginNameRaw = o['pluginName'];
      const severityRaw = o['severity'];
      const messageRaw = o['message'];
      const message = typeof messageRaw === 'string' ? messageRaw.trim() : '';
      if (!message) continue;
      out.push({
        pluginId: typeof pluginIdRaw === 'string' ? pluginIdRaw : '',
        pluginName: typeof pluginNameRaw === 'string' ? pluginNameRaw : null,
        severity: severityRaw === 'critical' ? 'critical' : 'warning',
        message,
        // Additive health-override flags (persisted by Task 6 on
        // devices.healthReasons). Purely additive passthrough so GET /devices
        // surfaces muted state for the Devices-list affordance. Legacy rows
        // lack these keys: checkId/overrideId serialize as undefined and
        // muted coerces to an explicit false (never undefined-as-truthy).
        checkId: typeof o['checkId'] === 'string' ? o['checkId'] : undefined,
        muted: o['muted'] === true,
        overrideId: typeof o['overrideId'] === 'string' ? o['overrideId'] : undefined,
      });
    }
    return out;
  } catch {
    return []; // corrupt JSON must never break the device list
  }
}

function serializeDevice(row: Device, siteName?: string | null, groupName?: string | null) {
  const deviceTypes = readStringArray(row.deviceTypes);
  return {
    id: row.id,
    name: row.name,
    vendor: row.vendor,
    // Legacy single type (first of the array) — kept for old clients.
    deviceType: row.deviceType ?? deviceTypes[0] ?? null,
    /** All roles this device fulfills, e.g. ["router", "firewall"]. */
    deviceTypes,
    /** User-assigned free-form tags (future filter/plan targeting). */
    tags: readStringArray(row.tags),
    managementAddress: row.managementAddress,
    siteId: row.siteId ?? undefined,
    siteName: siteName ?? null,
    groupId: row.groupId ?? undefined,
    groupName: groupName ?? null,
    status: row.status,
    // Human-readable reasons for a non-ok status (worst-wins rollup of the
    // last poll outcomes) — rendered as a tooltip on the webapp's badge.
    healthReasons: parseHealthReasonsField(row.healthReasons),
    model: row.model ?? null,
    firmwareVersion: row.firmwareVersion ?? null,
    // Manual topology-layer override (null = auto-classify).
    layerOverride: row.layerOverride ?? null,
    // Per-device metrics poll window in ms (null = inherit plugin/system setting).
    pollIntervalMs: row.pollIntervalMs ?? null,
    enabled: row.enabled !== false,
  };
}

/** Normalizes the per-device poll-window override. `undefined` = keep current
 * value; `null`/empty = clear (inherit); a number must be 5000–3600000 ms.
 */
function normalizePollIntervalMs(raw: unknown): { value?: number | null; error?: string } {
  if (raw === undefined) return {};
  if (raw === null || raw === '') return { value: null };
  const v = Number(raw);
  if (!Number.isFinite(v)) return { error: '"pollIntervalMs" must be a number of milliseconds or null' };
  const ms = Math.round(v);
  if (ms < 5_000 || ms > 3_600_000) {
    return { error: '"pollIntervalMs" must be between 5000 and 3600000 ms' };
  }
  return { value: ms };
}

/**
 * Normalizes an optional device-model field from a request body.
 * `undefined` = not provided (keep current value); `null`/empty string = clear;
 * anything else must be a non-empty string. Returns { error } or { value }.
 */
function normalizeOptionalModelField(field: 'model' | 'firmwareVersion', raw: unknown): { value?: string | null; error?: string } {
  if (raw === undefined) return {}; // omit → keep current value
  if (raw === null || raw === '') return { value: null };
  if (typeof raw !== 'string' || raw.trim().length === 0) {
    return { error: `"${field}" must be a string or null` };
  }
  const v = raw.trim();
  if (v.length > 200) return { error: `"${field}" is too long (max 200 chars)` };
  return { value: v };
}

/** Batch-loads the names of the sites referenced by a set of devices. */
async function groupNamesFor(devices: Device[]): Promise<Map<string, string>> {
  const ids = [...new Set(devices.map((d) => d.groupId).filter((v): v is string => !!v))];
  if (ids.length === 0) return new Map();
  const rows = await db.query.deviceGroups.findMany({ where: inArray(schema.deviceGroups.id, ids) });
  return new Map(rows.map((g) => [g.id, g.name]));
}

async function siteNamesFor(devices: Device[]): Promise<Map<string, string>> {
  const ids = [...new Set(devices.map((d) => d.siteId).filter((v): v is string => !!v))];
  if (ids.length === 0) return new Map();
  const rows = await db.query.sites.findMany({ where: inArray(schema.sites.id, ids) });
  return new Map(rows.map((s) => [s.id, s.name]));
}

/** Validates a layerOverride reference: null/omitted = auto-classify, a
 * string must name an existing network_layers row. Returns the id or an error. */
async function validateLayerRef(layerId: unknown): Promise<{ value?: string | null; error?: string }> {
  if (layerId === undefined || layerId === null) return { value: null };
  if (typeof layerId !== 'string' || layerId.trim() === '') {
    return { error: '"layerOverride" must be a non-empty string or null' };
  }
  const found = await db.query.networkLayers.findFirst({ where: eq(schema.networkLayers.id, layerId.trim()) });
  if (!found) return { error: `Unknown layer: ${layerId}` };
  return { value: layerId.trim() };
}

/** Validates a siteId reference; returns the id or an error message. */
async function validateGroupRef(groupId: unknown): Promise<{ value?: string | null; error?: string }> {
  if (groupId === undefined) return {};
  if (groupId === null) return { value: null };
  if (typeof groupId !== 'string' || groupId.trim().length === 0) {
    return { error: '"groupId" must be a non-empty string or null' };
  }
  const found = await db.query.deviceGroups.findFirst({ where: eq(schema.deviceGroups.id, groupId.trim()) });
  if (!found) return { error: `Unknown group: ${groupId}` };
  return { value: groupId.trim() };
}

async function validateSiteRef(siteId: unknown): Promise<{ value?: string | null; error?: string }> {
  if (siteId === undefined || siteId === null) return { value: null };
  if (typeof siteId !== 'string' || siteId.trim().length === 0) {
    return { error: '"siteId" must be a non-empty string or null' };
  }
  const found = await db.query.sites.findFirst({ where: eq(schema.sites.id, siteId.trim()) });
  if (!found) return { error: `Unknown site: ${siteId}` };
  return { value: siteId.trim() };
}

/** Maps AssignmentError (404/409) to an HTTP response; returns true when handled. */
function sendAssignmentError(res: any, err: unknown): boolean {
  if (err instanceof AssignmentError) {
    res.status(err.status).json({ error: err.message });
    return true;
  }
  return false;
}

/** Maps IpError (400/404/409) to an HTTP response; returns true when handled. */
function sendIpError(res: any, err: unknown): boolean {
  if (err instanceof IpError) {
    res.status(err.status).json({ error: err.message });
    return true;
  }
  return false;
}

/**
 * Computes the "summary" metrics for a device from its latest telemetry row.
 * A plugin marks its headline metrics with `summary: true` in the descriptor
 * (e.g. CPU %, Memory %). Those are the values shown inline in the device
 * overview table — the flexible "most important metrics" hook. Returns an empty
 * array when the device has no telemetry or no summary metrics declared.
 */
function summaryMetricsFor(telemetry: { metrics: unknown; metricDescriptors: unknown } | undefined) {
  if (!telemetry) return [];
  const metrics =
    typeof telemetry.metrics === 'string' ? JSON.parse(telemetry.metrics) : (telemetry.metrics ?? {});
  const descriptors =
    typeof telemetry.metricDescriptors === 'string'
      ? JSON.parse(telemetry.metricDescriptors)
      : (telemetry.metricDescriptors ?? []);
  const out: {
    key: string;
    label: string;
    value: unknown;
    unit?: string;
    format?: string;
    visualization: string;
    min?: number;
    max?: number;
    showMax?: boolean;
    color?: string;
  }[] = [];
  for (const d of descriptors) {
    if (!d || d.summary !== true) continue;
    out.push({
      key: d.key,
      label: d.label,
      value: metrics[d.key],
      unit: d.unit,
      format: d.format,
      visualization: d.visualization,
      min: d.min,
      max: d.max,
      showMax: d.showMax === true ? true : undefined,
      color: d.color,
    });
  }
  return out;
}

// Firmware version + serial number for the overview table's at-a-glance columns.
// Canonical contract (docs/PLUGIN-DEVELOPMENT.md §5): every device-monitoring
// plugin emits the running firmware/software version under system.swVersion on
// EVERY poll, so reading exactly this one key from each plugin's latest telemetry
// row is sufficient — no name-pattern matching, no history scans.
const FIRMWARE_METRIC_KEYS = ['system.swVersion'];
const SERIAL_METRIC_KEYS = ['system.serialNumber'];

function parseTelemetryMetrics(row: { metrics: unknown } | undefined): Record<string, unknown> {
  if (!row) return {};
  try {
    const m = typeof row.metrics === 'string' ? JSON.parse(row.metrics) : (row.metrics ?? {});
    return m && typeof m === 'object' ? (m as Record<string, unknown>) : {};
  } catch {
    return {};
  }
}

/** First non-empty value across the rows; callers order them (primary plugin first). */
function firstMetricValue(rows: ({ metrics: unknown } | undefined)[], keys: string[]): string | null {
  for (const row of rows) {
    const metrics = parseTelemetryMetrics(row);
    for (const k of keys) {
      const v = metrics[k];
      if (typeof v === 'string' && v.trim() !== '') return v;
    }
  }
  return null;
}

// All device read routes require devices:read.
router.get('/devices', requireAuth, requirePermission('devices:read'), async (req, res) => {
  const { vendor, siteId, groupId } = req.query;

  // Device-level access control: scoped callers only ever see their devices.
  // `null` = unrestricted (devices:all or no scope rules); an empty set means
  // the caller sees nothing — answer early instead of querying with inArray([])
  // (drizzle rejects empty arrays).
  const allowed = await allowedDeviceIds(req);
  if (allowed !== null && allowed.size === 0) {
    res.status(200).json([]);
    return;
  }

  // Short-TTL response cache (B1): the Devices page polls every 30 s and each
  // poll re-ran the full enrichment fan-out. Identical scope + filters share one
  // computed list for devicesListCacheTtlSec seconds (0 = query every request).
  const cacheKey = [req.user!.sub, scopeKey(allowed), typeof vendor === 'string' ? vendor : '', typeof siteId === 'string' ? siteId : '', typeof groupId === 'string' ? groupId : ''].join('|');
  const withPlugins = await cachedResponse(devicesListCache, await settingTtlMs('devicesListCacheTtlSec'), cacheKey, async () => {
    const filters = [];
    if (typeof vendor === 'string' && vendor.length > 0) {
      filters.push(eq(schema.devices.vendor, vendor));
    }
    if (typeof siteId === 'string' && siteId.length > 0) {
      filters.push(eq(schema.devices.siteId, siteId));
    }
    if (typeof groupId === 'string' && groupId.length > 0) {
      filters.push(eq(schema.devices.groupId, groupId));
    }
    if (allowed !== null) {
      filters.push(inArray(schema.devices.id, [...allowed]));
    }

    const result = await db.query.devices.findMany({
      where: filters.length > 0 ? and(...filters) : undefined,
      orderBy: [desc(schema.devices.createdAt)],
    });
    const [siteNames, groupNames] = await Promise.all([siteNamesFor(result), groupNamesFor(result)]);

    // Attach the plugin assignments + each assignment's latest summary metrics
    // so the overview table can render headline values (CPU, memory, ...) inline.
    // Batched enrichment (B1): one query each for assignments, plugins, secrets,
    // latest telemetry (LATERAL join) and secondary IPs — instead of ~6 per
    // device plus one findFirst per plugin.
    const [enrichment, ipsByDevice] = await Promise.all([
      listAssignmentViewsForDevices(result),
      listDeviceIpsForMany(result.map((d) => d.id)),
    ]);

    return result.map((device) => {
      const plugins = enrichment.viewsByDevice.get(device.id) ?? [];
      const perPluginTelemetry = plugins.map((p) => enrichment.latestTelemetry.get(`${device.id}|${p.pluginId}`));
      const summaryMetrics = perPluginTelemetry.flatMap((t) => summaryMetricsFor(t));
      // Address view built by the SAME owner the detail endpoint uses, so the
      // list payload carries the secondary row ids the webapp edit-form diff
      // depends on (missing ids => every secondary looks new on save => 409).
      const ips = buildDeviceAddressViews(device.managementAddress, ipsByDevice.get(device.id) ?? []);
      // Firmware/serial come from the latest telemetry, primary plugin first.
      const primaryPluginId = plugins.find((p) => p.isPrimary)?.pluginId ?? plugins[0]?.pluginId;
      const orderedTelemetry = [...perPluginTelemetry].sort(
        (a, b) => Number(b?.pluginId === primaryPluginId) - Number(a?.pluginId === primaryPluginId)
      );

      return {
        ...serializeDevice(device, siteNames.get(device.siteId ?? '') ?? null, groupNames.get(device.groupId ?? '') ?? null),
        plugins,
        summaryMetrics,
        ips,
        // Canonical contract: every plugin emits system.swVersion on every poll.
        detectedFirmwareVersion: firstMetricValue(orderedTelemetry, FIRMWARE_METRIC_KEYS),
        serialNumber: firstMetricValue(orderedTelemetry, SERIAL_METRIC_KEYS),
      };
    });

  });
  res.status(200).json(withPlugins);
});

interface DevicePluginRef {
  pluginId?: string;
  secretId?: string | null;
  isPrimary?: boolean;
  /** Extra credential slots to bind (slot name → secrets.id). */
  extraCredentials?: Record<string, string | null>;
}

router.post('/devices', requireAuth, requirePermission('devices:write'), async (req, res) => {
  const { name, vendor, managementAddress, siteId, groupId, plugins, ips } = req.body ?? {};

  if (!Array.isArray(plugins) || plugins.length === 0) {
    res.status(400).json({ error: 'At least one plugin assignment is required ("plugins": [{ "pluginId", ... }])' });
    return;
  }

  // Device roles: `deviceTypes` array (preferred, e.g. ["router","firewall"])
  // or the legacy single `deviceType` string.
  let deviceTypes: string[] | null = null;
  if ('deviceTypes' in (req.body ?? {})) {
    const ref = parseStringArrayField(req.body.deviceTypes, 'deviceTypes');
    if (ref.error) { res.status(400).json({ error: ref.error }); return; }
    deviceTypes = ref.value!;
  } else if (typeof req.body?.deviceType === 'string' && req.body.deviceType.trim() !== '') {
    deviceTypes = [req.body.deviceType.trim()];
  }
  if (!deviceTypes || deviceTypes.length === 0) {
    res.status(400).json({ error: '"deviceTypes" must be a non-empty array of strings (e.g. ["router", "firewall"])' });
    return;
  }

  // Free-form tags (optional; used later for filtering / plan targeting).
  let tags: string[] = [];
  if ('tags' in (req.body ?? {}) && req.body.tags !== undefined) {
    const ref = parseStringArrayField(req.body.tags, 'tags');
    if (ref.error) { res.status(400).json({ error: ref.error }); return; }
    tags = ref.value!;
  }
  for (const ref of plugins as DevicePluginRef[]) {
    if (!ref || typeof ref.pluginId !== 'string') {
      res.status(400).json({ error: 'Each plugin assignment needs a "pluginId"' });
      return;
    }
  }

  // The primary address must be a bare IPv4/IPv6 literal or DNS name — the
  // transport scheme (https/http, self-signed) is each plugin's own decision.
  if (!isValidAddress(managementAddress)) {
    res.status(400).json({ error: `"managementAddress": ${addressError(managementAddress)}` });
    return;
  }

  // Optional site reference (must point at an existing site, or null/omitted).
  const siteRef = await validateSiteRef(siteId);
  const groupRef = await validateGroupRef(groupId);
  if (groupRef.error) { res.status(400).json({ error: groupRef.error }); return; }
  if (siteRef.error) {
    res.status(400).json({ error: siteRef.error });
    return;
  }

  // Optional hardware model / firmware version — chosen from a plugin's
  // advertised catalog in the webapp form. Free-form here on purpose: the API
  // does not validate against catalogs (a device can outlive its plugin).
  const body = req.body ?? {};
  const modelRef = normalizeOptionalModelField('model', body.model);
  if (modelRef.error) {
    res.status(400).json({ error: modelRef.error });
    return;
  }
  const firmwareRef = normalizeOptionalModelField('firmwareVersion', body.firmwareVersion);
  if (firmwareRef.error) {
    res.status(400).json({ error: firmwareRef.error });
    return;
  }

  // Optional manual topology-layer override (null/omitted = auto-classify).
  const layerRef = await validateLayerRef(body.layerOverride);
  if (layerRef.error) {
    res.status(400).json({ error: layerRef.error });
    return;
  }

  // Optional per-device metrics poll window override (null/omitted = inherit).
  const pollIntervalRef = normalizePollIntervalMs(body.pollIntervalMs);
  if (pollIntervalRef.error) {
    res.status(400).json({ error: pollIntervalRef.error });
    return;
  }

  // Optional secondary IPs (validated here; addDeviceIp re-checks + dedupes).
  const secondaryIps: string[] = [];
  if (ips !== undefined) {
    if (!Array.isArray(ips)) {
      res.status(400).json({ error: '"ips" must be an array of address strings' });
      return;
    }
    for (const ip of ips as unknown[]) {
      if (!isValidAddress(ip)) {
        res.status(400).json({ error: `Invalid secondary IP: ${addressError(ip)}` });
        return;
      }
      secondaryIps.push((ip as string).trim());
    }
  }

  const id = uuidv4();
  await db.insert(schema.devices).values({
    id,
    name,
    vendor,
    deviceType: deviceTypes[0], // legacy mirror of the first role
    deviceTypes: JSON.stringify(deviceTypes),
    tags: JSON.stringify(tags),
    managementAddress,
    siteId: siteRef.value ?? null,
    groupId: groupRef.value ?? null,
    status: 'unknown',
    model: modelRef.value ?? null,
    firmwareVersion: firmwareRef.value ?? null,
    layerOverride: layerRef.value ?? null,
    pollIntervalMs: pollIntervalRef.value ?? null,
    createdAt: new Date().toISOString(),
  });

  // First assignment becomes primary automatically; an explicit isPrimary
  // demotes any earlier one (exactly-one invariant). If anything fails
  // validation, roll the device back so no orphan rows are left behind.
  try {
    for (const ref of plugins as DevicePluginRef[]) {
      await addAssignment({
        deviceId: id,
        pluginId: ref.pluginId!,
        secretId: ref.secretId ?? null,
        isPrimary: ref.isPrimary === true,
        extraCredentials: ref.extraCredentials,
      });
    }
    for (const address of secondaryIps) {
      await addDeviceIp({ deviceId: id, address });
    }
  } catch (err) {
    await db.delete(schema.devicePlugins).where(eq(schema.devicePlugins.deviceId, id));
    await db.delete(schema.deviceIps).where(eq(schema.deviceIps.deviceId, id));
    await db.delete(schema.devices).where(eq(schema.devices.id, id));
    if (sendAssignmentError(res, err) || sendIpError(res, err)) return;
    throw err;
  }

  const created = await db.query.devices.findFirst({
    where: (devices, { eq }) => eq(devices.id, id),
  });
  if (!created) {
    res.status(500).json({ error: 'Failed to retrieve created device' });
    return;
  }
  const pluginsView = await listAssignmentViews(id);
  let ipsView: { address: string; isPrimary: boolean }[] = [];
  try {
    ipsView = await listDeviceAddresses(id);
  } catch {
    /* device exists — treat as no secondaries */
  }
  const [createdSiteNames, createdGroupNames] = await Promise.all([siteNamesFor([created]), groupNamesFor([created])]);
  // A new device may match a scoped caller's tag/site rules — refresh caches.
  invalidateDeviceAccessCache();
  res.status(201).json({
    ...serializeDevice(created, createdSiteNames.get(created.siteId ?? '') ?? null, createdGroupNames.get(created.groupId ?? '') ?? null),
    plugins: pluginsView,
    ips: ipsView,
  });
});

/** Identity fields that can be changed after creation (plugins are managed separately).
 * `deviceTypes`/`tags` are arrays and handled separately below. */
const UPDATABLE_FIELDS = ['name', 'vendor', 'managementAddress'] as const;

// PATCH /devices/:id - rename a device, change its management address or site.
router.patch('/devices/:id', requireAuth, requirePermission('devices:write'), async (req, res) => {
  // Express 5 types params as string | string[] — coerce.
  const deviceId = String(req.params.id ?? '');
  const body = (req.body ?? {}) as Record<string, unknown>;

  const updates: Partial<typeof schema.devices.$inferInsert> = {};
  for (const field of UPDATABLE_FIELDS) {
    if (!(field in body)) continue;
    const value = body[field];
    if (value === null || value === undefined || typeof value !== 'string' || value.trim().length === 0) {
      res.status(400).json({ error: `"${field}" must be a non-empty string (omit it to keep the current value)` });
      return;
    }
    // The primary address is a bare IPv4/IPv6 literal or DNS name — plugins
    // own the transport scheme, so stored values never carry one.
    if (field === 'managementAddress' && !isValidAddress(value)) {
      res.status(400).json({ error: `"${field}": ${addressError(value)}` });
      return;
    }
    updates[field] = value.trim();
  }

  // Device roles: `deviceTypes` array (preferred) or the legacy single
  // `deviceType`. At least one role is always required.
  if ('deviceTypes' in body || 'deviceType' in body) {
    let types: string[] | null = null;
    if ('deviceTypes' in body) {
      const ref = parseStringArrayField(body.deviceTypes, 'deviceTypes');
      if (ref.error) { res.status(400).json({ error: ref.error }); return; }
      types = ref.value!;
    } else if (typeof body.deviceType === 'string' && body.deviceType.trim() !== '') {
      types = [body.deviceType.trim()];
    }
    if (!types || types.length === 0) {
      res.status(400).json({ error: '"deviceTypes" must contain at least one type (e.g. ["router", "firewall"])' });
      return;
    }
    updates.deviceTypes = JSON.stringify(types);
    updates.deviceType = types[0]; // legacy mirror
  }

  // Free-form tags — an array of strings; [] clears all.
  if ('tags' in body) {
    const ref = parseStringArrayField(body.tags, 'tags');
    if (ref.error) { res.status(400).json({ error: ref.error }); return; }
    updates.tags = JSON.stringify(ref.value!);
  }

  // siteId is handled separately: null clears the assignment, a string must
  // reference an existing site.
  if ('siteId' in body) {
    const ref = await validateSiteRef(body.siteId);
    if (ref.error) {
      res.status(400).json({ error: ref.error });
      return;
    }
    updates.siteId = ref.value ?? null;
  }

  // groupId is handled separately: null clears the assignment, a string must
  // reference an existing group.
  if ('groupId' in body) {
    const ref = await validateGroupRef(body.groupId);
    if (ref.error) {
      res.status(400).json({ error: ref.error });
      return;
    }
    updates.groupId = ref.value ?? null;
  }

  // model / firmwareVersion are handled separately too: unlike the identity
  // fields above, they may be CLEARED with null (the device no longer matches
  // a plugin catalog) — omitting them keeps the current value.
  for (const field of ['model', 'firmwareVersion'] as const) {
    if (!(field in body)) continue;
    const ref = normalizeOptionalModelField(field, body[field]);
    if (ref.error) {
      res.status(400).json({ error: ref.error });
      return;
    }
    updates[field] = ref.value ?? null;
  }

  // Manual topology-layer override — null clears it back to auto-classify.
  if ('layerOverride' in body) {
    const ref = await validateLayerRef(body.layerOverride);
    if (ref.error) {
      res.status(400).json({ error: ref.error });
      return;
    }
    updates.layerOverride = ref.value ?? null;
  }

  // Per-device metrics poll window — null clears it back to the inherited value.
  if ('pollIntervalMs' in body) {
    const ref = normalizePollIntervalMs(body.pollIntervalMs);
    if (ref.error) {
      res.status(400).json({ error: ref.error });
      return;
    }
    updates.pollIntervalMs = ref.value ?? null;
  }

  // enabled toggles telemetry polling for the device. Disabled devices keep
  // their historical data + last metrics; re-enabling resumes polling.
  if ('enabled' in body) {
    if (typeof body.enabled !== 'boolean') {
      res.status(400).json({ error: '"enabled" must be a boolean' });
      return;
    }
    updates.enabled = body.enabled;
  }

  if (Object.keys(updates).length === 0) {
    res.status(400).json({ error: `Provide at least one of: ${UPDATABLE_FIELDS.join(', ')}, deviceTypes, tags, siteId, model, firmwareVersion, layerOverride, pollIntervalMs, enabled` });
    return;
  }

  const existing = await db.query.devices.findFirst({
    where: (devices, { eq }) => eq(devices.id, deviceId),
  });
  if (!existing) {
    res.status(404).json({ error: 'Device not found' });
    return;
  }

  // Re-addressing must never land on an existing secondary IP. addDeviceIp
  // guards the primary at add time, but PATCH used to let the primary move
  // onto a registered secondary — creating a duplicate the address broker
  // then rejects, and the syslog attribution index mis-attributes. Reject
  // with 409 so the duplicate is removed explicitly. Only fires when the
  // address actually CHANGES: a no-op re-save of an already-clashing row
  // (legacy data) must not block unrelated edits.
  if (updates.managementAddress && updates.managementAddress !== existing.managementAddress) {
    const secondaries = await db.query.deviceIps.findMany({
      where: (rows) => eq(rows.deviceId, deviceId),
    });
    const clash = findAddressClash(secondaries, updates.managementAddress);
    if (clash) {
      res.status(409).json({
        error: `"managementAddress": ${clash.address} is already registered as a secondary IP of this device — remove that address first, or choose a different management address`,
      });
      return;
    }
  }

  await db.update(schema.devices).set(updates).where(eq(schema.devices.id, deviceId));

  // tags/siteId changes shift which scoped callers may see this device.
  invalidateDeviceAccessCache();

  const updated = await db.query.devices.findFirst({
    where: (devices, { eq }) => eq(devices.id, deviceId),
  });
  if (!updated) {
    res.status(500).json({ error: 'Failed to retrieve updated device' });
    return;
  }
  const plugins = await listAssignmentViews(deviceId);
  let ips: { address: string; isPrimary: boolean }[] = [];
  try {
    ips = await listDeviceAddresses(deviceId);
  } catch {
    /* device exists — treat as no secondaries */
  }
  const [updatedSiteNames, updatedGroupNames] = await Promise.all([siteNamesFor([updated]), groupNamesFor([updated])]);
  res.status(200).json({
    ...serializeDevice(updated, updatedSiteNames.get(updated.siteId ?? '') ?? null, updatedGroupNames.get(updated.groupId ?? '') ?? null),
    plugins,
    ips,
  });
});

// POST /devices/:id/clone - create a copy of the device with all its
// settings (plugin assignments incl. credentials + extra slots, secondary IPs,
// per-device plugin setting overrides). The clone gets a fresh id, status
// 'unknown' and the name "<source> (copy)" — the webapp opens the edit form
// right away so the user can change the IP/name before saving.
router.post('/devices/:id/clone', requireAuth, requirePermission('devices:write'), async (req, res) => {
  // Express 5 types params as string | string[] — coerce.
  const deviceId = String(req.params.id ?? '');
  try {
    const source = await db.query.devices.findFirst({ where: eq(schema.devices.id, deviceId) });
    if (!source) {
      res.status(404).json({ error: 'Device not found' });
      return;
    }

    // Unique clone name ("X (copy)", "X (copy 2)", ...).
    const existingNames = new Set(
      (await db.query.devices.findMany()).map((d) => d.name.toLowerCase())
    );
    let cloneName = `${source.name} (copy)`;
    for (let i = 2; existingNames.has(cloneName.toLowerCase()); i++) {
      cloneName = `${source.name} (copy ${i})`;
    }

    const id = uuidv4();
    await db.insert(schema.devices).values({
      id,
      name: cloneName,
      vendor: source.vendor,
      deviceType: source.deviceType ?? readStringArray(source.deviceTypes)[0] ?? null,
      deviceTypes: source.deviceTypes,
      tags: source.tags,
      managementAddress: source.managementAddress,
      siteId: source.siteId ?? null,
      groupId: source.groupId ?? null,
      status: 'unknown',
      model: source.model ?? null,
      firmwareVersion: source.firmwareVersion ?? null,
      pollIntervalMs: source.pollIntervalMs ?? null,
      enabled: source.enabled !== false,
      createdAt: new Date().toISOString(),
    });

    // Copy plugin assignments (same plugins, same credential sources — the user
    // typically changes only the address) + secondary IPs + per-device setting
    // overrides. Roll everything back on failure so no orphan rows remain.
    try {
      const sourceAssignments = await db.query.devicePlugins.findMany({
        where: eq(schema.devicePlugins.deviceId, deviceId),
      });
      for (const a of sourceAssignments) {
        await addAssignment({
          deviceId: id,
          pluginId: a.pluginId,
          secretId: a.secretId ?? null,
          isPrimary: a.isPrimary === true,
          extraCredentials: parseExtraCredentials(a.extraCredentials),
        });
      }
      const sourceIps = await db.query.deviceIps.findMany({
        where: eq(schema.deviceIps.deviceId, deviceId),
      });
      for (const ip of sourceIps) {
        await addDeviceIp({ deviceId: id, address: ip.address });
      }
      const sourceSettings = await db.query.pluginSettings.findMany({
        where: eq(schema.pluginSettings.deviceId, deviceId),
      });
      for (const s of sourceSettings) {
        await db.insert(schema.pluginSettings).values({
          id: uuidv4(),
          pluginId: s.pluginId,
          deviceId: id,
          optionKey: s.optionKey,
          value: s.value,
          updatedAt: new Date().toISOString(),
        });
      }
    } catch (err) {
      await db.delete(schema.devicePlugins).where(eq(schema.devicePlugins.deviceId, id));
      await db.delete(schema.deviceIps).where(eq(schema.deviceIps.deviceId, id));
      await db.delete(schema.pluginSettings).where(eq(schema.pluginSettings.deviceId, id));
      await db.delete(schema.devices).where(eq(schema.devices.id, id));
      if (sendAssignmentError(res, err) || sendIpError(res, err)) return;
      throw err;
    }

    const created = await db.query.devices.findFirst({ where: eq(schema.devices.id, id) });
    if (!created) {
      res.status(500).json({ error: 'Failed to retrieve cloned device' });
      return;
    }
    const pluginsView = await listAssignmentViews(id);
    let ipsView: { address: string; isPrimary: boolean }[] = [];
    try {
      ipsView = await listDeviceAddresses(id);
    } catch {
      /* device exists — treat as no secondaries */
    }
    const [siteNames, groupNames] = await Promise.all([siteNamesFor([created]), groupNamesFor([created])]);
    // The clone inherits the source's tags/site — refresh access caches.
    invalidateDeviceAccessCache();
    res.status(201).json({
      ...serializeDevice(created, siteNames.get(created.siteId ?? '') ?? null, groupNames.get(created.groupId ?? '') ?? null),
      plugins: pluginsView,
      ips: ipsView,
    });
  } catch (err) {
    const e = err as { status?: number; message?: string };
    res.status(e.status ?? 500).json({ error: e.message ?? 'Internal server error' });
  }
});

// DELETE /devices/:id - remove a device and everything that hangs off it.
// Refused (409) while any plan still references the device: plans are explicit
// multi-device intents and deleting one of their targets out from under them
// would leave dangling steps, so those must be deleted first.
router.delete('/devices/:id', requireAuth, requirePermission('devices:write'), async (req, res) => {
  const deviceId = String(req.params.id ?? '');
  try {
    const existing = await db.query.devices.findFirst({ where: eq(schema.devices.id, deviceId) });
    if (!existing) {
      res.status(404).json({ error: 'Device not found' });
      return;
    }

    // Plans referencing this device block deletion (plan_steps.deviceId has no FK).
    const planRefs = await db.query.planSteps.findMany({ where: eq(schema.planSteps.deviceId, deviceId) });
    if (planRefs.length > 0) {
      res.status(409).json({ error: `Device is referenced by ${planRefs.length} plan step(s); delete those plans first` });
      return;
    }

    // No FK constraints in this schema — cascade manually, children first.
    await dbTelemetry.delete(schema.telemetry).where(eq(schema.telemetry.deviceId, deviceId));
    await db.delete(schema.configJobs).where(eq(schema.configJobs.deviceId, deviceId));
    await db.delete(schema.pluginSettings).where(eq(schema.pluginSettings.deviceId, deviceId));
    await db.delete(schema.networks).where(eq(schema.networks.deviceId, deviceId));
    await db.delete(schema.hosts).where(eq(schema.hosts.deviceId, deviceId));
    await dbTelemetry.delete(schema.deviceTimes).where(eq(schema.deviceTimes.deviceId, deviceId));
    await db.delete(schema.devicePorts).where(eq(schema.devicePorts.deviceId, deviceId));
    // Cross-device inventory rows (Containers/Storage pages) — without these a
    // deleted device leaves orphaned rows behind (they only carry deviceId +
    // pluginId, no FK to devices).
    await db.delete(schema.containers).where(eq(schema.containers.deviceId, deviceId));
    await db.delete(schema.dockerImages).where(eq(schema.dockerImages.deviceId, deviceId));
    await db.delete(schema.vms).where(eq(schema.vms.deviceId, deviceId));
    await db.delete(schema.deviceUpdates).where(eq(schema.deviceUpdates.deviceId, deviceId));
    await db.delete(schema.deviceSecurityChecks).where(eq(schema.deviceSecurityChecks.deviceId, deviceId));
    // Generic plugin state scoped to this device (file-integrity baselines, …) —
    // rows carry a nullable deviceId; only the device-scoped ones cascade.
    await db.delete(schema.pluginState).where(eq(schema.pluginState.deviceId, deviceId));
    await db.delete(schema.certificates).where(eq(schema.certificates.deviceId, deviceId));
    await db.delete(schema.certificateHistory).where(eq(schema.certificateHistory.deviceId, deviceId));
    await db.delete(schema.storageFilesystems).where(eq(schema.storageFilesystems.deviceId, deviceId));
    await db.delete(schema.storageDisks).where(eq(schema.storageDisks.deviceId, deviceId));
    await db.delete(schema.deviceIps).where(eq(schema.deviceIps.deviceId, deviceId));
    await db.delete(schema.devicePlugins).where(eq(schema.devicePlugins.deviceId, deviceId));
    // Device-health-catalog §5 hook 2: the device's override rules and
    // per-check state (no FKs — explicit cleanup, keyed device_id only).
    // Raw SQL (no drizzle entries for the health table family).
    await pool.query(`DELETE FROM device_health_overrides WHERE device_id = $1`, [deviceId]);
    await pool.query(`DELETE FROM device_health_check_state WHERE device_id = $1`, [deviceId]);
    await db.delete(schema.devices).where(eq(schema.devices.id, deviceId));

    // The device set changed — drop the in-memory snapshot + per-user allowed-id
    // caches so tag/site-scoped callers see the change immediately.
    invalidateDeviceAccessCache();
    res.status(204).send();
  } catch (err) {
    const e = err as { status?: number; message?: string };
    res.status(e.status ?? 500).json({ error: e.message ?? 'Internal server error' });
  }
});

// POST /devices/bulk-delete — delete many devices in one round-trip. Body:
// { ids: string[] }. Same per-device rules as DELETE /devices/:id (plans that
// reference a device block it), but the batch is all-or-nothing: if ANY device
// is still referenced by plan steps, NOTHING is deleted and every blocker is
// reported — so a bulk delete can never leave a half-deleted selection behind.
router.post('/devices/bulk-delete', requireAuth, requirePermission('devices:write'), async (req, res) => {
  const bulk = parseBulkIds(req.body, 'device', 'delete');
  if (bulk.error) {
    res.status(400).json({ error: bulk.error });
    return;
  }
  const ids = bulk.ids!;

  try {
    const unique = Array.from(new Set(ids));
    const existing = await db.query.devices.findMany({ where: inArray(schema.devices.id, unique) });
    if (existing.length === 0) {
      res.status(404).json({ error: 'No matching devices found' });
      return;
    }

    // Plans referencing ANY of these devices block the whole batch (plan_steps
    // .deviceId has no FK — checked explicitly, one query for all ids).
    const refs = await db.query.planSteps.findMany({ where: inArray(schema.planSteps.deviceId, unique) });
    if (refs.length > 0) {
      const blockedIds = new Set(refs.map((r) => r.deviceId));
      const names = existing.filter((d) => blockedIds.has(d.id)).map((d) => d.name);
      res.status(409).json({ error: `Device(s) still referenced by plan steps — delete those plans first.`, blockers: names });
      return;
    }

    // No FK constraints in this schema — cascade manually, children first (same
    // table list + order as the single-device route above).
    for (const d of existing) {
      await dbTelemetry.delete(schema.telemetry).where(eq(schema.telemetry.deviceId, d.id));
      await db.delete(schema.configJobs).where(eq(schema.configJobs.deviceId, d.id));
      await db.delete(schema.pluginSettings).where(eq(schema.pluginSettings.deviceId, d.id));
      await db.delete(schema.networks).where(eq(schema.networks.deviceId, d.id));
      await db.delete(schema.hosts).where(eq(schema.hosts.deviceId, d.id));
      await dbTelemetry.delete(schema.deviceTimes).where(eq(schema.deviceTimes.deviceId, d.id));
      await db.delete(schema.devicePorts).where(eq(schema.devicePorts.deviceId, d.id));
      // Cross-device inventory rows (Containers/Storage pages) — without these a
      // deleted device leaves orphaned rows behind (they only carry deviceId +
      // pluginId, no FK to devices).
      await db.delete(schema.containers).where(eq(schema.containers.deviceId, d.id));
      await db.delete(schema.dockerImages).where(eq(schema.dockerImages.deviceId, d.id));
      await db.delete(schema.vms).where(eq(schema.vms.deviceId, d.id));
      await db.delete(schema.deviceUpdates).where(eq(schema.deviceUpdates.deviceId, d.id));
      await db.delete(schema.deviceSecurityChecks).where(eq(schema.deviceSecurityChecks.deviceId, d.id));
      // Generic plugin state scoped to this device (file-integrity baselines, …) —
      // rows carry a nullable deviceId; only the device-scoped ones cascade.
      await db.delete(schema.pluginState).where(eq(schema.pluginState.deviceId, d.id));
      await db.delete(schema.certificates).where(eq(schema.certificates.deviceId, d.id));
      await db.delete(schema.certificateHistory).where(eq(schema.certificateHistory.deviceId, d.id));
      await db.delete(schema.storageFilesystems).where(eq(schema.storageFilesystems.deviceId, d.id));
      await db.delete(schema.storageDisks).where(eq(schema.storageDisks.deviceId, d.id));
      await db.delete(schema.deviceIps).where(eq(schema.deviceIps.deviceId, d.id));
      await db.delete(schema.devicePlugins).where(eq(schema.devicePlugins.deviceId, d.id));
      // Same health-table purge as the single-device route above (the two
      // cascade lists are pinned identical by their comments).
      await pool.query(`DELETE FROM device_health_overrides WHERE device_id = $1`, [d.id]);
      await pool.query(`DELETE FROM device_health_check_state WHERE device_id = $1`, [d.id]);
      await db.delete(schema.devices).where(eq(schema.devices.id, d.id));
    }

    // The device set changed — drop the in-memory snapshot + per-user allowed-id
    // caches so tag/site-scoped callers see the change immediately.
    invalidateDeviceAccessCache();
    res.status(200).json({ deleted: existing.length, missing: ids.filter((id) => !existing.some((d) => d.id === id)) });
  } catch (err) {
    const e = err as { status?: number; message?: string };
    res.status(e.status ?? 500).json({ error: e.message ?? 'Internal server error' });
  }
});

// POST /devices/bulk-set-enabled — toggle telemetry polling for many devices in
// one round-trip. Body: { deviceIds: string[], enabled: boolean }. One UPDATE
// (WHERE id = ANY(…)) instead of N sequential PATCHes; unknown ids are reported,
// never fatal. Requires devices:write like the single-device update.
router.post('/devices/bulk-set-enabled', requireAuth, requirePermission('devices:write'), async (req, res) => {
  const body = (req.body ?? {}) as Record<string, unknown>;
  const deviceIds = Array.isArray(body.deviceIds) ? (body.deviceIds as unknown[]).filter((x): x is string => typeof x === 'string' && !!x) : [];
  if (deviceIds.length === 0) {
    res.status(400).json({ error: '"deviceIds" must be a non-empty array of device ids' });
    return;
  }
  const enabled = body.enabled;
  if (typeof enabled !== 'boolean') {
    res.status(400).json({ error: '"enabled" must be a boolean' });
    return;
  }

  try {
    const unique = Array.from(new Set(deviceIds));
    const result = await db.update(schema.devices)
      .set({ enabled })
      .where(inArray(schema.devices.id, unique))
      .returning({ id: schema.devices.id });
    res.status(200).json({ updated: result.length, missing: deviceIds.filter((id) => !result.some((r) => r.id === id)) });
  } catch (err) {
    const e = err as { status?: number; message?: string };
    res.status(e.status ?? 500).json({ error: e.message ?? 'Internal server error' });
  }
});

// --- Device IP addresses (primary = managementAddress, secondaries here) --

// GET /devices/:id/ips - primary address first, then secondary IPs.
router.get('/devices/:id/ips', requireAuth, requirePermission('devices:read'), requireDeviceAccess, async (req, res) => {
  const deviceId = String(req.params.id ?? '');
  try {
    const ips = await listDeviceAddresses(deviceId);
    res.status(200).json({ deviceId, ips });
  } catch (err) {
    if (sendIpError(res, err)) return;
    throw err;
  }
});

// POST /devices/:id/ips - add a secondary IP ({ "address": "10.0.0.5" }).
router.post('/devices/:id/ips', requireAuth, requirePermission('devices:write'), requireDeviceAccess, async (req, res) => {
  const deviceId = String(req.params.id ?? '');
  const { address } = req.body ?? {};
  if (!isValidAddress(address)) {
    res.status(400).json({ error: `"address": ${addressError(address)}` });
    return;
  }
  try {
    const row = await addDeviceIp({ deviceId, address });
    res.status(201).json(row);
  } catch (err) {
    if (sendIpError(res, err)) return;
    throw err;
  }
});

// DELETE /devices/:id/ips/:ipId - remove a secondary IP.
router.delete('/devices/:id/ips/:ipId', requireAuth, requirePermission('devices:write'), requireDeviceAccess, async (req, res) => {
  const deviceId = String(req.params.id ?? '');
  const ipId = String(req.params.ipId ?? '');
  try {
    await removeDeviceIp(deviceId, ipId);
    res.status(204).send();
  } catch (err) {
    if (sendIpError(res, err)) return;
    throw err;
  }
});

// --- Device ↔ plugin assignments -------------------------------------------

// GET /devices/:id/plugins - all plugin assignments with identity + online state.
router.get('/devices/:id/plugins', requireAuth, requirePermission('devices:read'), requireDeviceAccess, async (req, res) => {
  const deviceId = String(req.params.id ?? '');
  try {
    const plugins = await listAssignmentViews(deviceId);
    res.status(200).json({ deviceId, plugins });
  } catch (err) {
    if (sendAssignmentError(res, err)) return;
    throw err;
  }
});

// POST /devices/:id/plugins - assign another plugin to this device.
router.post('/devices/:id/plugins', requireAuth, requirePermission('devices:write'), requireDeviceAccess, async (req, res) => {
  const deviceId = String(req.params.id ?? '');
  const { pluginId, secretId, isPrimary, extraCredentials } = req.body ?? {};
  if (!pluginId || typeof pluginId !== 'string') {
    res.status(400).json({ error: '"pluginId" is required' });
    return;
  }
  try {
    const assignment = await addAssignment({
      deviceId,
      pluginId,
      secretId: secretId ?? null,
      isPrimary: isPrimary === true,
      extraCredentials,
    });
    res.status(201).json(assignment);
  } catch (err) {
    if (sendAssignmentError(res, err)) return;
    throw err;
  }
});

// PATCH /devices/:id/plugins/:pluginId - update an assignment.
// Body is optional:
//   {}                          → promote to primary (legacy behavior)
//   { "isPrimary": true }       → promote to primary
//   { "secretId": "..." | null }→ change credential source (null clears it)
//   { "extraCredentials": {...} }→ replace bound slot secrets (validated per slot type)
//   any combination             → applied in one call
router.patch('/devices/:id/plugins/:pluginId', requireAuth, requirePermission('devices:write'), requireDeviceAccess, async (req, res) => {
  const deviceId = String(req.params.id ?? '');
  const pluginId = String(req.params.pluginId ?? '');
  const body = (req.body ?? {}) as Record<string, unknown>;
  try {
    let assignment;
    if ('secretId' in body || 'isPrimary' in body || 'extraCredentials' in body) {
      assignment = await updateAssignment(deviceId, pluginId, {
        secretId: body.secretId === undefined ? undefined : (body.secretId as string | null),
        isPrimary: typeof body.isPrimary === 'boolean' ? body.isPrimary : undefined,
        extraCredentials:
          body.extraCredentials === undefined
            ? undefined
            : (body.extraCredentials as Record<string, string | null>),
      });
    } else {
      // No fields provided → legacy "make primary" semantics.
      assignment = await setPrimary(deviceId, pluginId);
    }
    res.status(200).json(assignment);
  } catch (err) {
    if (sendAssignmentError(res, err)) return;
    throw err;
  }
});

// DELETE /devices/:id/plugins/:pluginId - remove an assignment.
router.delete('/devices/:id/plugins/:pluginId', requireAuth, requirePermission('devices:write'), requireDeviceAccess, async (req, res) => {
  const deviceId = String(req.params.id ?? '');
  const pluginId = String(req.params.pluginId ?? '');
  try {
    await removeAssignment(deviceId, pluginId);
    res.status(204).send();
  } catch (err) {
    if (sendAssignmentError(res, err)) return;
    throw err;
  }
});

// PUT /devices/:id/plugins/order - reorder a device's plugin list.
// Body: { "order": ["pluginId", ...] } — the full desired sequence. The first
// id becomes primary (the row at order 0); ids not listed keep their relative
// position after the listed ones. Drives the webapp's drag & drop reordering.
router.put('/devices/:id/plugins/order', requireAuth, requirePermission('devices:write'), requireDeviceAccess, async (req, res) => {
  const deviceId = String(req.params.id ?? '');
  const order = (req.body ?? {}).order;
  if (!Array.isArray(order) || !order.every((x) => typeof x === 'string')) {
    res.status(400).json({ error: '"order" must be an array of plugin id strings' });
    return;
  }
  try {
    const assignments = await reorderAssignments(deviceId, order);
    res.status(200).json({ deviceId, plugins: assignments });
  } catch (err) {
    if (sendAssignmentError(res, err)) return;
    throw err;
  }
});

// --- Per-device plugin settings (inherit global → override per device) ------

// GET /devices/:id/plugins/:pluginId/options - descriptors + this device's overrides.
router.get('/devices/:id/plugins/:pluginId/options', requireAuth, requirePermission('devices:read'), requireDeviceAccess, async (req, res) => {
  const deviceId = String(req.params.id ?? '');
  const pluginId = String(req.params.pluginId ?? '');
  try {
    const view = await getDevicePluginOptions(deviceId, pluginId);
    res.status(200).json(view);
  } catch (err) {
    if (sendAssignmentError(res, err)) return;
    const e = err as { status?: number; message?: string };
    res.status(e.status ?? 500).json({ error: e.message ?? 'Internal server error' });
  }
});

// PUT /devices/:id/plugins/:pluginId/settings - persist this device's overrides.
router.put('/devices/:id/plugins/:pluginId/settings', requireAuth, requirePermission('plugins:manage'), requireDeviceAccess, async (req, res) => {
  const deviceId = String(req.params.id ?? '');
  const pluginId = String(req.params.pluginId ?? '');
  const settings = (req.body ?? {}).settings as Record<string, unknown> | undefined;
  if (!settings || typeof settings !== 'object' || Array.isArray(settings)) {
    res.status(400).json({ error: "Body must be { \"settings\": { [key]: value } }" });
    return;
  }
  try {
    await upsertDevicePluginSettings(deviceId, pluginId, settings);
    const view = await getDevicePluginOptions(deviceId, pluginId);
    res.status(200).json(view);
  } catch (err) {
    if (sendAssignmentError(res, err)) return;
    if (err instanceof SettingsValidationError) {
      res.status(400).json({ error: err.message, fieldErrors: err.fieldErrors });
      return;
    }
    const e = err as { status?: number; message?: string };
    res.status(e.status ?? 500).json({ error: e.message ?? 'Internal server error' });
  }
});

// DELETE /devices/:id/plugins/:pluginId/settings - reset this device's overrides.
router.delete('/devices/:id/plugins/:pluginId/settings', requireAuth, requirePermission('plugins:manage'), requireDeviceAccess, async (req, res) => {
  const deviceId = String(req.params.id ?? '');
  const pluginId = String(req.params.pluginId ?? '');
  try {
    await resetDevicePluginSettings(deviceId, pluginId);
    const view = await getDevicePluginOptions(deviceId, pluginId);
    res.status(200).json(view);
  } catch (err) {
    if (sendAssignmentError(res, err)) return;
    const e = err as { status?: number; message?: string };
    res.status(e.status ?? 500).json({ error: e.message ?? 'Internal server error' });
  }
});

router.get('/devices/:id/monitoring', requireAuth, requirePermission('devices:read'), requireDeviceAccess, async (req, res) => {
  const deviceId = String(req.params.id ?? '');

  const device = await db.query.devices.findFirst({
    where: (devices, { eq }) => eq(devices.id, deviceId),
  });
  if (!device) {
    res.status(404).json({ error: 'Device not found' });
    return;
  }

  // One snapshot per assigned plugin — each plugin reports independently.
  const assignments = await db.query.devicePlugins.findMany({
    where: (rows, { eq }) => eq(rows.deviceId, deviceId),
    orderBy: [desc(schema.devicePlugins.createdAt)],
  });

  const snapshots = await Promise.all(
    assignments.map(async (a) => {
      const telemetry = await dbTelemetry.query.telemetry.findFirst({
        where: and(eq(schema.telemetry.deviceId, deviceId), eq(schema.telemetry.pluginId, a.pluginId)),
        orderBy: [desc(schema.telemetry.collectedAt)],
      });
      if (!telemetry) {
        return { pluginId: a.pluginId, collectedAt: null, health: 'unknown', metrics: {}, metricDescriptors: [] };
      }
      const descriptors = telemetry.metricDescriptors
        ? (typeof telemetry.metricDescriptors === 'string'
            ? JSON.parse(telemetry.metricDescriptors)
            : telemetry.metricDescriptors)
        : [];
      return {
        pluginId: a.pluginId,
        collectedAt: telemetry.collectedAt,
        health: telemetry.health,
        // Plugin-reported reasons for this snapshot's non-ok health (null when healthy).
        healthReasons: parseHealthReasonsField(telemetry.healthReasons),
        metrics: typeof telemetry.metrics === 'string' ? JSON.parse(telemetry.metrics) : telemetry.metrics,
        metricDescriptors: descriptors,
      };
    })
  );

  // Overall device health = worst-wins across assignments.
  const order: Record<string, number> = { ok: 0, degraded: 1, unknown: 2, critical: 3 };
  const health = snapshots.reduce(
    (worst, s) => ((order[s.health] ?? 2) > (order[worst] ?? 2) ? s.health : worst),
    'unknown'
  );

  res.status(200).json({ deviceId, health, healthReasons: parseHealthReasonsField(device.healthReasons), snapshots });
});

// GET /devices/:id/state - LIVE device state from one assigned plugin's
// `GET /state` endpoint (capability 'deviceState'). The webapp's per-device
// Config page renders this verbatim: sections of items (ports with live states,
// interfaces, ZFS pools) + context-aware action references. The broker is
// generic — it only resolves credentials and validates advertised action ids
// against the plugin's persisted catalog (see deviceState.ts).
router.get('/devices/:id/state', requireAuth, requirePermission('devices:read'), requireDeviceAccess, async (req, res) => {
  const deviceId = String(req.params.id ?? '');
  const pluginId = typeof req.query.pluginId === 'string' ? req.query.pluginId : '';

  try {
    // No explicit plugin → the device's primary assignment.
    const effectivePluginId = await resolvePrimaryAssignment(deviceId, pluginId);
    if (!effectivePluginId) {
      res.status(400).json({ error: 'Device has no plugin assignment' });
      return;
    }

    const result = await fetchDeviceState(deviceId, effectivePluginId);
    res.status(200).json({ deviceId, ...result });
  } catch (err) {
    if (err instanceof DeviceStateError) {
      res.status(err.status).json({ error: err.message });
      return;
    }
    const e = err as { status?: number; message?: string };
    res.status(e.status ?? 500).json({ error: e.message ?? 'Internal server error' });
  }
});

// GET /devices/:id/probe - LIVE short-cycle telemetry from one assigned
// plugin's POST /probe endpoint (capability 'probe'). The webapp polls this on
// demand (1–5 s) for data too slow/heavy for the background /monitoring worker
// — e.g. per-container CPU/RAM/I-O. Query params: keys (comma-separated probe
// keys to collect; absent = plugin default), names (comma-separated container
// selection for state-style keys; absent = full collection), pluginId
// (default = primary). The broker is generic (see deviceProbe.ts) — it resolves
// credentials and forwards verbatim, never interpreting metric content or
// writing to the DB.
router.get('/devices/:id/probe', requireAuth, requirePermission('devices:read'), requireDeviceAccess, async (req, res) => {
  const deviceId = String(req.params.id ?? '');
  const pluginId = typeof req.query.pluginId === 'string' ? req.query.pluginId : '';
  const keysRaw = typeof req.query.keys === 'string' ? req.query.keys : Array.isArray(req.query.keys) ? (req.query.keys as string[]).join(',') : '';
  const keys = keysRaw.split(',').map((k) => k.trim()).filter(Boolean);
  const namesRaw = typeof req.query.names === 'string' ? req.query.names : Array.isArray(req.query.names) ? (req.query.names as string[]).join(',') : '';
  const names = namesRaw.split(',').map((n) => n.trim()).filter(Boolean);

  try {
    // No explicit plugin → the device's primary assignment.
    const effectivePluginId = await resolvePrimaryAssignment(deviceId, pluginId);
    if (!effectivePluginId) {
      res.status(400).json({ error: 'Device has no plugin assignment' });
      return;
    }

    const result = await fetchDeviceProbe(deviceId, effectivePluginId, keys, names.length > 0 ? names : undefined);
    res.status(200).json({ deviceId, ...result });
  } catch (err) {
    if (err instanceof DeviceProbeError) {
      res.status(err.status).json({ error: err.message });
      return;
    }
    const e = err as { status?: number; message?: string };
    res.status(e.status ?? 500).json({ error: e.message ?? 'Internal server error' });
  }
});

// POST /devices/:id/quick-action - resolve ONE kind:'url' quick action for a
// device's assignment into the management web-UI URL. The Devices page "Device
// Actions" column calls this when the user clicks a url-kind shortcut; the plugin
// owns all URL knowledge (scheme, path + its configured `webUiPort` option, which
// rides in via per-device settings). Body: { actionId, pluginId? } — no explicit
// plugin = the assignment that advertised the quick action. Gated on devices:read
// (opening a web UI is a read; it transmits NO credentials to the browser).
router.post('/devices/:id/quick-action', requireAuth, requirePermission('devices:read'), requireDeviceAccess, async (req, res) => {
  const deviceId = String(req.params.id ?? '');
  const body = (req.body ?? {}) as Record<string, unknown>;
  const actionId = typeof body.actionId === 'string' ? body.actionId : '';
  if (!actionId) {
    res.status(400).json({ error: '"actionId" is required' });
    return;
  }

  // Resolve the assignment that owns this quick action. An explicit pluginId wins;
  // otherwise find the assigned plugin whose persisted quickActions list contains
  // the id (a device can have several plugins, each with its own shortcuts).
  let pluginId = typeof body.pluginId === 'string' ? body.pluginId : '';
  if (!pluginId) {
    const assignments = await db.query.devicePlugins.findMany({ where: eq(schema.devicePlugins.deviceId, deviceId) });
    const pluginIds = Array.from(new Set(assignments.map((a) => a.pluginId)));
    let found = false;
    for (const candidatePluginId of pluginIds) {
      const row = await db.query.plugins.findFirst({ where: eq(schema.plugins.id, candidatePluginId) });
      if (!row?.quickActions) continue;
      try {
        const list = JSON.parse(row.quickActions);
        if (Array.isArray(list) && list.some((q) => q && typeof q === 'object' && (q as Record<string, unknown>).id === actionId)) {
          pluginId = candidatePluginId;
          found = true;
          break;
        }
      } catch {
        /* malformed cache — skip */
      }
    }
    if (!found) {
      res.status(400).json({ error: `No assigned plugin advertises quick action "${actionId}"` });
      return;
    }
  }

  const out = await resolveDeviceQuickActionUrl(deviceId, pluginId, actionId);
  if (!out.ok) {
    res.status(502).json({ error: out.error ?? 'Quick-action resolution failed' });
    return;
  }
  res.status(200).json({ deviceId, url: out.url });
});

// POST /devices/:id/filesystem - one file operation on a device's filesystem,
// brokered to the assigned plugin's POST /filesystem endpoint (capability
// 'filesystem'). The webapp's Storage page browses dataset contents and the
// Containers page browses container volume mounts through this ONE route. Body:
//   { op, path?, targetPath?, contentBase64?, parents?, context? }
// `context` names WHAT to browse (a dataset or a container volume); the plugin maps
// it onto an SFTP root and confines every path to it. Gated on devices:write — file
// ops mutate device state (and reads are only useful alongside them). The broker is
// generic (see deviceFilesystem.ts) — it resolves credentials + forwards verbatim.
router.post('/devices/:id/filesystem', requireAuth, requirePermission('devices:write'), requireDeviceAccess, async (req, res) => {
  const deviceId = String(req.params.id ?? '');
  const body = (req.body ?? {}) as Record<string, unknown>;

  // No explicit plugin → the device's primary assignment.
  const pluginId = await resolvePrimaryAssignment(deviceId, typeof body.pluginId === 'string' ? body.pluginId : '');
  if (!pluginId) {
    res.status(400).json({ error: 'Device has no plugin assignment' });
    return;
  }

  const op = typeof body.op === 'string' ? (body.op as FilesystemOp) : '';
  if (!op) {
    res.status(400).json({ error: 'Missing "op" in request body' });
    return;
  }

  // Resolve WHICH credential this file session uses (the user's personal-secret
  // area) — same contract as the console route. `secretId` = explicit pick from the
  // webapp's picker; absent = auto-use or a 409 telling the client to prompt.
  let sessionSecretId: string | undefined;
  try {
    const requestedSecretId = typeof body.secretId === 'string' && body.secretId ? body.secretId : undefined;
    sessionSecretId = await resolveSessionCredential(req.user!.sub, deviceId, 'filesystem', requestedSecretId);
  } catch (err) {
    if (err instanceof SessionCredentialError) {
      res.status(err.status).json({
        error: err.message,
        ...(err.code ? { code: err.code } : {}),
        ...(err.candidates ? { candidates: err.candidates } : {}),
      });
      return;
    }
    throw err;
  }

  try {
    const result = await performFilesystemOp(
      deviceId,
      pluginId,
      op,
      {
        path: typeof body.path === 'string' ? body.path : undefined,
        targetPath: typeof body.targetPath === 'string' ? body.targetPath : undefined,
        contentBase64: typeof body.contentBase64 === 'string' ? body.contentBase64 : undefined,
        parents: typeof body.parents === 'boolean' ? body.parents : undefined,
        context: body.context && typeof body.context === 'object' ? (body.context as Record<string, unknown>) : undefined,
      },
      sessionSecretId
    );
    res.status(200).json({ deviceId, ...result });
  } catch (err) {
    if (err instanceof DeviceFilesystemError) {
      res.status(err.status).json({ error: err.message });
      return;
    }
    const e = err as { status?: number; message?: string };
    res.status(e.status ?? 500).json({ error: e.message ?? 'Internal server error' });
  }
});

// POST /devices/:id/console - mint a short-lived, single-use CONSOLE TICKET
// for an interactive SSH terminal (capability 'sshConsole'). This is the ONLY
// authenticated step of the console flow — browsers cannot set headers on a
// WebSocket upgrade, so the ticket itself becomes the bearer credential for the
// WS path below. Authorization happens HERE: JWT + devices:write + the plugin's
// 'sshConsole' capability (resolveConsoleTarget throws 501 when absent). The webapp
// then opens GET /devices/:id/console/ws?ticket=… and gets a full xterm.js session.
router.post('/devices/:id/console', requireAuth, requirePermission('devices:write'), requireDeviceAccess, async (req, res) => {
  const deviceId = String(req.params.id ?? '');
  const body = (req.body ?? {}) as Record<string, unknown>;

  try {
    // Resolves the assignment + checks the capability BEFORE minting — a ticket is
    // only ever issued for a target that can actually serve a console.
    const pluginId = typeof body.pluginId === 'string' ? body.pluginId : undefined;
    await resolveConsoleTarget(deviceId, pluginId);

    // Resolve WHICH credential this session uses (the user's personal-secret area).
    // `secretId` in the body = an explicit pick from the webapp's picker; absent =
    // auto-use (stored default / sole candidate) or a 409 telling the client to prompt.
    const requestedSecretId = typeof body.secretId === 'string' && body.secretId ? body.secretId : undefined;
    const sessionSecretId = await resolveSessionCredential(req.user!.sub, deviceId, 'console', requestedSecretId);

    const context = body.context && typeof body.context === 'object' ? (body.context as Record<string, unknown>) : undefined;
    const ticket = mintConsoleTicket(deviceId, pluginId, context, sessionSecretId);
    res.status(201).json({ deviceId, ticket });
  } catch (err) {
    if (err instanceof DeviceConsoleError) {
      res.status(err.status).json({ error: err.message });
      return;
    }
    if (err instanceof SessionCredentialError) {
      res.status(err.status).json({
        error: err.message,
        ...(err.code ? { code: err.code } : {}),
        ...(err.candidates ? { candidates: err.candidates } : {}),
      });
      return;
    }
    const e = err as { status?: number; message?: string };
    res.status(e.status ?? 500).json({ error: e.message ?? 'Internal server error' });
  }
});

// GET /devices/:id/session-credentials?purpose=console|filesystem - the
// caller's eligible session credentials for this device + purpose, ordered by their
// stored preference, plus which one would be auto-used (defaultSecretId; null = the
// client must prompt). Drives the webapp's credential picker. Gated like the
// console/filesystem routes themselves (devices:write) — it only ever lists secrets
// the caller is allowed to use for live sessions on this device.
router.get('/devices/:id/session-credentials', requireAuth, requirePermission('devices:write'), requireDeviceAccess, async (req, res) => {
  const deviceId = String(req.params.id ?? '');
  const purpose = typeof req.query.purpose === 'string' ? req.query.purpose : '';
  if (purpose !== 'console' && purpose !== 'filesystem') {
    res.status(400).json({ error: '"purpose" must be "console" or "filesystem"' });
    return;
  }

  try {
    const options = await getSessionCredentialOptions(req.user!.sub, deviceId, purpose as SessionPurpose);
    res.status(200).json({ deviceId, ...options });
  } catch (err) {
    const e = err as { status?: number; message?: string };
    res.status(e.status ?? 500).json({ error: e.message ?? 'Internal server error' });
  }
});

// PUT /devices/:id/session-credentials - store the caller's ORDERED preference
// for a device+purpose ({ purpose, secretIds }). First entry = auto-used default;
// the rest stay available. Non-eligible ids are dropped silently (stale-proof).
router.put('/devices/:id/session-credentials', requireAuth, requirePermission('devices:write'), requireDeviceAccess, async (req, res) => {
  const deviceId = String(req.params.id ?? '');
  const body = (req.body ?? {}) as Record<string, unknown>;
  const purpose = typeof body.purpose === 'string' ? body.purpose : '';
  if (purpose !== 'console' && purpose !== 'filesystem') {
    res.status(400).json({ error: '"purpose" must be "console" or "filesystem"' });
    return;
  }

  try {
    const candidates = await setSessionCredentialPreference(req.user!.sub, deviceId, purpose as SessionPurpose, readStringArray(body.secretIds));
    res.status(200).json({ deviceId, purpose, secretIds: candidates.map((c) => c.id), candidates });
  } catch (err) {
    if (err instanceof SessionCredentialError) {
      res.status(err.status).json({ error: err.message });
      return;
    }
    const e = err as { status?: number; message?: string };
    res.status(e.status ?? 500).json({ error: e.message ?? 'Internal server error' });
  }
});

// NOTE: the console WebSocket PROXY (GET /devices/:id/console/ws?ticket=…) is NOT an
// express route — WS upgrades bypass express entirely. It lives in consoleProxy.ts
// and is attached to the HTTP server's 'upgrade' event in index.ts. The single-use
// ticket minted above IS its credential: browsers cannot set headers on a WS upgrade,
// so the ticket proves "this user already passed JWT + devices:write + capability
// checks for exactly this device/assignment".

// GET /devices/:id/ports - Normalized port inventory (device_ports table)
// for this device across all plugins. Fed by the telemetry worker from each
// plugin's `metrics['ports']` array — upserted per poll, deleted-on-absent.
router.get('/devices/:id/ports', requireAuth, requirePermission('devices:read'), requireDeviceAccess, async (req, res) => {
  const deviceId = String(req.params.id ?? '');

  const device = await db.query.devices.findFirst({ where: eq(schema.devices.id, deviceId) });
  if (!device) {
    res.status(404).json({ error: 'Device not found' });
    return;
  }

  const rows = await db.query.devicePorts.findMany({
    where: eq(schema.devicePorts.deviceId, deviceId),
    orderBy: [asc(schema.devicePorts.pluginId), asc(schema.devicePorts.name)],
  });

  res.status(200).json({
    deviceId,
    ports: rows.map((r) => ({
      pluginId: r.pluginId,
      name: r.name,
      status: r.status,
      speed: r.speed ?? undefined,
      duplex: r.duplex ?? undefined,
      vlanId: r.vlanId ?? undefined,
      poe: r.poe ?? undefined,
      extra: r.extra ? (typeof r.extra === 'string' ? JSON.parse(r.extra) : r.extra) : {},
      collectedAt: r.collectedAt,
    })),
  });
});

// --- Port roles (user-assigned uplink/trunk markers) ---------------------------------
// Persistent per device+plugin+port. Complements the LIVE trunk detection from
// preflight — a marked-uplink port is always offered in the rollout dialog's
// "Uplinks" quick-select even when the live probe cannot see multi-VLAN tagging.

type PortRole = 'uplink' | 'trunk';
const PORT_ROLES: PortRole[] = ['uplink', 'trunk'];

// GET /devices/:id/port-roles?pluginId=… — all roles for one device (optionally scoped to a plugin).
router.get('/devices/:id/port-roles', requireAuth, requirePermission('devices:read'), requireDeviceAccess, async (req, res) => {
  const deviceId = String(req.params.id ?? '');
  const device = await db.query.devices.findFirst({ where: eq(schema.devices.id, deviceId) });
  if (!device) {
    res.status(404).json({ error: 'Device not found' });
    return;
  }
  const pluginId = typeof req.query.pluginId === 'string' ? (req.query.pluginId as string) : null;
  const rows = await db.query.devicePortRoles.findMany({
    where: pluginId
      ? and(eq(schema.devicePortRoles.deviceId, deviceId), eq(schema.devicePortRoles.pluginId, pluginId))
      : eq(schema.devicePortRoles.deviceId, deviceId),
    orderBy: [asc(schema.devicePortRoles.pluginId), asc(schema.devicePortRoles.portName)],
  });
  res.status(200).json({
    deviceId,
    roles: rows.map((r) => ({ pluginId: r.pluginId, portName: r.portName, role: r.role as PortRole, note: r.note ?? undefined })),
  });
});

// PUT /devices/:id/port-roles — set or clear ONE port's role.
// Body: { pluginId, portName, role: 'uplink' | 'trunk' | null }
router.put('/devices/:id/port-roles', requireAuth, requirePermission('devices:write'), requireDeviceAccess, async (req, res) => {
  const deviceId = String(req.params.id ?? '');
  const device = await db.query.devices.findFirst({ where: eq(schema.devices.id, deviceId) });
  if (!device) {
    res.status(404).json({ error: 'Device not found' });
    return;
  }
  const body = (req.body ?? {}) as Record<string, unknown>;
  const pluginId = typeof body.pluginId === 'string' ? body.pluginId : '';
  const portName = typeof body.portName === 'string' ? body.portName.trim() : '';
  const role = body.role === null ? null : (typeof body.role === 'string' ? body.role : '');
  if (!pluginId || !portName) {
    res.status(400).json({ error: 'pluginId and portName are required' });
    return;
  }
  if (role !== null && !(PORT_ROLES as string[]).includes(role)) {
    res.status(400).json({ error: `role must be one of ${PORT_ROLES.join(', ')} or null` });
    return;
  }

  const existing = await db.query.devicePortRoles.findFirst({
    where: and(eq(schema.devicePortRoles.deviceId, deviceId), eq(schema.devicePortRoles.pluginId, pluginId), eq(schema.devicePortRoles.portName, portName)),
  });
  if (role === null) {
    // Clear — delete the row when present.
    if (existing) await db.delete(schema.devicePortRoles).where(eq(schema.devicePortRoles.id, existing.id));
  } else if (existing) {
    await db.update(schema.devicePortRoles).set({ role: role as PortRole }).where(eq(schema.devicePortRoles.id, existing.id));
  } else {
    await db.insert(schema.devicePortRoles).values({ id: uuidv4(), deviceId, pluginId, portName, role: role as PortRole, createdAt: new Date().toISOString() });
  }

  res.status(200).json({ deviceId, pluginId, portName, role });
});

// GET /devices/:id/telemetry - Recent telemetry history (for plot metrics).
router.get('/devices/:id/telemetry', requireAuth, requirePermission('devices:read'), requireDeviceAccess, async (req, res) => {
  const deviceId = String(req.params.id ?? '');
  const limit = Math.min(Number(req.query.limit ?? 30) || 30, 200);

  const device = await db.query.devices.findFirst({
    where: (devices, { eq }) => eq(devices.id, deviceId),
  });
  if (!device) {
    res.status(404).json({ error: 'Device not found' });
    return;
  }

  const rows = await dbTelemetry.query.telemetry.findMany({
    where: (telemetry, { eq }) => eq(telemetry.deviceId, deviceId),
    orderBy: [desc(schema.telemetry.collectedAt)],
    limit,
  });

  // Oldest → newest for plotting; each row carries its plugin so the webapp
  // can group history per assignment.
  const history = rows
    .slice()
    .reverse()
    .map((r) => ({
      collectedAt: r.collectedAt,
      health: r.health,
      metrics: typeof r.metrics === 'string' ? JSON.parse(r.metrics) : r.metrics,
      pluginId: r.pluginId ?? undefined,
    }));

  res.status(200).json({ deviceId, history });
});

// POST /devices/refresh - Force an immediate re-poll of one or more devices.
// Bypasses the staggered scheduling windows (metrics AND inventory), so both
// live metrics and the cross-device inventory tables refresh right away — the
// diagnostic path for "is this device reachable NOW?". Requires devices:write
// because it triggers real plugin calls with the device's credentials.
router.post('/devices/refresh', requireAuth, requirePermission('devices:write'), async (req, res) => {
  const body = req.body ?? {};
  // Accept { deviceIds: [...] } or a bare array of ids.
  let rawIds: unknown = Array.isArray(body) ? body : body.deviceIds;
  if (!Array.isArray(rawIds)) {
    res.status(400).json({ error: '"deviceIds" must be an array of device id strings' });
    return;
  }
  let ids = rawIds.filter((v): v is string => typeof v === 'string' && v.trim() !== '').map((v) => v.trim());
  if (ids.length === 0) {
    res.status(400).json({ error: '"deviceIds" must contain at least one device id' });
    return;
  }

  // Device-level access control: scoped callers may only refresh their own
  // devices — out-of-scope ids are dropped silently (they would be "unknown"
  // to them anyway, and listing them would leak existence).
  const allowed = await allowedDeviceIds(req);
  if (allowed !== null) {
    ids = ids.filter((id) => allowed.has(id));
    if (ids.length === 0) {
      res.status(200).json({ results: [] });
      return;
    }
  }

  try {
    const results = await forceRefreshDevices(ids);
    res.status(200).json({ results });
  } catch (err) {
    const e = err as { status?: number; message?: string };
    res.status(e.status ?? 500).json({ error: e.message ?? 'Internal server error' });
  }
});

export default router;
