import { Bonjour } from 'bonjour-service';
import { eq } from 'drizzle-orm';
import { db, backfillAdminRole, backfillAdminPermissions, recordPermissionSources } from '../db';
import * as schema from '../db/schema';
import { diffDeclaredPermissions, collectDeclaredPermissions } from '../auth/permissions';
import { probePluginEndpoint, removePluginTransport, setPluginTransport } from '../utils/pluginHttp';
import type { PluginOptionDescriptor } from '../types/pluginOptions';
import type { DeviceModelEntry } from '../types/deviceModels';
import type {
  DeviceSupport,
  DeviceSupportProfile,
  SupportCapabilityGrant,
  SupportCondition,
  SupportIntentGrant,
} from '../types/deviceSupport';
import { CredentialSlotDescriptor, normalizeCredentialSlots } from '../types/credentialSlots';
import { normalizeWorkloadAccessDescriptor } from '../types/workloadAccess';
import type { PluginDiagnosticsDescriptor, WorkloadAccessDescriptor } from '@unm/plugin-sdk';
import { getEffectiveSettingValue } from '../systemSettings';
import { registerWorkerTrigger, unregisterWorkerTrigger } from '../workers/trigger';
import { setWorkerSchedule, trackBeat } from '../workers/stats';
import { normalizeAutomationTemplates } from '../automations/templates';
import type { AutomationTemplate } from '../automations/templates';
import { parseHealthCheckDescriptors } from '../deviceHealthRules';

/**
 * Self-describing identity that every plugin MUST expose, either via its
 * `/discover` endpoint (HTTP polling) or via mDNS TXT records (DNS-SD).
 * The `uuid` is the single source of truth that identifies a plugin and is
 * used as the primary key in the `plugins` table.
 */
export interface PluginIdentity {
  uuid: string;
  name: string;
  /** Short human-readable description for the webapp's plugin catalog picker (absent when undeclared). */
  description?: string;
  version: string;
  vendors: string[];
  capabilities: string[];
  endpoint: string;
  authType: string;
  /** Build tag baked into the image at CI build time (branch/release); empty for local builds. */
  buildTag?: string;
  /** Metric descriptors declared by the plugin (drives webapp visualization). */
  metrics?: unknown[];
  /** Diagnostics descriptor declared by a capability-'diagnostics' plugin —
   * which device-originated tests it can run and with which per-type limits
   * (cached verbatim in plugins.diagnosticsDescriptor). */
  diagnostics?: PluginDiagnosticsDescriptor;
  /** Workload-access descriptor declared by a capability-'workloadAccess'
   * plugin — which app-observability primitives (resolve/logs/files/exec) it
   * can serve for containerized workloads (cached verbatim in
   * plugins.workloadAccessDescriptor). */
  workloadAccess?: WorkloadAccessDescriptor;
  /** Option descriptors declared by the plugin (drives the settings form + API-side persistence/validation). */
  options?: PluginOptionDescriptor[];
  /** Action catalog declared by the plugin (drives plan creation in the webapp). */
  actions?: unknown[];
  /** Quick actions for the Devices page "Device Actions" column (see types/quickActions.ts). */
  quickActions?: unknown[];
  /** Icon path relative to the plugin root (e.g. "/icons/lancom.svg"); proxied via GET /plugins/:id/icon. */
  iconUrl?: string | null;
  /** Supported device model catalog (drives Model/Firmware dropdowns in the webapp). Absent = no catalog. */
  deviceModels?: DeviceModelEntry[];
  /** Additional named credential slots beyond the primary secret (see types/credentialSlots.ts). */
  credentialSlots?: CredentialSlotDescriptor[];
  /** Device support metadata — license/help/docs + supported-device matrix (see types/deviceSupport.ts). */
  deviceSupport?: DeviceSupport;
  /** Ready-made automation rule drafts advertised in /discover (validated at normalization). */
  automationTemplates?: AutomationTemplate[];
  /** Notification channel catalog of a notification-sender plugin (validated at normalization). */
  notificationChannels?: unknown[];
  /** Per-device health-check catalog declared by the plugin (drives device
   *  health overrides; sanitized by parseHealthCheckDescriptors at persistence). */
  healthChecks?: unknown[];
  /** mTLS state — true when this discovery pass reached the plugin over https. */
  tlsLive?: boolean;
}

/**
 * Defensively normalizes a raw `deviceModels` array from /discover: keeps only
 * entries with non-empty string vendor + model, coerces iconPath/firmwareVersions
 * to the expected shapes, and drops malformed items instead of failing discovery.
 */
function normalizeDeviceModels(raw: unknown): DeviceModelEntry[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  const out: DeviceModelEntry[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object') continue;
    const e = item as Record<string, unknown>;
    if (typeof e.vendor !== 'string' || e.vendor.trim() === '') continue;
    if (typeof e.model !== 'string' || e.model.trim() === '') continue;
    const entry: DeviceModelEntry = { vendor: e.vendor.trim(), model: e.model.trim() };
    if (typeof e.iconPath === 'string' && e.iconPath.trim() !== '') entry.iconPath = e.iconPath.trim();
    // Suggested topology layer for this model — passed through as-is when a
    // non-empty string. Deliberately NOT validated against the network_layers
    // table here: layers may be added later, and resolution is lazy at
    // topology-build time (an unknown id simply falls back to the heuristic).
    if (typeof e.defaultLayerId === 'string' && e.defaultLayerId.trim() !== '') entry.defaultLayerId = e.defaultLayerId.trim();
    if (Array.isArray(e.firmwareVersions)) {
      const versions = e.firmwareVersions.filter((v): v is string => typeof v === 'string' && v.trim() !== '').map((v) => v.trim());
      if (versions.length > 0) entry.firmwareVersions = versions;
    }
    out.push(entry);
  }
  return out.length > 0 ? out : undefined;
}

/** Keeps only safe relative paths (no scheme, no traversal) — for doc/license file refs. */
function safeAssetPath(raw: unknown): string | undefined {
  if (typeof raw !== 'string' || raw.trim() === '') return undefined;
  const p = raw.trim();
  if (/^[a-z][a-z0-9+.-]*:/i.test(p) || p.startsWith('//') || p.includes('..')) return undefined;
  return p.startsWith('/') ? p.slice(1) : p;
}

function strArray(raw: unknown): string[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  const out = raw.filter((v): v is string => typeof v === 'string' && v.trim() !== '').map((v) => (v as string).trim());
  return out.length > 0 ? out : undefined;
}

function strOrNull(raw: unknown): string | undefined {
  if (typeof raw !== 'string' || raw.trim() === '') return undefined;
  return raw.trim();
}

/**
 * Defensively normalizes a raw `notificationChannels` catalog from /discover:
 * keeps only entries with a non-empty string type + label and a fields array,
 * coerces each field to the expected shape (dropping malformed ones), and drops
 * duplicate channel types. Returns undefined when nothing valid remains — an
 * invalid catalog must never fail discovery.
 */
function normalizeNotificationChannels(raw: unknown): unknown[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  const out: unknown[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    if (!item || typeof item !== 'object') continue;
    const e = item as Record<string, unknown>;
    const type = strOrNull(e.type);
    const label = strOrNull(e.label);
    if (!type || !label || seen.has(type)) continue;
    const fields: unknown[] = [];
    if (Array.isArray(e.fields)) {
      for (const f of e.fields) {
        if (!f || typeof f !== 'object') continue;
        const fe = f as Record<string, unknown>;
        const name = strOrNull(fe.name);
        const flabel = strOrNull(fe.label);
        const input = ['text', 'number', 'select', 'boolean'].includes(String(fe.input)) ? String(fe.input) : undefined;
        if (!name || !flabel || !input) continue;
        const field: Record<string, unknown> = { name, label: flabel, input };
        if (fe.required === true) field.required = true;
        const options = strArray(fe.options);
        if (options && input === 'select') field.options = options;
        const placeholder = strOrNull(fe.placeholder);
        if (placeholder) field.placeholder = placeholder;
        fields.push(field);
      }
    }
    seen.add(type);
    const entry: Record<string, unknown> = { type, label, fields };
    const description = strOrNull(e.description);
    if (description) entry.description = description;
    const secretTypes = strArray(e.secretTypes);
    if (secretTypes) entry.secretTypes = secretTypes;
    out.push(entry);
  }
  return out.length > 0 ? out : undefined;
}

/** Normalizes one gating condition object, dropping empty fields. */
function normalizeCondition(raw: unknown): SupportCondition | undefined {
  if (!raw || typeof raw !== 'object') return undefined;
  const c = raw as Record<string, unknown>;
  const out: SupportCondition = {};
  const feats = strArray(c.requiresFeatures);
  const slots = strArray(c.requiredSlots);
  const minFw = strOrNull(c.minFirmware);
  const maxFw = strOrNull(c.maxFirmware);
  if (feats) out.requiresFeatures = feats;
  if (slots) out.requiredSlots = slots;
  if (minFw) out.minFirmware = minFw;
  if (maxFw) out.maxFirmware = maxFw;
  return Object.keys(out).length > 0 ? out : undefined;
}

/** Normalizes a capability grant ({ name, label?, conditions? }). */
function normalizeCapabilityGrant(raw: unknown): SupportCapabilityGrant | undefined {
  if (!raw || typeof raw !== 'object') return undefined;
  const g = raw as Record<string, unknown>;
  const id = strOrNull(g.name);
  if (!id) return undefined;
  const out: SupportCapabilityGrant = { name: id };
  const label = strOrNull(g.label);
  if (label) out.label = label;
  const cond = normalizeCondition(g.conditions);
  if (cond) out.conditions = cond;
  return out;
}

/** Normalizes an intent grant ({ actionId, label?, conditions? }). */
function normalizeIntentGrant(raw: unknown): SupportIntentGrant | undefined {
  if (!raw || typeof raw !== 'object') return undefined;
  const g = raw as Record<string, unknown>;
  const id = strOrNull(g.actionId);
  if (!id) return undefined;
  const out: SupportIntentGrant = { actionId: id };
  const label = strOrNull(g.label);
  if (label) out.label = label;
  const cond = normalizeCondition(g.conditions);
  if (cond) out.conditions = cond;
  return out;
}

/**
 * Defensively normalizes a raw `deviceSupport` object from /discover: keeps
 * only well-formed fields, drops malformed profile/grant entries instead of
 * failing discovery. The API persists the normalized document verbatim —
 * evaluation against a device happens at read time (types/deviceSupport.ts).
 */
function normalizeDeviceSupport(raw: unknown): DeviceSupport | undefined {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return undefined;
  const d = raw as Record<string, unknown>;
  const out: DeviceSupport = {};

  // License — { name (required), url?, file? }.
  const lic = d.license;
  if (lic && typeof lic === 'object') {
    const l = lic as Record<string, unknown>;
    const name = strOrNull(l.name);
    if (name) {
      out.license = { name };
      const url = strOrNull(l.url);
      if (url) out.license.url = url;
      const file = safeAssetPath(l.file);
      if (file) out.license.file = file;
    }
  }

  const helpUrl = strOrNull(d.helpUrl);
  if (helpUrl) out.helpUrl = helpUrl;
  const docPath = safeAssetPath(d.docPath);
  if (docPath) out.docPath = docPath;

  // Default capabilities — grants effective on every device of this plugin.
  if (Array.isArray(d.defaultCapabilities)) {
    const caps = d.defaultCapabilities.map(normalizeCapabilityGrant).filter((g): g is SupportCapabilityGrant => !!g);
    if (caps.length > 0) out.defaultCapabilities = caps;
  }

  // Profiles — the support matrix; first match wins at evaluation time.
  const profiles: DeviceSupportProfile[] = [];
  if (Array.isArray(d.profiles)) {
    for (const p of d.profiles) {
      if (!p || typeof p !== 'object') continue;
      const pr = p as Record<string, unknown>;
      const entry: DeviceSupportProfile = { capabilities: [] };
      const vendor = strOrNull(pr.vendor);
      if (vendor) entry.vendor = vendor;
      const model = strOrNull(pr.model);
      if (model) entry.model = model;
      const minFw = strOrNull(pr.minFirmware);
      if (minFw) entry.minFirmware = minFw;
      const maxFw = strOrNull(pr.maxFirmware);
      if (maxFw) entry.maxFirmware = maxFw;
      const caps = Array.isArray(pr.capabilities)
        ? pr.capabilities.map(normalizeCapabilityGrant).filter((g): g is SupportCapabilityGrant => !!g)
        : [];
      if (caps.length === 0 && !vendor && !model) continue; // a profile must grant something or match something
      entry.capabilities = caps;
      const intents = Array.isArray(pr.intents)
        ? pr.intents.map(normalizeIntentGrant).filter((g): g is SupportIntentGrant => !!g)
        : [];
      if (intents.length > 0) entry.intents = intents;
      profiles.push(entry);
    }
  }
  if (profiles.length > 0) out.profiles = profiles;

  // A document with nothing useful in it is treated as absent.
  const hasContent = !!out.license || !!out.helpUrl || !!out.docPath || (out.defaultCapabilities?.length ?? 0) > 0 || profiles.length > 0;
  return hasContent ? out : undefined;
}

/** Normalizes a raw icon path: must be a relative path (no scheme, no ".."). */
function normalizeIconPath(raw: unknown): string | null {
  if (typeof raw !== 'string' || raw.trim() === '') return null;
  const p = raw.trim();
  if (/^[a-z][a-z0-9+.-]*:/i.test(p)) return null; // scheme like http: — reject
  if (p.includes('..')) return null; // path traversal — reject
  return p.startsWith('/') ? p : `/${p}`;
}

/**
 * Defensively normalizes a raw `quickActions` array from /discover: keeps only
 * entries with a non-empty string id + label and a known kind, coerces the
 * optional url.path to a string, and drops malformed items instead of failing
 * discovery. The API persists the list verbatim — validation against the plugin's
 * own catalog (kind 'action' → actionId must exist) happens at render time in the
 * webapp, not here.
 */
function normalizeQuickActions(raw: unknown): unknown[] | undefined {
  if (!Array.isArray(raw)) return undefined;
  const out: unknown[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object') continue;
    const e = item as Record<string, unknown>;
    if (typeof e.id !== 'string' || e.id.trim() === '') continue;
    if (typeof e.label !== 'string' || e.label.trim() === '') continue;
    if (e.kind !== 'url' && e.kind !== 'shell' && e.kind !== 'files' && e.kind !== 'action') continue;
    const entry: Record<string, unknown> = { id: e.id.trim(), label: e.label.trim(), kind: e.kind };
    if (typeof e.description === 'string' && e.description.trim() !== '') entry.description = e.description.trim();
    // Plugin-provided icon path — kept verbatim; the API icon proxy re-validates
    // it (scheme/traversal) when the webapp actually requests the image.
    if (typeof e.iconPath === 'string' && e.iconPath.trim() !== '') entry.iconPath = e.iconPath.trim();
    if (e.kind === 'url') {
      const urlObj = (e.url && typeof e.url === 'object' ? e.url : {}) as Record<string, unknown>;
      const path = typeof urlObj.path === 'string' ? urlObj.path.trim() : '';
      entry.url = path !== '' ? { path } : {};
    }
    if (e.kind === 'action') {
      if (typeof e.actionId !== 'string' || e.actionId.trim() === '') continue; // unusable without a target
      entry.actionId = e.actionId.trim();
      if (e.prefill && typeof e.prefill === 'object' && !Array.isArray(e.prefill)) entry.prefill = e.prefill;
    }
    out.push(entry);
  }
  return out.length > 0 ? out : undefined;
}

export interface DiscoveryOptions {
  /** Optional STATIC list of plugin HTTP endpoints to poll (legacy fallback for topologies where a plugin cannot reach the API at all). Plugins normally need no entry here — they self-register via POST /plugin/register and are picked up from the plugins table. */
  pollEndpoints?: string[];
  /** Returns the endpoints currently known from the plugins table (self-registered + previously discovered). Merged with `pollEndpoints` on every cycle, so a plugin that just registered is polled without any UNM-side config naming it. */
  seededEndpoints?: () => Promise<string[]>;
  /** Poll interval in milliseconds. Defaults to 60_000. */
  pollIntervalMs?: number;
  /** How long a plugin stays "registered" after its last successful discovery, in ms. Defaults to 5 minutes. */
  staleAfterMs?: number;
}

const DISCOVERY_SERVICE_TYPE = 'unm-plugin';
const DISCOVERY_POLL_TIMEOUT_MS = 3000;

/**
 * Standard scheduling options injected into EVERY plugin's option descriptors.
 * They drive the window-based telemetry dispatcher (workers/telemetry.ts):
 *   pollIntervalMs    — how often /monitoring is called for this plugin (ms);
 *   inventoryWindowMs — how often the slow/static collection runs (ms).
 * Injected API-side so no plugin code is needed; a plugin that declares its
 * own option with the same key wins (dedup below). No `default` on purpose:
 * unset = inherit the system setting, and effectiveValues only carries keys
 * with an explicit default or a stored override.
 */
const STANDARD_SCHEDULING_OPTIONS: PluginOptionDescriptor[] = [
  {
    key: 'pollIntervalMs',
    label: 'Poll interval (ms)',
    type: 'integer',
    min: 5_000,
    max: 3_600_000,
    description:
      'How often this plugin polls /monitoring for live metrics. Leave unset to inherit the system default (Workers page).',
  },
  {
    key: 'inventoryWindowMs',
    label: 'Inventory refresh window (ms)',
    type: 'integer',
    min: 30_000,
    max: 12 * 60 * 60_000,
    description:
      'How often the slow/static inventory collection runs (networks, hosts, routes, …). Leave unset to inherit the system default.',
  },
];

/** Merges the standard scheduling options into a plugin's declared options —
 * a plugin-declared option with the same key always wins. */
function withStandardOptions(options: PluginOptionDescriptor[] | undefined): PluginOptionDescriptor[] {
  const out = [...(options ?? [])];
  for (const std of STANDARD_SCHEDULING_OPTIONS) {
    if (!out.some((o) => o.key === std.key)) out.push(std);
  }
  return out;
}

function parseTxt(txt: Record<string, string> | undefined): Partial<PluginIdentity> {
  const raw = txt ?? {};
  const list = (v: string | undefined): string[] =>
    v ? v.split(',').map((s) => s.trim()).filter(Boolean) : [];

  return {
    uuid: raw.uuid,
    name: raw.name,
    version: raw.version,
    vendors: list(raw.vendors),
    capabilities: list(raw.capabilities),
    endpoint: raw.endpoint,
    authType: raw.authType,
  };
}

/** Raw /discover payload — everything optional until validated below. */
interface RawDiscover {
  uuid?: unknown;
  name?: unknown;
  description?: unknown;
  version?: unknown;
  vendors?: unknown;
  capabilities?: unknown;
  endpoint?: unknown;
  authType?: unknown;
  buildTag?: unknown;
  metrics?: unknown;
  diagnostics?: unknown;
  options?: unknown;
  actions?: unknown;
  quickActions?: unknown;
  iconUrl?: unknown;
  deviceModels?: unknown;
  credentialSlots?: unknown;
  deviceSupport?: unknown;
  automationTemplates?: unknown;
  notificationChannels?: unknown;
  healthChecks?: unknown;
}

/**
 * Normalizes a raw /discover payload into a PluginIdentity. Shared by the two
 * discovery paths: HTTP polling (fetchIdentity) and push-based self-registration
 * (POST /plugin/register — plugins POST their own /discover body). The `source`
 * endpoint is used when the payload carries no usable one of its own.
 */
export function normalizeDiscoverPayload(raw: RawDiscover, sourceEndpoint: string): PluginIdentity | null {
  if (!raw || typeof raw.uuid !== 'string' || raw.uuid.length === 0) return null;
  return {
    uuid: raw.uuid,
    name: typeof raw.name === 'string' ? raw.name : raw.uuid,
    // Catalog description — trimmed, dropped when empty (absent ≠ wipe).
    ...(typeof raw.description === 'string' && raw.description.trim() !== ''
      ? { description: raw.description.trim() }
      : {}),
    version: typeof raw.version === 'string' ? raw.version : 'unknown',
    vendors: Array.isArray(raw.vendors) ? (raw.vendors as string[]) : [],
    capabilities: Array.isArray(raw.capabilities) ? (raw.capabilities as string[]) : [],
    endpoint: typeof raw.endpoint === 'string' && raw.endpoint.length > 0 ? raw.endpoint : sourceEndpoint,
    authType: typeof raw.authType === 'string' ? raw.authType : 'none',
    buildTag: typeof raw.buildTag === 'string' && raw.buildTag.trim() !== '' ? raw.buildTag : undefined,
    metrics: Array.isArray(raw.metrics) ? raw.metrics : undefined,
    // Diagnostics descriptor — passed through as-is (the SDK's
    // validateDiagnosticsRequest gates it at execution time; discovery only
    // caches what the plugin advertises). Absent/non-object = no capability.
    diagnostics:
      raw.diagnostics && typeof raw.diagnostics === 'object'
        ? (raw.diagnostics as PluginDiagnosticsDescriptor)
        : undefined,
    // Standard scheduling options are injected for every plugin so the
    // Workers/Plugins settings UIs can tune per-plugin poll windows.
    options: withStandardOptions(Array.isArray(raw.options) ? (raw.options as PluginOptionDescriptor[]) : undefined),
    actions: Array.isArray(raw.actions) ? raw.actions : undefined,
    quickActions: normalizeQuickActions(raw.quickActions),
    iconUrl: normalizeIconPath(raw.iconUrl),
    deviceModels: normalizeDeviceModels(raw.deviceModels),
    credentialSlots: normalizeCredentialSlots(raw.credentialSlots),
    deviceSupport: normalizeDeviceSupport(raw.deviceSupport as DeviceSupport | undefined),
    automationTemplates: normalizeAutomationTemplates(raw.automationTemplates),
    notificationChannels: normalizeNotificationChannels(raw.notificationChannels),
    // Health-check catalog — passed through as-is; malformed entries are
    // dropped by parseHealthCheckDescriptors at persistence time (same-guard
    // idiom as metrics/actions: the raw array rides the identity, the guard
    // decides what is stored).
    healthChecks: Array.isArray(raw.healthChecks) ? raw.healthChecks : undefined,
  };
}

async function fetchIdentity(endpoint: string): Promise<PluginIdentity | null> {
  try {
    // Dual-transport probe (mTLS Stage 1): tries the registered transport
    // first, then the other — so a plugin that just swapped to TLS (or lost
    // its leaf) is re-detected within one poll cycle. The winning transport
    // updates the API's per-endpoint registry used by every outbound call.
    const { data: raw, transport } = await probePluginEndpoint<RawDiscover>(endpoint, '/discover', DISCOVERY_POLL_TIMEOUT_MS);
    setPluginTransport(endpoint, transport);
    const identity = normalizeDiscoverPayload(raw, endpoint);
    if (!identity) {
      // eslint-disable-next-line no-console
      console.warn(`[discovery] plugin at ${endpoint} did not return a uuid`);
      return null;
    }
    identity.tlsLive = transport === 'https';
    return identity;
  } catch (err) {
    // eslint-disable-next-line no-console
    console.warn(`[discovery] failed to fetch identity from ${endpoint}:`, (err as Error).message);
    return null;
  }
}

/**
 * Upserts a plugin identity into the plugins table. Exported so the internal
 * POST /plugin/register route (push-based self-registration) reuses exactly
 * the same persistence path as discovery polling — one code path, no drift.
 */
export async function upsertPluginIdentity(identity: PluginIdentity): Promise<void> {
  await upsertPlugin(identity);
}

/** Reads every distinct endpoint currently known from the plugins table. */
export async function registeredEndpoints(): Promise<string[]> {
  const rows = await db.query.plugins.findMany();
  return [...new Set(rows.map((r) => r.endpoint).filter((e): e is string => typeof e === 'string' && e.length > 0))];
}

async function upsertPlugin(identity: PluginIdentity): Promise<void> {
  const now = new Date().toISOString();
  const existing = await db.query.plugins.findFirst({
    where: (plugins, { eq }) => eq(plugins.id, identity.uuid),
  });

  // Endpoint-change detection (mTLS): if a plugin's advertised endpoint moved,
  // the registry entry for the OLD name is stale — evict it so a later return to
  // that name re-probes from scratch instead of trusting a dead transport. The
  // stored tlsLive is also reset: an mDNS TXT upsert carries no tlsLive, so
  // without this a rename seen via TXT would leave the old flag in place until
  // the next HTTP poll happened to flip it. (The NEW endpoint's transport is set
  // by fetchIdentity's probe just before this runs.)
  const endpointChanged = !!existing && existing.endpoint !== identity.endpoint;
  if (endpointChanged) {
    removePluginTransport(existing.endpoint);
    await db.update(schema.plugins).set({ tlsLive: false }).where(eq(schema.plugins.id, identity.uuid));
  }

  // Only overwrite the stored descriptors when this discovery source actually
  // carries them (the mDNS TXT path does not), so a metrics-less upsert never
  // wipes descriptors set by the HTTP polling path. Same guard for options.
  const hasMetrics = Array.isArray(identity.metrics) && identity.metrics.length > 0;
  const metricDescriptors = hasMetrics ? JSON.stringify(identity.metrics) : null;
  // Diagnostics descriptor: same guard — only overwrite when this discovery
  // source actually carries one (the mDNS TXT path does not), so a
  // diagnostics-less upsert never wipes the cached descriptor.
  const diagnosticsDescriptor = identity.diagnostics ? JSON.stringify(identity.diagnostics) : null;
  // Workload-access descriptor: same guard — only overwrite when this
  // discovery source actually carries one (the mDNS TXT path does not), so
  // a workloadAccess-less upsert never wipes the cached descriptor. The
  // descriptor is normalized first: a malformed advertisement (non-boolean
  // primitive) normalizes to null → nothing cached, nothing overwritten.
  const normalizedWorkloadAccess = identity.workloadAccess ? normalizeWorkloadAccessDescriptor(identity.workloadAccess) : null;
  const workloadAccessDescriptor = normalizedWorkloadAccess ? JSON.stringify(normalizedWorkloadAccess) : null;
  const hasOptions = Array.isArray(identity.options) && identity.options.length > 0;
  const optionDescriptors = hasOptions ? JSON.stringify(identity.options) : null;
  // Same guard: only overwrite the stored catalog when this discovery source
  // actually carries one, so a catalog-less upsert never wipes it.
  const hasActions = Array.isArray(identity.actions) && identity.actions.length > 0;
  const actionDescriptors = hasActions ? JSON.stringify(identity.actions) : null;
  // Quick actions: same guard — an empty/absent list must not wipe stored ones
  // (the mDNS TXT path carries none).
  const hasQuickActions = Array.isArray(identity.quickActions) && identity.quickActions.length > 0;
  const quickActionsJson = hasQuickActions ? JSON.stringify(identity.quickActions) : null;
  // Icon + device model catalog: same guard — the mDNS TXT path carries neither,
  // so a TXT upsert must never wipe values set by the HTTP polling path.
  const iconUrl = identity.iconUrl ?? null;
  const hasIcon = iconUrl !== null;
  const hasModels = Array.isArray(identity.deviceModels) && identity.deviceModels.length > 0;
  const deviceModelsJson = hasModels ? JSON.stringify(identity.deviceModels) : null;
  // Credential slots: same guard — the mDNS TXT path carries none, so a TXT
  // upsert must never wipe slot descriptors set by the HTTP polling path.
  const hasSlots = Array.isArray(identity.credentialSlots) && identity.credentialSlots.length > 0;
  const credentialSlotsJson = hasSlots ? JSON.stringify(identity.credentialSlots) : null;
  // Device support metadata: same guard — only overwrite when this discovery
  // source actually carries a document (the mDNS TXT path does not).
  const deviceSupportJson = identity.deviceSupport ? JSON.stringify(identity.deviceSupport) : null;
  // Automation templates: same guard — an absent/empty advertisement must never
  // wipe stored ones (the mDNS TXT path carries none). normalizeAutomationTemplates
  // already dropped invalid entries, so a non-undefined value is safe to store.
  const hasTemplates = Array.isArray(identity.automationTemplates) && identity.automationTemplates.length > 0;
  const automationTemplatesJson = hasTemplates ? JSON.stringify(identity.automationTemplates) : null;
  // Notification channel catalog: same guard — the mDNS TXT path carries none,
  // so a TXT upsert must never wipe the catalog set by the HTTP polling path.
  const hasChannels = Array.isArray(identity.notificationChannels) && identity.notificationChannels.length > 0;
  const notificationChannelsJson = hasChannels ? JSON.stringify(identity.notificationChannels) : null;
  // Per-device health-check catalog: same guard — persist ONLY when this
  // discovery source actually carries a non-empty descriptor array. Entries
  // are sanitized by parseHealthCheckDescriptors first (malformed dropped,
  // duplicates collapsed); an all-malformed array parses to [] and is treated
  // as "no catalog" (persist NULL, never store '[]'). A descriptor-less upsert
  // (the mDNS TXT path carries no catalog) must NEVER wipe one set by the
  // HTTP polling path — hence the conditional spread below (Review Focus 5).
  const parsedHealthChecks = parseHealthCheckDescriptors(identity.healthChecks);
  const hasHealthChecks = Array.isArray(identity.healthChecks) && identity.healthChecks.length > 0;
  const healthChecksJson = hasHealthChecks && parsedHealthChecks.length > 0 ? JSON.stringify(parsedHealthChecks) : null;
  // mTLS state: only the HTTP-polling path knows it (mDNS TXT carries none),
  // so an undefined value must never wipe what a probe established.
  const hasTlsLive = typeof identity.tlsLive === 'boolean';
  // Build tag: same guard — the mDNS TXT path carries none, and an image built
  // without UNM_BUILD_TAG (local/dev) advertises nothing; neither may wipe a
  // previously-stored tag.
  const hasBuildTag = typeof identity.buildTag === 'string' && identity.buildTag.length > 0;
  // Catalog description: same guard — only overwrite when this discovery source
  // actually carries one, so an undeclared value never wipes a stored one.
  const hasDescription = typeof identity.description === 'string' && identity.description.length > 0;

  if (existing) {
    await db
      .update(schema.plugins)
      .set({
        name: identity.name,
        ...(hasDescription ? { description: identity.description } : {}),
        version: identity.version,
        vendors: JSON.stringify(identity.vendors),
        capabilities: JSON.stringify(identity.capabilities),
        endpoint: identity.endpoint,
        authType: identity.authType,
        ...(hasMetrics ? { metricDescriptors } : {}),
        ...(identity.diagnostics ? { diagnosticsDescriptor } : {}),
        ...(normalizedWorkloadAccess ? { workloadAccessDescriptor } : {}),
        ...(hasOptions ? { optionDescriptors } : {}),
        ...(hasActions ? { actionDescriptors } : {}),
        ...(hasQuickActions ? { quickActions: quickActionsJson } : {}),
        ...(hasIcon ? { iconUrl } : {}),
        ...(hasModels ? { deviceModels: deviceModelsJson } : {}),
        ...(hasSlots ? { credentialSlots: credentialSlotsJson } : {}),
        ...(deviceSupportJson !== null ? { deviceSupport: deviceSupportJson } : {}),
        ...(automationTemplatesJson !== null ? { automationTemplates: automationTemplatesJson } : {}),
        ...(notificationChannelsJson !== null ? { notificationChannels: notificationChannelsJson } : {}),
        ...(healthChecksJson !== null ? { healthChecks: healthChecksJson } : {}),
        ...(hasBuildTag ? { buildTag: identity.buildTag } : {}),
        ...(hasTlsLive ? { tlsLive: identity.tlsLive ?? false } : {}),
        lastSeenAt: now,
      })
      .where(eq(schema.plugins.id, identity.uuid));
  } else {
    await db.insert(schema.plugins).values({
      id: identity.uuid,
      name: identity.name,
      description: hasDescription ? (identity.description as string) : null,
      version: identity.version,
      vendors: JSON.stringify(identity.vendors),
      capabilities: JSON.stringify(identity.capabilities),
      endpoint: identity.endpoint,
      authType: identity.authType,
      metricDescriptors,
      diagnosticsDescriptor,
      workloadAccessDescriptor,
      optionDescriptors,
      actionDescriptors,
      quickActions: quickActionsJson,
      iconUrl,
      deviceModels: deviceModelsJson,
      credentialSlots: credentialSlotsJson,
      deviceSupport: deviceSupportJson,
      automationTemplates: automationTemplatesJson,
      notificationChannels: notificationChannelsJson,
      healthChecks: healthChecksJson,
      buildTag: hasBuildTag ? identity.buildTag : null,
      ...(hasTlsLive ? { tlsLive: identity.tlsLive ?? false } : {}),
      createdAt: now,
      lastSeenAt: now,
    });
  }

  // Permission provenance (fine-grained RBAC, Task 1): record WHICH plugin
  // declared each permission id in this catalog, so a later plugin removal can
  // purge exactly its own grants (shared ids survive) and reinstalls start
  // fail-closed. identity.name is the value persisted into plugins.name above.
  // Best-effort: a DB hiccup here must never fail discovery — the startup
  // backfills remain the safety net for anything this misses.
  if (hasActions) {
    try {
      await recordPermissionSources(identity.uuid, identity.name, collectDeclaredPermissions(actionDescriptors!));
    } catch (err) {
      // eslint-disable-next-line no-console
      console.warn('[discovery] permission provenance recording failed (startup backfill will catch up):', err);
    }
  }

  // Discovery-time admin resync (ruling C8 addendum): when this upsert's action
  // catalog NEWLY declares permission ids, flow them into the built-in admin
  // role/user right now — no API restart needed. Guarded by the diff so routine
  // polls (unchanged catalog) never touch the roles/users tables. Best-effort:
  // a DB hiccup here must never fail discovery; the startup backfills remain
  // the safety net for anything this misses.
  const newlyDeclared = diffDeclaredPermissions(existing?.actionDescriptors ?? null, actionDescriptors);
  if (newlyDeclared.length > 0) {
    try {
      await backfillAdminRole();
      await backfillAdminPermissions();
      // eslint-disable-next-line no-console
      console.log(`[discovery] admin resync: ${newlyDeclared.length} new permission(s) flowed into the admin role/user`);
    } catch (err) {
      // eslint-disable-next-line no-console
      console.warn('[discovery] admin resync failed (startup backfill will catch up):', err);
    }
  }

  // eslint-disable-next-line no-console
  console.log(`[discovery] upserted plugin "${identity.name}" (${identity.uuid})`);
}

async function pollEndpoints(endpoints: string[]): Promise<void> {
  for (const endpoint of endpoints) {
    const identity = await fetchIdentity(endpoint);
    if (identity) {
      await upsertPlugin(identity);
    }
  }
}

/**
 * Starts plugin discovery. Two complementary mechanisms are used:
 *
 * 1. mDNS/DNS-SD browsing: plugins advertise themselves as `_unm-plugin._tcp`
 *    services. The API browses for them and upserts each one.
 * 2. HTTP polling fallback: mDNS multicast is often isolated on Docker bridge
 *    networks, so any plugin endpoints configured via `pollEndpoints` are
 *    also polled on an interval.
 *
 * Returns a cleanup function that stops both mechanisms.
 */
export function startPluginDiscovery(options: DiscoveryOptions = {}): () => void {
  const fallbackIntervalMs = options.pollIntervalMs ?? 60_000;
  const staticEndpoints = options.pollEndpoints ?? [];

  /** The full poll set for one cycle: the legacy static list + every endpoint
   *  currently known from the plugins table (self-registered or previously
   *  discovered). Deduped — a plugin present in both is polled once. */
  const collectEndpoints = async (): Promise<string[]> => {
    let seeded: string[] = [];
    if (options.seededEndpoints) {
      try {
        seeded = await options.seededEndpoints();
      } catch (err) {
        // DB hiccup — fall back to the static list for this cycle.
        console.warn('[discovery] could not read registered endpoints:', (err as Error).message);
      }
    }
    return [...new Set([...staticEndpoints, ...seeded])];
  };

  let bonjour: Bonjour | null = null;
  let browser: ReturnType<Bonjour['find']> | null = null;
  let pollTimer: ReturnType<typeof setTimeout> | null = null;
  let stopped = false;

  // mDNS browsing
  try {
    bonjour = new Bonjour();
    browser = bonjour.find({ type: DISCOVERY_SERVICE_TYPE }, (service) => {
      const identity: PluginIdentity = {
        uuid: service.txt?.uuid ?? service.name,
        name: service.txt?.name ?? service.name,
        version: service.txt?.version ?? 'unknown',
        vendors: parseTxt(service.txt).vendors ?? [],
        capabilities: parseTxt(service.txt).capabilities ?? [],
        endpoint: service.txt?.endpoint ?? `http://${service.host}:${service.port}`,
        authType: service.txt?.authType ?? 'none',
      };
      void upsertPlugin(identity);
    });
    // eslint-disable-next-line no-console
    console.log('[discovery] browsing mDNS for plugins...');
  } catch (err) {
    // eslint-disable-next-line no-console
    console.warn('[discovery] mDNS browsing unavailable, using polling only:', (err as Error).message);
  }

  const runPass = async (): Promise<void> => {
    const endpoints = await collectEndpoints();
    if (endpoints.length > 0) await pollEndpoints(endpoints);
  };

  // HTTP polling. The interval is re-read from Settings on every cycle
  // (self-rescheduling timer), so changing the discovery poll interval takes
  // effect without a restart. The endpoint set is RE-COLLECTED every cycle:
  // plugins self-register via POST /plugin/register and land in the plugins
  // table, so no UNM-side config ever needs to name them (the static list is
  // only a legacy fallback for push-less topologies).
  const scheduleNext = () => {
    if (stopped) return;
    void getEffectiveSettingValue('discoveryPollIntervalMs')
      .then((v) => Number(v) || fallbackIntervalMs)
      .catch(() => fallbackIntervalMs)
      .then((ms) => {
        setWorkerSchedule('discovery', ms); // exact next run for the Workers page
        pollTimer = setTimeout(async () => {
          await trackBeat('discovery', runPass).catch((err) => {
            // eslint-disable-next-line no-console
            console.warn('[discovery] pass failed:', (err as Error).message);
          });
          scheduleNext();
        }, ms);
      });
  };
  void trackBeat('discovery', runPass) // initial pass
    .catch((err) => {
      // eslint-disable-next-line no-console
      console.warn('[discovery] initial pass failed:', (err as Error).message);
    });
  scheduleNext();

  registerWorkerTrigger('discovery', () => trackBeat('discovery', runPass));

  return () => {
    stopped = true;
    unregisterWorkerTrigger('discovery');
    if (browser) browser.stop();
    if (bonjour) bonjour.destroy();
    if (pollTimer) clearTimeout(pollTimer);
  };
}
