import path from 'path';
import {
  Health,
  PluginOptionDescriptor,
  TtlCache,
  clampInt,
  collectDeviceCertificates,
  createPluginLogger,
  createPluginServer,
  errorDescriptor,
  isTransientTransportError,
  modelFirmwareDescriptors,
  parseProbeTarget,
  readSettings,
  resolveHttpsPort,
  resolveHttpPort,
  resolveSshPort,
  resolvePluginIdentity,
  stateHandler,
  createPinningGuard,
  quickActionHandler,
  buildWebUiUrl,
  StateRequestBody,
  CertificateRow,
  resolveUserPass,
  catalogFirmwareRow,
  type QuickAction,
  type AutomationTemplate,
  type HealthCheckResult,
} from '@unm/plugin-sdk';
import { MIKROTIK_SWOS_DEVICE_SUPPORT } from './deviceSupport';
import {
  MIKROTIK_SWOS_ADDRESS_CONFIGURED,
  MIKROTIK_SWOS_AUTHENTICATION,
  MIKROTIK_SWOS_COLLECTION,
  MIKROTIK_SWOS_CREDENTIALS,
  MIKROTIK_SWOS_DEVICE_IDENTIFICATION,
  MIKROTIK_SWOS_HEALTH_CHECK_CATALOG,
} from './healthChecks';
import { SwosClient, SwosAuthError } from './swosClient';
import { createPlatform } from './swosPlatform';
import { DEFAULT_OPTIONS, MonitoringResult, SwosOptions, buildDescriptors, buildMetrics, getMonitoring } from './monitoring';
import { buildSwosState } from './state';
import { DEVICE_MODELS } from './deviceModels';
import { PREFLIGHT_RESOLVERS } from './actions/networkIntents';
import { getAction, listCatalog } from './actions/registry';
import { ActionContext, ActionResult, validateInput } from './actions/types';
import { PlanRequest, PlanningError, buildPlan } from './plan';

/** Every firmware line known across the SwOS catalog (SwOS + SwOS Lite) — the
 * Updates page compares the live detected version against these lines. */
const KNOWN_SWOS_LINES = Array.from(new Set(DEVICE_MODELS.flatMap((m) => m.firmwareVersions ?? [])));

export const PLUGIN_UUID = '00000000-0000-4000-8000-000000000005';
export const PLUGIN_NAME = 'MikroTik SwOS Plugin';

/**
 * Multi-instance support: set `PLUGIN_INSTANCE_ID` (e.g. "site-a") to run several
 * instances of the same plugin type — each advertises a distinct identity
 * (`<uuid>:<instanceId>`) so the API registers them as separate plugins.
 * (Convention implemented in @unm/plugin-sdk's resolvePluginIdentity.)
 */
const identity = resolvePluginIdentity({
  uuid: PLUGIN_UUID,
  name: PLUGIN_NAME,
  description:
    'MikroTik SwOS switch management — system, ports, PoE, LAG and VLANs plus a full action catalog (port config, backup download).',
  // 0.1.0 — initial release: SwOS/SwOS Lite monitoring (system, ports, PoE, LAG,
  // VLANs, SFP, SNMP) + inventory propagation (VLAN networks, MAC table hosts),
  // plus the full action catalog from the reference project's proven write set
  // (port config, PoE, LAG, per-port VLANs, VLAN table, SNMP, system identity/
  // management access, backup download). SwOS only — RouterOS gets its own plugin.
  // 0.2.0 — Updates page support (capability 'updates'): firmware `updates[]`
  // row from the live detected version vs the static catalog (available-
  // without-apply — SwOS updates go through the web UI / package server).
  // 0.3.0 — File-based maintenance actions (protocol verified against the
  // switch's own web UI): firmware.update (POST /pboot → multipart /upgrade
  // field "blob" → /reboot), swos.config.restore (multipart POST /backup.swb
  // field "file" → /reboot) and system.reboot. Files ride along as base64 in
  // the plan-step input; a future Files page will manage them.
  version: '0.4.0',
  vendors: ['mikrotik'],
  // 'deviceState' advertises POST /state — the dynamic document behind the
  // per-device Config page (ports with live state + PoE/LAG/VLAN actions).
  capabilities: ['monitoring', 'configuration', 'inventory', 'planning', 'deviceState', 'updates', 'quickActions'],
});

/**
 * Configurable options. Declared in /discover so the API persists user-set
 * values and injects them back via the `x-unm-settings` header on every call —
 * this plugin never stores settings itself (see readSettings()).
 */
const PLUGIN_OPTIONS: PluginOptionDescriptor[] = [
  {
    key: 'cacheTtlSeconds',
    label: 'Snapshot cache TTL (seconds)',
    type: 'integer' as const,
    default: 60,
    min: 10,
    max: 600,
    description:
      'How long a collected switch snapshot stays fresh. The API polls every 30 s with a hard 10 s budget, so the full state (system + ports + PoE + LAG + VLANs + MAC table) is cached and only re-collected when stale.',
  },
  {
    key: 'httpsPort',
    label: 'HTTPS port',
    type: 'integer' as const,
    default: 443,
    min: 1,
    max: 65535,
    description:
      "TCP port of the switch's HTTPS web UI. Used when the management address carries no explicit port (an explicit https://host:<port> always wins). Also the port certificate pinning verifies against.",
  },
  {
    key: 'httpPort',
    label: 'HTTP port',
    type: 'integer' as const,
    default: 80,
    min: 1,
    max: 65535,
    description:
      "TCP port of the switch's plain-HTTP web UI (SwOS Lite is HTTP-only by default).",
  },
  {
    key: 'sshPort',
    label: 'SSH port',
    type: 'integer' as const,
    default: 22,
    min: 1,
    max: 65535,
    description:
      "TCP port of the switch's SSH daemon. Used for the host-key inventory probe when the management address carries no explicit port.",
  },
  {
    key: 'requestTimeoutMs',
    label: 'Per-request timeout (ms)',
    type: 'integer' as const,
    default: DEFAULT_OPTIONS.requestTimeoutMs,
    min: 500,
    max: 9_000,
    description: 'Timeout for a single .b endpoint fetch. Kept well under the API\'s 10 s poll budget.',
  },
  {
    key: 'logToApi',
    label: 'Send logs to UNM',
    type: 'boolean' as const,
    default: true,
    description:
      'Ship structured log entries (poll failures, config/plan errors) to the UNM API for the device Logs view. Disable to keep logging container-local only.',
  },
];

/** Quick actions propagated to the Devices page "Device Actions" column. */
const QUICK_ACTIONS: QuickAction[] = [
  {
    id: 'webui',
    label: 'Web UI',
    description: "Open the switch's management web interface in a new tab",
    iconPath: '/icons/swos.svg',
    kind: 'url',
    url: {},
  },
];

/** Ready-made automation rule drafts — served by GET /automations/templates. */
const AUTOMATION_TEMPLATES: AutomationTemplate[] = [
  {
    id: 'daily-config-backup',
    name: 'Daily config backup (03:00)',
    description:
      "Every day at 03:00, download the complete binary configuration backup (.swb) of every MikroTik SwOS switch managed by this plugin into UNM's central file repository — read-only on the switches. Adjust the time or scope before saving.",
    draft: {
      name: 'Daily config backup — MikroTik SwOS',
      description: 'Fleet-wide scheduled config backup (read-only) via swos.backup.download.',
      enabled: true,
      cooldownSec: 3600,
      triggers: [{ id: 't-sched', type: 'schedule', schedule: { kind: 'dailyAt', time: '03:00' } }],
      actions: [
        // Empty scope = every device; the engine narrows it to devices this plugin is assigned to.
        { id: 'a-backup', type: 'intent', pluginId: PLUGIN_UUID, actionId: 'swos.backup.download', devices: {} },
      ],
    },
  },
];

// Pre-wired app: cors + json (32mb — backup downloads can be several MB) +
// /healthz + /discover (+ static icons, mDNS on listen) come from @unm/plugin-sdk
// — this file only registers its own routes.
const server = createPluginServer({
  identity,
  logTag: 'mikrotik-swos-plugin',
  jsonLimit: '32mb',
  // Static icon assets (plugin + per-model icons), advertised in /discover and
  // fetched by the API's icon proxy. dist/src/../../icons = <plugin root>/icons.
  iconsDir: path.join(__dirname, '../../icons'),
  // Static doc/license assets served at /assets/* (proxied by the API's
  // GET /plugins/:id/asset) — referenced from discovery.deviceSupport.
  assetsDir: path.join(__dirname, '../..'),
  discovery: {
    // Credentials come from the existing 'usernamePassword' secret type — SwOS
    // uses HTTP Digest authentication with a username/password pair.
    requiredSecretType: 'usernamePassword',
    options: PLUGIN_OPTIONS,
    actions: listCatalog(),
    // Quick action for the Devices page "Device Actions" column. The web-UI URL
    // is resolved by THIS plugin (scheme follows swosTransportOf — SwOS Lite is
    // HTTP-only; port = the matching configured option).
    quickActions: QUICK_ACTIONS,
    iconUrl: '/icons/swos.svg',
    deviceModels: DEVICE_MODELS,
    // License/help/docs metadata for UNM's Plugins page (see ./deviceSupport.ts).
    deviceSupport: MIKROTIK_SWOS_DEVICE_SUPPORT,
    automationTemplates: AUTOMATION_TEMPLATES,
    // Per-device health-check catalog (device-health-catalog §1): the API
    // persists this on the plugin row; per-check results ride /monitoring
    // `checks` (only fired, non-ok checks — clean polls omit the array).
    healthChecks: MIKROTIK_SWOS_HEALTH_CHECK_CATALOG,
  },
});
const app = server.app;

// POST /quick-action — resolve a kind:'url' quick action into the management web-UI
// URL. The plugin owns all URL knowledge; no credentials are transmitted.
app.post('/quick-action', quickActionHandler(async (body, req) => {
  const settings = readSettings(req, PLUGIN_OPTIONS);
  const qa = QUICK_ACTIONS.find((q) => q.id === body.actionId && q.kind === 'url');
  if (!qa) throw new Error(`Unknown url quick action: ${body.actionId}`);
  // Mirror swosTransportOf(): HTTP unless the address carries an explicit https:// prefix.
  const scheme = /^https:\/\//i.test(String(body.managementAddress ?? '').trim()) ? 'https' : 'http';
  return {
    url: buildWebUiUrl(body.managementAddress, {
      webUiPort: scheme === 'https' ? resolveHttpsPort(settings.httpsPort) : resolveHttpPort(settings.httpPort),
      scheme,
    }, qa.url?.path),
  };
}, 'mikrotik-swos-plugin'));

// Structured logs shipped to the API (see docs/PLUGIN-DEVELOPMENT.md, Logging).
// Emission is gated per call by the `logToApi` option via setEnabled() — it
// flows through the settings loop, so it works globally and per-device.
const logger = createPluginLogger(identity);

// --- Certificates (capability: cross-device Certificates page) -----------------
// Certificate rows are probed on a slower cadence than the 60 s snapshot — they
// change rarely and each probe opens fresh TLS/SSH connections to the switch.
const CERT_TTL_MS = 10 * 60_000;
const certCache = new TtlCache<CertificateRow[]>({ isFresh: (v) => Array.isArray(v) });

// Certificate pinning — one process-wide guard for every credential-bearing entry
// point. Strict mode + a known fingerprint MISMATCH throws before any credentials
// are transmitted; unknown endpoints are TOFU-accepted and land in UNM's inventory.
const assertPinned = createPinningGuard();

/** SwOS is HTTP-only unless the address carries an explicit https:// prefix — mirror
 *  that here so the pinning guard only runs a TLS preflight when the client actually
 *  speaks TLS (an http box has no certificate to pin). */
function swosTransportOf(address: string): 'http' | 'https' {
  return /^https:\/\//i.test(String(address ?? '').trim()) ? 'https' : 'http';
}

/** Resolves collection options from effective settings. */
function resolveOptions(settings: Record<string, unknown>): SwosOptions {
  return {
    cacheTtlMs: clampInt(settings.cacheTtlSeconds, 10, 600, Math.round(DEFAULT_OPTIONS.cacheTtlMs / 1_000)) * 1_000,
    requestTimeoutMs: clampInt(settings.requestTimeoutMs, 500, 9_000, DEFAULT_OPTIONS.requestTimeoutMs),
    httpsPort: resolveHttpsPort(settings.httpsPort) !== 443 ? resolveHttpsPort(settings.httpsPort) : undefined,
    httpPort: resolveHttpPort(settings.httpPort) !== 80 ? resolveHttpPort(settings.httpPort) : undefined,
  };
}

/** Extracts the configured endpoint ports from injected settings (defaults 443/80). */
function portsOf(settings: Record<string, unknown>): { httpsPort?: number; httpPort?: number } {
  const hp = resolveHttpsPort(settings.httpsPort);
  const tp = resolveHttpPort(settings.httpPort);
  return { httpsPort: hp !== 443 ? hp : undefined, httpPort: tp !== 80 ? tp : undefined };
}

/** Extracts username/password credentials from the monitoring body (decrypted by the API). */
function resolveCredentials(body: Record<string, unknown>): { creds?: { username: string; password: string }; error?: string } {
  // Shared SDK helper — a username IS required here; an empty password is
  // legitimate on SwOS (default admin has none).
  return resolveUserPass((body.credentials ?? {}) as Record<string, unknown>, { requireUsername: true });
}

/**
 * POST /state — dynamic device-state document for the UNM Config page.
 * The API broker (api/src/deviceState.ts) calls this with fresh credentials +
 * injected settings and returns the response verbatim to the webapp. Built
 * from the TTL-cached snapshot: one Ports section item per physical port
 * (link state, speed/duplex, PoE draw, LAG membership, per-port VLANs, learned
 * MACs) with variant-aware action refs, plus a System summary.
 */
app.post('/state', stateHandler(async (body: StateRequestBody, req) => {
  const settings = readSettings(req, PLUGIN_OPTIONS);
  logger.setEnabled(settings.logToApi === true);
  const opts = resolveOptions(settings);

  // Credentials: the assignment's decrypted fields are at top level of
  // `credentials` (secret type `usernamePassword`) — same model as /monitoring.
  const { creds, error } = resolveCredentials(body as unknown as Record<string, unknown>);
  if (error || !creds) throw new Error(error ?? 'Missing credentials.');

  // Certificate pinning — /state reads live data with credentials; verify first.
  await assertPinned(req, body.managementAddress, swosTransportOf(body.managementAddress), portsOf(settings));

  const result = await getMonitoring(body.managementAddress.trim(), creds, opts);
  return buildSwosState(result.snapshot);
}, 'mikrotik-swos-plugin'));

app.post('/monitoring', async (req, res) => {
  const body = req.body ?? {};
  const deviceId = typeof body.deviceId === 'string' ? body.deviceId : null;
  const managementAddress = typeof body.managementAddress === 'string' ? body.managementAddress : '';

  // User-selected hardware model / firmware version (forwarded by the API from
  // the device row). Surfaced as System metrics so the selection is visible in
  // the webapp's monitoring view.
  const selectedModel = typeof body.model === 'string' && body.model ? body.model : null;
  const selectedFirmware = typeof body.firmwareVersion === 'string' && body.firmwareVersion ? body.firmwareVersion : null;

  const settings = readSettings(req, PLUGIN_OPTIONS);
  logger.setEnabled(settings.logToApi === true);
  const opts = resolveOptions(settings);

  // Additive checks[] (device-health-catalog): advisory per-check results that
  // ride alongside the unchanged aggregate verdict. Only FIRED (non-ok) checks
  // are passed — an empty/absent array leaves the API's stored check state
  // untouched, so the clean success path never sends one.
  const fail = (health: Health, error: string, checks?: HealthCheckResult[]) => {
    res.status(200).json({
      deviceId,
      collectedAt: new Date().toISOString(),
      health,
      metrics: { 'system.error': error },
      metricDescriptors: [errorDescriptor()],
      error,
      ...(checks && checks.length > 0 ? { checks } : {}),
    });
  };

  if (!managementAddress.trim()) {
    const error = 'No target address — set the device management address.';
    return fail('critical', error, [{ id: MIKROTIK_SWOS_ADDRESS_CONFIGURED.id, status: 'critical', message: error.trim().slice(0, 300) }]);
  }

  const { creds, error } = resolveCredentials(body);
  if (error || !creds) {
    const message = error ?? 'Missing credentials.';
    return fail('critical', message, [{ id: MIKROTIK_SWOS_CREDENTIALS.id, status: 'critical', message: message.trim().slice(0, 300) }]);
  }

  try {
    // Certificate pinning — verify the switch's TLS cert against UNM's inventory
    // BEFORE any credentials are transmitted (throws on mismatch). Skipped for
    // HTTP-only boxes (no certificate to pin).
    await assertPinned(req, managementAddress, swosTransportOf(managementAddress), portsOf(settings));

    const result: MonitoringResult = await getMonitoring(managementAddress.trim(), creds, opts);
    const s = result.snapshot;

    // Health mapping: unreachable/bad creds → critical (raised as an exception
    // above), stale snapshot → warning, otherwise ok. A switch that answers but
    // reports no ports at all is suspicious — warn rather than fail.
    let health: Health = 'ok';
    const warnings: string[] = [];
    if (result.stale) warnings.push(result.error ?? 'stale snapshot');
    if (s.ports.length === 0 && !s.identity) warnings.push('no ports or identity reported');
    if (warnings.length > 0) {
      health = 'warning';
      logger.warn(`SwOS monitoring degraded for ${managementAddress}: ${warnings.join('; ')}`, { deviceId, context: { host: managementAddress } });
    }

    const metrics = buildMetrics(s, selectedModel, selectedFirmware);
    if (health !== 'ok') metrics['system.error'] = warnings.join('; ');

    // Updates page: firmware row from the live detected version vs the static
    // catalog. SwOS has no safe programmatic OS-update API (updates go through
    // the web UI / package server), so the row is available-without-apply —
    // it shows on the Updates page but carries no Update button.
    const liveVersion = s.firmwareVersion ?? null;
    if (liveVersion) {
      // Release notes: the official SwOS changelog lists every version of the
      // target line (e.g. 3.20 → /changelog/3_20).
      const fwRow = catalogFirmwareRow(liveVersion, KNOWN_SWOS_LINES, {
        releaseNotesUrl: (target) => `https://wiki.mikrotik.com/wiki/Changelog/${String(target).replace(/\./g, '_')}`,
      });
      if (fwRow) metrics['updates'] = [fwRow];
    }

    // --- Certificates (normalized for the cross-device Certificates page) ----
    // SwOS Lite is HTTP-only — there is no management HTTPS cert to read unless
    // an explicit https:// address was configured. The SSH host key on port 22
    // IS available and always probed. Both probes are credential-free and
    // best-effort; a failure simply contributes no row.
    {
      const cachedCerts = certCache.get(managementAddress, CERT_TTL_MS) ?? null;
      let certRows: CertificateRow[] | null = cachedCerts;
      if (!certRows) {
        const p = portsOf(settings);
        const target = parseProbeTarget(managementAddress, p.httpsPort ?? 443);
        const explicitHttps = /^https:\/\//i.test(managementAddress.trim());
        certRows =
          target && explicitHttps
            ? await collectDeviceCertificates({
                host: target.host,
                httpsPort: target.port,
                servername: target.host,
                sshEnabled: true,
                sshPort: resolveSshPort(settings.sshPort),
                timeoutMs: 5_000,
              })
            : target
              ? await collectDeviceCertificates({
                  host: target.host,
                  httpsPort: null, // HTTP-only management UI — no TLS cert to read
                  servername: target.host,
                  sshEnabled: true,
                  sshPort: resolveSshPort(settings.sshPort),
                  timeoutMs: 5_000,
                })
              : [];
        certCache.set(managementAddress, certRows);
      }
      if (certRows.length > 0) metrics['certificates'] = certRows;
    }

    let descriptors = [...buildDescriptors(s), ...modelFirmwareDescriptors(selectedModel, selectedFirmware)];
    if (health !== 'ok') {
      descriptors = [...descriptors, errorDescriptor()];
    }

    res.status(200).json({
      deviceId,
      collectedAt: new Date().toISOString(),
      health,
      metrics,
      metricDescriptors: descriptors,
      // Echo back the effective settings — proof of the API→plugin loop.
      activeSettings: {
        cacheTtlSeconds: Math.round(opts.cacheTtlMs / 1_000),
        requestTimeoutMs: opts.requestTimeoutMs,
        model: selectedModel,
        firmwareVersion: selectedFirmware,
      },
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    if (err instanceof SwosAuthError) {
      logger.error(`SwOS authentication failed for ${managementAddress}: ${message}`, { deviceId, context: { host: managementAddress } });
      return fail('critical', message, [{ id: MIKROTIK_SWOS_AUTHENTICATION.id, status: 'critical', message: message.trim().slice(0, 300) }]);
    }
    // "Not a recognized SwOS device" means the plugin is assigned to the wrong
    // device type — 'unknown' rather than 'critical' (mirrors LANCOM semantics).
    if (/not a recognized swos/i.test(message)) {
      logger.warn(`SwOS probe for ${managementAddress} found no SwOS device: ${message}`, { deviceId, context: { host: managementAddress } });
      return fail('unknown', message, [{ id: MIKROTIK_SWOS_DEVICE_IDENTIFICATION.id, status: 'unknown', message: message.trim().slice(0, 300) }]);
    }
    const error = `SwOS monitoring failed: ${message}`;
    logger.error(`SwOS monitoring failed for ${managementAddress}: ${message}`, { deviceId, context: { host: managementAddress } });
    return fail('critical', error, [{ id: MIKROTIK_SWOS_COLLECTION.id, status: 'critical', message: error.trim().slice(0, 300) }]);
  }
});

/** Builds the ActionContext for one /config step. */
async function buildActionContext(args: { host: string; deviceId?: string; deviceName?: string; credentials: Record<string, unknown>; settings: Record<string, unknown> }): Promise<ActionContext> {
  const username = typeof args.credentials.username === 'string' ? (args.credentials.username as string) : '';
  const password = typeof args.credentials.password === 'string' ? (args.credentials.password as string) : '';
  if (!username) throw new Error('Missing username in the assigned secret');
  const opts = resolveOptions(args.settings);
  const client = new SwosClient(args.host, { username, password }, opts.requestTimeoutMs, portsOf(args.settings));
  const platform = await createPlatform(client);
  return { client, platform, host: args.host, deviceId: args.deviceId, deviceName: args.deviceName };
}

/**
 * Executes one action step. Accepts BOTH body shapes the API uses:
 *  - plan steps:      { actionId, input }
 *  - legacy config jobs: { action, payload }
 */
app.post('/config', async (req, res) => {
  const body = req.body ?? {};
  const { deviceId, managementAddress } = body;
  const actionId: string | undefined = typeof body.actionId === 'string' ? body.actionId : typeof body.action === 'string' ? body.action : undefined;
  const input: Record<string, unknown> =
    body.input && typeof body.input === 'object'
      ? (body.input as Record<string, unknown>)
      : body.payload && typeof body.payload === 'object'
        ? (body.payload as Record<string, unknown>)
        : {};

  const settings = readSettings(req, PLUGIN_OPTIONS);  logger.setEnabled(settings.logToApi === true);
  if (!actionId) {
    res.status(400).json({ success: false, result: { error: 'Missing actionId (or legacy "action")' } });
    return;
  }
  if (typeof managementAddress !== 'string' || !managementAddress) {
    res.status(400).json({ success: false, result: { error: 'Missing managementAddress' } });
    return;
  }

  const action = getAction(actionId);
  if (!action) {
    res.status(400).json({ success: false, result: { error: `Unknown action "${actionId}"` } });
    return;
  }

  // Credentials: the assignment's decrypted fields (username/password).
  const creds = (body.credentials && typeof body.credentials === 'object' ? body.credentials : {}) as Record<string, unknown>;

  try {
    // Certificate pinning — a config action transmits real credentials; refuse
    // the connection when the switch's key differs from UNM's inventory.
    await assertPinned(req, managementAddress, swosTransportOf(managementAddress), portsOf(settings));

    const ctx = await buildActionContext({
      host: managementAddress,
      deviceId: typeof deviceId === 'string' ? deviceId : undefined,
      deviceName: typeof body.deviceName === 'string' && body.deviceName !== '' ? body.deviceName : undefined,
      credentials: creds,
      settings,
    });

    // Validate input against the action's declared schema — the plugin is the
    // authority on what it accepts; the API only checks that the id exists.
    const issues = validateInput(action.inputSchema, input);
    if (issues.length > 0) {
      res.status(200).json({ success: false, result: { error: `Invalid input for ${actionId}: ${issues.map((i) => `${i.path}: ${i.message}`).join('; ')}` } });
      return;
    }

    const result: ActionResult = await action.execute(ctx, input);
    if (!result.success) {
      logger.warn(`Config action ${actionId} reported failure for ${managementAddress}: ${typeof result.error === 'string' ? result.error : JSON.stringify(result)}`, { deviceId: typeof deviceId === 'string' ? deviceId : null, context: { host: managementAddress, actionId } });
    }
    res.status(200).json({ success: result.success, result: { ...result } });
  } catch (err) {
    if (err instanceof SwosAuthError) {
      logger.error(`Config action ${actionId} failed for ${managementAddress}: ${err.message}`, { deviceId: typeof deviceId === 'string' ? deviceId : null, context: { host: managementAddress, actionId } });
      res.status(200).json({ success: false, result: { error: err.message } });
      return;
    }
    logger.error(`Config action ${actionId} failed for ${managementAddress}: ${(err as Error).message}`, { deviceId: typeof deviceId === 'string' ? deviceId : null, context: { host: managementAddress, actionId } });
    // Transport-level failures (switch down / not ready yet) are transient — the
    // plan executor re-dispatches them per the plan's retry policy. Auth errors
    // above stay hard.
    const retryable = isTransientTransportError(err);
    res.status(200).json({ success: false, result: { error: (err as Error).message, ...(retryable ? { retryable: true } : {}) } });
  }
});

/**
 * Read-only preflight for canonical fleet intents — the rollout wizard calls
 * this per device to resolve best-guess values (member ports from a donor VLAN,
 * reuse hints). Failures degrade gracefully: HTTP 200 + `degraded: true`.
 */
app.post('/preflight', async (req, res) => {
  const body = req.body ?? {};
  const settings = readSettings(req, PLUGIN_OPTIONS);
  logger.setEnabled(settings.logToApi === true);

  const intentActionId: string | undefined = typeof body.intentActionId === 'string' ? body.intentActionId : undefined;
  const managementAddress: string | undefined = typeof body.device?.managementAddress === 'string' ? body.device.managementAddress : undefined;
  if (!intentActionId || !managementAddress) {
    res.status(400).json({ error: 'Missing intentActionId or device.managementAddress' });
    return;
  }

  const resolver = PREFLIGHT_RESOLVERS[intentActionId];
  if (!resolver) {
    res.status(400).json({ error: `No preflight resolver for ${intentActionId}` });
    return;
  }

  try {
    await assertPinned(req, managementAddress, swosTransportOf(managementAddress), portsOf(settings));
    const creds = (body.device?.credentials && typeof body.device.credentials === 'object' ? body.device.credentials : {}) as Record<string, unknown>;
    const ctx = await buildActionContext({ host: managementAddress, deviceId: body.device?.deviceId, credentials: creds, settings });
    // Await — the resolvers are async; serializing a pending Promise yields {}.
    const result = await resolver(ctx, (body.inputs ?? {}) as Record<string, unknown>);
    res.status(200).json({ result });
  } catch (err) {
    logger.warn(`preflight ${intentActionId} failed for ${managementAddress}: ${(err as Error).message}`);
    res.status(200).json({ result: { deviceId: body.device?.deviceId, values: [], degraded: true, error: (err as Error).message } });
  }
});

/**
 * Plans an intent across a batch of devices. The plugin does ALL the planning —
 * SwOS v1 has no multi-device intents, so this is a per-device fan-out with a
 * best-effort backup snapshot prepended for every device that gets writes.
 *
 * Body: { intent: { actionId, inputs }, devices: [{ deviceId, managementAddress, credentials }] }
 */
app.post('/plan', async (req, res) => {
  const body = req.body ?? {};
  const settings = readSettings(req, PLUGIN_OPTIONS);
  logger.setEnabled(settings.logToApi === true);

  const planReq: PlanRequest = {
    intent: {
      actionId: typeof body.intent?.actionId === 'string' ? body.intent.actionId : '',
      inputs: (body.intent?.inputs && typeof body.intent.inputs === 'object' ? body.intent.inputs : {}) as Record<string, unknown>,
    },
    devices: Array.isArray(body.devices)
      ? (body.devices as PlanRequest['devices']).map((d) => ({
          deviceId: String(d.deviceId),
          managementAddress: String(d.managementAddress ?? ''),
          credentials: {
            username: typeof d.credentials?.username === 'string' ? d.credentials.username : '',
            password: typeof d.credentials?.password === 'string' ? d.credentials.password : '',
          },
        }))
      : [],
  };
  // Per-device overrides from the rollout wizard (confirmed preflight values).
  if (body.deviceInputs && typeof body.deviceInputs === 'object') {
    planReq.deviceInputs = body.deviceInputs as PlanRequest['deviceInputs'];
  }

  try {
    const plan = buildPlan(planReq);
    res.status(200).json({ plan });
  } catch (err) {
    if (err instanceof PlanningError) {
      logger.error(`Planning ${planReq.intent.actionId} failed: ${err.message}`, { context: { actionId: planReq.intent.actionId, deviceCount: planReq.devices.length } });
      res.status(400).json({ error: err.message });
      return;
    }
    logger.error(`Planning ${planReq.intent.actionId} failed unexpectedly: ${(err as Error).message}`, { context: { actionId: planReq.intent.actionId, deviceCount: planReq.devices.length } });
    res.status(500).json({ error: (err as Error).message });
  }
});

// listen() binds the conventional plugin port (4080 by default) and starts
// mDNS advertising — both handled by @unm/plugin-sdk.
server.listen().catch((err) => {
  console.error('[mikrotik-swos-plugin] fatal startup error:', err);
  process.exit(1);
});
