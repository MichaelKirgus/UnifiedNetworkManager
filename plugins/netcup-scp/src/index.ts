/**
 * UnifiedNetworkManager plugin for netcup SCP (Server Control Panel) —
 * VM fleet monitoring + plan-gated VM/firewall management.
 *
 * One UNM device = one netcup account (one Bearer token). The plugin:
 *   1. MONITORING (read): polls the SCP REST API and reports the server
 *      inventory table, recent tasks, plus — for UNM's own pages — networks[]
 *      (every IP alias of every VM interface) and firewallRules[] (unified rows
 *      from each interface's firewall policies).
 *   2. CONFIGURATION (write): a catalog of ~20 plan-gated actions covering the
 *      "bare minimum" VM management (power, hostname/nickname), snapshots,
 *      rescue system, ISO attach/detach, OS image setup, firewall policy CRUD +
 *      interface apply, rDNS and task cancellation. All writes verify by
 *      re-reading state afterwards; dangerous ones flow through the plan
 *      workflow with confirm dialogs (and a pre-change rollback snapshot).
 *
 * Everything boring — identity/multi-instance resolution, the express app with
 * /healthz + /discover, mDNS advertising, settings-header parsing, input
 * validation and plan finalization — comes from @unm/plugin-sdk. This file only
 * declares WHAT the plugin is and registers its own routes:
 *   - POST /monitoring  → health (API reachability/auth) + server/task tables + inventory rows
 *   - POST /config      → run one catalog action step
 *   - POST /plan        → fan a single-device intent out to per-device steps (+ rollback snapshot)
 */

import { Request, Response } from 'express';
import path from 'node:path';
import {
  Health,
  MetricDescriptor,
  PluginOptionDescriptor,
  clampInt,
  createPluginLogger,
  createPluginServer,
  errorDescriptor,
  isTransientTransportError,
  probeHandler,
  readSettings,
  resolvePluginIdentity,
  validateInput,
} from '@unm/plugin-sdk';
import type { ProbeRequestBody, AutomationTemplate, HealthCheckResult } from '@unm/plugin-sdk';
import { NETCUP_SCP_DEVICE_SUPPORT } from './deviceSupport';
import { ScpActionContext, registry as actionRegistry } from './actions';
import { buildPlan, PlanningError } from './plan';
import { collectScpMonitoring } from './monitoring';
import { collectScpVmStats } from './probe';
import { createScpClient, DEFAULT_REFRESH_WINDOW_SEC, isAuthError, normalizeBaseUrl, ScpApiError } from './client/scpClient';
import {
  NETCUP_SCP_ADDRESS_CONFIGURED,
  NETCUP_SCP_AUTHENTICATION,
  NETCUP_SCP_CREDENTIALS,
  NETCUP_SCP_DATA,
  NETCUP_SCP_HEALTH_CHECK_CATALOG,
  NETCUP_SCP_REACHABLE,
  NETCUP_SCP_SERVER_LIST,
} from './healthChecks';

// --- Identity -----------------------------------------------------------------
const identity = resolvePluginIdentity({
  uuid: '00000000-0000-4000-8000-000000000014', // netcup SCP plugin — stable primary key in the API
  name: 'netcup SCP Plugin',
  description:
    'netcup Server Control Panel integration — VM inventory/state/task metrics, network + firewall rule inventory into UNM, and plan-gated VM management (power, snapshots, ISO, image setup, firewall policies).',
  version: '0.2.0',
  vendors: ['netcup'],
  // 'probe' — short-cycle live telemetry (POST /probe): per-VM CPU utilization
  // for the VMs page's CPU column, from SCP's metrics/cpu time series.
  capabilities: ['monitoring', 'inventory', 'configuration', 'probe'],
});

// --- Options --------------------------------------------------------------------
const PLUGIN_OPTIONS: PluginOptionDescriptor[] = [
  {
    key: 'baseUrl',
    label: 'SCP API base URL',
    type: 'string' as const,
    default: 'https://servercontrolpanel.de/scp-core',
    description:
      'Base of the SCP REST API. The device managementAddress is used when set (a bare host like servercontrolpanel.de is fine — https:// and /scp-core are added automatically); this option is the fallback for multi-instance setups.',
  },
  { key: 'timeoutMs', label: 'Request timeout (ms)', type: 'integer' as const, default: 15000, min: 2000, max: 60000, description: 'Per-request timeout for SCP API calls.' },
  {
    key: 'refreshWindowSec',
    label: 'Refresh window (s)',
    type: 'integer' as const,
    default: DEFAULT_REFRESH_WINDOW_SEC,
    min: 0,
    max: 3600,
    description:
      'How long BEFORE an access token expires the plugin proactively exchanges the bound refresh token for a fresh one (covers clock skew + in-flight calls). 0 = only when actually expired.',
  },
  {
    key: 'collectFirewall',
    label: 'Collect firewall rules into UNM',
    type: 'boolean' as const,
    default: true,
    description: 'When enabled, each poll also reads every VM interface\'s firewall and feeds the unified Firewall page. Disable for faster polls on large fleets.',
  },
  { key: 'logToApi', label: 'Send logs to UNM', type: 'boolean' as const, default: true, description: 'Ship structured log entries (poll/action failures) to the UNM API for the device Logs view.' },
];

// --- Metric descriptors -----------------------------------------------------------
const METRIC_DESCRIPTORS: MetricDescriptor[] = [
  {
    key: 'netcup.servers',
    label: 'Servers (VMs)',
    type: 'string',
    visualization: 'table',
    columns: ['name', 'nickname', 'state', 'cpu', 'ramMiB', 'ips'],
    group: 'SCP',
  },
  {
    key: 'netcup.tasks',
    label: 'Recent Tasks',
    type: 'string',
    visualization: 'table',
    columns: ['task', 'state', 'startedAt'],
    group: 'SCP',
  },
];

// --- Automation templates -----------------------------------------------------------
// One-click rule for the QEMU power-cycle signal: monitoring.ts emits updates
// rows (kind 'hypervisor') for every RUNNING server netcup flags as running
// the outdated QEMU stack (latestQemu=false — cf. the CVE-2026-137688
// advisory). The updateAvailable trigger DEFERS each firing to the next 02:00
// slot (the maintenance window; maxWaitHours caps the wait), and the intent
// action resolves per row — every flagged server's own applyInput
// (serverId + POWERCYCLE) rides the firing row, so one rule fans out to
// exactly the servers netcup flagged. Stopped servers are never flagged by
// the plugin, so this can never boot a server the user left off. Execution
// runs through the plan workflow unattended (system-created plans); the
// draft is a pre-fill — window, scope and texts are editable before saving.
const AUTOMATION_TEMPLATES: AutomationTemplate[] = [
  {
    id: 'netcup-qemu-powercycle-deferred',
    name: 'Power-cycle VPS on QEMU update (nightly window)',
    description:
      'When netcup flags a VPS as running the outdated QEMU stack (a host update that only applies on a full power cycle), defer the fix to the next 02:00 slot and run server.reboot (POWERCYCLE) per flagged server. A guest-internal reboot would NOT apply the vendor update.',
    draft: {
      name: 'Netcup QEMU power cycle',
      description: 'Deferred per-server power cycle for servers netcup flags as running the outdated QEMU stack (latestQemu=false).',
      enabled: true,
      cooldownSec: 3600,
      triggers: [
        {
          id: 't-update',
          type: 'updateAvailable',
          condition: 'available',
          kinds: ['hypervisor'],
          rebootRequired: true,
          defer: { schedule: { kind: 'dailyAt', time: '02:00' }, maxWaitHours: 24 },
        },
      ],
      actions: [
        {
          id: 'a-reboot',
          type: 'intent',
          resolveFromTrigger: 'update',
          devices: {},
        },
        {
          id: 'a-note',
          type: 'notification',
          severity: 'warning',
          titleTemplate: 'VPS power cycle scheduled ({{update.name}})',
          messageTemplate:
            'netcup flags "{{update.name}}" as running the outdated QEMU stack. The hard power cycle (server.reboot, POWERCYCLE) runs at the next 02:00 window — a guest-internal reboot would not apply the vendor update.',
        },
      ],
    },
  },
];

// --- Pre-wired server ---------------------------------------------------------------
const server = createPluginServer({
  identity,
  logTag: 'netcup-scp-plugin',
  jsonLimit: '1mb',
  // Static doc/license assets served at /assets/* (proxied by the API's
  // GET /plugins/:id/asset) — referenced from discovery.deviceSupport.
  assetsDir: path.join(__dirname, '../..'),
  discovery: {
    // Two credential modes, both from netcup's Keycloak realm "scp": a static
    // access token (apiKeyNoSecret) or — preferred — an OAuth2 refresh token
    // (oauth2RefreshToken), which the plugin exchanges for fresh access tokens on demand.
    requiredSecretType: 'apiKeyNoSecret',
    requiredSecretTypes: ['apiKeyNoSecret', 'oauth2RefreshToken'],
    metrics: METRIC_DESCRIPTORS,
    options: PLUGIN_OPTIONS,
    actions: actionRegistry.listCatalog(),
    modules: actionRegistry.listModules(),
    // One-click automation for the QEMU power-cycle signal (see
    // AUTOMATION_TEMPLATES above) — offered in the Actions & Schedules
    // template catalog next to the built-in templates.
    automationTemplates: AUTOMATION_TEMPLATES,
    // Per-device health-check catalog (device-health-catalog wave 3): the API
    // persists this on the plugin row; per-check results ride /monitoring
    // `checks` (only fired, non-ok checks — clean polls omit the array).
    healthChecks: NETCUP_SCP_HEALTH_CHECK_CATALOG,
    // License/help/docs metadata for UNM's Plugins page (see ./deviceSupport.ts).
    deviceSupport: NETCUP_SCP_DEVICE_SUPPORT,
  },
});
const app = server.app;

// --- Structured logging ---------------------------------------------------------------
const logger = createPluginLogger(identity);

// --- Helpers --------------------------------------------------------------------------

/** Extracts the management address from a request body. */
function hostOf(managementAddress: unknown): string {
  return typeof managementAddress === 'string' ? managementAddress.trim() : '';
}

/** Resolves effective options from injected settings. */
function endpointsOf(settings: Record<string, unknown>, managementAddress: string): { baseUrl: string; timeoutMs: number; refreshWindowSec: number } {
  // The device's managementAddress wins (it is the per-device identity); the
  // option is a fallback for setups where the address was left empty.
  const raw = managementAddress !== '' ? managementAddress : (typeof settings['baseUrl'] === 'string' ? (settings['baseUrl'] as string) : '');
  return {
    baseUrl: normalizeBaseUrl(raw),
    timeoutMs: clampInt(settings['timeoutMs'], 2000, 60000, 15000),
    refreshWindowSec: clampInt(settings['refreshWindowSec'], 0, 3600, DEFAULT_REFRESH_WINDOW_SEC),
  };
}

/** Resolves the SCP credential from the request's credentials body.
 *  Accepts either secret type: `apiKeyNoSecret` (static access token in
 *  `apiKey`) or `oauth2RefreshToken` (OAuth2 refresh token in `refreshToken`). */
function resolveCredentials(credentials: Record<string, unknown> | undefined): { token?: string; refreshToken?: string; error?: string } {
  if (!credentials || typeof credentials !== 'object') return { error: 'Missing credentials' };
  const token = typeof credentials['apiKey'] === 'string' && credentials['apiKey'].length > 0 ? credentials['apiKey'].trim() : undefined;
  if (token) return { token };
  const refreshToken = typeof credentials['refreshToken'] === 'string' && credentials['refreshToken'].length > 0 ? credentials['refreshToken'].trim() : undefined;
  if (refreshToken) return { refreshToken };
  return {
    error:
      'Missing SCP credential — bind either an "API Key (without secret)" containing a static access token, or an "OAuth2 Refresh Token" secret (preferred: it auto-refreshes and only lapses after ~30 days of non-use).',
  };
}

/** Builds a bound client for one SCP account. */
function buildClient(baseUrl: string, cred: { token?: string; refreshToken?: string }, timeoutMs?: number, refreshWindowSec?: number) {
  return createScpClient({ baseUrl, token: cred.token, refreshToken: cred.refreshToken, timeoutMs, refreshWindowSec });
}

/** Human-readable message from an unknown rejection reason. */
function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

// ---------------------------------------------------------------------------
// POST /monitoring — the telemetry worker polls every ~30 s (10 s budget).
// Health comes from API reachability + auth. On success we fan out per-server
// detail reads in parallel; a failed sub-read degrades to warning, never critical.
// ---------------------------------------------------------------------------

app.post('/monitoring', async (req, res) => {
  const body = req.body ?? {};
  const deviceId: string | undefined = typeof body.deviceId === 'string' ? body.deviceId : undefined;
  try {
    await handleMonitoring(req, res, body, deviceId);
  } catch (err) {
    // Safety net: Express does NOT catch rejections from async handlers.
    logger.error(`Monitoring poll crashed: ${errMsg(err)}`, { deviceId });
    res.status(200).json({
      deviceId: deviceId ?? null,
      collectedAt: new Date().toISOString(),
      health: 'critical',
      metrics: { 'system.error': errMsg(err) },
      metricDescriptors: [errorDescriptor()],
    });
  }
});

async function handleMonitoring(req: Request, res: Response, body: Record<string, unknown>, deviceId: string | undefined): Promise<void> {
  const settings = readSettings(req, PLUGIN_OPTIONS);
  logger.setEnabled(settings.logToApi === true);
  const ep = endpointsOf(settings, hostOf(body.managementAddress));

  if (!ep.baseUrl) {
    const error = 'Missing managementAddress (set the SCP API base URL on the device)';
    // Additive (wave 3): the address check rides the unchanged critical verdict.
    res.status(200).json({ deviceId: deviceId ?? null, collectedAt: new Date().toISOString(), health: 'critical', metrics: { 'system.error': error }, metricDescriptors: [errorDescriptor()], checks: [{ id: NETCUP_SCP_ADDRESS_CONFIGURED.id, status: 'critical', message: error }] });
    return;
  }

  const { token, refreshToken, error: credError } = resolveCredentials(body.credentials as Record<string, unknown> | undefined);
  if (!token && !refreshToken) {
    const error = credError ?? 'Missing credentials';
    // Additive (wave 3): the credentials check rides the unchanged critical verdict.
    res.status(200).json({ deviceId: deviceId ?? null, collectedAt: new Date().toISOString(), health: 'critical', metrics: { 'system.error': error }, metricDescriptors: [errorDescriptor()], checks: [{ id: NETCUP_SCP_CREDENTIALS.id, status: 'critical', message: error }] });
    return;
  }

  const client = buildClient(ep.baseUrl, { token, refreshToken }, ep.timeoutMs, ep.refreshWindowSec);
  const fail = (health: Health, error: string, checks?: HealthCheckResult[]): void => {
    res.status(200).json({ deviceId: deviceId ?? null, collectedAt: new Date().toISOString(), health, metrics: { 'system.error': error }, metricDescriptors: [errorDescriptor()], error, ...(checks && checks.length > 0 ? { checks } : {}) });
  };

  const result = await collectScpMonitoring(client, { collectFirewall: settings.collectFirewall !== false });

  // Additive (device-health-catalog wave 3): advisory per-check results,
  // derived ROUTE-SIDE from what collectScpMonitoring already returns —
  // structured fields only (failedCheck / errors), never display-string
  // parsing (Ruling W3-1). Only FIRED (non-ok) checks ride; a clean poll
  // omits the checks key.
  const firedChecks: HealthCheckResult[] = [];
  // Critical gates (the monitoring.ts early returns) — failedCheck is the
  // structured marker; the message rides the existing system.error text.
  if (result.failedCheck) {
    const descriptor =
      result.failedCheck === 'reachable' ? NETCUP_SCP_REACHABLE
      : result.failedCheck === 'authentication' ? NETCUP_SCP_AUTHENTICATION
      : NETCUP_SCP_SERVER_LIST;
    firedChecks.push({ id: descriptor.id, status: 'critical', message: String(result.metrics['system.error'] ?? '').slice(0, 300) });
  }
  // Degraded poll — mirrors the verdict's own `errors.length > 0` gate:
  // sub-read failures (per-server detail / tasks / firewall policies) degrade
  // to warning, never critical. The three critical gates above return with
  // empty errors, so a poll never fires both a critical gate and this check.
  if (result.errors.length > 0) {
    firedChecks.push({ id: NETCUP_SCP_DATA.id, status: 'warning', message: result.errors.join('; ').slice(0, 300) });
  }

  res.status(200).json({
    deviceId: deviceId ?? null,
    collectedAt: new Date().toISOString(),
    health: result.health,
    metrics: result.metrics,
    metricDescriptors: METRIC_DESCRIPTORS,
    // Additive checks[] — only the fired (non-ok) checks ride along
    // (advisory; the API ignores them for aggregate derivation). Clean
    // success: key omitted.
    ...(firedChecks.length > 0 ? { checks: firedChecks } : {}),
    // Echo back the effective settings we received — proof that the
    // API→plugin settings injection loop works end to end.
    activeSettings: {
      baseUrl: ep.baseUrl,
      collectFirewall: settings.collectFirewall !== false,
      logToApi: settings.logToApi === true,
      refreshWindowSec: ep.refreshWindowSec,
    },
  });
}

// ---------------------------------------------------------------------------
// POST /probe — SHORT-CYCLE live telemetry (capability 'probe'). The webapp's
// VMs page polls this every 3 s through the API broker, requesting keys
// `vmStates` + `vmStats`. SCP has no SSH and no per-poll state endpoint, so:
//   - vmStats: per-VM CPU utilization from GET /servers/{id}/metrics/cpu (the
//     latest point of each vCPU's rate series → percent of allocated cores).
//     Cached in-process for 15 s — netcup is hit at most once per TTL, and a
//     failed refresh keeps serving the last good snapshot.
//   - vmStates: an EMPTY map. SCP has no cheap per-poll state endpoint, so we
//     serve {} — but it MUST be present in the response: the webapp's live-probe
//     memo early-returns when `vmStates` is absent and would drop vmStats too.
//     With {}, the VMs page falls back to the inventory state from /monitoring
//     (~30 s cadence) while still rendering the CPU column.
// Unknown keys are ignored; an empty/absent list means "the default set".
// ---------------------------------------------------------------------------
const PROBE_KEYS = new Set(['vmStats']);

app.post('/probe', probeHandler(async (body: ProbeRequestBody, req) => {
  const settings = readSettings(req, PLUGIN_OPTIONS);
  logger.setEnabled(settings.logToApi === true);

  const ep = endpointsOf(settings, hostOf(body.managementAddress));
  if (!ep.baseUrl) throw new Error('Missing managementAddress');

  const { token, refreshToken, error: credError } = resolveCredentials(body.credentials as Record<string, unknown> | undefined);
  if (!token && !refreshToken) throw new Error(credError ?? 'Missing credentials');

  // Which keys did the caller ask for? Absent/empty = default set. Unknown ignored.
  const requested = Array.isArray(body.keys) && body.keys.length > 0 ? body.keys : ['vmStats'];
  const wanted = new Set(requested.filter((k) => PROBE_KEYS.has(k)));
  if (wanted.size === 0) throw new Error(`No supported probe keys in [${requested.join(', ')}]`);

  const client = buildClient(ep.baseUrl, { token, refreshToken }, ep.timeoutMs, ep.refreshWindowSec);

  const metrics: Record<string, unknown> = {};
  // MUST be present (even empty) — see the comment above. The webapp's live-probe
  // memo drops the whole entry when vmStates is absent, which would hide vmStats.
  metrics['vmStates'] = {};
  if (wanted.has('vmStats')) {
    metrics['vmStats'] = await collectScpVmStats(client, body.deviceId ?? 'unknown');
  }
  return { collectedAt: new Date().toISOString(), metrics };
}, 'netcup-scp-plugin'));

// ---------------------------------------------------------------------------
// POST /config — executes ONE action step against one SCP account. The API's
// config-job worker dispatches here with {actionId, input, credentials}; the
// plugin owns ALL logic (schema validation + API calls). Same contract as the
// other plugins: 200 + { success, result } on every path.
// ---------------------------------------------------------------------------

app.post('/config', async (req, res) => {
  const body = req.body ?? {};
  const deviceId = typeof body.deviceId === 'string' ? body.deviceId : null;
  const settings = readSettings(req, PLUGIN_OPTIONS);
  logger.setEnabled(settings.logToApi === true);

  // Registry shape preferred.
  const actionId: string | undefined = typeof body.actionId === 'string' ? body.actionId : undefined;
  const input: Record<string, unknown> =
    body.input && typeof body.input === 'object' ? (body.input as Record<string, unknown>) : {};

  if (!actionId) {
    res.status(400).json({ success: false, result: { error: 'Missing actionId' } });
    return;
  }

  const ep = endpointsOf(settings, hostOf(body.managementAddress));
  if (!ep.baseUrl) {
    res.status(200).json({ success: false, result: { error: 'Missing managementAddress (set the SCP API base URL on the device)' } });
    return;
  }

  const action = actionRegistry.getAction(actionId);
  if (!action) {
    res.status(400).json({ success: false, result: { error: `Unknown action "${actionId}"` } });
    return;
  }

  const { token, refreshToken, error: credError } = resolveCredentials(body.credentials as Record<string, unknown> | undefined);
  if (!token && !refreshToken) {
    res.status(200).json({ success: false, result: { error: credError ?? 'Missing credentials' } });
    return;
  }

  // Validate input against the action's declared schema — the plugin is the authority.
  const issues = validateInput(action.inputSchema, input);
  if (issues.length > 0) {
    res.status(200).json({ success: false, result: { error: `Invalid input for ${actionId}: ${issues.map((i) => `${i.path}: ${i.message}`).join('; ')}` } });
    return;
  }

  try {
    const client = buildClient(ep.baseUrl, { token, refreshToken }, action.timeoutMs ?? ep.timeoutMs, ep.refreshWindowSec);
    const ctx: ScpActionContext = { client, settings };
    const result = await action.execute(ctx, input);
    res.status(200).json({ success: result.success, result });
  } catch (err) {
    logger.error(`Config action ${actionId} failed for ${ep.baseUrl}: ${errMsg(err)}`, { deviceId, context: { actionId } });
    // Transport-level failures are transient — the plan executor re-dispatches them.
    // A ScpApiError means the API answered (bad token, invalid input, …) — hard failure.
    const retryable = !(err instanceof ScpApiError) && isTransientTransportError(err);
    res.status(200).json({ success: false, result: { error: errMsg(err), ...(retryable ? { retryable: true } : {}) } });
  }
});

// ---------------------------------------------------------------------------
// POST /plan — fan a single-device intent out to one step per device (+ rollback snapshot).
// ---------------------------------------------------------------------------

app.post('/plan', async (req, res) => {
  const body = req.body ?? {};
  logger.setEnabled(readSettings(req, PLUGIN_OPTIONS).logToApi === true);

  const planReq: Parameters<typeof buildPlan>[0] = {
    intent: {
      actionId: typeof body.intent?.actionId === 'string' ? body.intent.actionId : '',
      inputs: (body.intent?.inputs && typeof body.intent.inputs === 'object' ? body.intent.inputs : {}) as Record<string, unknown>,
    },
    devices: Array.isArray(body.devices)
      ? (body.devices as { deviceId?: string; managementAddress?: string; credentials?: Record<string, unknown> }[]).map((d) => ({
          deviceId: String(d.deviceId ?? ''),
          managementAddress: String(d.managementAddress ?? ''),
          credentials: d.credentials ?? {},
        }))
      : [],
  };

  try {
    const plan = buildPlan(planReq);
    res.status(200).json({ plan });
  } catch (err) {
    if (err instanceof PlanningError) {
      logger.error(`Planning ${planReq.intent.actionId} failed: ${err.message}`, { context: { actionId: planReq.intent.actionId, deviceCount: planReq.devices.length } });
      res.status(400).json({ error: err.message });
      return;
    }
    logger.error(`Planning crashed: ${errMsg(err)}`);
    res.status(500).json({ error: errMsg(err) });
  }
});

// listen() binds the conventional plugin port (4080 by default; override with
// the PORT env var) and starts mDNS advertising — both handled by the SDK.
server.listen().catch((err) => {
  console.error('[netcup-scp-plugin] fatal startup error:', err);
  process.exit(1);
});
