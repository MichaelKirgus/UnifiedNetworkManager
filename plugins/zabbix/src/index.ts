/**
 * UnifiedNetworkManager plugin for Zabbix — fleet monitoring + host inventory sync.
 *
 * Two jobs, one plugin:
 *   1. MONITORING (read): polls the Zabbix server's JSON-RPC API and reports the
 *      state of everything Zabbix watches — version, monitored-host count/status
 *      table and active problems — as UNM metrics for this device.
 *   2. INVENTORY SYNC (write, capability 'inventorySync'): keeps the external
 *      monitoring system in step with UNM's host inventory. The API serves the
 *      authoritative snapshot through its internal brokered read; a plan-gated
 *      action (zabbix.host.sync) reconciles it into Zabbix — create/update/delete.
 *      All mapping rules are plugin options, so adapting to another monitoring
 *      system's logic never needs code changes.
 *
 * Everything boring — identity/multi-instance resolution, the express app with
 * /healthz + /discover, mDNS advertising, settings-header parsing, input
 * validation and plan finalization — comes from @unm/plugin-sdk. This file only
 * declares WHAT the plugin is and registers its own routes:
 *   - POST /monitoring  → health (API reachability/auth) + version + host/problem tables
 *   - POST /config      → run one catalog action step (sync / create-host)
 *   - POST /plan        → fan a single-device intent out to per-device steps
 */

import { Request, Response } from 'express';
import {
  Health,
  type HealthCheckResult,
  MetricDescriptor,
  PluginOptionDescriptor,
  clampInt,
  createNotifier,
  isTransientTransportError,
  createPluginLogger,
  createPluginServer,
  errorDescriptor,
  readSettings,
  resolvePluginIdentity,
  validateInput,
} from '@unm/plugin-sdk';
import { ZABBIX_DEVICE_SUPPORT } from './deviceSupport';
import {
  ZABBIX_ADDRESS_CONFIGURED,
  ZABBIX_AUTHENTICATION,
  ZABBIX_CREDENTIALS,
  ZABBIX_HEALTH_CHECK_CATALOG,
  ZABBIX_HOSTS,
  ZABBIX_PROBLEMS,
  ZABBIX_REACHABLE,
} from './healthChecks';
import { mirrorZabbixProblems, type ZabbixProblem } from './notifications';
import path from 'node:path';
import { ZabbixActionContext } from './actions';
import { registry as actionRegistry } from './actions';
import { buildPlan, PlanningError } from './plan';
import { SYNC_OPTION_KEYS } from './sync';
import {
  ZabbixApiError,
  ZabbixCredentials,
  ZabbixPorts,
  ZabbixTransport,
  createZabbixClient,
  isAuthError,
} from './client/zabbixClient';

// --- Identity -----------------------------------------------------------------
const identity = resolvePluginIdentity({
  uuid: '00000000-0000-4000-8000-000000000010', // zabbix plugin — stable primary key in the API
  name: 'Zabbix Plugin',
  description:
    'Zabbix integration — server health + monitored-host/problem tables, host inventory sync and problem mirroring into UNM.',
  // 0.2.0 — Notification-center mirroring (SDK createNotifier): /monitoring now
  // mirrors active problems into UNM's notification center with stable per-event
  // dedupe keys and resolve-on-clear, gated by the new `notifyAlerts` option;
  // `minSeverity` controls which Zabbix severities are mirrored (default 2 =
  // Warning — lower it for deployments that leave triggers "Not classified").
  // Also: basePath "/" now means "frontend served at the web root" (previously
  // an empty value silently fell back to /zabbix), and problem.get was fixed to
  // use its only legal sortfield (eventid) without the invalid selectEvents param.
  version: '0.3.0',
  vendors: ['zabbix'],
  capabilities: ['monitoring', 'inventorySync'],
});

// --- Options --------------------------------------------------------------------
// Declared in /discover so the API persists user-set values and injects them back
// via the `x-unm-settings` header on every call — this plugin never stores settings.
const PLUGIN_OPTIONS: PluginOptionDescriptor[] = [
  // --- Transport ---------------------------------------------------------------
  {
    key: 'transport',
    label: 'Transport',
    type: 'string' as const,
    default: 'auto',
    enumOptions: ['auto', 'http', 'https'],
    description: 'How to reach the Zabbix frontend API. auto prefers HTTPS (accepting self-signed certs) and falls back to HTTP.',
  },
  { key: 'httpsPort', label: 'HTTPS port', type: 'integer' as const, default: 443, min: 1, max: 65535, description: 'Management HTTPS port when the address has no explicit port.' },
  { key: 'httpPort', label: 'HTTP port', type: 'integer' as const, default: 80, min: 1, max: 65535, description: 'Management HTTP port when the address has no explicit port.' },
  {
    key: 'basePath',
    label: 'Frontend base path',
    type: 'string' as const,
    default: '/zabbix',
    description: 'URL path of the Zabbix frontend (e.g. /zabbix). The JSON-RPC endpoint is <base>/api_jsonrpc.php. Use "/" when the frontend is served at the web root.',
  },
  { key: 'timeoutMs', label: 'Request timeout (ms)', type: 'integer' as const, default: 15000, min: 2000, max: 60000, description: 'Per-request timeout for Zabbix API calls.' },

  // --- Inventory sync mapping (the flexible configuration surface) --------------
  {
    key: SYNC_OPTION_KEYS.scope,
    label: 'Sync scope',
    type: 'string' as const,
    default: 'documented',
    enumOptions: ['documented', 'all'],
    description: 'Which UNM hosts the sync covers. "documented" = user-documented hosts only; "all" also includes live ARP/NDP/DHCP observations.',
  },
  {
    key: SYNC_OPTION_KEYS.tag,
    label: 'Sync tag filter',
    type: 'string' as const,
    default: '',
    description: 'Only sync UNM hosts carrying this tag (e.g. "zabbix"). Empty = all in-scope hosts.',
  },
  {
    key: SYNC_OPTION_KEYS.markerTag,
    label: 'Zabbix marker tag',
    type: 'string' as const,
    default: 'unm-managed',
    description: 'Host tag the sync writes onto every Zabbix host it manages (value = UNM host id). Drives matching + orphan detection — only hosts carrying this tag are ever touched.',
  },
  {
    key: SYNC_OPTION_KEYS.nameTemplate,
    label: 'Zabbix name template',
    type: 'string' as const,
    default: '{dns0}',
    description: 'Placeholder template for the Zabbix technical name. Placeholders: {dns0} (first DNS name), {friendlyName}, {ip0} (first IP). Empty falls back to {dns0}.',
  },
  {
    key: SYNC_OPTION_KEYS.groups,
    label: 'Zabbix groups',
    type: 'string' as const,
    default: '',
    description: 'Comma-separated Zabbix group names synced hosts are placed into (auto-created when missing and "auto-create groups" is on). Empty = no groups.',
  },
  { key: SYNC_OPTION_KEYS.autoCreateGroups, label: 'Auto-create groups', type: 'boolean' as const, default: true, description: 'Create the configured Zabbix groups when they do not exist yet.' },
  {
    key: SYNC_OPTION_KEYS.template,
    label: 'Zabbix template link',
    type: 'string' as const,
    default: '',
    description: 'Template name linked onto every synced host (e.g. "Linux by Zabbix agent"). Must already exist in Zabbix. Empty = no template.',
  },
  {
    key: SYNC_OPTION_KEYS.ipMode,
    label: 'IP interface mode',
    type: 'string' as const,
    default: 'all',
    enumOptions: ['all', 'primary'],
    description: 'Which UNM addresses become Zabbix IP interfaces. "all" = every known address; "primary" = only the first.',
  },
  {
    key: SYNC_OPTION_KEYS.deleteOrphans,
    label: 'Delete orphans',
    type: 'boolean' as const,
    default: false,
    description: 'When enabled, UNM-managed Zabbix hosts that are no longer in the inventory snapshot are DELETED. Off by default — retired hosts keep their monitoring history.',
  },
  {
    key: SYNC_OPTION_KEYS.inactiveAsDisabled,
    label: 'Inactive → disabled',
    type: 'boolean' as const,
    default: true,
    description: 'Map UNM\'s inactive (stale/retired) hosts onto a DISABLED Zabbix host instead of deleting them.',
  },
  {
    key: SYNC_OPTION_KEYS.adoptExisting,
    label: 'Adopt existing hosts',
    type: 'boolean' as const,
    default: false,
    description: 'When an untagged (manually created) Zabbix host has the same technical name as a rendered UNM host, CLAIM it — write the marker tag and manage it from now on — instead of failing with "already exists". Off by default.',
  },

  // --- Logging -------------------------------------------------------------------
  { key: 'logToApi', label: 'Send logs to UNM', type: 'boolean' as const, default: true, description: 'Ship structured log entries (poll/action failures) to the UNM API for the device Logs view.' },

  // --- Notifications ---------------------------------------------------------------
  { key: 'notifyAlerts', label: 'Mirror problems to notification center', type: 'boolean' as const, default: true, description: 'Push active Zabbix problems into UNM\'s notification center. Problems clear automatically when they disappear.' },
  {
    key: 'minSeverity',
    label: 'Minimum severity to mirror',
    type: 'integer' as const,
    default: 2,
    min: 0,
    max: 5,
    description: 'Lowest Zabbix severity mirrored into the notification center (0 Not classified, 1 Information, 2 Warning, 3 Average, 4 High, 5 Disaster). Lower it to 0 when your triggers are left at "Not classified".',
  },
];

// --- Metric descriptors -----------------------------------------------------------
const METRIC_DESCRIPTORS: MetricDescriptor[] = [
  // Canonical contract (docs/PLUGIN-DEVELOPMENT.md §5): running software version
  // under system.swVersion on every poll — the Devices page column reads this.
  { key: 'system.swVersion', label: 'Zabbix Version', type: 'string', visualization: 'text', group: 'System' },
  {
    key: 'zabbix.hosts',
    label: 'Monitored Hosts',
    type: 'string',
    visualization: 'table',
    columns: ['host', 'status'],
    group: 'Zabbix',
  },
  {
    key: 'zabbix.problems',
    label: 'Active Problems',
    type: 'string',
    visualization: 'table',
    columns: ['object', 'name', 'severity'],
    group: 'Zabbix',
  },
];

// --- Pre-wired server ---------------------------------------------------------------
const server = createPluginServer({
  identity,
  logTag: 'zabbix-plugin',
  jsonLimit: '1mb',
  // Static doc/license assets served at /assets/* (proxied by the API's
  // GET /plugins/:id/asset) — referenced from discovery.deviceSupport.
  assetsDir: path.join(__dirname, '../..'),
  discovery: {
    // Zabbix authenticates with an API token (preferred) or a user login.
    requiredSecretType: 'apiKeyNoSecret',
    requiredSecretTypes: ['apiKeyNoSecret', 'usernamePassword'],
    metrics: METRIC_DESCRIPTORS,
    options: PLUGIN_OPTIONS,
    actions: actionRegistry.listCatalog(),
    modules: actionRegistry.listModules(),
    // One-click "Sync to Zabbix" in the Devices page — runs zabbix.host.sync
    // through the standard plan workflow (write risk = confirm dialog).
    quickActions: [
      { id: 'sync-inventory', label: 'Sync inventory', kind: 'action' as const, actionId: 'zabbix.host.sync', description: 'Reconcile UNM\'s host inventory into this Zabbix server (create/update/delete per the sync options).' },
    ],
    // License/help/docs metadata for UNM's Plugins page (see ./deviceSupport.ts).
    deviceSupport: ZABBIX_DEVICE_SUPPORT,
    // Per-device health-check catalog (device-health-catalog §1): the API
    // persists this on the plugin row; per-check results ride /monitoring
    // `checks` (only fired, non-ok checks — clean polls omit the array).
    healthChecks: ZABBIX_HEALTH_CHECK_CATALOG,
  },
});
const app = server.app;

// --- Structured logging ---------------------------------------------------------------
const logger = createPluginLogger(identity);

// Notification-center mirroring (SDK createNotifier): fire-and-forget push of
// active problems into UNM's notification center. Gated per call by the
// `notifyAlerts` option, same pattern as logToApi.
const notifier = createNotifier(identity);

// --- Helpers --------------------------------------------------------------------------

/** Extracts the management address (host[:port]) from a request body. */
function hostOf(managementAddress: unknown): string {
  return typeof managementAddress === 'string' ? managementAddress.trim() : '';
}

/** Resolves effective transport + ports + base path from injected settings. */
function endpointsOf(settings: Record<string, unknown>): { transport: ZabbixTransport; ports: ZabbixPorts; basePath: string } {
  const t = typeof settings['transport'] === 'string' ? (settings['transport'] as ZabbixTransport) : 'auto';
  // "/" is the explicit marker for "frontend served at the web root" — an empty
  // value falls back to the /zabbix default (the API injects defaults, so an
  // unset option can never arrive empty).
  const rawBase = typeof settings['basePath'] === 'string' ? (settings['basePath'] as string).trim() : '';
  return {
    transport: t,
    ports: {
      httpsPort: clampInt(settings['httpsPort'], 1, 65535, 443),
      httpPort: clampInt(settings['httpPort'], 1, 65535, 80),
    },
    basePath: rawBase === '' ? '/zabbix' : rawBase,
  };
}

/** Resolves Zabbix credentials from the request's credentials body. */
function resolveCredentials(credentials: Record<string, unknown> | undefined): { creds?: ZabbixCredentials; error?: string } {
  if (!credentials || typeof credentials !== 'object') return { error: 'Missing credentials' };
  const token = typeof credentials['apiKey'] === 'string' && credentials['apiKey'].length > 0 ? credentials['apiKey'] : undefined;
  if (token) return { creds: { token } };
  const username = typeof credentials['username'] === 'string' ? credentials['username'] : undefined;
  const password = typeof credentials['password'] === 'string' ? credentials['password'] : undefined;
  if (username && password) return { creds: { username, password } };
  return { error: 'Missing Zabbix credentials — bind an "API Key (without secret)" (Zabbix API token) or a Username/Password secret to this device.' };
}

/** Builds a bound client for one Zabbix frontend. */
function buildClient(host: string, settings: Record<string, unknown>, creds: ZabbixCredentials, timeoutMs?: number) {
  const ep = endpointsOf(settings);
  return createZabbixClient(host, creds, ep.transport, ep.ports, ep.basePath, timeoutMs ?? clampInt(settings['timeoutMs'], 2000, 60000, 15000));
}

/** Human-readable message from an unknown rejection reason. */
function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

// ---------------------------------------------------------------------------
// POST /monitoring — the telemetry worker polls every ~30 s (10 s budget).
// Health comes from API reachability + auth. The version call doubles as the
// liveness probe; on success we fan out host.get + problem reads in parallel.
// A failed sub-read degrades to warning, never critical — partial data is useful.
// ---------------------------------------------------------------------------

app.post('/monitoring', async (req, res) => {
  const body = req.body ?? {};
  const deviceId: string | undefined = typeof body.deviceId === 'string' ? body.deviceId : undefined;
  const host = hostOf(body.managementAddress);
  try {
    await handleMonitoring(req, res, body, deviceId, host);
  } catch (err) {
    // Safety net: Express 4 does NOT catch rejections from async handlers.
    logger.error(`Monitoring poll crashed: ${errMsg(err)}`, { deviceId, context: { host } });
    res.status(200).json({
      deviceId: deviceId ?? null,
      collectedAt: new Date().toISOString(),
      health: 'critical',
      metrics: { 'system.error': errMsg(err) },
      metricDescriptors: [errorDescriptor()],
    });
  }
});

async function handleMonitoring(req: Request, res: Response, body: Record<string, unknown>, deviceId: string | undefined, host: string): Promise<void> {
  const settings = readSettings(req, PLUGIN_OPTIONS);
  logger.setEnabled(settings.logToApi === true);
  notifier.setEnabled(settings.notifyAlerts !== false);
  const timeoutMs = clampInt(settings['timeoutMs'], 2000, 60000, 15000);

  if (!host) {
    res.status(200).json({ deviceId: deviceId ?? null, collectedAt: new Date().toISOString(), health: 'critical', metrics: { 'system.error': 'Missing managementAddress' }, metricDescriptors: [errorDescriptor()], checks: [{ id: ZABBIX_ADDRESS_CONFIGURED.id, status: 'critical', message: 'Missing managementAddress' }] });
    return;
  }

  const { creds, error: credError } = resolveCredentials(body.credentials as Record<string, unknown> | undefined);
  if (!creds) {
    res.status(200).json({ deviceId: deviceId ?? null, collectedAt: new Date().toISOString(), health: 'critical', metrics: { 'system.error': credError ?? 'Missing credentials' }, metricDescriptors: [errorDescriptor()], checks: [{ id: ZABBIX_CREDENTIALS.id, status: 'critical', message: (credError ?? 'Missing credentials').trim().slice(0, 300) }] });
    return;
  }

  const client = buildClient(host, settings, creds, timeoutMs);
  // Additive checks[] (device-health-catalog): advisory per-check results that
  // ride alongside the unchanged aggregate verdict. Only FIRED (non-ok) checks
  // are passed — an empty/absent array leaves the API's stored check state
  // untouched, so the clean success path never sends one.
  const fail = (health: Health, error: string, checks?: HealthCheckResult[]): void => {
    res.status(200).json({ deviceId: deviceId ?? null, collectedAt: new Date().toISOString(), health, metrics: { 'system.error': error }, metricDescriptors: [errorDescriptor()], error, ...(checks && checks.length > 0 ? { checks } : {}) });
  };

  // Liveness + auth probe. A token-mode client needs no session; a login failure
  // surfaces as an auth error here.
  let version = '';
  try {
    version = await client.version();
  } catch (err) {
    if (isAuthError(err)) {
      const message = 'Invalid Zabbix credentials (API token rejected or user.login failed).';
      return fail('critical', message, [{ id: ZABBIX_AUTHENTICATION.id, status: 'critical', message: message.trim().slice(0, 300) }]);
    }
    logger.error(`Zabbix API unreachable at ${client.url}: ${errMsg(err)}`, { deviceId, context: { host } });
    const message = `Zabbix API unreachable: ${errMsg(err)}`;
    return fail('critical', message, [{ id: ZABBIX_REACHABLE.id, status: 'critical', message: message.trim().slice(0, 300) }]);
  }

  const metrics: Record<string, unknown> = {};
  // Canonical contract: system.swVersion on every poll (Devices page column).
  if (version) metrics['system.swVersion'] = version;

  let health: Health = 'ok';
  let firstError = '';
  // Additive checks[] (device-health-catalog): advisory per-check results that
  // ride alongside the unchanged aggregate verdict. Only FIRED (non-ok) checks
  // are emitted — a clean poll omits the checks key entirely.
  const firedChecks: HealthCheckResult[] = [];

  // Fan out the inventory reads in parallel — one slow RPC must not block the others.
  const [hostsRes, problemsRes] = await Promise.allSettled([client.getHosts(), client.getProblems(50)]);

  if (hostsRes.status === 'fulfilled') {
    metrics['zabbix.hosts'] = hostsRes.value.map((h) => ({ host: h.name || h.host, status: h.status === '1' ? 'disabled' : 'enabled' }));
  } else {
    firstError = firstError || `host list failed: ${errMsg(hostsRes.reason)}`;
    if (!isAuthError(hostsRes.reason)) health = 'warning';
    // Additive checks[] (device-health-catalog): mirrors the EXACT guard the
    // health assignment above uses — auth errors on this read are already
    // covered by the version() probe's authentication check, so they must not
    // fire the hosts check a second time.
    if (!isAuthError(hostsRes.reason)) firedChecks.push({ id: ZABBIX_HOSTS.id, status: 'warning', message: `host list failed: ${errMsg(hostsRes.reason)}`.trim().slice(0, 300) });
  }

  // Fresh problem snapshot for notification mirroring — null when the read did
  // not succeed this cycle (anti-flap contract: a failed read must neither add
  // nor clear bell entries). Truncation is detected via countOutput so a cap
  // can never be mistaken for "problems disappeared".
  let problemsFresh: ZabbixProblem[] | null = null;
  let problemsTruncated = false;
  if (problemsRes.status === 'fulfilled') {
    const rows = problemsRes.value;
    metrics['zabbix.problems'] = rows.map((p) => ({ object: p.object, name: p.name, severity: String(p.severity) }));
    problemsFresh = rows;
    try {
      // Best-effort completeness check — a failed count must not sink the poll.
      const total = await client.countProblems();
      problemsTruncated = total > rows.length;
    } catch { /* keep truncated=false; worst case: one over-resolve on a flaky count */ }
  } else {
    firstError = firstError || `problem list failed: ${errMsg(problemsRes.reason)}`;
    if (!isAuthError(problemsRes.reason)) health = 'warning';
    // Additive checks[] (device-health-catalog): mirrors the EXACT guard the
    // health assignment above uses — auth errors on this read are already
    // covered by the version() probe's authentication check, so they must not
    // fire the problems check a second time.
    if (!isAuthError(problemsRes.reason)) firedChecks.push({ id: ZABBIX_PROBLEMS.id, status: 'warning', message: `problem list failed: ${errMsg(problemsRes.reason)}`.trim().slice(0, 300) });
  }

  // Notification-center mirroring (gated by `notifyAlerts`): active problems at
  // or above the configured minimum severity, with stable per-event dedupe keys
  // and resolve-on-clear. A failed problem read passes null → the known-set is
  // left untouched.
  if (notifier.enabled) {
    mirrorZabbixProblems(notifier, host, deviceId ?? null, problemsFresh, problemsTruncated, clampInt(settings['minSeverity'], 0, 5, 2));
  }

  if (firstError && !('system.error' in metrics)) metrics['system.error'] = firstError;

  res.status(200).json({
    deviceId: deviceId ?? null,
    collectedAt: new Date().toISOString(),
    health,
    metrics,
    metricDescriptors: METRIC_DESCRIPTORS,
    // Additive checks[] — only the fired (non-ok) checks ride along
    // (advisory; the API ignores them for aggregate derivation). Clean
    // success: key omitted.
    ...(firedChecks.length > 0 ? { checks: firedChecks } : {}),
    // Echo back the effective settings we received — proof that the
    // API→plugin settings injection loop works end to end.
    activeSettings: {
      transport: endpointsOf(settings).transport,
      basePath: endpointsOf(settings).basePath,
      logToApi: settings.logToApi === true,
      notifyAlerts: settings.notifyAlerts !== false,
      minSeverity: clampInt(settings['minSeverity'], 0, 5, 2),
    },
  });
}

// ---------------------------------------------------------------------------
// POST /config — executes ONE action step against one Zabbix server. The API's
// config-job worker dispatches here with {actionId, input, credentials}; the
// plugin owns ALL logic (schema validation + RPC calls). Same contract as the
// other plugins: 200 + { success, result } on every path.
// ---------------------------------------------------------------------------

app.post('/config', async (req, res) => {
  const body = req.body ?? {};
  const deviceId = typeof body.deviceId === 'string' ? body.deviceId : null;
  const host = hostOf(body.managementAddress);

  // Registry shape preferred; legacy `{action, payload}` maps onto it.
  const actionId: string | undefined = typeof body.actionId === 'string' ? body.actionId : (typeof body.action === 'string' ? body.action : undefined);
  const input: Record<string, unknown> =
    body.input && typeof body.input === 'object'
      ? (body.input as Record<string, unknown>)
      : body.payload && typeof body.payload === 'object'
        ? (body.payload as Record<string, unknown>)
        : {};

  const settings = readSettings(req, PLUGIN_OPTIONS);
  logger.setEnabled(settings.logToApi === true);

  if (!actionId) {
    res.status(400).json({ success: false, result: { error: 'Missing actionId (or legacy "action")' } });
    return;
  }
  if (!host) {
    res.status(400).json({ success: false, result: { error: 'Missing managementAddress' } });
    return;
  }

  const action = actionRegistry.getAction(actionId);
  if (!action) {
    res.status(400).json({ success: false, result: { error: `Unknown action "${actionId}"` } });
    return;
  }

  const { creds, error: credError } = resolveCredentials(body.credentials as Record<string, unknown> | undefined);
  if (!creds) {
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
    const client = buildClient(host, settings, creds, action.timeoutMs ?? clampInt(settings['timeoutMs'], 2000, 60000, 15000));
    const ctx: ZabbixActionContext = { client, settings };
    const result = await action.execute(ctx, input);
    res.status(200).json({ success: result.success, result });
  } catch (err) {
    logger.error(`Config action ${actionId} failed for ${host}: ${errMsg(err)}`, { deviceId, context: { host, actionId } });
    // Transport-level failures (server down / not ready yet) are transient — the plan
    // executor re-dispatches them per the plan's retry policy. A ZabbixApiError means
    // the API answered (bad token, duplicate host, missing template, …) — hard failure.
    const retryable = !(err instanceof ZabbixApiError) && isTransientTransportError(err);
    res.status(200).json({ success: false, result: { error: errMsg(err), ...(retryable ? { retryable: true } : {}) } });
  }
});

// ---------------------------------------------------------------------------
// POST /plan — fan a single-device intent out to one step per device.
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
    const plan = await buildPlan(planReq);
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
  console.error('[zabbix-plugin] fatal startup error:', err);
  process.exit(1);
});
