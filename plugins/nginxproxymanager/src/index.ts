/**
 * UnifiedNetworkManager plugin for Nginx Proxy Manager — manages proxy hosts
 * through the NPM REST API (the same endpoints the web UI uses). Capabilities:
 * monitoring (API reachability + auth health + proxy-host count),
 * configuration (proxy-host list/enable/disable/create/update/delete actions
 * served to the plans system) + planning.
 *
 * Everything boring — identity/multi-instance resolution, the express app with
 * /healthz + /discover, mDNS advertising, settings-header parsing and input
 * validation — comes from @unm/plugin-sdk. This file declares WHAT the plugin
 * is and registers its own routes:
 *   - POST /monitoring  → health (token-auth reachability) + proxy-host count
 *   - POST /config      → run one catalog action step (validated, dispatched)
 *   - POST /plan        → fan a single-device intent out to per-device steps
 *
 * Credentials (Plan 4c ruling C1): device-scoped — the NPM login (email
 * identity + password) is the device's bound primary secret
 * (requiredSecretType 'usernamePassword'); the plugin never uses host creds.
 * A 2FA-protected NPM account is reported as critical with the ruling-C4
 * guidance (use a dedicated non-2FA API account) — the TOTP flow is not
 * implemented.
 */

import path from 'node:path';
import { Request, Response } from 'express';
import {
  clampInt,
  createPluginLogger,
  createPluginServer,
  errorDescriptor,
  type ApplicationRef,
  type Health,
  type HealthCheckResult,
  type MetricDescriptor,
  type PluginOptionDescriptor,
  readSettings,
  resolvePluginIdentity,
  validateInput,
} from '@unm/plugin-sdk';
import { NPM_REGISTRY, type NpmActionContext } from './actions';
import { mapNpmCertificates } from './certificates';
import { mapNpmProxyHosts } from './proxyHosts';
import { buildPlan, PlanningError } from './plan';
import {
  buildNpmClient,
  isTransportError,
  resolveNpmCredentials,
  urlCandidates,
  urlCandidatesForApplication,
  withTransportFallback,
  type NpmEndpointSettings,
} from './connection';
import { NpmAuthError, NpmTwoFactorError } from './client/npmClient';
import { NGINXPROXYMANAGER_DEVICE_SUPPORT } from './deviceSupport';
import {
  NGINXPROXYMANAGER_PLUGIN_NAME,
  NGINXPROXYMANAGER_PLUGIN_UUID,
  NGINXPROXYMANAGER_PLUGIN_VERSION,
} from './pluginMeta';
import {
  NGINX_PROXY_MANAGER_ADDRESS_CONFIGURED,
  NGINX_PROXY_MANAGER_AUTHENTICATION,
  NGINX_PROXY_MANAGER_COLLECTION,
  NGINX_PROXY_MANAGER_CREDENTIALS,
  NGINX_PROXY_MANAGER_HEALTH_CHECK_CATALOG,
  NGINX_PROXY_MANAGER_TWO_FACTOR,
} from './healthChecks';

// --- Identity -----------------------------------------------------------------
const identity = resolvePluginIdentity({
  uuid: NGINXPROXYMANAGER_PLUGIN_UUID, // stable primary key in the API (see ./pluginMeta)
  name: NGINXPROXYMANAGER_PLUGIN_NAME,
  description:
    'Nginx Proxy Manager management — proxy-host list/enable/disable/create/update/delete via the NPM REST API, plan/2FA gated (npm:write).',
  version: NGINXPROXYMANAGER_PLUGIN_VERSION,
  vendors: ['nginxproxymanager'],
  capabilities: ['monitoring', 'configuration', 'planning'],
});

// --- Options --------------------------------------------------------------------
const PLUGIN_OPTIONS: PluginOptionDescriptor[] = [
  {
    key: 'transport',
    label: 'Transport',
    type: 'string' as const,
    default: 'auto',
    enumOptions: ['auto', 'http', 'https'],
    description:
      'How to reach the NPM API. auto prefers HTTPS (accepting self-signed certs, common on NPM) and falls back to HTTP.',
  },
  {
    key: 'httpsPort',
    label: 'HTTPS port',
    type: 'integer' as const,
    default: 443,
    min: 1,
    max: 65535,
    description: 'Management HTTPS port when the address has no explicit port.',
  },
  {
    key: 'httpPort',
    label: 'HTTP port',
    type: 'integer' as const,
    default: 81,
    min: 1,
    max: 65535,
    description: "Management HTTP port when the address has no explicit port (NPM's default web port is 81).",
  },
  {
    key: 'timeoutMs',
    label: 'Request timeout (ms)',
    type: 'integer' as const,
    default: 15000,
    min: 2000,
    max: 60000,
    description: 'Per-request timeout for NPM API calls.',
  },
  {
    key: 'logToApi',
    label: 'Ship logs to UNM API',
    type: 'boolean' as const,
    default: false,
    description: 'Forward plugin logs to the UNM API log stream (Devices page).',
  },
];

// --- Metric descriptors ---------------------------------------------------------
// The Devices page column contract (system.swVersion) is NOT emitted: NPM's API
// exposes no version endpoint without an authenticated call, and health already
// performs the auth probe. The proxy-host count is this plugin's one signal.
const METRIC_DESCRIPTORS: MetricDescriptor[] = [
  {
    key: 'npm.proxyHostCount',
    label: 'Proxy Hosts',
    type: 'number',
    visualization: 'gauge',
    group: 'Nginx Proxy Manager',
  },
];

// --- Pre-wired server ---------------------------------------------------------------
const server = createPluginServer({
  identity,
  logTag: 'nginxproxymanager-plugin',
  jsonLimit: '100kb',
  iconsDir: path.join(__dirname, '../../icons'),
  assetsDir: path.join(__dirname, '../..'),
  discovery: {
    // NPM login = email identity + password (POST /api/tokens) — the device's
    // bound primary secret (usernamePassword). No extra credential slots (v1).
    requiredSecretType: 'usernamePassword',
    metrics: METRIC_DESCRIPTORS,
    options: PLUGIN_OPTIONS,
    actions: NPM_REGISTRY.listCatalog(),
    modules: NPM_REGISTRY.listModules(),
    iconUrl: '/icons/nginxproxymanager.svg',
    deviceSupport: NGINXPROXYMANAGER_DEVICE_SUPPORT,
    // Declared health-check catalog (see ./healthChecks.ts) — the API persists
    // it on the plugin row; per-device override rules bind to these ids.
    healthChecks: NGINX_PROXY_MANAGER_HEALTH_CHECK_CATALOG,
  },
});

// Exported for the route tests (index.test.ts drives the real express app).
export const app = server.app;

// --- Structured logging ---------------------------------------------------------------
const logger = createPluginLogger(identity);

function errMsg(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

/** Reads the optional application context (per-app bindings Task 4 dispatch) from a request body. */
function applicationOf(body: Record<string, unknown>): ApplicationRef | undefined {
  const a = body['application'];
  return a && typeof a === 'object' ? (a as ApplicationRef) : undefined;
}

/** Reads per-request settings (x-unm-settings header over declared defaults). */
function resolveSettings(req: Request): Record<string, unknown> {
  const settings = readSettings(req, PLUGIN_OPTIONS);
  logger.setEnabled(settings['logToApi'] === true);
  return settings;
}

function timeoutOf(settings: Record<string, unknown>): number {
  return clampInt(settings['timeoutMs'], 2000, 60000, 15000);
}

/**
 * The canonical critical-poll response (always HTTP 200 — health in the body).
 * Additive-optional checks argument (Ruling W3-1): fired checks ride alongside
 * the verdict; a 2-arg call emits no `checks` key at all.
 */
function criticalPoll(
  deviceId: string | undefined,
  message: string,
  checks?: HealthCheckResult[],
): Record<string, unknown> {
  return {
    deviceId: deviceId ?? null,
    collectedAt: new Date().toISOString(),
    health: 'critical',
    metrics: { 'system.error': message },
    metricDescriptors: [errorDescriptor()],
    ...(checks && checks.length > 0 ? { checks } : {}),
  };
}

// ---------------------------------------------------------------------------
// POST /monitoring — the telemetry worker polls every ~30 s (10 s budget).
// Health = API reachability + auth (the token request IS the probe). On success
// the proxy-host count is emitted; absent/failed auth surfaces as critical
// with a clear message. Always HTTP 200 — health lives in the body.
// ---------------------------------------------------------------------------

app.post('/monitoring', async (req, res) => {
  const body = (req.body ?? {}) as Record<string, unknown>;
  const deviceId: string | undefined = typeof body['deviceId'] === 'string' ? body['deviceId'] : undefined;
  try {
    await handleMonitoring(req, res, body, deviceId);
  } catch (err) {
    // Safety net: Express does NOT catch rejections from async handlers.
    const detail = errMsg(err);
    logger.error(`Monitoring poll crashed: ${detail}`, { deviceId, context: {} });
    // Additive checks[] (device-health-catalog): the poll crashed before any
    // verdict — the collection condition fired; the verdict is unchanged.
    res.status(200).json(criticalPoll(deviceId, detail, [
      { id: NGINX_PROXY_MANAGER_COLLECTION.id, status: 'critical', message: detail.slice(0, 300) },
    ]));
  }
});

async function handleMonitoring(
  req: Request,
  res: Response,
  body: Record<string, unknown>,
  deviceId: string | undefined,
): Promise<void> {
  const settings = resolveSettings(req);
  const timeoutMs = timeoutOf(settings);

  const address = typeof body['managementAddress'] === 'string' ? body['managementAddress'].trim() : '';
  if (!address) {
    // Additive checks[] (device-health-catalog): no management address — the
    // address-configured condition fired; the verdict is unchanged.
    res.status(200).json(criticalPoll(deviceId, 'Missing managementAddress', [
      { id: NGINX_PROXY_MANAGER_ADDRESS_CONFIGURED.id, status: 'critical', message: 'Missing managementAddress' },
    ]));
    return;
  }

  const { creds, error: credError } = resolveNpmCredentials(
    body['credentials'] as Record<string, unknown> | undefined,
  );
  if (!creds) {
    // Additive checks[] (device-health-catalog): no NPM login bound — the
    // credentials condition fired; the verdict is unchanged.
    const credMessage = credError ?? 'Missing credentials';
    res.status(200).json(criticalPoll(deviceId, credMessage, [
      { id: NGINX_PROXY_MANAGER_CREDENTIALS.id, status: 'critical', message: credMessage.slice(0, 300) },
    ]));
    return;
  }

  const application = applicationOf(body);
  const candidates = application
    ? urlCandidatesForApplication(application, address, settings as NpmEndpointSettings)
    : urlCandidates(address, settings as NpmEndpointSettings);
  try {
    const hosts = await withTransportFallback(candidates, (baseUrl) =>
      buildNpmClient(baseUrl, creds, timeoutMs).listProxyHosts(),
    );
    const metrics: Record<string, unknown> = { 'npm.proxyHostCount': hosts.length };
    // Cert id → nice_name lookup for reverseProxyHosts.certificateName, built
    // inside the inventory gate below (the cert list is the only source).
    // Stays undefined on non-inventory polls and cert-fetch failures — the
    // mapper then emits certificateName '' for every row.
    let certsById: Map<number, string> | undefined;
    // Certificates: inventory-gated (PEMs are KB/cert — never on 30 s metric
    // polls; the API sends the collectInventory hint on inventory-due polls
    // only). Best-effort: a certificate-list failure must NOT fail the poll
    // and must NOT wipe existing rows — omit the key entirely. An empty
    // array [] IS emitted (authoritative wipe semantics preserved).
    if (body['collectInventory'] !== false) {
      try {
        const certs = await withTransportFallback(candidates, (baseUrl) =>
          buildNpmClient(baseUrl, creds, timeoutMs).listCertificates(),
        );
        certsById = new Map(
          certs
            .filter((c) => typeof c?.id === 'number' && Number.isFinite(c.id) && typeof c.nice_name === 'string')
            .map((c) => [c.id, c.nice_name as string] as [number, string]),
        );
        metrics['certificates'] = mapNpmCertificates(certs, { host: address });
      } catch (certErr) {
        // Error only — never log meta wholesale or PEM bodies.
        logger.debug(`Certificate collection skipped (best-effort): ${errMsg(certErr)}`, {
          deviceId,
          context: { host: address },
        });
      }
    }
    // reverseProxyHosts inventory: emitted EVERY poll (the host list above is
    // fetched unconditionally and the rows are light — no inventory gate).
    // certificateName degrades to '' whenever certsById is unavailable.
    metrics['reverseProxyHosts'] = mapNpmProxyHosts(hosts, { host: address, certsById });
    res.status(200).json({
      deviceId: deviceId ?? null,
      collectedAt: new Date().toISOString(),
      health: 'ok',
      metrics,
      metricDescriptors: METRIC_DESCRIPTORS,
    });
  } catch (err) {
    let message: string;
    // Additive checks[] (device-health-catalog): exactly one check per verdict
    // branch; the message construction below stays byte-identical.
    let check: HealthCheckResult;
    if (err instanceof NpmTwoFactorError) {
      message = errMsg(err); // already carries the ruling-C4 guidance
      check = { id: NGINX_PROXY_MANAGER_TWO_FACTOR.id, status: 'critical', message: message.slice(0, 300) };
    } else if (err instanceof NpmAuthError) {
      message = `Invalid NPM credentials — ${errMsg(err)}`;
      check = { id: NGINX_PROXY_MANAGER_AUTHENTICATION.id, status: 'critical', message: message.slice(0, 300) };
    } else {
      message = `NPM monitoring failed: ${errMsg(err)}`;
      check = { id: NGINX_PROXY_MANAGER_COLLECTION.id, status: 'critical', message: message.slice(0, 300) };
    }
    logger.error(`Monitoring poll unhealthy for ${address}: ${message}`, { deviceId, context: { host: address } });
    res.status(200).json(criticalPoll(deviceId, message, [check]));
  }
}

// ---------------------------------------------------------------------------
// POST /config — run one catalog action step. The plugin is the authority on
// input validation (validateInput against the action's declared schema).
// ---------------------------------------------------------------------------

app.post('/config', async (req, res) => {
  const body = (req.body ?? {}) as Record<string, unknown>;
  const deviceId = typeof body['deviceId'] === 'string' ? body['deviceId'] : null;
  const address = typeof body['managementAddress'] === 'string' ? body['managementAddress'].trim() : '';

  // Registry shape preferred; legacy `{action, payload}` maps onto it.
  const actionId: string | undefined =
    typeof body['actionId'] === 'string'
      ? body['actionId']
      : typeof body['action'] === 'string'
        ? body['action']
        : undefined;
  const input: Record<string, unknown> =
    body['input'] && typeof body['input'] === 'object'
      ? (body['input'] as Record<string, unknown>)
      : body['payload'] && typeof body['payload'] === 'object'
        ? (body['payload'] as Record<string, unknown>)
        : {};

  const settings = resolveSettings(req);
  const timeoutMs = timeoutOf(settings);

  if (!actionId) {
    res.status(400).json({ success: false, result: { error: 'Missing actionId (or legacy "action")' } });
    return;
  }
  if (!address) {
    res.status(400).json({ success: false, result: { error: 'Missing managementAddress' } });
    return;
  }

  const action = NPM_REGISTRY.getAction(actionId);
  if (!action) {
    res.status(400).json({ success: false, result: { error: `Unknown action "${actionId}"` } });
    return;
  }

  const { creds, error: credError } = resolveNpmCredentials(
    body['credentials'] as Record<string, unknown> | undefined,
  );
  if (!creds) {
    res.status(200).json({ success: false, result: { error: credError ?? 'Missing credentials' } });
    return;
  }

  // Validate input against the action's declared schema — the plugin is the authority.
  const issues = validateInput(action.inputSchema, input);
  if (issues.length > 0) {
    res
      .status(200)
      .json({
        success: false,
        result: { error: `Invalid input for ${actionId}: ${issues.map((i) => `${i.path}: ${i.message}`).join('; ')}` },
      });
    return;
  }

  try {
    const application = applicationOf(body);
    const candidates = application
      ? urlCandidatesForApplication(application, address, settings as NpmEndpointSettings)
      : urlCandidates(address, settings as NpmEndpointSettings);
    const result = await withTransportFallback(candidates, async (baseUrl) => {
      const client = buildNpmClient(baseUrl, creds, action.timeoutMs ?? timeoutMs);
      const ctx: NpmActionContext = {
        client,
        settings,
        credentials: (body['credentials'] as Record<string, unknown> | undefined) ?? undefined,
        deviceId,
      };
      return action.execute(ctx, input);
    });
    res.status(200).json({ success: result.success, result });
  } catch (err) {
    logger.error(`Config action ${actionId} failed: ${errMsg(err)}`, {
      deviceId,
      context: { host: address, actionId },
    });
    // Transport-level failures are transient — the plan executor re-dispatches
    // them per the plan's retry policy. Action-level errors (auth, 4xx, 2FA)
    // stay hard failures.
    const retryable = isTransportError(err);
    res.status(200).json({
      success: false,
      result: { error: errMsg(err), ...(retryable ? { retryable: true } : {}) },
    });
  }
});

// ---------------------------------------------------------------------------
// POST /plan — fan a single-device intent out to one step per device.
// ---------------------------------------------------------------------------

app.post('/plan', async (req, res) => {
  const body = (req.body ?? {}) as Record<string, unknown>;
  logger.setEnabled(resolveSettings(req)['logToApi'] === true);

  const intentBody = body['intent'] as Record<string, unknown> | undefined;
  const planReq: Parameters<typeof buildPlan>[0] = {
    intent: {
      actionId: typeof intentBody?.['actionId'] === 'string' ? intentBody['actionId'] : '',
      inputs:
        intentBody?.['inputs'] && typeof intentBody['inputs'] === 'object'
          ? (intentBody['inputs'] as Record<string, unknown>)
          : {},
    },
    devices: Array.isArray(body['devices'])
      ? (body['devices'] as { deviceId?: string; managementAddress?: string; credentials?: Record<string, unknown> }[]).map((d) => ({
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
      logger.error(`Planning ${planReq.intent.actionId} failed: ${err.message}`, {
        context: { actionId: planReq.intent.actionId, deviceCount: planReq.devices.length },
      });
      res.status(400).json({ error: err.message });
      return;
    }
    const message = errMsg(err);
    logger.error(`Planning ${planReq.intent.actionId} failed unexpectedly: ${message}`, {
      context: { actionId: planReq.intent.actionId, deviceCount: planReq.devices.length },
    });
    res.status(500).json({ error: message });
  }
});

// ---------------------------------------------------------------------------
// Startup — bind the port + start mDNS advertising (SDK handles both).
// Gated on require.main so importing this module (route tests) never binds a
// port or leaks a listener.
// ---------------------------------------------------------------------------
if (require.main === module) {
  server.listen().catch((err) => {
    console.error('[nginxproxymanager-plugin] fatal startup error:', err);
    process.exit(1);
  });
}