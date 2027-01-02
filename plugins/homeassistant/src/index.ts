/**
 * UnifiedNetworkManager plugin: Home Assistant.
 *
 * Task 3.1: identity, option declarations and the REAL /monitoring route
 * (collector in ./monitoring.ts). Task 4.2: metrics['updates'] emission +
 * the shared-client pool (./clientPool.ts). Task 5.1: the action catalog
 * (ha.entity.*, ha.update.*) dispatched via POST /config (./actions.ts).
 * Task 6.1: quick actions (QUICK_ACTIONS in ./constants.ts + the
 * POST /quick-action url resolver below), discovery catalog wiring, and the
 * plugin icon. Task 7.1: the /plan route (./plan.ts).
 *
 * Everything boring — identity/multi-instance resolution, the express app with
 * /healthz + /discover, mDNS advertising, settings-header parsing — comes from
 * @unm/plugin-sdk. This file only declares WHAT the plugin is and registers
 * its own routes. Constants live in ./constants.ts (importable without
 * booting the server).
 */

import {
  Health,
  HealthCheckResult,
  clampInt,
  createPluginServer,
  errorDescriptor,
  quickActionHandler,
  readSettings,
  resolvePluginIdentity,
} from '@unm/plugin-sdk';
import {
  PLUGIN_CAPABILITIES,
  PLUGIN_NAME,
  PLUGIN_OPTIONS,
  PLUGIN_UUID,
  PLUGIN_VERSION,
  PLUGIN_VENDORS,
  QUICK_ACTIONS,
  buildHaWebUiUrl,
} from './constants';
import { resolveBaseUrl } from './client';
import { getSharedClient } from './clientPool';
import { HA_METRIC_DESCRIPTORS, collectDeviceMetrics } from './monitoring';
import { dispatchConfigRequest, haActions } from './actions';
import { buildPlan, PlanningError } from './plan';
import { HA_DEVICE_SUPPORT } from './deviceSupport';
import { HOMEASSISTANT_ADDRESS_CONFIGURED, HOMEASSISTANT_COLLECTION, HOMEASSISTANT_CREDENTIALS, HOMEASSISTANT_HEALTH_CHECK_CATALOG } from './healthChecks';
import path from 'node:path';

// --- Identity -----------------------------------------------------------------
// Multi-instance support (PLUGIN_INSTANCE_ID / PLUGIN_DISPLAY_NAME) and env
// resolution are handled by resolvePluginIdentity.
const identity = resolvePluginIdentity({
  uuid: PLUGIN_UUID,
  name: PLUGIN_NAME,
  version: PLUGIN_VERSION,
  vendors: PLUGIN_VENDORS,
  capabilities: [...PLUGIN_CAPABILITIES],
});

// --- Pre-wired server ---------------------------------------------------------------
// cors + json + /healthz + /discover come from the SDK; mDNS advertising starts
// on listen(). The API discovers this plugin via mDNS or by polling its endpoint.
const server = createPluginServer({
  identity,
  logTag: 'homeassistant-plugin',
  jsonLimit: '100kb',
  // Static doc/license assets served at /assets/* (proxied by the API's
  // GET /plugins/:id/asset).
  assetsDir: path.join(__dirname, '../..'),
  // Plugin icon served at /icons/homeassistant.svg (wled/shelly convention:
  // <plugin root>/icons, resolved relative to dist/src/).
  iconsDir: path.join(__dirname, '../../icons'),
  discovery: {
    // Secret type for the HA long-lived access token ('apiKeyNoSecret', field
    // `apiKey`) — the API decrypts it into the /monitoring request body
    // (telemetry.ts), same pattern as shelly/zabbix. Plan L58: the token's
    // HA user must be admin (update services are admin-only).
    requiredSecretType: 'apiKeyNoSecret',
    metrics: HA_METRIC_DESCRIPTORS,
    options: PLUGIN_OPTIONS,
    // The task-5.1 action catalog + its modules, so the webapp can offer the
    // kind:'action' quick actions and the /config dispatcher (kit T2/T6).
    actions: haActions.listCatalog(),
    modules: haActions.listModules(),
    quickActions: QUICK_ACTIONS,
    iconUrl: '/icons/homeassistant.svg',
    // License/docs metadata for UNM's Plugins page (see ./deviceSupport.ts).
    deviceSupport: HA_DEVICE_SUPPORT,
    // Declared health-check catalog (see ./healthChecks.ts) — the API persists
    // it on the plugin row; per-device override rules bind to these ids.
    healthChecks: HOMEASSISTANT_HEALTH_CHECK_CATALOG,
    // No deviceModels catalog: HA entities are user-created, not a hardware
    // model list.
  },
});
const app = server.app;

// --- POST /monitoring ----------------------------------------------------------
// The API polls this every ~30 s with a HARD 10 s budget. Contract: ALWAYS
// answer HTTP 200 — health carries the verdict (never 500 on device errors).
// Verdict + metrics come from collectDeviceMetrics (./monitoring.ts); this
// route only resolves settings/credentials and wraps the result.
app.post('/monitoring', async (req, res) => {
  // Express does NOT catch async handler rejections — wrap everything.
  try {
    const body = req.body ?? {};
    const deviceId = typeof body.deviceId === 'string' ? body.deviceId : null;
    const managementAddress = typeof body.managementAddress === 'string' ? body.managementAddress : '';
    const settings = readSettings(req, PLUGIN_OPTIONS); // defaults ⊕ user overrides

    // Always-200 failure shape (mirrors shelly's fail()): the API treats
    // non-200 as transport failure, so device/config problems ride in `health`
    // + `system.error`, never in an HTTP status code.
    // Additive-optional checks argument (Ruling W3-1): fired checks ride
    // alongside the verdict; a 2-arg call emits no `checks` key at all.
    const fail = (health: Health, error: string, checks?: HealthCheckResult[]): void => {
      res.status(200).json({
        deviceId,
        collectedAt: new Date().toISOString(),
        health,
        metrics: { 'system.error': error },
        metricDescriptors: [...HA_METRIC_DESCRIPTORS, errorDescriptor()],
        error,
        ...(checks && checks.length > 0 ? { checks } : {}),
      });
    };

    if (!deviceId) {
      return fail('critical', 'Monitoring request without deviceId.', [
        { id: HOMEASSISTANT_ADDRESS_CONFIGURED.id, status: 'critical', message: 'Monitoring request without deviceId.' },
      ]);
    }

    // Credentials: the API injects the device's decrypted secret into the
    // request body (telemetry.ts:201-205) — for requiredSecretType
    // 'apiKeyNoSecret' the single field is `apiKey` (the HA token). Mirror
    // shelly's credential-from-body pattern.
    const credentials = (body.credentials ?? {}) as Record<string, unknown>;
    const token = typeof credentials.apiKey === 'string' ? credentials.apiKey.trim() : '';
    if (!token) {
      return fail('critical', 'No Home Assistant API token — bind an apiKeyNoSecret secret (field `apiKey`).', [
        { id: HOMEASSISTANT_CREDENTIALS.id, status: 'critical', message: 'No Home Assistant API token bound.' },
      ]);
    }

    let baseUrl: string;
    try {
      baseUrl = resolveBaseUrl(settings, managementAddress);
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      return fail('critical', detail, [
        { id: HOMEASSISTANT_ADDRESS_CONFIGURED.id, status: 'critical', message: detail.slice(0, 300) },
      ]);
    }

    // Shared-client pool (task 4.2 / 3.1 review fix): HaClient's TtlCache +
    // single-flight live on the INSTANCE, so a FRESH client per request would
    // defeat decision 6 — N devices would cost N × GET /api/states per cycle.
    // getSharedClient() keys by baseUrl+token, so all devices behind the same
    // HA instance share ONE client: the collector's unconditional
    // getSnapshot() costs ≤1 HTTP hit per TTL window, ACROSS devices.
    // clampInt enforces the declared 1000–60000 contract even against a
    // malformed settings header (the API validates on save; this is defence in
    // depth — shelly's clientOf() clamps its own timeoutMs the same way).
    const client = getSharedClient(baseUrl, token, {
      snapshotTtlMs: clampInt(settings.snapshotTtlMs, 1000, 60000, 10000),
    });

    const result = await collectDeviceMetrics(client, deviceId, managementAddress, settings);

    // healthReasons: severity must match-or-exceed `health` — for 'ok' the
    // API ignores them, so only attach them for non-ok verdicts.
    const payload: Record<string, unknown> = {
      deviceId,
      collectedAt: new Date().toISOString(),
      health: result.health,
      metrics: result.metrics,
      metricDescriptors: result.metricDescriptors,
      // Additive checks[] (device-health-catalog): the collector attaches the
      // fired checks on its non-ok verdict branches; a clean ok poll carries
      // none and the spread adds no `checks` key (fired-only contract).
      ...(result.checks && result.checks.length > 0 ? { checks: result.checks } : {}),
    };
    if (result.message && result.health !== 'ok') {
      payload.error = result.message;
      if (result.health === 'critical' || result.health === 'warning') {
        payload.healthReasons = [{ severity: result.health, message: result.message }];
      }
    }
    res.status(200).json(payload);
  } catch (err) {
    // Unexpected internal error — still ALWAYS 200 (contract rule #4).
    const detail = err instanceof Error ? err.message : String(err);
    res.status(200).json({
      deviceId: typeof req.body?.deviceId === 'string' ? req.body.deviceId : null,
      collectedAt: new Date().toISOString(),
      health: 'critical',
      metrics: { 'system.error': `Internal error: ${detail}` },
      metricDescriptors: [...HA_METRIC_DESCRIPTORS, errorDescriptor()],
      error: `Internal error: ${detail}`,
      // Additive fired check (device-health-catalog): the internal-error site
      // rides the collection check; the verdict above is byte-identical.
      checks: [{ id: HOMEASSISTANT_COLLECTION.id, status: 'critical', message: `Internal error: ${detail}`.slice(0, 300) }],
    });
  }
});

// --- POST /config ----------------------------------------------------------
// Task 5.1: action dispatch (ha.entity.* / ha.update.* — catalog in
// ./actions.ts). The logic lives in dispatchConfigRequest() because THIS file
// calls server.listen() at module scope and cannot be imported in jest (the
// same constraint that keeps /monitoring route-tested only via its collector).
// Shape mirrors shelly's /config: 400 for malformed requests (missing
// actionId / managementAddress, unknown action); 200 {success, result} for
// everything else — runtime failures carry their text at result.details.error,
// input-validation failures at result.error (plan constraint 5).
app.post('/config', async (req, res) => {
  try {
    const settings = readSettings(req, PLUGIN_OPTIONS);
    const outcome = await dispatchConfigRequest(req.body ?? {}, {
      settings,
      // Shared-client pool — the SAME instance as /monitoring (ruling (c)):
      // HaClient's TtlCache + single-flight live on the instance, so action
      // calls reuse the snapshot cache instead of re-fetching per request.
      makeClient: (baseUrl, token) =>
        getSharedClient(baseUrl, token, {
          snapshotTtlMs: clampInt(settings.snapshotTtlMs, 1000, 60000, 10000),
        }),
    });
    res.status(outcome.status).json(outcome.body);
  } catch (err) {
    // Express does NOT catch async handler rejections — last-resort shape.
    res.status(200).json({
      success: false,
      result: { error: err instanceof Error ? err.message : String(err) },
    });
  }
});

// --- POST /plan ----------------------------------------------------------
// Task 7.1: build an execution plan for an intent across devices. Called by
// the API's createPlanCore (POST /plans + automation intents). HA actions all
// target exactly one device, so this is a pure fan-out with input validation;
// ha.update.install steps append a settle-wait + inventory-refresh tail
// (the HA instance reboots during the OTA) — see src/plan.ts. Route shape
// mirrors wled's/shelly's: PlanningError → 400 {error}, unexpected → 500.
app.post('/plan', async (req, res) => {
  const body = req.body ?? {};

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
    deviceInputs: body.deviceInputs && typeof body.deviceInputs === 'object' ? (body.deviceInputs as Record<string, Record<string, unknown>>) : undefined,
  };

  try {
    const plan = buildPlan(planReq);
    res.status(200).json({ plan });
  } catch (err) {
    if (err instanceof PlanningError) {
      console.error(`[homeassistant-plugin] Planning ${planReq.intent.actionId} failed: ${err.message} (devices=${planReq.devices.length})`);
      res.status(400).json({ error: err.message });
      return;
    }
    console.error(`[homeassistant-plugin] Planning crashed: ${(err as Error).message}`);
    res.status(500).json({ error: (err as Error).message });
  }
});

// --- POST /quick-action ---------------------------------------------------
// Task 6.1: resolves the kind:'url' quick action (ha-webui). The kind:'action'
// entries are NOT executed here — the webapp dispatches them through POST
// /config, which runs the SDK validateInput + the catalog's own error shapes
// (NIT-4 carry-over from the 5.1 review: /config stays the ONLY execution
// path for action quick actions; never call execute() from this wiring).
app.post(
  '/quick-action',
  quickActionHandler(async (body, req) => {
    const settings = readSettings(req, PLUGIN_OPTIONS);
    const qa = QUICK_ACTIONS.find((q) => q.id === body.actionId && q.kind === 'url');
    if (!qa) throw new Error(`Unknown url quick action: ${body.actionId}`);
    // buildHaWebUiUrl folds haUrl/transport/webUiPort/basePath + the device
    // address into the full base — no port is hard-coded here (docs §4a).
    return { url: buildHaWebUiUrl(settings, body.managementAddress) };
  }, 'homeassistant-plugin'),
);

// listen() binds the conventional plugin port (4080 by default; override with
// the PORT env var) and starts mDNS advertising — both handled by the SDK.
server.listen().catch((err) => {
  console.error('[homeassistant-plugin] fatal startup error:', err);
  process.exit(1);
});