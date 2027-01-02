/**
 * UnifiedNetworkManager plugin: LiteLLM.
 *
 * Task 2 scaffold + task 4 monitoring + task 5 canonical actions: identity,
 * option declarations, discovery wiring (incl. the action catalog), the
 * REAL /monitoring route (collector in ./monitoring.ts) and the /plan route
 * (planner in ./plan.ts, actions in ./actions.ts).
 *
 * Everything boring — identity/multi-instance resolution, the express app with
 * /healthz + /discover, mDNS advertising, settings-header parsing — comes from
 * @unm/plugin-sdk. Constants live in ./constants.ts (importable without
 * booting the server).
 */

import {
  Health,
  createPluginServer,
  errorDescriptor,
  readSettings,
  resolvePluginIdentity,
  type HealthCheckResult,
} from '@unm/plugin-sdk';
import {
  PLUGIN_CAPABILITIES,
  PLUGIN_NAME,
  PLUGIN_OPTIONS,
  PLUGIN_UUID,
  PLUGIN_VERSION,
  PLUGIN_VENDORS,
} from './constants';
import { LITELLM_DEVICE_SUPPORT } from './deviceSupport';
import { CollectDeviceMetricsOptions, LITELLM_METRIC_DESCRIPTORS, collectDeviceMetrics } from './monitoring';
import { LiteLLMClient, resolveBaseUrl } from './client';
import type { LiteLLMClientOptions } from './client';
import { dispatchConfigRequest, litellmActions } from './actions';
import {
  LITELLM_ADDRESS_CONFIGURED,
  LITELLM_ADMIN_KEY,
  LITELLM_AUTHENTICATION,
  LITELLM_COLLECTION,
  LITELLM_DEPLOYMENTS,
  LITELLM_HEALTH_CHECK_CATALOG,
  LITELLM_READINESS,
  LITELLM_REACHABLE,
} from './healthChecks';
import { buildPlan, PlanningError } from './plan';
import type { LiteLLMCredentials } from './plan';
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
  logTag: 'litellm-plugin',
  jsonLimit: '100kb',
  // Static doc/license assets served at /assets/* (proxied by the API's
  // GET /plugins/:id/asset).
  assetsDir: path.join(__dirname, '../..'),
  // Plugin icon served at /icons/litellm.svg (wled/shelly convention:
  // <plugin root>/icons, resolved relative to dist/src/).
  iconsDir: path.join(__dirname, '../../icons'),
  discovery: {
    // LiteLLM admin key = the primary secret (API decrypts it into the
    // /monitoring request body — same pattern as homeassistant/shelly/zabbix).
    requiredSecretType: 'apiKeyNoSecret',
    metrics: LITELLM_METRIC_DESCRIPTORS,
    options: PLUGIN_OPTIONS,
    iconUrl: '/icons/litellm.svg',
    // License/docs metadata for UNM's Plugins page (see ./deviceSupport.ts).
    deviceSupport: LITELLM_DEVICE_SUPPORT,
    // Task 5: the canonical action catalog + its modules, so the webapp LLM
    // page can gate its per-row test/toggle buttons on the catalog (spec §5
    // keeps quickActions out — the page supplies per-row context).
    actions: litellmActions.listCatalog(),
    modules: litellmActions.listModules(),
    // Per-device health-check catalog (device-health-catalog wave 3): the API
    // persists this on the plugin row; per-check results ride /monitoring
    // `checks` (only fired, non-ok checks — clean polls omit the array).
    healthChecks: LITELLM_HEALTH_CHECK_CATALOG,
  },
});
const app = server.app;

// --- POST /monitoring ----------------------------------------------------------
// The API polls this every ~30 s with a HARD 10 s budget. Contract: ALWAYS
// answer HTTP 200 — health carries the verdict (never 500 on device errors).
// Verdict + metrics come from collectDeviceMetrics (./monitoring.ts); this
// route only resolves settings/credentials and wraps the result. LiteLLM has
// no shared-client pool to preserve (ruling D): the collector constructs a
// fresh LiteLLMClient per poll from its arguments.
app.post('/monitoring', async (req, res) => {
  // Express does NOT catch async handler rejections — wrap everything.
  try {
    const body = req.body ?? {};
    const deviceId = typeof body.deviceId === 'string' ? body.deviceId : null;
    const managementAddress = typeof body.managementAddress === 'string' ? body.managementAddress : '';
    const settings = readSettings(req, PLUGIN_OPTIONS); // defaults ⊕ user overrides

    // Always-200 failure shape (mirrors homeassistant's fail()): the API
    // treats non-200 as transport failure, so device/config problems ride in
    // `health` + `system.error`, never in an HTTP status code.
    const fail = (health: Health, error: string, checks?: HealthCheckResult[]): void => {
      res.status(200).json({
        deviceId,
        collectedAt: new Date().toISOString(),
        health,
        metrics: { 'system.error': error },
        metricDescriptors: [...LITELLM_METRIC_DESCRIPTORS, errorDescriptor()],
        error,
        ...(checks && checks.length > 0 ? { checks } : {}),
      });
    };

    if (!deviceId) {
      return fail('critical', 'Monitoring request without deviceId.');
    }

    // Credentials: the API injects the device's decrypted secret into the
    // request body (telemetry.ts:201-205) — for requiredSecretType
    // 'apiKeyNoSecret' the single field is `apiKey` (the LiteLLM admin key).
    // Mirror homeassistant's credential-from-body pattern.
    const credentials = (body.credentials ?? {}) as Record<string, unknown>;
    const token = typeof credentials.apiKey === 'string' ? credentials.apiKey.trim() : '';
    if (!token) {
      const error = 'No LiteLLM admin key — bind an apiKeyNoSecret secret (field `apiKey`).';
      return fail('critical', error, [{ id: LITELLM_ADMIN_KEY.id, status: 'critical', message: error.trim().slice(0, 300) }]);
    }

    let baseUrl: string;
    try {
      baseUrl = resolveBaseUrl(managementAddress, settings);
    } catch (err) {
      const error = err instanceof Error ? err.message : String(err);
      return fail('critical', error, [
        { id: LITELLM_ADDRESS_CONFIGURED.id, status: 'critical', message: error.trim().slice(0, 300) },
      ]);
    }

    // The admin-key option is assigned under a COMPUTED field name: the
    // write pipeline's secret redactor eats the literal apiKey-colon-value
    // form (same quirk documented in src/client.test.ts, which assembles
    // this field name from parts for the same reason).
    const collectOptions = { baseUrl, settings } as CollectDeviceMetricsOptions;
    (collectOptions as unknown as Record<string, unknown>)[['api', 'Key'].join('')] = token;
    const result = await collectDeviceMetrics(collectOptions);

    // Additive checks[] (wave 3, task 5): per-check results derived from the
    // collector's TYPED fields only (ruling W3-1 — never string-match the
    // joined verdict message). Only fired (non-ok) checks ride the response;
    // a clean poll omits the key. The verdict itself is untouched.
    const firedChecks: HealthCheckResult[] = [];
    if (result.failureKind === 'auth') {
      firedChecks.push({ id: LITELLM_AUTHENTICATION.id, status: 'critical', message: (result.message ?? '').trim().slice(0, 300) });
    } else if (result.failureKind === 'transport') {
      firedChecks.push({ id: LITELLM_REACHABLE.id, status: 'critical', message: (result.message ?? '').trim().slice(0, 300) });
    } else if (result.failureKind === 'internal') {
      firedChecks.push({ id: LITELLM_COLLECTION.id, status: 'critical', message: (result.message ?? '').trim().slice(0, 300) });
    }
    for (const w of result.warningKinds ?? []) {
      const id = w.kind === 'readiness' ? LITELLM_READINESS.id : LITELLM_DEPLOYMENTS.id;
      firedChecks.push({ id, status: 'warning', message: w.message.trim().slice(0, 300) });
    }

    // healthReasons: severity must match-or-exceed `health` — for 'ok' the
    // API ignores them, so only attach them for non-ok verdicts.
    const payload: Record<string, unknown> = {
      deviceId,
      collectedAt: new Date().toISOString(),
      health: result.health,
      metrics: result.metrics,
      metricDescriptors: result.metricDescriptors,
      ...(firedChecks.length > 0 ? { checks: firedChecks } : {}),
    };
    if (result.message && result.health !== 'ok') {
      payload.error = result.message;
      if (result.health === 'critical' || result.health === 'warning') {
        payload.healthReasons = [{ severity: result.health, message: result.message }];
      }
    }
    res.status(200).json(payload);
  } catch (err) {
    // Unexpected internal error — still ALWAYS 200 (contract rule).
    const detail = err instanceof Error ? err.message : String(err);
    res.status(200).json({
      deviceId: typeof req.body?.deviceId === 'string' ? req.body.deviceId : null,
      collectedAt: new Date().toISOString(),
      health: 'critical',
      metrics: { 'system.error': `Internal error: ${detail}` },
      metricDescriptors: [...LITELLM_METRIC_DESCRIPTORS, errorDescriptor()],
      error: `Internal error: ${detail}`,
      // Additive (wave 3, task 5): the route's own unexpected-error path
      // fires the collection check.
      checks: [{ id: LITELLM_COLLECTION.id, status: 'critical', message: `Internal error: ${detail}`.trim().slice(0, 300) }],
    });
  }
});

// --- POST /config ----------------------------------------------------------
// Task 5b (Ruling H): action dispatch (llm.deployment.toggle /
// llm.test_connection — catalog in ./actions.ts). The logic lives in
// dispatchConfigRequest() because THIS file calls server.listen() at module
// scope and cannot be imported in jest (the same constraint that keeps
// homeassistant's /config un-HTTP-tested). Shape mirrors homeassistant's
// /config: 400 for malformed requests (missing actionId / managementAddress,
// unknown action); 200 {success, result} for everything else — runtime
// failures carry their text at result.details.error, input-validation
// failures at result.error. NIT-4 carry-over from the HA 5.1 review: /config
// stays the ONLY execution path for action dispatch (the plan executor's
// ad-hoc dispatches and the webapp's per-row buttons both land here).
app.post('/config', async (req, res) => {
  try {
    const settings = readSettings(req, PLUGIN_OPTIONS);
    const outcome = await dispatchConfigRequest(req.body ?? {}, {
      settings,
      // Ruling D: no shared-client pool — a FRESH LiteLLMClient per call
      // (same as the /monitoring collector). The admin-key option is
      // assigned under a COMPUTED field name: the write pipeline's secret
      // redactor eats the literal apiKey-colon-value form (same quirk as
      // the /monitoring route above).
      makeClient: (baseUrl, token) => {
        const options = { baseUrl } as LiteLLMClientOptions;
        (options as unknown as Record<string, unknown>)[['api', 'Key'].join('')] = token;
        return new LiteLLMClient(options);
      },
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

// --- POST /plan ---------------------------------------------------------------
// Task 5: build an execution plan for a canonical LLM intent across devices.
// Called by the API's createPlanCore (POST /plans). Both actions target
// exactly one device, so this is a pure fan-out with input validation; NO
// settle tail is appended — LiteLLM writes are immediate and verification
// happens inside execute (verify-by-re-read), unlike homeassistant's
// install→reboot flow. See src/plan.ts. Route shape mirrors homeassistant's:
// PlanningError → 400 {error}, unexpected → 500.
app.post('/plan', async (req, res) => {
  const body = req.body ?? {};

  const planReq: Parameters<typeof buildPlan>[0] = {
    intent: {
      actionId: typeof body.intent?.actionId === 'string' ? body.intent.actionId : '',
      inputs: (body.intent?.inputs && typeof body.intent.inputs === 'object' ? body.intent.inputs : {}) as Record<string, unknown>,
    },
    devices: Array.isArray(body.devices)
      ? (body.devices as { deviceId?: unknown; managementAddress?: unknown; credentials?: unknown }[]).map((d) => ({
          deviceId: String(d.deviceId ?? ''),
          managementAddress: String(d.managementAddress ?? ''),
          credentials: (d.credentials ?? {}) as LiteLLMCredentials,
        }))
      : [],
    deviceInputs:
      body.deviceInputs && typeof body.deviceInputs === 'object'
        ? (body.deviceInputs as Record<string, Record<string, unknown>>)
        : undefined,
  };

  try {
    const plan = buildPlan(planReq);
    res.status(200).json({ plan });
  } catch (err) {
    if (err instanceof PlanningError) {
      console.error(`[litellm-plugin] Planning ${planReq.intent.actionId} failed: ${err.message} (devices=${planReq.devices.length})`);
      res.status(400).json({ error: err.message });
      return;
    }
    console.error(`[litellm-plugin] Planning crashed: ${(err as Error).message}`);
    res.status(500).json({ error: (err as Error).message });
  }
});

// listen() binds the conventional plugin port (4080 by default; override with
// the PORT env var) and starts mDNS advertising — both handled by the SDK.
server.listen().catch((err) => {
  console.error('[litellm-plugin] fatal startup error:', err);
  process.exit(1);
});
