import {
  MetricDescriptor,
  PluginOptionDescriptor,
  clampInt,
  createPluginLogger,
  createPluginServer,
  hostFromAddress,
  readSettings,
  resolvePluginIdentity,
} from '@unm/plugin-sdk';
import { ICMP_DEVICE_SUPPORT } from './deviceSupport';
import path from 'node:path';
import { pingHost } from './ping';
import { collectInventory, TargetInventory } from './inventory';
import { ICMP_HEALTH_CHECK_CATALOG, deriveChecks } from './healthChecks';

export const PLUGIN_UUID = 'c9d5e7f8-2a3b-4c5d-8e6f-0a1b2c3d4e5f';
export const PLUGIN_NAME = 'ICMP Plugin';

/**
 * Multi-instance support: set `PLUGIN_INSTANCE_ID` (e.g. "site-a") to run several
 * instances of the same plugin type — each advertises a distinct identity
 * (`<uuid>:<instanceId>`) so the API registers them as separate plugins.
 * `PLUGIN_DISPLAY_NAME` optionally overrides the advertised name; without it,
 * the instance id is appended: "ICMP Plugin (site-a)". Unset = single-instance behavior.
 * (Convention implemented in @unm/plugin-sdk's resolvePluginIdentity.)
 */
// 0.2.0 — Partial packet loss no longer flips health to 'warning' on a single
// lost echo (that churned device status + notifications every few minutes on
// flaky links): warning now requires loss ≥ the configurable `lossWarnPercent`
// threshold (default 50). Also reports `healthReasons` for non-ok health so
// the UNM webapp can show WHY in the status badge tooltip.
const identity = resolvePluginIdentity({
  uuid: PLUGIN_UUID,
  name: PLUGIN_NAME,
  description:
    'Ping-based reachability + latency monitoring for any IP address — no credentials, no agent required.',
  version: '0.2.0',
  vendors: ['generic'],
  capabilities: ['monitoring', 'inventory'],
});

/**
 * Hard wall-clock budget for one ping run. The API's telemetry worker gives a
 * plugin ~10s per poll, so the whole measurement (count × per-packet wait) is
 * kept under this even if the user configures aggressive values — the plugin
 * clamps the per-packet timeout rather than failing the poll.
 */
const PING_BUDGET_MS = 8_000;

/**
 * Metric descriptors (static — this plugin always emits exactly these keys).
 * The webapp renders from these, so no per-plugin UI code is needed.
 */
const METRIC_DESCRIPTORS: MetricDescriptor[] = [
  {
    key: 'ping.latency',
    label: 'Latency (avg RTT)',
    unit: 'ms',
    format: 'number',
    type: 'number',
    visualization: 'plot',
    group: 'ICMP',
    color: '#3b82f6',
    summary: true, // headline metric in the device overview table
  },
  {
    key: 'ping.lossPercent',
    label: 'Packet loss',
    unit: '%',
    format: 'number',
    type: 'number',
    visualization: 'gauge',
    group: 'ICMP',
    min: 0,
    max: 100,
    color: '#ef4444',
  },
  {
    key: 'ping.jitter',
    label: 'Jitter (RTT stddev)',
    unit: 'ms',
    format: 'number',
    type: 'number',
    visualization: 'text',
    group: 'ICMP',
  },
  {
    key: 'ping.reachable',
    label: 'Reachable',
    type: 'boolean',
    visualization: 'text',
    group: 'ICMP',
  },
  {
    key: 'inventory.target',
    label: 'Target host',
    type: 'string',
    visualization: 'text',
    group: 'Inventory',
  },
  {
    key: 'inventory.ip',
    label: 'Resolved IP',
    type: 'string',
    visualization: 'text',
    group: 'Inventory',
  },
  {
    key: 'inventory.mac',
    label: 'MAC address',
    type: 'string',
    visualization: 'text',
    group: 'Inventory',
  },
];

/**
 * Configurable options. Declared in /discover so the API persists user-set
 * values and injects them back via the `x-unm-settings` header on every call —
 * this plugin never stores settings itself (see readSettings()).
 */
const PLUGIN_OPTIONS: PluginOptionDescriptor[] = [
  {
    key: 'pingHost',
    label: 'Target host override',
    type: 'string',
    // Characters valid in hostnames / IPv4 / IPv6 literals (incl. brackets).
    pattern: '^[a-zA-Z0-9._:\\-\\[\\]]+$',
    maxLength: 253,
    description:
      "Optional hostname or IP to probe with ICMP echo instead of the device's primary IP — e.g. a secondary interface when the management one is on a different network. Leave empty to use the primary IP.",
  },
  {
    key: 'pingCount',
    label: 'Echo request count',
    type: 'integer',
    default: 4,
    min: 1,
    max: 20,
    description: 'How many ICMP echo requests to send per poll. Total run time is capped at ~8s.',
  },
  {
    key: 'timeoutMs',
    label: 'Per-packet timeout (ms)',
    type: 'integer',
    default: 3000,
    min: 500,
    max: 10000,
    description: 'How long to wait for each reply before counting it lost.',
  },
  {
    key: 'lossWarnPercent',
    label: 'Warning threshold (packet loss %)',
    type: 'integer',
    default: 50,
    min: 1,
    max: 99,
    description:
      'Partial loss below this percentage is treated as normal background noise and does NOT degrade the device health. Raise it on flaky links to stop status/notification churn; lower it for stricter monitoring.',
  },
  {
    key: 'logToApi',
    label: 'Send logs to UNM',
    type: 'boolean' as const,
    default: true,
    description:
      'Ship structured log entries (poll failures) to the UNM API for the device Logs view. Disable to keep logging container-local only.',
  },
];

// Pre-wired app: cors + json + /healthz + /discover (+ mDNS on listen) come
// from @unm/plugin-sdk — this file only registers its own routes.
const server = createPluginServer({
  identity,
  logTag: 'icmp-plugin',
  // Static doc/license assets served at /assets/* (proxied by the API's
  // GET /plugins/:id/asset) — referenced from discovery.deviceSupport.
  assetsDir: path.join(__dirname, '../..'),
  discovery: {
    // No credentials needed — the plugin pings from its own container.
    requiredSecretType: null,
    metrics: METRIC_DESCRIPTORS,
    options: PLUGIN_OPTIONS,
    // License/help/docs metadata for UNM's Plugins page (see ./deviceSupport.ts).
    deviceSupport: ICMP_DEVICE_SUPPORT,
    // Per-device health-check catalog (device-health-catalog): stable ids the
    // API persists on the plugin row at discovery; per-device override rules
    // bind to them. Additive — old APIs ignore the key.
    healthChecks: ICMP_HEALTH_CHECK_CATALOG,
  },
});
const app = server.app;

// Structured logs shipped to the API (see docs/PLUGIN-DEVELOPMENT.md, Logging).
// Emission is gated per call by the `logToApi` option via setEnabled() — it
// flows through the settings loop, so it works globally and per-device.
const logger = createPluginLogger(identity);

// The ping→health mapping lives in ./healthChecks.ts as deriveChecks(): pure
// and jest-importable (this module starts the server at load). The health
// verdicts and tooltip reasons are byte-identical to the old healthFromPing();
// the new function additionally stamps catalog check ids and fires checks.

app.post('/monitoring', async (req, res) => {
  const body = req.body ?? {};
  const deviceId = typeof body.deviceId === 'string' ? body.deviceId : null;
  const managementAddress = typeof body.managementAddress === 'string' ? body.managementAddress : '';

  // Effective settings injected by the API (defaults ⊕ user overrides).
  const settings = readSettings(req, PLUGIN_OPTIONS);
  logger.setEnabled(settings.logToApi === true);

  // Target: per-device/global pingHost override wins, else the device's
  // management address.
  const pingHostOverride = typeof settings.pingHost === 'string' ? settings.pingHost.trim() : '';
  const target = pingHostOverride || hostFromAddress(managementAddress);

  if (!target) {
    res.status(200).json({
      deviceId,
      collectedAt: new Date().toISOString(),
      health: 'critical',
      // No ping ran (config error, not a device verdict) — neither catalog id
      // fits honestly, so emit the empty array: the API leaves per-check
      // state untouched on empty checks[] (pinned), and the key stays present
      // whenever the aggregate is non-ok.
      checks: [],
      metrics: {},
      metricDescriptors: METRIC_DESCRIPTORS,
      error: 'No ping target: set the pingHost option or a device management address.',
    });
    return;
  }

  const count = clampInt(settings.pingCount, 1, 20, 4);
  let timeoutMs = clampInt(settings.timeoutMs, 500, 10_000, 3000);
  // Keep the whole run inside the API's poll budget regardless of settings.
  timeoutMs = Math.min(timeoutMs, Math.floor(PING_BUDGET_MS / count));

  try {
    // Ping and inventory are independent — run in parallel (the ping itself
    // populates the ARP/NDP entry that collectInventory reads).
    const [ping, inventory] = await Promise.all([
      pingHost(target, count, timeoutMs),
      collectInventory(target),
    ]);

    const warnThresholdPct = clampInt(settings.lossWarnPercent, 1, 99, 50);
    const { health, checks, reasons } = deriveChecks(ping, warnThresholdPct);
    const metrics: Record<string, unknown> = {
      'ping.latency': ping.avgMs, // null when no replies — UI renders "—"
      'ping.lossPercent': ping.lossPercent,
      'ping.jitter': ping.jitterMs,
      'ping.reachable': ping.reachable,
      'inventory.target': inventory.target,
      'inventory.ip': inventory.ip,
      'inventory.mac': inventory.mac,
    };

    res.status(200).json({
      deviceId,
      collectedAt: new Date().toISOString(),
      health,
      // Human-readable reasons for a non-ok health (status-badge tooltip).
      ...(health !== 'ok' && reasons.length > 0 ? { healthReasons: reasons } : {}),
      // Per-check results (device-health-catalog) — ADDITIVE to the aggregate
      // above (an old API ignores `checks` entirely). A check fires exactly
      // when the verdict moves off ok, so the key is present whenever the
      // aggregate is non-ok and omitted when ok.
      ...(checks.length > 0 || health !== 'ok' ? { checks } : {}),
      metrics,
      metricDescriptors: METRIC_DESCRIPTORS,
      // Echo back the effective settings — proof of the API→plugin loop.
      activeSettings: {
        pingHost: pingHostOverride || null,
        pingCount: count,
        timeoutMs,
        lossWarnPercent: warnThresholdPct,
      },
    });
  } catch (err) {
    logger.error(`Ping run for ${target} failed: ${(err as Error).message}`, { deviceId, context: { target, count, timeoutMs } });
    const message = `Ping run failed — ${(err as Error).message.slice(0, 160)}`;
    res.status(200).json({
      deviceId,
      collectedAt: new Date().toISOString(),
      health: 'critical',
      healthReasons: [{ severity: 'critical' as const, message, checkId: 'icmp-unreachable' }],
      // The run died before any measurement existed — no ping result to map,
      // so fire the same critical check a total-loss ping would and let the
      // message carry the real error (opnsense-pilot precedent: failure paths
      // map to a catalog id, they never ship reasonless).
      checks: [{ id: 'icmp-unreachable', status: 'critical', message }],
      metrics: {},
      metricDescriptors: METRIC_DESCRIPTORS,
      error: (err as Error).message,
    });
  }
});

// listen() binds the conventional plugin port (4080 by default) and starts
// mDNS advertising — both handled by @unm/plugin-sdk.
server.listen().catch((err) => {
  console.error('[icmp-plugin] fatal startup error:', err);
  process.exit(1);
});
