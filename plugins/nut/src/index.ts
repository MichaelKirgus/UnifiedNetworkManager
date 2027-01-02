/**
 * NUT UPS plugin — main entry point.
 *
 * Monitors UPS health and NUT service state over the Network UPS Tools wire
 * protocol (RFC 9271 / NUT net-protocol.txt) — raw TCP to upsd, no SNMP, no
 * SSH. One UNM device = one UPS (the `upsName` option is the name from
 * upsd's ups.conf); several UPSes on one NUT host = several device records
 * sharing host:port with different upsName.
 *
 * Per poll: PROTVER/NETVER handshake → optional upsd.users auth (bound
 * 'upsd' credential slot; NUT default installs allow anonymous read-only) →
 * one LIST VAR round-trip → ups.status flag verdict + numeric/text metrics.
 *
 * Monitoring-only in v1 — no INSTCMD actions (self-test, bypass, shutdown).
 */

import path from 'path';
import {
  MetricDescriptor,
  PluginOptionDescriptor,
  clampInt,
  createPluginLogger,
  createPluginServer,
  errorDescriptor,
  readSettings,
  resolvePluginIdentity,
  type HealthCheckResult,
} from '@unm/plugin-sdk';
import { NUT_DEVICE_SUPPORT } from './deviceSupport';
import { listUpsVars, UpsdError } from './upsdClient';
import { evaluateUps, clientErrorEvaluation } from './health';
import {
  NUT_ADDRESS_CONFIGURED,
  NUT_AUTHENTICATION,
  NUT_COLLECTION,
  NUT_HEALTH_CHECK_CATALOG,
  NUT_UPS_NAME_CONFIGURED,
  NUT_UPS_STATUS,
  NUT_UPSD_UNREACHABLE,
} from './healthChecks';

export const PLUGIN_UUID = '21201c34-c3a3-49e5-8143-e15a45f09efd';
export const PLUGIN_NAME = 'NUT UPS Plugin';

/**
 * Multi-instance support: set `PLUGIN_INSTANCE_ID` (e.g. "site-a") to run several
 * instances of the same plugin type — each advertises a distinct identity
 * (`<uuid>:<instanceId>`) so the API registers them as separate plugins.
 */
const identity = resolvePluginIdentity({
  uuid: PLUGIN_UUID,
  name: PLUGIN_NAME,
  description:
    'UPS monitoring over the NUT upsd wire protocol (RFC 9271) — battery, load, input/output and status health from any Network UPS Tools server.',
  version: '0.1.0',
  vendors: ['generic'],
  // Monitoring-only in v1 — no INSTCMD actions.
  capabilities: ['monitoring'],
});

/**
 * Configurable options. Declared in /discover so the API persists user-set
 * values and injects them back via the `x-unm-settings` header on every call —
 * this plugin never stores settings itself (see readSettings()).
 */
const PLUGIN_OPTIONS: PluginOptionDescriptor[] = [
  {
    key: 'upsName',
    label: 'UPS name (ups.conf)',
    type: 'string' as const,
    description:
      'The UPS name as configured in upsd\'s ups.conf (e.g. "nut" on a TrueNAS NUT app install). Required — one device monitors exactly one UPS.',
  },
  {
    key: 'upsdPort',
    label: 'upsd port',
    type: 'integer' as const,
    default: 3493,
    min: 1,
    max: 65535,
    description:
      'TCP port of the NUT upsd service (IANA default 3493). Ignored when the management address carries an explicit port.',
  },
  {
    key: 'timeoutMs',
    label: 'Query timeout (ms)',
    type: 'integer' as const,
    default: 8000,
    min: 1000,
    max: 9000,
    description:
      'Overall deadline for one upsd conversation (connect + LIST VAR). Capped so a poll stays inside the API\'s ~10 s budget.',
  },
];

/**
 * Metric descriptors (static — this plugin always emits exactly these keys).
 * The webapp renders from these, so no per-plugin UI code is needed.
 */
const METRIC_DESCRIPTORS: MetricDescriptor[] = [
  { key: 'battery.charge', label: 'Battery charge', unit: '%', format: 'number', type: 'number', visualization: 'plot', group: 'UPS', min: 0, max: 100, summary: true },
  { key: 'battery.runtime', label: 'Battery runtime', unit: 's', format: 'number', type: 'number', visualization: 'plot', group: 'UPS' },
  { key: 'battery.voltage', label: 'Battery voltage', unit: 'V', format: 'number', type: 'number', visualization: 'plot', group: 'UPS' },
  { key: 'input.voltage', label: 'Input voltage', unit: 'V', format: 'number', type: 'number', visualization: 'plot', group: 'UPS' },
  { key: 'input.frequency', label: 'Input frequency', unit: 'Hz', format: 'number', type: 'number', visualization: 'plot', group: 'UPS' },
  { key: 'output.voltage', label: 'Output voltage', unit: 'V', format: 'number', type: 'number', visualization: 'plot', group: 'UPS' },
  { key: 'output.frequency', label: 'Output frequency', unit: 'Hz', format: 'number', type: 'number', visualization: 'plot', group: 'UPS' },
  { key: 'load.load', label: 'Load', unit: '%', format: 'number', type: 'number', visualization: 'plot', group: 'UPS' },
  { key: 'ups.temperature', label: 'Temperature', unit: '°C', format: 'number', type: 'number', visualization: 'plot', group: 'UPS' },
  { key: 'ups.status', label: 'UPS status', type: 'string', visualization: 'text', group: 'UPS', summary: true },
  { key: 'ups.mfr', label: 'Manufacturer', type: 'string', visualization: 'text', group: 'UPS' },
  { key: 'ups.model', label: 'Model', type: 'string', visualization: 'text', group: 'UPS' },
  { key: 'ups.date', label: 'Battery date', type: 'string', visualization: 'text', group: 'UPS' },
  { key: 'ups.type', label: 'UPS type', type: 'string', visualization: 'text', group: 'UPS' },
  { key: 'ups.serial', label: 'Serial number', type: 'string', visualization: 'text', group: 'UPS' },
];

// Pre-wired app: cors + json + /healthz + /discover (+ static icons, mDNS on
// listen) come from @unm/plugin-sdk — this file only registers its own routes.
const server = createPluginServer({
  identity,
  logTag: 'nut-plugin',
  // Static icon assets, advertised in /discover and fetched by the API's icon proxy.
  iconsDir: path.join(__dirname, '../../icons'),
  // Static doc/license assets served at /assets/* (proxied by the API's
  // GET /plugins/:id/asset) — referenced from discovery.deviceSupport.
  assetsDir: path.join(__dirname, '../..'),
  discovery: {
    // Primary credential: none — NUT default installs allow anonymous
    // read-only access to upsd.
    requiredSecretType: null,
    // Optional second credential: an upsd.users login, bound to the 'upsd'
    // slot on servers that require authentication.
    credentialSlots: [
      {
        name: 'upsd',
        secretType: 'usernamePassword',
        secretTypes: ['usernamePassword'],
        required: false,
        description:
          'upsd.users login for NUT servers that require authentication (optional — anonymous read-only works on default NUT installs).',
      },
    ],
    metrics: METRIC_DESCRIPTORS,
    options: PLUGIN_OPTIONS,
    iconUrl: '/icons/nut.svg',
    // License/help/docs metadata for UNM's Plugins page (see ./deviceSupport.ts).
    deviceSupport: NUT_DEVICE_SUPPORT,
    // Per-device health-check catalog (device-health-catalog §1): the API
    // persists this on the plugin row; per-check results ride /monitoring
    // `checks` (only fired, non-ok checks — clean polls omit the array).
    healthChecks: NUT_HEALTH_CHECK_CATALOG,
  },
});
const app = server.app;

// Structured logs shipped to the API (see docs/PLUGIN-DEVELOPMENT.md, Logging).
const logger = createPluginLogger(identity);

// ---------------------------------------------------------------------------
// Target resolution — same address grammar as generic-ntp: an explicit
// host[:port] in the management address wins over the configured upsdPort;
// IPv6 literals are accepted bracketed ("[v6]:3493") or bare.
// ---------------------------------------------------------------------------

interface UpsdTarget {
  host: string;
  port: number;
}

function resolveUpsdTarget(address: string, upsdPort: number): UpsdTarget | null {
  let raw = String(address ?? '').trim().replace(/\/+$/, '');
  if (!raw) return null;

  const schemeIdx = raw.indexOf('://');
  if (schemeIdx > 0) raw = raw.slice(schemeIdx + 3);

  let host = raw;
  let port: number | null = null;
  const v6 = raw.match(/^\[([^\]]+)\](?::(\d+))?$/);
  if (v6) {
    host = v6[1] as string;
    if (v6[2]) port = Number(v6[2]);
  } else {
    const idx = raw.lastIndexOf(':');
    if (idx > 0 && /^\d+$/.test(raw.slice(idx + 1))) {
      host = raw.slice(0, idx);
      port = Number(raw.slice(idx + 1));
    } else if (raw.includes(':')) {
      host = raw; // bare IPv6 literal — no explicit port
    }
  }

  if (!host) return null;
  if (port !== null && (!Number.isFinite(port) || port < 1 || port > 65535)) port = null;
  return { host, port: port ?? upsdPort };
}

// ---------------------------------------------------------------------------
// POST /monitoring — ALWAYS responds 200 (the API's telemetry worker treats
// non-200 as transport failure); health carries the verdict.
// ---------------------------------------------------------------------------
app.post('/monitoring', async (req, res) => {
  const body = (req.body ?? {}) as Record<string, unknown>;
  const deviceId = typeof body.deviceId === 'string' ? body.deviceId : null;
  const managementAddress = typeof body.managementAddress === 'string' ? body.managementAddress : '';

  // Effective settings injected by the API (defaults ⊕ user overrides).
  const settings = readSettings(req, PLUGIN_OPTIONS);

  const upsdPort = clampInt(settings.upsdPort, 1, 65_535, 3_493);
  const timeoutMs = clampInt(settings.timeoutMs, 1_000, 9_000, 8_000);

  // Additive checks[] (device-health-catalog): advisory per-check results that
  // ride alongside the unchanged aggregate verdict. Only FIRED (non-ok) checks
  // are passed — an empty/absent array leaves the API's stored check state
  // untouched, so the clean success path never sends one. The narrow
  // 'critical' | 'warning' health type is deliberate and stays.
  const fail = (health: 'critical' | 'warning', message: string, checks?: HealthCheckResult[]) => {
    res.status(200).json({
      deviceId,
      collectedAt: new Date().toISOString(),
      health,
      healthReasons: [{ severity: health === 'critical' ? 'critical' : 'warning', message }],
      metrics: { 'system.error': message },
      metricDescriptors: [...METRIC_DESCRIPTORS, errorDescriptor()],
      error: message,
      ...(checks && checks.length > 0 ? { checks } : {}),
    });
  };

  try {
    const upsName = typeof settings.upsName === 'string' ? settings.upsName.trim() : '';
    if (!upsName) {
      const message =
        'UPS name (upsName) not configured — set the device option to the ups.conf name of this UPS.';
      return fail('critical', message, [
        { id: NUT_UPS_NAME_CONFIGURED.id, status: 'critical', message: message.trim().slice(0, 300) },
      ]);
    }

    const target = resolveUpsdTarget(managementAddress, upsdPort);
    if (!target) {
      const message = `Cannot parse an upsd target from "${managementAddress}".`;
      return fail('critical', message, [
        { id: NUT_ADDRESS_CONFIGURED.id, status: 'critical', message: message.trim().slice(0, 300) },
      ]);
    }

    // Optional upsd.users login from the bound 'upsd' credential slot.
    const credentials = (body.credentials ?? {}) as {
      slots?: Record<string, { username?: string; password?: string }>;
    };
    const upsdCred = credentials.slots?.upsd;

    let vars: Map<string, string>;
    try {
      vars = await listUpsVars({
        host: target.host,
        port: target.port,
        timeoutMs,
        upsName,
        username: upsdCred?.username,
        password: upsdCred?.password,
      });
    } catch (err) {
      if (err instanceof UpsdError) {
        const ev = clientErrorEvaluation(err);
        logger.error(`upsd poll for ${target.host}:${target.port} failed: ${err.message}`, {
          deviceId,
          context: { host: managementAddress, upsName, code: err.code },
        });
        // Additive checks[] (device-health-catalog): route by the typed
        // UpsdError code discriminator — auth rejection, unreachable
        // (connect/timeout), or collection failure (notfound/protocol).
        // The check id AND message come from the same discriminator variable,
        // never from message text; the verdict/reasons above stay unchanged.
        const upsCheckId =
          err.code === 'auth'
            ? NUT_AUTHENTICATION.id
            : err.code === 'connect' || err.code === 'timeout'
              ? NUT_UPSD_UNREACHABLE.id
              : NUT_COLLECTION.id;
        const checks: HealthCheckResult[] = [
          { id: upsCheckId, status: 'critical', message: (ev.reasons[0]?.message ?? err.message).trim().slice(0, 300) },
        ];
        return res.status(200).json({
          deviceId,
          collectedAt: new Date().toISOString(),
          health: ev.health,
          healthReasons: ev.reasons,
          metrics: ev.metrics,
          metricDescriptors: METRIC_DESCRIPTORS,
          error: ev.reasons[0]?.message,
          ...(checks && checks.length > 0 ? { checks } : {}),
        });
      }
      throw err;
    }

    const { health, reasons, metrics } = evaluateUps(vars);
    // Additive checks[] (device-health-catalog): nut-ups-status is DYNAMIC —
    // derived from the SAME flag evaluation evaluateUps just ran (its reasons
    // are the flag verdicts): any critical reason (CRITICAL_FLAGS present) →
    // critical; warning reasons (WARNING_FLAGS or missing ups.status) →
    // warning. Never re-parsed from output strings; mutually exclusive per
    // poll. A clean poll (no reasons) fires nothing — the checks key is
    // omitted below.
    const firedChecks: HealthCheckResult[] = [];
    if (reasons.some((r) => r.severity === 'critical')) {
      firedChecks.push({
        id: NUT_UPS_STATUS.id,
        status: 'critical',
        message: reasons
          .filter((r) => r.severity === 'critical')
          .map((r) => r.message)
          .join('; ')
          .slice(0, 300),
      });
    } else if (reasons.length > 0) {
      firedChecks.push({
        id: NUT_UPS_STATUS.id,
        status: 'warning',
        message: reasons
          .map((r) => r.message)
          .join('; ')
          .slice(0, 300),
      });
    }
    res.status(200).json({
      deviceId,
      collectedAt: new Date().toISOString(),
      health,
      healthReasons: reasons,
      metrics,
      metricDescriptors: METRIC_DESCRIPTORS,
      ...(firedChecks.length > 0 ? { checks: firedChecks } : {}),
      // Echo back the effective settings — proof of the API→plugin loop.
      activeSettings: { upsName, host: target.host, port: target.port, timeoutMs },
    });
  } catch (err) {
    // Never throw out of the route handler — the API treats non-200 as a
    // transport failure and loses the verdict entirely.
    const message = `Monitoring failed: ${(err as Error).message}`;
    logger.error(message, { deviceId, context: { host: managementAddress } });
    return fail('critical', message, [
      { id: NUT_COLLECTION.id, status: 'critical', message: message.trim().slice(0, 300) },
    ]);
  }
});

// listen() binds the conventional plugin port (4080 by default; override with
// the PORT env var) and starts mDNS advertising + API registration — both
// handled by the SDK.
server.listen().catch((err) => {
  console.error('[nut-plugin] fatal startup error:', err);
  process.exit(1);
});