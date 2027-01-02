import {
  Health,
  MetricDescriptor,
  PluginOptionDescriptor,
  clampInt,
  createPluginLogger,
  createPluginServer,
  errorDescriptor,
  hostFromAddress,
  readSettings,
  resolvePluginIdentity,
  type HealthCheckResult,
} from '@unm/plugin-sdk';
import { buildSnmpCredentials } from '@unm/snmp-client';
import type { SnmpCredentials } from '@unm/snmp-client';
import path from 'node:path';
import { GIGASET_DEVICE_SUPPORT } from './deviceSupport';
import { walkDectStatistics, walkSystem } from './gigasetClient';
import type { GigasetWalkOptions, SystemFacts } from './gigasetClient';
import { isGigasetObjectId } from './gigasetMib';
import { computeBsDeltas } from './counters';
import { evaluateDect, snmpFailureVerdict } from './health';
import {
  GIGASET_DECT_ADDRESS_CONFIGURED,
  GIGASET_DECT_BASE_STATIONS,
  GIGASET_DECT_COLLECTION,
  GIGASET_DECT_COUNTERS,
  GIGASET_DECT_DEVICE_IDENTIFICATION,
  GIGASET_DECT_HEALTH_CHECK_CATALOG,
  GIGASET_DECT_SNMP_CREDENTIALS,
} from './healthChecks';
import { buildDescriptors, DISCOVER_METRICS } from './metrics';

export const PLUGIN_UUID = '4990888b-06ce-4f8a-a0ab-5d92fd6b71ca';
export const PLUGIN_NAME = 'Gigaset DECT Plugin';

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
    'DECT base-station monitoring for Gigaset Nx70 systems (N610/N530/N670/N770/N870) via SNMP — per-base-station statistics, call/sync/LAN-drop counters and health.',
  // 0.1.0 — phase 1: ein2MIB bsStatistics polling (DECT stats + health verdicts).
  // 0.1.1 — accept live Nx70 wire shape (unbranded Net-SNMP sysObjectID +
  //         index-less column OIDs, MAC in the bsMAC value); gate made
  //         statistics-authoritative. SIP account registration is phase 2.
  version: '0.1.1',
  vendors: ['gigaset'],
  capabilities: ['monitoring'],
});

/**
 * Configurable options. Declared in /discover so the API persists user-set
 * values and injects them back via the `x-unm-settings` header on every call —
 * this plugin never stores settings itself (see readSettings()).
 */
const PLUGIN_OPTIONS: PluginOptionDescriptor[] = [
  {
    key: 'timeoutMs',
    label: 'SNMP timeout (ms)',
    type: 'integer' as const,
    default: 5000,
    min: 1000,
    max: 9000,
    description: 'Per-request SNMP timeout. Capped at 9 s to stay under the API poll budget.',
  },
  {
    key: 'retries',
    label: 'SNMP retries',
    type: 'integer' as const,
    default: 2,
    min: 0,
    max: 10,
    description: 'How many times an SNMP request is retried before giving up.',
  },
  {
    key: 'snmpPort',
    label: 'SNMP port',
    type: 'integer' as const,
    default: 161,
    min: 1,
    max: 65_535,
    description:
      "UDP port of the device's SNMP agent (default 161). Override only if the agent listens elsewhere — e.g. a test harness.",
  },
  {
    key: 'logToApi',
    label: 'Send logs to UNM',
    type: 'boolean' as const,
    default: true,
    description:
      'Ship structured log entries (SNMP walk failures) to the UNM API for the device Logs view. Disable to keep logging container-local only.',
  },
];

// Pre-wired app: cors + json + /healthz + /discover (+ mDNS on listen) come
// from @unm/plugin-sdk — this file only registers its own routes.
const server = createPluginServer({
  identity,
  logTag: 'gigaset-dect-plugin',
  // Static doc/license assets served at /assets/* (proxied by the API's
  // GET /plugins/:id/asset) — referenced from discovery.deviceSupport.
  assetsDir: path.join(__dirname, '../..'),
  discovery: {
    // Credentials come from the existing 'snmp' secret type. The Gigaset Nx70
    // speaks SNMPv3 authPriv (SHA auth + AES-128 privacy) — username +
    // authPassword/privPassword in the device's snmp secret.
    requiredSecretType: 'snmp',
    metrics: DISCOVER_METRICS,
    options: PLUGIN_OPTIONS,
    // License/help/docs metadata for UNM's Plugins page (see ./deviceSupport.ts).
    deviceSupport: GIGASET_DEVICE_SUPPORT,
    // Per-device health-check catalog (device-health-catalog §1): the API
    // persists this on the plugin row; per-check results ride /monitoring
    // `checks` (only fired, non-ok checks — clean polls omit the array).
    healthChecks: GIGASET_DECT_HEALTH_CHECK_CATALOG,
  },
});
const app = server.app;

// Structured logs shipped to the API (see docs/PLUGIN-DEVELOPMENT.md, Logging).
// Emission is gated per call by the `logToApi` option via setEnabled().
const logger = createPluginLogger(identity);

/** Resolves walk options from effective settings. */
function resolveOptions(settings: Record<string, unknown>): GigasetWalkOptions {
  return {
    timeoutMs: clampInt(settings.timeoutMs, 1_000, 9_000, 5_000),
    retries: clampInt(settings.retries, 0, 10, 2),
    port: clampInt(settings.snmpPort, 1, 65_535, 161),
  };
}

/** Extracts SNMP credentials from the monitoring body (decrypted by the API). */
function resolveCredentials(body: Record<string, unknown>): {
  creds?: SnmpCredentials;
  error?: string;
} {
  const credentials = (body.credentials ?? {}) as Record<string, unknown>;
  return buildSnmpCredentials(credentials);
}

app.post('/monitoring', async (req, res) => {
  const body = req.body ?? {};
  const deviceId = typeof body.deviceId === 'string' ? body.deviceId : null;
  const managementAddress =
    typeof body.managementAddress === 'string' ? body.managementAddress : '';

  const settings = readSettings(req, PLUGIN_OPTIONS);
  logger.setEnabled(settings.logToApi === true);
  const opts = resolveOptions(settings);
  const host = hostFromAddress(managementAddress);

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
      metricDescriptors: [...buildDescriptors([]), errorDescriptor()],
      error,
      ...(checks && checks.length > 0 ? { checks } : {}),
    });
  };

  if (!host) {
    const error = 'No target address — set the device management address.';
    return fail('critical', error, [
      { id: GIGASET_DECT_ADDRESS_CONFIGURED.id, status: 'critical', message: error.slice(0, 300) },
    ]);
  }

  const { creds, error } = resolveCredentials(body);
  if (error || !creds) {
    const message = error ?? 'Missing SNMP credentials.';
    return fail('critical', message, [
      { id: GIGASET_DECT_SNMP_CREDENTIALS.id, status: 'critical', message: message.slice(0, 300) },
    ]);
  }

  try {
    // System group is best-effort: a device that skips MIB-II still gets its
    // DECT statistics; a total transport failure falls through to the catch.
    let sys: SystemFacts;
    try {
      sys = await walkSystem(host, creds, opts);
    } catch (err) {
      logger.warn(`System-group walk failed for ${host}: ${(err as Error).message}`, {
        deviceId,
        context: { host },
      });
      sys = { description: null, name: null, objectId: null, uptimeSeconds: null };
    }

    // Statistics walk first — the ein2MIB table is the authoritative identity
    // signal: live Nx70 firmware reports the generic Net-SNMP sysObjectID
    // (1.3.6.1.4.1.8072.3.2.10) while serving the full enterprise tree, so a
    // sysObjectID-only gate rejects genuine base stations.
    const rows = await walkDectStatistics(host, creds, opts);

    // Non-Gigaset gate: no statistics rows AND the agent brands itself outside
    // the enterprise tree — the SNMP answered, but the device is the wrong
    // family for this plugin. Rows present → accepted regardless of the
    // sysObjectID. The agent description rides along for diagnostics.
    if (rows.length === 0 && sys.objectId !== null && !isGigasetObjectId(sys.objectId)) {
      const agent = sys.description ? ` — agent: ${sys.description}` : '';
      const error = `not a Gigaset DECT device (sysObjectID ${sys.objectId}${agent})`;
      // Status stays 'critical' to match the verdict — this plugin's
      // wrong-family gate escalates (unlike the unknown-family plugins).
      return fail('critical', error, [
        { id: GIGASET_DECT_DEVICE_IDENTIFICATION.id, status: 'critical', message: error.slice(0, 300) },
      ]);
    }

    const deltas = computeBsDeltas(host, rows);
    const verdict = evaluateDect(rows, deltas);

    // Additive checks[] (device-health-catalog): fired (non-ok) checks derived
    // from the SAME inputs evaluateDect saw — never by parsing its reason
    // strings (display text, not a machine interface):
    //   - rows empty → base-stations (critical),
    //   - verdict 'warning' → counters (warning): evaluateDect emits no other
    //     warning, so this IS the "WARNING_COUNTERS deltas on a non-reset BS"
    //     condition, consumed from the verdict — no recomputation.
    const firedChecks: HealthCheckResult[] = [];
    if (rows.length === 0) {
      firedChecks.push({
        id: GIGASET_DECT_BASE_STATIONS.id,
        status: 'critical',
        message: verdict.healthReasons.join('; ').slice(0, 300),
      });
    } else if (verdict.health === 'warning') {
      firedChecks.push({
        id: GIGASET_DECT_COUNTERS.id,
        status: 'warning',
        message: verdict.healthReasons.join('; ').slice(0, 300),
      });
    }

    const metrics: Record<string, unknown> = {};
    metrics['system.description'] = sys.description;
    metrics['system.objectId'] = sys.objectId;
    metrics['system.name'] = sys.name;
    metrics['system.uptime'] = sys.uptimeSeconds; // seconds — format:'duration' renders "1d 2h …"
    metrics['dect.baseCount'] = rows.length;

    const baseStations: Record<string, Record<string, unknown>> = {};
    for (const row of rows) {
      const d = deltas.get(row.mac);
      baseStations[row.mac] = {
        mac: row.mac,
        name: row.name,
        rpn: row.rpn,
        cluster: row.cluster,
        syncLevel: row.syncLevel,
        since: row.since,
        until: row.until,
        conn: row.conn,
        hoIn: row.hoIn,
        hoOut: row.hoOut,
        callDrop: row.callDrop,
        syncLoss: row.syncLoss,
        busy: row.busy,
        dpcOff: row.dpcOff,
        callSetupRate: d?.rates.callSetupRate ?? null,
        callDropRate: d?.rates.callDropRate ?? null,
        lanDropRate: d?.rates.lanDropRate ?? null,
        syncLossRate: d?.rates.syncLossRate ?? null,
      };
    }
    metrics['dect.baseStations'] = baseStations;

    if (verdict.healthReasons.length > 0) {
      metrics['system.error'] = verdict.healthReasons.join('; ');
    }

    const descriptors: MetricDescriptor[] = buildDescriptors(rows.map((r) => r.mac));
    if (metrics['system.error']) descriptors.push(errorDescriptor());

    const response: Record<string, unknown> = {
      deviceId,
      collectedAt: new Date().toISOString(),
      health: verdict.health,
      metrics,
      metricDescriptors: descriptors,
      // Additive checks[] — only the fired (non-ok) checks ride along
      // (advisory; the API ignores them for aggregate derivation). Clean
      // success: key omitted.
      ...(firedChecks.length > 0 ? { checks: firedChecks } : {}),
      // Echo back the effective settings — proof of the API→plugin loop.
      activeSettings: {
        timeoutMs: opts.timeoutMs,
        retries: opts.retries,
        snmpPort: opts.port,
      },
    };
    if (verdict.healthReasons.length > 0) response.healthReasons = verdict.healthReasons;
    res.status(200).json(response);
  } catch (err) {
    const verdict = snmpFailureVerdict(err);
    logger.error(`Monitoring poll for ${host} failed: ${(err as Error).message}`, {
      deviceId,
      context: { host },
    });
    // snmpFailureVerdict()'s branches are ALL critical → collection check is
    // critical on every catch branch.
    return fail(verdict.health, verdict.healthReasons.join('; '), [
      {
        id: GIGASET_DECT_COLLECTION.id,
        status: 'critical',
        message: verdict.healthReasons.join('; ').slice(0, 300),
      },
    ]);
  }
});

// listen() binds the conventional plugin port (4080 by default) and starts
// mDNS advertising — both handled by @unm/plugin-sdk.
server.listen().catch((err) => {
  console.error('[gigaset-dect-plugin] fatal startup error:', err);
  process.exit(1);
});