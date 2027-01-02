/**
 * UnifiedNetworkManager plugin — netcup DNS (legacy CCP API), read-only phase 1.
 *
 * Ingests DNS zones + records for the configured domains from netcup's legacy
 * CCP web-service endpoint and surfaces them as device metrics
 * (`netcup.dns.zones`, `netcup.dns.records`), rendered by the generic device
 * page — no webapp code needed.
 *
 * Politeness contract (agreed with the user):
 *   - The telemetry worker beats /monitoring every ~30 s, but netcup is only
 *     hit when the in-plugin TTL cache expires (`collectIntervalSec`, default
 *     15 min). Zone data is near-static inventory; it does not deserve the
 *     cadence that live VM state does.
 *   - The zone SERIAL is the change token: `infoDnsZone` is cheap and returns
 *     the SOA serial netcup bumps on every record change. Serial unchanged →
 *     the cached records are reused (no `infoDnsRecords` call).
 *   - Steady state for 2 domains: login + 2×infoDnsZone + logout = 5 calls per
 *     poll ≈ one call every ~3 minutes.
 *   - Transient netcup failure → the last-good snapshot is served (health stays
 *     green; a netcup hiccup must not flip the device critical). Auth failure →
 *     critical even with a snapshot (the secret needs attention).
 *
 * Credentials ride the EXISTING `apiKey` secret type (no new secret type):
 *   credentials.apiKey    → netcup API-KEY
 *   credentials.apiSecret → netcup API-PASSWORT
 * The customer number is an option (a plaintext identifier, not a secret).
 *
 * Wire format + error classification: see src/client/netcupDnsClient.ts.
 * Cache / serial-skip / failure policy: see src/monitoring.ts (pure, tested).
 */

import {
  Health,
  MetricDescriptor,
  PlanRequest,
  PluginOptionDescriptor,
  clampInt,
  createPluginLogger,
  createPluginServer,
  errorDescriptor,
  isTransientTransportError,
  readSettings,
  resolvePluginIdentity,
  validateInput,
  type HealthCheckResult,
} from '@unm/plugin-sdk';
import { registry as dnsActionRegistry, errMsg as dnsErrMsg, type NetcupDnsActionContext } from './actions';
import { buildPlan, PlanningError } from './plan';
import path from 'node:path';
import { createNetcupDnsClient, NetcupDnsApiError } from './client/netcupDnsClient';
import { NETCUP_DNS_DEVICE_SUPPORT } from './deviceSupport';
import {
  NETCUP_DNS_AUTHENTICATION,
  NETCUP_DNS_COLLECTION,
  NETCUP_DNS_CREDENTIALS,
  NETCUP_DNS_DOMAINS_CONFIGURED,
  NETCUP_DNS_FRESHNESS,
  NETCUP_DNS_HEALTH_CHECK_CATALOG,
} from './healthChecks';
import {
  collectDnsSnapshot,
  healthVerdict,
  buildCanonicalDnsRows,
  buildRecordsByTypeRows,
  type CacheEntry,
  type SnapshotCache,
} from './monitoring';

// --- Identity -----------------------------------------------------------------
const identity = resolvePluginIdentity({
  uuid: '00000000-0000-4000-8000-00000000001a',
  name: 'Netcup DNS Plugin',
  version: '0.3.0',
  vendors: ['netcup'],
  capabilities: ['monitoring', 'configuration'],
});

// --- Options --------------------------------------------------------------------
const DEFAULT_BASE_URL = 'https://ccp.netcup.net/run/webservice/servers/endpoint.php?JSON';

const PLUGIN_OPTIONS: PluginOptionDescriptor[] = [
  {
    key: 'domains',
    label: 'Domains (comma-separated)',
    type: 'string' as const,
    default: '',
    description:
      'Fully-qualified domain names whose DNS zones should be ingested, e.g. "example.org,example.de". ' +
      'The legacy netcup CCP API cannot enumerate zones, so domains must be listed explicitly.',
  },
  {
    key: 'customerNumber',
    label: 'Customer number (Kundennummer)',
    type: 'string' as const,
    default: '',
    description: 'Your netcup customer number (found in the CCP, e.g. 12345). An identifier, not a secret.',
  },
  {
    key: 'collectIntervalSec',
    label: 'Collection interval (seconds)',
    type: 'integer' as const,
    default: 900,
    min: 60,
    max: 86400,
    description:
      'How often netcup is actually polled. /monitoring answers every ~30 s from an in-process cache; ' +
      'the legacy CCP endpoint is only hit when this interval expires (default 15 min — zone data is near-static).',
  },
  {
    key: 'timeoutMs',
    label: 'Request timeout (ms)',
    type: 'integer' as const,
    default: 9000,
    min: 1000,
    max: 9000,
    description: 'Per-request timeout against the netcup CCP endpoint. Never exceeds the 10 s polling budget.',
  },
  {
    key: 'baseUrl',
    label: 'API base URL',
    type: 'string' as const,
    default: DEFAULT_BASE_URL,
    description:
      'Legacy CCP endpoint. The device managementAddress wins when set (a bare host like ccp.netcup.net is ' +
      'fine — https:// and the endpoint path are added automatically); this option is the fallback.',
  },
  {
    key: 'logToApi',
    label: 'Send logs to UNM',
    type: 'boolean' as const,
    default: true,
    description:
      'Ship structured log entries (poll failures, skipped domains) to the UNM API for the device Logs view. ' +
      'Disable to keep logging container-local only.',
  },
];

// --- Metric descriptors -----------------------------------------------------------
// Table metrics in ARRAY form (docker `gpus` precedent): value = [{...}],
// columns = row keys. The webapp renders these on the device page — no
// per-plugin UI code.
const METRIC_DESCRIPTORS: MetricDescriptor[] = [
  {
    key: 'netcup.dns.zones',
    label: 'DNS Zones',
    type: 'string',
    visualization: 'table',
    columns: ['domain', 'serial', 'ttl', 'refresh', 'retry', 'expire', 'dnssec'],
    group: 'DNS',
  },
  {
    key: 'netcup.dns.records',
    label: 'DNS Records',
    type: 'string',
    visualization: 'table',
    columns: ['domain', 'id', 'hostname', 'type', 'priority', 'destination', 'state'],
    group: 'DNS',
  },
  // Headline counts — render in the device overview's Metrics column.
  {
    key: 'netcup.dns.zoneCount',
    label: 'Zones',
    type: 'number',
    visualization: 'gauge',
    min: 0,
    group: 'DNS',
    summary: true,
  },
  {
    key: 'netcup.dns.recordCount',
    label: 'Records',
    type: 'number',
    visualization: 'gauge',
    min: 0,
    group: 'DNS',
    summary: true,
  },
  {
    key: 'netcup.dns.lastSync',
    label: 'Last Sync',
    type: 'string',
    visualization: 'text',
    group: 'DNS',
    // Value = the snapshot's OWN fetch time + freshness mode ("…Z · fresh",
    // "… · cache", "… · stale") — collectedAt is the original fetch time even
    // on cache hits, so this tells the operator whether the data is live.
    summary: true,
  },
  {
    key: 'netcup.dns.recordsByType',
    label: 'Records by Type',
    type: 'string',
    visualization: 'table',
    columns: ['type', 'count'],
    group: 'DNS',
  },
];

// --- Pre-wired server ---------------------------------------------------------------
const server = createPluginServer({
  identity,
  logTag: 'netcup-dns-plugin',
  assetsDir: path.join(__dirname, '../..'),
  discovery: {
    // The built-in `apiKey` secret type: apiKey = netcup API-KEY,
    // apiSecret = netcup API-PASSWORT (both encrypted at rest by the API).
    requiredSecretType: 'apiKey',
    metrics: METRIC_DESCRIPTORS,
    options: PLUGIN_OPTIONS,
    // Plan-gated record writes (dnszone.record.* canonical intents) — the
    // registry validates the permission naming at construction (prefix
    // 'dnszone': shared 'dnszone:write', per-action delete permission).
    actions: dnsActionRegistry.listCatalog(),
    modules: dnsActionRegistry.listModules(),
    deviceSupport: NETCUP_DNS_DEVICE_SUPPORT,
    // Per-device health-check catalog (device-health-catalog §1): the API
    // persists this on the plugin row; per-check results ride /monitoring
    // `checks` (only fired, non-ok checks — clean polls omit the array).
    healthChecks: NETCUP_DNS_HEALTH_CHECK_CATALOG,
  },
});
const app = server.app;

const logger = createPluginLogger(identity);

// --- Per-device snapshot cache --------------------------------------------------------
// Keyed by `deviceId|baseUrl`. The cache is what keeps netcup traffic at one
// poll per `collectIntervalSec` despite the ~30 s telemetry beat.
const snapshotCache: SnapshotCache = new Map<string, CacheEntry>();

// --- Target resolution ------------------------------------------------------------------
/**
 * The device managementAddress wins (per-device identity, and what the contract
 * kit targets); the baseUrl option is the fallback; the CCP default is last.
 * A bare host (ccp.netcup.net) gets the legacy endpoint path appended; a full
 * http(s) URL is used as-is.
 */
function normalizeBaseUrl(raw: unknown): string {
  const s = typeof raw === 'string' ? raw.trim() : '';
  if (!s) return DEFAULT_BASE_URL;
  if (/^https?:\/\//i.test(s)) return s.replace(/\/+$/, '');
  if (/^[\w.-]+(:\d+)?$/.test(s)) return `https://${s}/run/webservice/servers/endpoint.php?JSON`;
  return DEFAULT_BASE_URL; // garbage → safe default, never a crash
}

function parseDomains(raw: unknown): string[] {
  if (typeof raw !== 'string') return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const part of raw.split(',')) {
    const d = part.trim().toLowerCase();
    if (d && !seen.has(d)) {
      seen.add(d);
      out.push(d);
    }
  }
  return out;
}

// --- POST /monitoring ----------------------------------------------------------------------
app.post('/monitoring', async (req, res) => {
  const body = req.body ?? {};
  const deviceId = typeof body.deviceId === 'string' ? body.deviceId : 'unknown';

  const settings = readSettings(req, PLUGIN_OPTIONS);
  logger.setEnabled(settings.logToApi !== false);

  const domains = parseDomains(settings['domains']);
  const customerNumber = typeof settings['customerNumber'] === 'string' ? (settings['customerNumber'] as string).trim() : '';
  const intervalSec = clampInt(settings['collectIntervalSec'], 60, 86400, 900);
  const timeoutMs = clampInt(settings['timeoutMs'], 1000, 9000, 9000);
  const baseUrl = normalizeBaseUrl(
    typeof body.managementAddress === 'string' && body.managementAddress.trim() !== ''
      ? body.managementAddress
      : settings['baseUrl'],
  );

  const cred = (body.credentials ?? {}) as Record<string, unknown>;
  const apiKey = typeof cred['apiKey'] === 'string' ? (cred['apiKey'] as string) : '';
  const apiSecret = typeof cred['apiSecret'] === 'string' ? (cred['apiSecret'] as string) : '';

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

  if (domains.length === 0) {
    const error = 'No domains configured — set the "domains" option (comma-separated FQDNs).';
    return fail('critical', error, [{ id: NETCUP_DNS_DOMAINS_CONFIGURED.id, status: 'critical', message: error.trim().slice(0, 300) }]);
  }
  if (!customerNumber || !apiKey || !apiSecret) {
    const error = 'Missing credentials — bind an "apiKey" secret (API key + API password) and set the customer number.';
    return fail('critical', error, [{ id: NETCUP_DNS_CREDENTIALS.id, status: 'critical', message: error.trim().slice(0, 300) }]);
  }

  try {
    const client = createNetcupDnsClient({ baseUrl, customerNumber, apiKey, apiSecret, timeoutMs });
    const result = await collectDnsSnapshot({
      client,
      domains,
      // Cache key = device + target: a snapshot belongs to one endpoint — if
      // the managementAddress/baseUrl changes, the old snapshot must not be
      // served for the new target (and a dead target gets a cache miss, so its
      // failure is reported honestly instead of masked by a cached hit).
      cacheKey: `${deviceId}|${baseUrl}`,
      cache: snapshotCache,
      intervalSec,
      nowMs: Date.now(),
    });

    if (result.skippedDomains.length > 0) {
      logger.warn(`Domains not present in this netcup account (skipped): ${result.skippedDomains.join(', ')}`, { deviceId });
    }
    if (result.stale) {
      logger.warn(`Serving last-good DNS snapshot (collection failed; age ${Math.round((result.snapshotAgeMs ?? 0) / 1000)}s)`, { deviceId });
    }

    // Present-but-empty is authoritative: zones/records keys are ALWAYS emitted
    // (an account with no records must wipe stale rows, not keep them alive).
    // The canonical `dnsZones`/`dnsRecords` keys feed the core telemetry ingest
    // (device_dns_zones / device_dns_records — the DNS page Zones tab); the
    // vendor display tables above stay for the device page (decision 5).
    const canonical = buildCanonicalDnsRows(result.zones, result.records);
    // lastSync: strip the milliseconds from the ISO timestamp and append the
    // freshness mode — "cache" = served from the TTL cache, "stale" = last-good
    // snapshot after a failed fetch (health already reflects that as warning).
    const fetchedAt = result.collectedAt.replace(/\.\d{3}Z$/, 'Z');
    const syncMode = result.stale ? 'stale' : result.cached ? 'cache' : 'fresh';
    const metrics: Record<string, unknown> = {
      'netcup.dns.zones': result.zones,
      'netcup.dns.records': result.records,
      'netcup.dns.zoneCount': result.zones.length,
      'netcup.dns.recordCount': result.records.length,
      'netcup.dns.lastSync': `${fetchedAt} · ${syncMode}`,
      'netcup.dns.recordsByType': buildRecordsByTypeRows(result.records),
      dnsZones: canonical.dnsZones,
      dnsRecords: canonical.dnsRecords,
    };
    const health = healthVerdict({
      authFailed: false,
      hasSnapshot: true,
      snapshotAgeMs: result.snapshotAgeMs,
    });

    // Additive checks[] (device-health-catalog): the freshness check consumes
    // the SAME condition healthVerdict already computed — a stale serve
    // (result.stale) or the >24 h snapshot age behind the 'warning' verdict.
    // No recomputation, no re-derivation; a clean poll emits no checks key.
    const firedChecks: HealthCheckResult[] = [];
    if (health === 'warning' || result.stale) {
      firedChecks.push({
        id: NETCUP_DNS_FRESHNESS.id,
        status: 'warning',
        message: `Serving DNS data older than 24 h or after a failed collection (snapshot age ${Math.round((result.snapshotAgeMs ?? 0) / 1000)}s, stale=${String(result.stale)}).`.slice(0, 300),
      });
    }

    res.status(200).json({
      deviceId,
      collectedAt: new Date().toISOString(),
      health,
      metrics,
      metricDescriptors: METRIC_DESCRIPTORS,
      // Additive checks[] — only the fired (non-ok) checks ride along
      // (advisory; the API ignores them for aggregate derivation). Clean
      // success: key omitted.
      ...(firedChecks.length > 0 ? { checks: firedChecks } : {}),
      activeSettings: {
        domains,
        customerNumber,
        collectIntervalSec: intervalSec,
        timeoutMs,
        baseUrl,
      },
    });
  } catch (err) {
    const kind = err instanceof NetcupDnsApiError ? err.kind : 'transient';
    const message = (err as Error)?.message ?? 'unknown error';
    logger.error(`DNS monitoring poll for ${deviceId} failed (${kind}): ${message}`, { deviceId, context: { baseUrl } });
    const error =
      kind === 'auth'
        ? `netcup authentication failed — check the API key/password and customer number: ${message}`
        : `netcup DNS collection failed: ${message}`;
    return fail(
      'critical',
      error,
      [{ id: kind === 'auth' ? NETCUP_DNS_AUTHENTICATION.id : NETCUP_DNS_COLLECTION.id, status: 'critical', message: error.trim().slice(0, 300) }],
    );
  }
});

// --- POST /config ------------------------------------------------------------------------
// Plan-gated record writes (dnszone.record.add/update/delete). Mirrors the
// netcup-scp /config shape: unknown action → 400; invalid input / execute
// failure → 200 { success:false, result }. execute() never throws — the
// registry wraps it; only construction failures land in the catch below.
app.post('/config', async (req, res) => {
  const body = (req.body ?? {}) as Record<string, unknown>;
  const deviceId = typeof body['deviceId'] === 'string' ? body['deviceId'] : 'unknown';
  const settings = readSettings(req, PLUGIN_OPTIONS);
  logger.setEnabled(settings.logToApi !== false);

  const actionId = typeof body['actionId'] === 'string' ? body['actionId'] : undefined;
  const input = (body['input'] && typeof body['input'] === 'object' ? body['input'] : {}) as Record<string, unknown>;
  if (!actionId) {
    res.status(400).json({ success: false, result: { error: 'Missing actionId' } });
    return;
  }

  const action = dnsActionRegistry.getAction(actionId);
  if (!action) {
    res.status(400).json({ success: false, result: { error: `Unknown action "${actionId}"` } });
    return;
  }

  // Endpoint + credentials resolve exactly like /monitoring: the request body
  // wins (the plan path carries the resolved device + bound secret), settings
  // are the fallback. The customer number is an option (identifier, not secret).
  const baseUrl = normalizeBaseUrl(
    typeof body['managementAddress'] === 'string' && body['managementAddress'].trim() !== ''
      ? body['managementAddress']
      : settings['baseUrl'],
  );
  const customerNumber =
    typeof body['customerNumber'] === 'string' && body['customerNumber'].trim() !== ''
      ? body['customerNumber'].trim()
      : typeof settings['customerNumber'] === 'string'
        ? (settings['customerNumber'] as string).trim()
        : '';
  const cred = (body['credentials'] ?? {}) as Record<string, unknown>;
  const apiKey = typeof cred['apiKey'] === 'string' ? cred['apiKey'] : '';
  const apiSecret = typeof cred['apiSecret'] === 'string' ? cred['apiSecret'] : '';
  if (!baseUrl || !customerNumber || !apiKey || !apiSecret) {
    res.status(200).json({
      success: false,
      result: { error: 'Missing credentials — bind an "apiKey" secret (API key + API password) and set the customer number.' },
    });
    return;
  }

  const issues = validateInput(action.inputSchema, input);
  if (issues.length > 0) {
    res.status(200).json({
      success: false,
      result: { error: `Invalid input for ${actionId}: ${issues.map((i) => `${i.path}: ${i.message}`).join('; ')}` },
    });
    return;
  }

  try {
    const client = createNetcupDnsClient({
      baseUrl,
      customerNumber,
      apiKey,
      apiSecret,
      timeoutMs: clampInt(settings['timeoutMs'], 1000, 9000, 9000),
    });
    const ctx: NetcupDnsActionContext = { client, settings, domains: parseDomains(settings['domains']) };
    const result = await action.execute(ctx, input);
    // A successful write changes the zone inventory — drop this device's cached
    // snapshot so the next poll re-fetches instead of serving stale rows for up
    // to collectIntervalSec. The plan's unm.inventory.refresh tail (see plan.ts)
    // triggers that re-poll immediately after the write step.
    if (result.success && result.applied === true) {
      snapshotCache.delete(`${deviceId}|${baseUrl}`);
    }
    logger.info(`configuration action ${actionId} for ${deviceId}: ${result.success ? 'ok' : 'failed'} (applied=${String(result.applied ?? false)}, verified=${String(result.verified ?? false)})`);
    res.status(200).json({ success: result.success, result });
  } catch (err) {
    logger.error(`configuration action ${actionId} for ${deviceId} threw: ${dnsErrMsg(err)}`);
    const retryable = !(err instanceof NetcupDnsApiError) && isTransientTransportError(err);
    res.status(200).json({ success: false, result: { error: dnsErrMsg(err), ...(retryable ? { retryable: true } : {}) } });
  }
});

// --- POST /plan ------------------------------------------------------------------------
// Plan-gated record writes: the API's POST /plans asks THIS endpoint to build
// the execution plan (createPlanCore → POST /plan). Without this route every
// dnszone.record.* staging attempt 404s here and the API surfaces a 502
// "Plugin planning failed" — the plan is never created and nothing lands in the
// plugin logs. Mirrors the /plan contract of every other config-capable
// plugin (docker/zabbix/npm): PlanningError → 400 with the message (the dialog
// shows it, no plan created); anything else → 500.
app.post('/plan', async (req, res) => {
  const body = req.body ?? {};
  const settings = readSettings(req, PLUGIN_OPTIONS);
  logger.setEnabled(settings.logToApi !== false);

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
            apiKey: typeof d.credentials?.apiKey === 'string' ? d.credentials.apiKey : '',
            apiSecret: typeof d.credentials?.apiSecret === 'string' ? d.credentials.apiSecret : '',
          },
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
    logger.error(`Planning ${planReq.intent.actionId} failed unexpectedly: ${(err as Error).message}`, { context: { actionId: planReq.intent.actionId, deviceCount: planReq.devices.length } });
    res.status(500).json({ error: (err as Error).message });
  }
});

server.listen().catch((err) => {
  console.error('[netcup-dns-plugin] fatal startup error:', err);
  process.exit(1);
});
