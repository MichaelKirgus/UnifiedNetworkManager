/**
 * generic-windows plugin — UNM plugin for agent-less Windows management over
 * WinRM (NTLM, local admin). Phase 1: monitoring (CPU/memory/swap/uptime/
 * traffic), CIM inventory (interfaces/ARP/NDP/routes/services/volumes/disks),
 * pending-reboot state, Windows Update detection + install, native reboot.
 *
 * Wiring mirrors plugins/generic-ssh: createPluginServer provides /discover +
 * /healthz + static assets; this file adds /monitoring, /config, /plan, /state.
 * The WinRM client (NTLM dance + MS-WSMV encryption + shell lifecycle) ships in
 * @unm/plugin-sdk/winrm — the proven port of the phase-0 spike client.
 */

import path from 'path';
import {
  createPluginLogger,
  createPluginServer,
  hostFromAddress,
  isTransientTransportError,
  readSettings,
  resolvePluginIdentity,
  resolveUserPass,
  stateHandler,
  validateInput,
} from '@unm/plugin-sdk';
import type { DeviceStateResponse, HealthCheckResult, PluginOptionDescriptor, StateRequestBody } from '@unm/plugin-sdk';
import { GENERIC_WINDOWS_DEVICE_SUPPORT } from './deviceSupport';
import { getClient } from './client';
import {
  INVENTORY_NET_SCRIPT,
  INVENTORY_SOFTWARE_SCRIPT,
  INVENTORY_SYS_SCRIPT,
  MONITOR_SCRIPT,
  mergeInventory,
  parseInventoryNet,
  parseInventorySys,
  parseMonitorSnapshot,
  parseSoftwareInventory,
  WUA_SEARCH_SCRIPT,
  parseWuaSearch,
} from './collect';
import {
  buildWindowsDescriptors,
  buildWindowsMetrics,
  getInventoryCache,
  setInventoryCache,
  getSoftwareCache,
  setSoftwareCache,
  softwareCacheAgeMs,
} from './monitoring';
import {
  GENERIC_WINDOWS_ADDRESS_CONFIGURED,
  GENERIC_WINDOWS_COLLECTION,
  GENERIC_WINDOWS_CORE_METRICS,
  GENERIC_WINDOWS_CREDENTIALS,
  GENERIC_WINDOWS_HEALTH_CHECK_CATALOG,
  GENERIC_WINDOWS_METRICS,
} from './healthChecks';
import { finishSearch, getUpdateRows, markSearching, shouldSearch, wuaRowsToUpdates } from './updates';
import { getAction, listCatalog, type WindowsActionContext } from './actions';
import { buildPlan, PlanningError } from './plan';
import type { PlanRequest } from './plan';

// ---------------------------------------------------------------------------
// Identity + options
// ---------------------------------------------------------------------------

const PLUGIN_UUID = '0dffd4cf-86c2-493b-81d0-cbbb1c5b5cd1';

const PLUGIN_OPTIONS: PluginOptionDescriptor[] = [
  {
    key: 'logToApi',
    label: 'Ship poll failures to API log',
    type: 'boolean',
    default: false,
    description: 'Forward collection failures for this plugin to the UNM API log stream.',
  },
  {
    key: 'winrmPort',
    label: 'WinRM port',
    type: 'integer',
    default: 5985,
    min: 1,
    max: 65535,
    description: '5985 = HTTP (NTLM; the spike-verified path). 5986 = HTTPS listener — not yet configured on targets.',
  },
  {
    key: 'updateSearchIntervalHours',
    label: 'Update search interval (hours)',
    type: 'integer',
    default: 6,
    min: 1,
    max: 168,
    description: 'How often the background WUA search refreshes. The search takes ~80 s and runs off the poll path.',
  },
  {
    key: 'collectUpdates',
    label: 'Collect Windows Updates',
    type: 'boolean',
    default: true,
    description: 'Run the background WUA search and serve cached update rows. Off = updates key omitted.',
  },
  {
    key: 'collectInventory',
    label: 'Collect inventory',
    type: 'boolean',
    default: true,
    description: 'Slow-tier CIM inventory (interfaces, ARP/NDP, routes, services, volumes, disks, pending reboot) on the 15-min window.',
  },
  {
    key: 'collectSoftware',
    label: 'Collect installed software (BOM)',
    type: 'boolean',
    default: true,
    description: 'Enumerate installed applications (registry Uninstall keys) + OS identity into installedPackages — the fleet BOM and CVE-tracking input. Off = key omitted.',
  },
  {
    key: 'softwareIntervalHours',
    label: 'Software inventory interval (hours)',
    type: 'integer',
    default: 24,
    min: 1,
    max: 168,
    description: 'How often the software BOM refreshes. Collection takes a couple of seconds and runs on the poll path when due.',
  },
];

const identity = resolvePluginIdentity({
  uuid: PLUGIN_UUID,
  name: 'Generic Windows',
  description:
    'Agent-less Windows management over WinRM (NTLM, local admin): Windows Update detection/install with reboot handling, CPU/memory/swap/uptime monitoring, CIM inventory, pending-reboot state, native reboot.',
  version: '0.1.0',
  vendors: ['microsoft'],
  capabilities: ['monitoring', 'inventory', 'configuration', 'planning', 'updates'],
});

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

const server = createPluginServer({
  identity,
  logTag: 'generic-windows-plugin',
  iconsDir: path.join(__dirname, '../../icons'),
  assetsDir: path.join(__dirname, '../..'),
  discovery: {
    requiredSecretType: 'usernamePassword',
    requiredSecretTypes: ['usernamePassword'],
    // Metric descriptors are generated dynamically per /monitoring poll.
    metrics: [],
    actions: listCatalog(),
    options: PLUGIN_OPTIONS,
    iconUrl: '/icons/generic-windows.svg',
    deviceSupport: GENERIC_WINDOWS_DEVICE_SUPPORT,
    // Declared health-check catalog (see ./healthChecks.ts) — the API persists
    // it on the plugin row; per-device override rules bind to these ids.
    healthChecks: GENERIC_WINDOWS_HEALTH_CHECK_CATALOG,
  },
});
const app = server.app;
const logger = createPluginLogger(identity);

// ---------------------------------------------------------------------------
// Shared request plumbing
// ---------------------------------------------------------------------------

function winrmPortOf(settings: Record<string, unknown>): number {
  const p = Number(settings.winrmPort ?? 5985);
  return Number.isFinite(p) && p > 0 ? p : 5985;
}

/** Resolve the shared WinRM client for one request (null = no usable credential). */
function clientFor(
  managementAddress: string,
  credentials: Record<string, unknown> | undefined,
  settings: Record<string, unknown>,
): { client: ReturnType<typeof getClient>; host: string; port: number } | null {
  const host = hostFromAddress(managementAddress);
  if (!host) return null;
  const port = winrmPortOf(settings);
  const resolved = resolveUserPass(credentials, { missingUsernameError: 'Missing username in the assigned WinRM secret.' });
  if (resolved.error || !resolved.creds) return null;
  return { client: getClient(host, port, resolved.creds.username, resolved.creds.password), host, port };
}

function actionContextFor(
  managementAddress: string,
  credentials: Record<string, unknown>,
  settings: Record<string, unknown>,
  deviceId: string | null,
): WindowsActionContext | null {
  const resolved = clientFor(managementAddress, credentials, settings);
  if (!resolved) return null;
  return {
    client: resolved.client,
    host: resolved.host,
    port: resolved.port,
    deviceId,
    credentials,
    settings,
  };
}

// ---------------------------------------------------------------------------
// POST /monitoring — two-tier cadence. ALWAYS responds 200 (the API's telemetry
// worker treats non-200 as transport failure); health carries the verdict.
// ---------------------------------------------------------------------------

app.post('/monitoring', async (req, res) => {
  const body = req.body ?? {};
  const deviceId = typeof body.deviceId === 'string' ? body.deviceId : null;
  const managementAddress = typeof body.managementAddress === 'string' ? body.managementAddress : '';
  const selectedModel = typeof body.model === 'string' && body.model ? body.model : null;
  const selectedFirmware = typeof body.firmwareVersion === 'string' && body.firmwareVersion ? body.firmwareVersion : null;

  const settings = readSettings(req, PLUGIN_OPTIONS);
  logger.setEnabled(settings.logToApi === true);

  const credentials = (body.credentials && typeof body.credentials === 'object' ? body.credentials : {}) as Record<string, unknown>;
  // Window-based scheduling: the API sends collectInventory=false on metrics-only polls.
  const collectInventoryFlag = body.collectInventory !== false;

  // Sentinel for the shared catch below (device-health-catalog): flipped once
  // the management address parses, so the catch can fire address-configured
  // for missing/unparseable addresses and collection for monitor-script/WinRM
  // failures — the brief's two error sites that both funnel into this catch.
  let addressResolved = false;
  try {
    if (!managementAddress) throw new Error('Missing managementAddress');
    const host = hostFromAddress(managementAddress);
    if (!host) throw new Error(`Unparseable management address "${managementAddress}"`);
    addressResolved = true;
    const port = winrmPortOf(settings);
    const hostKey = `${host}:${port}`;

    const resolved = clientFor(managementAddress, credentials, settings);
    if (!resolved) {
      // No WinRM credential bound — nothing to collect. The device stays
      // visible with a critical health so the user notices the missing
      // assignment. Additive checks[] (device-health-catalog): the credential
      // condition fired — advisory only, the critical verdict is unchanged.
      const error = 'No WinRM credential bound — assign a usernamePassword secret to this device.';
      res.status(200).json({
        deviceId,
        collectedAt: new Date().toISOString(),
        health: 'critical',
        metrics: {},
        error,
        checks: [{ id: GENERIC_WINDOWS_CREDENTIALS.id, status: 'critical', message: error.trim().slice(0, 300) }],
      });
      return;
    }
    const client = resolved.client;

    // --- fast collector: ONE WinRM round-trip (target < 9 s warm) --------------
    const r1 = await client.powershell(MONITOR_SCRIPT, { opTimeoutSec: 25, maxWaitSec: 45 });
    if (r1.exitCode !== 0) {
      throw new Error(`monitor collector exited ${r1.exitCode}: ${r1.stderr.toString('utf8').slice(0, 300)}`);
    }
    const snap = parseMonitorSnapshot(r1.stdout.toString('utf8'));

    // --- slow inventory window (15-min cadence driven by the API flag) ----------
    let inv = getInventoryCache(hostKey);
    if (collectInventoryFlag && settings.collectInventory !== false) {
      try {
        // Two scripts (WINRM command-length limit ~2600 chars); both must
        // succeed or we keep the previous cache untouched.
        const r2 = await client.powershell(INVENTORY_NET_SCRIPT, { opTimeoutSec: 45, maxWaitSec: 120 });
        const r3 = await client.powershell(INVENTORY_SYS_SCRIPT, { opTimeoutSec: 45, maxWaitSec: 120 });
        if (r2.exitCode === 0 && r3.exitCode === 0) {
          inv = mergeInventory(
            parseInventoryNet(r2.stdout.toString('utf8')),
            parseInventorySys(r3.stdout.toString('utf8')),
          );
          setInventoryCache(hostKey, inv);
        } else {
          const bad = r2.exitCode !== 0 ? 'net' : 'sys';
          logger.warn(`Inventory ${bad} collector exited non-zero for ${host} — keeping previous cache`);
        }
      } catch (err) {
        logger.warn(`Inventory collection failed for ${host}: ${(err as Error).message} — keeping previous cache`);
      }
    }

    // --- software BOM (own slow window, default 24 h; collects on first poll) ---
    let software = getSoftwareCache(hostKey);
    if (settings.collectSoftware !== false) {
      const ageMs = softwareCacheAgeMs(hostKey);
      const intervalMs = Number(settings.softwareIntervalHours ?? 24) * 3600 * 1000;
      if (ageMs === null || ageMs >= intervalMs) {
        try {
          const r4 = await client.powershell(INVENTORY_SOFTWARE_SCRIPT, { opTimeoutSec: 45, maxWaitSec: 120 });
          if (r4.exitCode === 0) {
            const parsed = parseSoftwareInventory(r4.stdout.toString('utf8'));
            if (parsed !== null) {
              software = parsed;
              setSoftwareCache(hostKey, parsed);
            } else {
              logger.warn(`Software inventory parse failed for ${host} — keeping previous cache`);
            }
          } else {
            logger.warn(`Software collector exited ${r4.exitCode} for ${host} — keeping previous cache`);
          }
        } catch (err) {
          logger.warn(`Software collection failed for ${host}: ${(err as Error).message} — keeping previous cache`);
        }
      }
    }

    // --- WUA background refresh (NEVER blocks the poll; ~80 s search) -----------
    if (settings.collectUpdates !== false) {
      const intervalMs = Number(settings.updateSearchIntervalHours ?? 6) * 3600 * 1000;
      if (shouldSearch(hostKey, intervalMs) && markSearching(hostKey)) {
        void (async () => {
          try {
            const r3 = await client.powershell(WUA_SEARCH_SCRIPT, { opTimeoutSec: 120, maxWaitSec: 280 });
            if (r3.exitCode !== 0) throw new Error(`WUA search exited ${r3.exitCode}`);
            const parsed = parseWuaSearch(r3.stdout.toString('utf8'));
            finishSearch(hostKey, wuaRowsToUpdates(parsed.updates));
          } catch (err) {
            finishSearch(hostKey, null, (err as Error).message);
            logger.warn(`WUA search failed for ${host}: ${(err as Error).message} — previous rows kept`);
          }
        })();
      }
    }
    const updates = settings.collectUpdates === false ? null : getUpdateRows(hostKey);

    const { metrics, health } = buildWindowsMetrics({ hostKey, snap, inv, updates, software });
    if (selectedModel) metrics['system.model'] = selectedModel;
    if (selectedFirmware) metrics['system.firmwareVersion'] = selectedFirmware;

    // Additive checks[] (device-health-catalog): buildWindowsMetrics is pure and
    // untouched — its verdict health value discriminates the two data-quality
    // branches. 'critical' (zero metrics) fires generic-windows-metrics; 'warning'
    // (cpu+memory both missing) fires generic-windows-core-metrics. A clean 'ok'
    // poll carries none and the key is omitted entirely (fired-only contract).
    const checks: HealthCheckResult[] | undefined =
      health === 'critical'
        ? [{ id: GENERIC_WINDOWS_METRICS.id, status: 'critical', message: 'No metrics collected — the WinRM session produced no readable data.' }]
        : health === 'warning'
          ? [{ id: GENERIC_WINDOWS_CORE_METRICS.id, status: 'warning', message: 'Core system metrics unavailable — neither cpu.percent nor memory.total was reported.' }]
          : undefined;

    res.status(200).json({
      deviceId,
      collectedAt: new Date().toISOString(),
      health,
      metrics,
      metricDescriptors: buildWindowsDescriptors(metrics),
      ...(checks && checks.length > 0 ? { checks } : {}),
      activeSettings: {
        winrmPort: port,
        logToApi: settings.logToApi === true,
        model: selectedModel,
        firmwareVersion: selectedFirmware,
      },
    });
  } catch (err) {
    logger.error(`Monitoring poll failed for ${managementAddress}: ${(err as Error).message}`, {
      deviceId,
      context: { host: managementAddress },
    });
    // Additive checks[] (device-health-catalog): the poll threw — the critical
    // verdict is unchanged. The address throws (missing/unparseable) fire
    // address-configured; monitor-script/WinRM failures fire collection. The
    // addressResolved sentinel (flipped after the address parses) picks which.
    const errorMessage = (err as Error).message;
    const firedCheckId = addressResolved ? GENERIC_WINDOWS_COLLECTION.id : GENERIC_WINDOWS_ADDRESS_CONFIGURED.id;
    res.status(200).json({
      deviceId,
      collectedAt: new Date().toISOString(),
      health: 'critical',
      metrics: {},
      error: errorMessage,
      checks: [{ id: firedCheckId, status: 'critical', message: errorMessage.trim().slice(0, 300) }],
    });
  }
});

// ---------------------------------------------------------------------------
// POST /config — single-device action dispatch (mirrors generic-ssh contract)
// ---------------------------------------------------------------------------

app.post('/config', async (req, res) => {
  const body = req.body ?? {};
  const deviceId = typeof body.deviceId === 'string' ? body.deviceId : null;
  const managementAddress = typeof body.managementAddress === 'string' ? body.managementAddress : '';
  const actionId = typeof body.actionId === 'string' ? body.actionId : typeof body.action === 'string' ? body.action : '';
  const input = (body.input ?? body.payload ?? {}) as Record<string, unknown>;
  const settings = readSettings(req, PLUGIN_OPTIONS);
  logger.setEnabled(settings.logToApi === true);
  const credentials = (body.credentials && typeof body.credentials === 'object' ? body.credentials : {}) as Record<string, unknown>;

  if (!actionId) {
    res.status(400).json({ success: false, result: { error: 'Missing actionId' } });
    return;
  }
  const action = getAction(actionId);
  if (!action) {
    res.status(400).json({ success: false, result: { error: `Unknown action "${actionId}"` } });
    return;
  }
  if (!managementAddress) {
    res.status(400).json({ success: false, result: { error: 'Missing managementAddress' } });
    return;
  }

  try {
    const ctx = actionContextFor(managementAddress, credentials, settings, deviceId);
    if (!ctx) {
      res.status(200).json({
        success: false,
        result: { error: 'No WinRM credential bound — configuration actions unavailable.' },
      });
      return;
    }
    const issues = validateInput(action.inputSchema, input);
    if (issues.length > 0) {
      res.status(200).json({
        success: false,
        result: { error: `Invalid input: ${issues.map((i) => i.message).join('; ')}` },
      });
      return;
    }
    const result = await action.execute(ctx, input);
    if (!result.success) {
      logger.warn(`Action ${actionId} failed on ${managementAddress}: ${result.error ?? 'unknown'}`, { deviceId });
    }
    res.status(200).json({ success: result.success, result: { ...result } });
  } catch (err) {
    logger.error(`Config action ${actionId} threw for ${managementAddress}: ${(err as Error).message}`, { deviceId });
    const retryable = isTransientTransportError(err);
    res.status(200).json({
      success: false,
      result: { error: (err as Error).message, ...(retryable ? { retryable: true } : {}) },
    });
  }
});

// ---------------------------------------------------------------------------
// POST /plan — multi-device plan building (settle+refresh tail for dirty actions)
// ---------------------------------------------------------------------------

app.post('/plan', (req, res) => {
  const body = req.body ?? {};
  const settings = readSettings(req, PLUGIN_OPTIONS);
  logger.setEnabled(settings.logToApi === true);
  try {
    const plan = buildPlan(body as PlanRequest);
    res.status(200).json({ plan });
  } catch (err) {
    if (err instanceof PlanningError) {
      res.status(400).json({ error: err.message });
      return;
    }
    logger.error(`Plan building failed: ${(err as Error).message}`, { context: { body: JSON.stringify(body).slice(0, 500) } });
    res.status(500).json({ error: 'Plan building failed' });
  }
});

// ---------------------------------------------------------------------------
// POST /state — device state document for the Config page (fast read + caches)
// ---------------------------------------------------------------------------

app.post(
  '/state',
  stateHandler(async (body: StateRequestBody, req): Promise<DeviceStateResponse> => {
    const settings = readSettings(req, PLUGIN_OPTIONS);
    logger.setEnabled(settings.logToApi === true);
    if (!body.managementAddress) throw new Error('Missing managementAddress');
    const resolved = clientFor(body.managementAddress, (body.credentials ?? {}) as Record<string, unknown>, settings);
    if (!resolved) throw new Error('No WinRM credential bound — device state unavailable.');
    const hostKey = `${resolved.host}:${resolved.port}`;

    const r = await resolved.client.powershell(MONITOR_SCRIPT, { opTimeoutSec: 25, maxWaitSec: 45 });
    if (r.exitCode !== 0) throw new Error(`Collector exited ${r.exitCode}`);
    const snap = parseMonitorSnapshot(r.stdout.toString('utf8'));
    const inv = getInventoryCache(hostKey);
    const pr = inv?.pendingReboot;

    const sections: DeviceStateResponse['sections'] = [
      {
        id: 'system',
        label: 'System',
        description: 'Identity, OS build and pending-reboot state (Windows via WinRM).',
        items: [
          {
            key: 'identity',
            title: snap.hostname || 'Windows host',
            subtitle: `${snap.osCaption} ${snap.osVersion} (build ${snap.buildNumber})`,
            fields: {
              'OS': snap.osCaption,
              'Version': snap.osVersion,
              'Build': snap.buildNumber,
              'Uptime (s)': snap.uptimeSec,
              'Execution mode': snap.privilege,
            },
          },
          {
            key: 'reboot',
            title: 'Pending reboot',
            status: pr?.any ? 'critical' : 'ok',
            fields: {
              'Component Based Servicing': pr ? (pr.csvm ? 'yes' : 'no') : 'unknown',
              'Windows Update': pr ? (pr.wua ? 'yes' : 'no') : 'unknown',
              'Pending file renames': pr ? (pr.fileRename ? 'yes' : 'no') : 'unknown',
            },
          },
        ],
      },
      {
        id: 'updates',
        label: 'Windows Update',
        description: 'Cached background search results (WUA COM; refreshes every few hours).',
        items: (getUpdateRows(hostKey) ?? []).map((u, i) => ({
          key: `upd${i}`,
          title: u.name,
          subtitle: u.branch ?? undefined,
          status: u.rebootRequired ? 'degraded' : undefined,
          fields: {
            'Latest': u.latestVersion ?? '—',
            'Apply': u.applyActionId ?? '—',
          },
        })),
      },
    ];

    return { collectedAt: new Date().toISOString(), sections };
  }, 'generic-windows-plugin'),
);

// ---------------------------------------------------------------------------
// Listen
// ---------------------------------------------------------------------------

server.listen().then((port) => {
  logger.info(`generic-windows plugin listening on :${port}`);
}).catch((err: unknown) => {
  logger.error(`Listen failed: ${(err as Error).message}`);
  process.exitCode = 1;
});