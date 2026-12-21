import { pluginAxios } from './utils/pluginHttp';
import { and, eq } from 'drizzle-orm';
import { db } from './db';
import * as schema from './db/schema';
import { getSecretFresh } from './secretsProvider';
import { settingsHeaders } from './pluginSettings';
import { parseExtraCredentials } from './types/credentialSlots';
import type { DeviceAddressView } from './types/deviceAddressView';
import { decryptCredentialSlots, withSlots } from './utils/slotCredentials';

/**
 * Workload-access broker (app observability).
 *
 * The health engine (Plan 2) evaluates per-application health checks through
 * this broker: resolve (the workload's ips/ports/volumeMounts, from its host's
 * container inventory) and exec (READ-ONLY probe commands run inside the
 * workload's network/mount context). Plugins opt in by advertising the
 * 'workloadAccess' capability and serving POST /workload/resolve +
 * POST /workload/exec; they own the transport (Engine API or SSH) and the
 * READ-ONLY-by-contract guarantee. This broker is deliberately GENERIC — same
 * shape as deviceProbe.ts: resolve assignment + fresh credentials, forward to
 * the plugin, return the response. It never interprets results and writes
 * NOTHING to the DB (a read path, not a telemetry cycle).
 */

/** The resolve result a plugin returns — mirrored from @unm/plugin-sdk types. */
export interface WorkloadResolveResult {
  ips: string[];
  ports: string[];
  volumeMounts: Array<{ source: string; destination: string; mode?: string }>;
  containerId?: string;
}

/** The exec result a plugin returns — mirrored from @unm/plugin-sdk types. */
export interface WorkloadExecResult {
  exitCode: number;
  stdout: string;
  stderr: string;
  truncated: boolean;
}

/** Error carrying an HTTP status so routes/worker can map it directly. */
export class DeviceWorkloadError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

/** Transport timeout for `resolve` (one inspect document — fast on any host). */
const RESOLVE_TIMEOUT_MS = 10_000;
/** Exec transport timeout = the caller's timeoutMs + this headroom (the
 *  plugins clamp to 1–30 s), capped so a runaway value can't hold the socket. */
const EXEC_TIMEOUT_HEADROOM_MS = 5_000;
const EXEC_TIMEOUT_CAP_MS = 60_000;
/** Default exec timeout when the caller doesn't supply one (mirrors the
 *  plugins' default). */
const EXEC_DEFAULT_TIMEOUT_MS = 10_000;

/** Shape-validation for the resolve response (content stays the plugin's). */
function validateResolve(data: unknown): WorkloadResolveResult {
  const r = data as Partial<WorkloadResolveResult> | null;
  if (!r || typeof r !== 'object' || !Array.isArray(r.ips) || !Array.isArray(r.ports) || !Array.isArray(r.volumeMounts)) {
    throw new DeviceWorkloadError(502, 'Malformed resolve response from plugin');
  }
  return {
    ips: r.ips as string[],
    ports: r.ports as string[],
    volumeMounts: r.volumeMounts as WorkloadResolveResult['volumeMounts'],
    ...(typeof r.containerId === 'string' ? { containerId: r.containerId } : {}),
  };
}

/** Shape-validation for the exec response. */
function validateExec(data: unknown): WorkloadExecResult {
  const r = data as Partial<WorkloadExecResult> | null;
  if (!r || typeof r !== 'object' || typeof r.exitCode !== 'number' || typeof r.stdout !== 'string' || typeof r.stderr !== 'string') {
    throw new DeviceWorkloadError(502, 'Malformed exec response from plugin');
  }
  return { exitCode: r.exitCode, stdout: r.stdout, stderr: r.stderr, truncated: r.truncated === true };
}

/**
 * Internal: resolve the (device, plugin) assignment, gather FRESH credentials,
 * and forward one workload call to the plugin's /workload/<op> route. Shared
 * by fetchWorkloadResolve / fetchWorkloadExec.
 */
async function callWorkload<T>(
  deviceId: string,
  pluginId: string,
  op: 'resolve' | 'exec',
  body: Record<string, unknown>,
): Promise<T> {
  const device = await db.query.devices.findFirst({ where: eq(schema.devices.id, deviceId) });
  if (!device) throw new DeviceWorkloadError(404, 'Device not found');

  const assignment = await db.query.devicePlugins.findFirst({
    where: and(eq(schema.devicePlugins.deviceId, deviceId), eq(schema.devicePlugins.pluginId, pluginId)),
  });
  if (!assignment) {
    throw new DeviceWorkloadError(400, `Plugin ${pluginId} is not assigned to this device`);
  }

  const plugin = await db.query.plugins.findFirst({ where: eq(schema.plugins.id, pluginId) });
  if (!plugin || !plugin.endpoint) {
    throw new DeviceWorkloadError(404, 'Assigned plugin has no reachable endpoint');
  }

  // Capability gate — a workload-incapable plugin must get a clean 501, not a
  // transport error.
  const capabilities: string[] = typeof plugin.capabilities === 'string' ? JSON.parse(plugin.capabilities) : (plugin.capabilities ?? []);
  if (!capabilities.includes('workloadAccess')) {
    throw new DeviceWorkloadError(501, 'This plugin does not support workload access');
  }

  // Secondary IPs (primary is always managementAddress).
  const secondaryIps = await db.query.deviceIps.findMany({ where: eq(schema.deviceIps.deviceId, deviceId) });
  const ipAddresses: DeviceAddressView[] = [
    { address: device.managementAddress, isPrimary: true },
    ...secondaryIps.map((row) => ({ address: row.address, isPrimary: false })),
  ];

  // Fresh credentials + bound slots (same merge as the probe broker).
  const decrypted = assignment.secretId ? await getSecretFresh(assignment.secretId) : null;
  const credentials = withSlots(
    decrypted?.fields ?? {},
    await decryptCredentialSlots(parseExtraCredentials(assignment.extraCredentials), { fresh: true })
  );

  // Per-device settings overrides for THIS assignment scope.
  const headers = await settingsHeaders(pluginId, deviceId).catch(() => ({}));

  // Timeouts: resolve 10 s; exec = the caller's timeoutMs + 5 s headroom,
  // capped at 60 s for the transport.
  const timeoutMs = op === 'resolve'
    ? RESOLVE_TIMEOUT_MS
    : Math.min(
        EXEC_TIMEOUT_CAP_MS,
        (typeof body.timeoutMs === 'number' && Number.isFinite(body.timeoutMs) ? body.timeoutMs : EXEC_DEFAULT_TIMEOUT_MS) + EXEC_TIMEOUT_HEADROOM_MS,
      );

  let response;
  try {
    response = await pluginAxios(plugin.endpoint).post<T>(
      `/workload/${op}`,
      {
        deviceId,
        managementAddress: device.managementAddress,
        ipAddresses,
        model: device.model ?? null,
        firmwareVersion: device.firmwareVersion ?? null,
        credentials,
        ...body,
        ...(decrypted?.type === 'apiKey' ? { apiKey: credentials['apiKey'], apiSecret: credentials.apiSecret } : {}),
      },
      { timeout: timeoutMs, headers }
    );
  } catch (err) {
    const e = err as { response?: { status?: number; data?: { error?: string } }; message?: string };
    const upstream = typeof e.response?.data?.error === 'string' ? e.response.data.error : undefined;
    if (e.response?.status === 404 && upstream === undefined) {
      // Route absent (old/partial plugin — the capability gate normally catches
      // this before the call).
      throw new DeviceWorkloadError(501, 'This plugin does not support workload access');
    }
    if (upstream !== undefined) {
      // The workload routes signal an unknown container/workload with a 404 +
      // JSON error body (Tasks 2–4 contract) — pass it through so the worker
      // can mark the app accordingly instead of seeing a generic 502.
      throw new DeviceWorkloadError(
        e.response?.status === 404 ? 404 : 502,
        `Plugin failed workload ${op}: ${upstream}`,
      );
    }
    throw new DeviceWorkloadError(502, `Plugin failed workload ${op}: ${e.message ?? 'no response'}`);
  }

  return response.data;
}

/**
 * Resolves a workload's identity data (ips/ports/volumeMounts) via the plugin's
 * POST /workload/resolve. Credentials are fetched FRESH (uncached) — the same
 * rule as plan steps and device probes: a live call must use current secrets.
 */
export async function fetchWorkloadResolve(deviceId: string, pluginId: string, locator: string): Promise<WorkloadResolveResult> {
  const data = await callWorkload<unknown>(deviceId, pluginId, 'resolve', { locator });
  return validateResolve(data);
}

/**
 * Runs a READ-ONLY probe command inside a workload via the plugin's
 * POST /workload/exec. `timeoutMs` is forwarded to the plugin (which clamps
 * 1–30 s) and drives the transport timeout (+5 s headroom, cap 60 s).
 */
export async function fetchWorkloadExec(
  deviceId: string,
  pluginId: string,
  locator: string,
  command: string[],
  timeoutMs?: number,
): Promise<WorkloadExecResult> {
  const data = await callWorkload<unknown>(deviceId, pluginId, 'exec', {
    locator,
    command,
    ...(typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) ? { timeoutMs } : {}),
  });
  return validateExec(data);
}

/**
 * Resolves the broker coordinates for an application row. A null host is a
 * 410 (the application exists but is no longer tied to a managed device);
 * STALE filtering is the worker's decision, not this broker's.
 */
export async function resolveWorkloadForApplication(applicationId: string): Promise<{ deviceId: string; pluginId: string; locator: string }> {
  const app = await db.query.applications.findFirst({ where: eq(schema.applications.id, applicationId) });
  if (!app) throw new DeviceWorkloadError(404, 'Application not found');
  if (!app.sourceDeviceId) throw new DeviceWorkloadError(410, 'application host is gone');
  return { deviceId: app.sourceDeviceId, pluginId: app.sourcePluginId, locator: app.sourceLocator };
}