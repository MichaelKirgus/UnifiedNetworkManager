/**
 * Device diagnostics broker — the single code path every run endpoint uses
 * (Plan 2, Task 3; design doc §4-§5).
 *
 * Diagnostics run ON THE MANAGED DEVICE via the device's plugin assignment:
 * the broker resolves the assignment that advertises the `diagnostics`
 * capability, validates the request against the plugin's cached descriptor
 * (defensively — see below), decrypts the credentials already bound to the
 * assignment (no new credential system), takes an in-flight slot from the
 * diagnostics guard, and forwards a FLAT envelope to the plugin:
 *
 *   POST {plugin.endpoint}/diagnostics/{type}
 *   { ...params, managementAddress, credentials, limits }
 *
 * One diagnostic_runs row is persisted per request — written AFTER the plugin
 * call settles (no insert-then-update race). Every rejection after assignment
 * resolution persists a `rejected` row so the history endpoints show why a
 * run never reached the device.
 *
 * Capture runs get post-response processing (Plan 2 Task 4): the pcap NEVER
 * travels inline — pcapBase64 is stripped from the result, uploaded to the
 * file repo as diagnostic-<runId>.pcap, and the row persists the STRIPPED
 * result + artifactFileId; every capture that reached the device is audited
 * in securityEvents. The broker never interprets capture content — vendor
 * command knowledge stays inside the plugin.
 *
 * Defensive descriptor handling (Task 2 review handoff): the discovery cache
 * stores `diagnosticsDescriptor` with a shallow guard, so a plugin that drops
 * its diagnostics capability can leave a stale or malformed descriptor. The
 * broker requires `Array.isArray(descriptor.types)`; anything missing or
 * malformed is treated as NOT ADVERTISED → the existing 409 path. It never
 * crashes on garbage and never forwards garbage limits.
 */
import { v4 as uuidv4 } from 'uuid';
import { asc, eq, inArray } from 'drizzle-orm';
import { DEFAULT_DIAGNOSTIC_LIMITS, type DiagnosticsTestType } from '@unm/plugin-sdk';
import {db, dbTelemetry} from './db';
import * as schema from './db/schema';
import { pluginAxios } from './utils/pluginHttp';
import { settingsHeaders } from './pluginSettings';
import { getSecretFresh } from './secretsProvider';
import { decryptCredentialSlots, withSlots } from './utils/slotCredentials';
import { parseExtraCredentials } from './types/credentialSlots';
import { getEffectiveSettingValue } from './systemSettings';
import { tryAcquireDiagnosticSlot } from './diagnosticsGuard';
import { addRepoFile } from './fileRepo';

export class DiagnosticsError extends Error {
  status: number; // 400 | 404 | 409 | 502 | 504
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export interface DeviceDiagnosticInput {
  deviceId: string;
  pluginId?: string;
  testType: string;
  params: Record<string, unknown>;
  actor: string | null;
}

export interface DeviceDiagnosticOutcome {
  runId: string;
  status: 'ok' | 'error' | 'timeout' | 'rejected';
  result: Record<string, unknown> | null;
  artifactFileId: string | null;
}

export function mapPluginOutcome(
  pluginStatus: number,
  pluginBody: unknown
): { rowStatus: 'ok' | 'error' | 'timeout' | 'rejected'; httpStatus: number } {
  const bodyError =
    pluginBody && typeof pluginBody === 'object'
      ? (pluginBody as Record<string, unknown>).error
      : undefined;
  if (pluginStatus >= 200 && pluginStatus < 300) {
    // Device-side failures arrive as a 200 with an `error` field — the route
    // still answers 200 (pass-through), the row records the failure.
    return bodyError ? { rowStatus: 'error', httpStatus: 200 } : { rowStatus: 'ok', httpStatus: 200 };
  }
  if (pluginStatus >= 400 && pluginStatus < 500) {
    return { rowStatus: 'rejected', httpStatus: pluginStatus };
  }
  // 5xx (and anything unexpected): never leak the plugin's internal status.
  return { rowStatus: 'error', httpStatus: 502 };
}

// ---------------------------------------------------------------------------
// Shallow param validation — mirrors packages/plugin-sdk validateDiagnosticsRequest
// (the SDK stays the deep authority; this is the API-side first gate so bad
// requests never consume a plugin round-trip or a guard slot).
// ---------------------------------------------------------------------------

const REQUIRED_STRING_PARAMS: Record<string, string[]> = {
  ping: ['host'],
  'port-check': ['host'],
  traceroute: ['target'],
  'dns-check': ['name'],
  'route-lookup': ['target'],
};

/** Numeric params the spec + SDK validator mark REQUIRED per type (the
 *  port-check OpenAPI body is `required: [host, port]`). Presence is checked
 *  here; integer-ness and range stay in NUMERIC_PARAMS below. */
const REQUIRED_NUMERIC_PARAMS: Record<string, string[]> = {
  'port-check': ['port'],
};

interface NumericCap {
  param: string;
  limitKey: string;
  min: number;
  maxFallback: number;
}

const NUMERIC_PARAMS: Record<string, NumericCap[]> = {
  ping: [{ param: 'count', limitKey: 'maxCount', min: 1, maxFallback: 20 }],
  'port-check': [{ param: 'port', limitKey: 'maxPort', min: 1, maxFallback: 65535 }],
  traceroute: [{ param: 'maxHops', limitKey: 'maxHops', min: 1, maxFallback: 30 }],
  capture: [
    { param: 'durationMs', limitKey: 'maxDurationMs', min: 1, maxFallback: 60000 },
    { param: 'maxPackets', limitKey: 'maxPackets', min: 1, maxFallback: 20000 },
  ],
};

/** Returns a human-readable problem string, or null when the params pass the
 *  shallow gate. Numeric params are optional unless a type requires them. */
function shallowValidateParams(
  testType: string,
  params: Record<string, unknown>,
  effectiveLimits: Record<string, number>
): string | null {
  if (testType === 'capture') {
    // BPF expression — the SDK stays the deep authority; we only require a
    // non-empty trimmed string here.
    const filter = params.filter;
    if (typeof filter !== 'string' || filter.trim().length === 0) {
      return 'filter is required and must be a non-empty BPF filter expression';
    }
  } else {
    for (const field of REQUIRED_STRING_PARAMS[testType] ?? []) {
      const value = params[field];
      if (typeof value !== 'string' || value.trim().length === 0) {
        return `${field} is required and must be a non-empty string`;
      }
    }
  }
  for (const field of REQUIRED_NUMERIC_PARAMS[testType] ?? []) {
    if (params[field] === undefined) return `${field} is required`;
  }
  for (const cap of NUMERIC_PARAMS[testType] ?? []) {
    const value = params[cap.param];
    if (value === undefined) continue;
    if (typeof value !== 'number' || !Number.isInteger(value)) {
      return `${cap.param} must be an integer`;
    }
    const max =
      typeof effectiveLimits[cap.limitKey] === 'number'
        ? (effectiveLimits[cap.limitKey] as number)
        : cap.maxFallback;
    if (value < cap.min || value > max) {
      return `${cap.param} must be between ${cap.min} and ${max} (got ${value})`;
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// Defensive JSON column parsing (malformed → empty, never throws)
// ---------------------------------------------------------------------------

function parseCapabilities(raw: string | null | undefined): string[] {
  try {
    const parsed = JSON.parse(raw ?? '[]');
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((c): c is string => typeof c === 'string');
  } catch {
    return [];
  }
}

interface ParsedDescriptor {
  types: string[];
  limits: Record<string, unknown> | null;
}

/** Requires a well-shaped descriptor object with an ARRAY `types` (Task 2
 *  review handoff: the discover cache guard is shallow — a stale or malformed
 *  descriptor must be treated as NOT ADVERTISED, never consumed). */
function parseDescriptor(raw: string | null | undefined): ParsedDescriptor | null {
  if (!raw) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
  const entry = parsed as Record<string, unknown>;
  if (!Array.isArray(entry.types)) return null;
  const limits =
    entry.limits && typeof entry.limits === 'object' && !Array.isArray(entry.limits)
      ? (entry.limits as Record<string, unknown>)
      : null;
  return { types: entry.types.filter((t): t is string => typeof t === 'string'), limits };
}

function declaredSlotNames(raw: string | null | undefined): string[] {
  try {
    const parsed = JSON.parse(raw ?? '[]');
    if (!Array.isArray(parsed)) return [];
    return parsed
      .map((slot) =>
        slot && typeof slot === 'object' && typeof (slot as Record<string, unknown>).name === 'string'
          ? ((slot as Record<string, unknown>).name as string)
          : null
      )
      .filter((name): name is string => name !== null);
  } catch {
    return [];
  }
}

// ---------------------------------------------------------------------------
// Row persistence
// ---------------------------------------------------------------------------

interface RunRow {
  deviceId: string;
  pluginId: string;
  testType: string;
  params: Record<string, unknown>;
  status: 'ok' | 'error' | 'timeout' | 'rejected';
  result: Record<string, unknown> | null;
  error: string | null;
  /** File-repo artifact id — capture runs that produced a pcap file; omitted
   *  (→ NULL) for every other test type. */
  artifactFileId?: string | null;
  executedBy: string | null;
  startedAt: string;
  finishedAt: string | null;
  durationMs: number | null;
}

/** Persists the run row. `id` is optional — callers that need the run id
 *  BEFORE the insert (the capture artifact is named diagnostic-<runId>.pcap)
 *  pass their own; the default keeps the existing call sites untouched. */
async function persistRun(row: RunRow, id: string = uuidv4()): Promise<string> {
  await db.insert(schema.diagnosticRuns).values({ id, ...row });
  return id;
}

function bodyErrorMessage(body: unknown): string | null {
  if (body && typeof body === 'object') {
    const err = (body as Record<string, unknown>).error;
    if (typeof err === 'string' && err.length > 0) return err;
  }
  return null;
}

// ---------------------------------------------------------------------------
// Capture audit (Plan 2 Task 4)
// ---------------------------------------------------------------------------

/**
 * One securityEvents row per capture that ACTUALLY RAN — whenever the forward
 * completed without throwing, regardless of the plugin's body shape (spec §7:
 * every capture that reaches the device is audited; a non-conforming body is
 * still audited, with '?' metrics). Captures can contain plaintext credentials
 * (spec §7), so every execution is audited; runs rejected before forwarding
 * are NOT audited — their `rejected` diagnostic_runs row IS the audit.
 *
 * Field names follow the SDK's DiagnosticsCaptureResult: the summary fields
 * are nested under `summary` (packetCount/byteCount/durationMs), and the
 * filter audited is the REQUEST's filter (params.filter).
 *
 * vendorEventId is derived from the fresh run id — one capture run can never
 * produce a second audit row (the column is NOT NULL, uniquely indexed with
 * pluginId). Plain insert, no onConflict (Task 4 brief): a duplicate
 * vendorEventId is impossible by construction.
 */
async function auditCaptureRun(args: {
  pluginId: string;
  deviceId: string;
  deviceName: string;
  runId: string;
  filter: string;
  summary: Record<string, unknown> | null;
  runDurationMs: number;
  artifactFileId: string | null;
  actor: string | null;
}): Promise<void> {
  const { pluginId, deviceId, deviceName, runId, filter, summary, runDurationMs, artifactFileId, actor } = args;
  const metric = (value: unknown): string =>
    typeof value === 'number' && Number.isFinite(value) ? String(value) : '?';
  const durationMs = typeof summary?.durationMs === 'number' ? summary.durationMs : runDurationMs;
  // Review Minor #1: params.filter is request-supplied and security_events.message
  // is what log triggers regex against — sanitize AT INTERPOLATION (quotes and
  // control chars → spaces, cap 200) so a hostile filter cannot forge the
  // message's field structure or plant trigger-matching text. The RAW filter
  // stays intact in diagnostic_runs.params (jsonb, parameterized).
  const safeFilter = String(filter).replace(/["\x00-\x1f]/g, ' ').slice(0, 200);
  await dbTelemetry.insert(schema.securityEvents).values({
    id: uuidv4(),
    pluginId,
    deviceId,
    tsMs: Date.now(),
    level: 'info',
    severity: null,
    facility: null,
    hostname: null,
    appname: null,
    senderIp: null,
    srcIp: null,
    dstIp: null,
    message:
      `diagnostics capture on device ${deviceId} (${deviceName}): filter="${safeFilter}", ` +
      `durationMs=${metric(durationMs)}, packets=${metric(summary?.packetCount)}, bytes=${metric(summary?.byteCount)}, ` +
      `artifact=${artifactFileId ?? 'none'}, by=${actor ?? 'unknown'}`,
    vendorEventId: `diag-capture-${runId}`,
  });
}

// ---------------------------------------------------------------------------
// The broker
// ---------------------------------------------------------------------------

export async function runDeviceDiagnostic(input: DeviceDiagnosticInput): Promise<DeviceDiagnosticOutcome> {
  const { deviceId, testType, actor } = input;
  const params =
    input.params && typeof input.params === 'object' && !Array.isArray(input.params) ? input.params : {};

  // 1. Device must exist. (Device SCOPE is enforced by the route via
  //    canAccessDevice — the broker takes the id the route already authorized.)
  const device = await db.query.devices.findFirst({ where: eq(schema.devices.id, deviceId) });
  if (!device) throw new DiagnosticsError(404, 'device not found');

  // 2. Resolve the assignment advertising diagnostics, in the same order as
  //    the device-plugins list route (order, then createdAt).
  const assignments = await db.query.devicePlugins.findMany({
    where: eq(schema.devicePlugins.deviceId, deviceId),
    orderBy: [asc(schema.devicePlugins.order), asc(schema.devicePlugins.createdAt)],
  });
  if (assignments.length === 0) {
    throw new DiagnosticsError(409, 'no plugin assignment with diagnostics capability');
  }
  const pluginRows = await db.query.plugins.findMany({
    where: inArray(schema.plugins.id, assignments.map((a) => a.pluginId)),
  });
  const pluginById = new Map(pluginRows.map((p) => [p.id, p]));
  const advertising: Array<{ assignment: (typeof assignments)[number]; plugin: (typeof pluginRows)[number] }> = [];
  for (const assignment of assignments) {
    const plugin = pluginById.get(assignment.pluginId);
    if (plugin && parseCapabilities(plugin.capabilities).includes('diagnostics')) {
      advertising.push({ assignment, plugin });
    }
  }
  if (advertising.length === 0) {
    throw new DiagnosticsError(409, 'no plugin assignment with diagnostics capability');
  }
  let chosen: { assignment: (typeof assignments)[number]; plugin: (typeof pluginRows)[number] };
  if (input.pluginId) {
    const match = advertising.find((a) => a.assignment.pluginId === input.pluginId);
    if (!match) {
      throw new DiagnosticsError(
        409,
        `plugin "${input.pluginId}" is not a plugin assignment with diagnostics capability on this device`
      );
    }
    chosen = match;
  } else {
    chosen = advertising[0]; // first in the same order as the device-plugins list
  }
  const assignment = chosen.assignment;
  const plugin = chosen.plugin;

  /** Persists a `rejected` row and throws — every failure from here on is
   *  visible in the run history with the reason attached. */
  const rejectRun = async (status: number, message: string): Promise<never> => {
    await persistRun({
      deviceId,
      pluginId: plugin.id,
      testType,
      params,
      status: 'rejected',
      result: null,
      error: message,
      executedBy: actor,
      startedAt: new Date().toISOString(),
      finishedAt: null,
      durationMs: null,
    });
    throw new DiagnosticsError(status, message);
  };

  // 3. Type gate against the cached descriptor — malformed/missing descriptor
  //    counts as NOT ADVERTISED (never crash, never forward).
  const descriptor = parseDescriptor(plugin.diagnosticsDescriptor);
  const advertisedTypes = descriptor?.types ?? [];
  if (!descriptor || !advertisedTypes.includes(testType)) {
    const listed = descriptor ? advertisedTypes.join(', ') || '(none)' : 'the plugin cached no valid descriptor';
    await rejectRun(409, `plugin does not advertise diagnostics test type "${testType}" (advertised: ${listed})`);
  }

  // 4. Diagnostics run FROM the device — it needs a management address.
  const managementAddress = typeof device.managementAddress === 'string' ? device.managementAddress.trim() : '';
  if (!managementAddress) {
    await rejectRun(409, 'device has no management address — diagnostics run from the device itself');
  }

  // 5. Effective limits: the descriptor's per-type limits, capped by the
  //    diagnosticTimeoutMs setting. NOTE: DEFAULT_DIAGNOSTIC_LIMITS has no
  //    maxTimeoutMs key — defaultTimeoutMs is the contract's timeout key (the
  //    plan assumed maxTimeoutMs; verified against the SDK and corrected).
  const typeLimits = descriptor?.limits?.[testType];
  const effectiveLimits: Record<string, number> =
    typeLimits && typeof typeLimits === 'object' && !Array.isArray(typeLimits)
      ? { ...(typeLimits as Record<string, number>) }
      : {};
  const timeoutSetting = Number(await getEffectiveSettingValue('diagnosticTimeoutMs')) || 0;
  if (timeoutSetting > 0) {
    // Brief's formula: cap what IS declared; an undeclared key is min'd with
    // Infinity, i.e. the setting becomes the effective default (the plugin's
    // own DEFAULT_DIAGNOSTIC_LIMITS per-type defaults vary — 10000..60000 —
    // so a hardcoded fallback would be wrong for most types).
    const declared = effectiveLimits.defaultTimeoutMs;
    effectiveLimits.defaultTimeoutMs = Math.min(typeof declared === 'number' ? declared : Infinity, timeoutSetting);
  }

  // 6. Shallow param validation — bad requests never reach the plugin.
  const paramProblem = shallowValidateParams(testType, params, effectiveLimits);
  if (paramProblem) await rejectRun(400, `${testType}: ${paramProblem}`);

  // 7. Credentials ride the assignment's existing bindings — no new system.
  //    Slots win over primary fields (SDK resolveSshCredentials).
  let credentials: Record<string, unknown>;
  try {
    const extra = parseExtraCredentials(assignment.extraCredentials);
    const slots = await decryptCredentialSlots(extra, { fresh: true });
    if (!assignment.secretId && Object.keys(slots).length === 0) {
      const names = declaredSlotNames(plugin.credentialSlots);
      const expected = names.length > 0 ? `expected slots: ${names.join(', ')}` : 'expected: an SSH credential';
      await rejectRun(
        409,
        `no credential source for this assignment (${expected}) — bind the slot or a primary secret to run diagnostics`
      );
    }
    const primary = assignment.secretId ? await getSecretFresh(assignment.secretId) : null;
    credentials = withSlots(primary?.fields ?? {}, slots);
  } catch (err) {
    if (err instanceof DiagnosticsError) throw err; // already a rejected row + typed error
    await persistRun({
      deviceId,
      pluginId: plugin.id,
      testType,
      params,
      status: 'rejected',
      result: null,
      error: (err as Error).message,
      executedBy: actor,
      startedAt: new Date().toISOString(),
      finishedAt: null,
      durationMs: null,
    });
    throw new DiagnosticsError(502, `failed to decrypt credentials: ${(err as Error).message}`);
  }

  // 8. In-flight guard — bounded per-device concurrency; captures exclusive.
  const maxConcurrent = Number(await getEffectiveSettingValue('diagnosticMaxConcurrentPerDevice')) || 2;
  const acquired = tryAcquireDiagnosticSlot(device.id, testType, maxConcurrent);
  if (!acquired.ok) {
    const message =
      acquired.reason === 'capture-exclusive'
        ? 'a capture is already running on this device — captures are exclusive'
        : `device already has ${maxConcurrent} diagnostics running`;
    await rejectRun(409, message);
  }

  // 9. Forward — ONE plugin call, flat envelope, settings headers, guard held.
  const startedAtMs = Date.now();
  let pluginStatus: number;
  let pluginBody: unknown;
  try {
    const headers = await settingsHeaders(plugin.id, device.id).catch(() => ({}));
    // Review fix (Important #1): when the descriptor declares no
    // defaultTimeoutMs, fall back to the SDK's PER-TYPE default before the
    // flat 30 s. generic-ssh advertises a descriptor without a limits block,
    // and the plugin side merges DEFAULT_DIAGNOSTIC_LIMITS (traceroute and
    // capture run 60 s) — a 40 s axios timeout would orphan work the device
    // would have completed (504 + timeout row + live plugin execution).
    const sdkDefaultTimeoutMs =
      DEFAULT_DIAGNOSTIC_LIMITS[testType as DiagnosticsTestType]?.defaultTimeoutMs ?? 30000;
    const transportTimeout =
      (typeof effectiveLimits.defaultTimeoutMs === 'number' ? effectiveLimits.defaultTimeoutMs : sdkDefaultTimeoutMs) +
      10000;
    const response = await pluginAxios(plugin.endpoint).post(
      `/diagnostics/${testType}`,
      { ...params, managementAddress, credentials, limits: effectiveLimits },
      { timeout: transportTimeout, headers }
    );
    pluginStatus = response.status;
    pluginBody = response.data;
  } catch (err) {
    const e = err as { response?: { status?: number; data?: unknown }; code?: string; message?: string };
    const finishedAtMs = Date.now();
    if (e.response) {
      const status = typeof e.response.status === 'number' ? e.response.status : 502;
      const mapped = mapPluginOutcome(status, e.response.data);
      const message = bodyErrorMessage(e.response.data) ?? 'plugin error';
      await persistRun({
        deviceId,
        pluginId: plugin.id,
        testType,
        params,
        status: mapped.rowStatus,
        result: null,
        error: message,
        executedBy: actor,
        startedAt: new Date(startedAtMs).toISOString(),
        finishedAt: new Date(finishedAtMs).toISOString(),
        durationMs: finishedAtMs - startedAtMs,
      });
      throw new DiagnosticsError(mapped.httpStatus, message);
    }
    if (e.code === 'ECONNABORTED' || e.code === 'ETIMEDOUT') {
      await persistRun({
        deviceId,
        pluginId: plugin.id,
        testType,
        params,
        status: 'timeout',
        result: null,
        error: 'diagnostics timed out',
        executedBy: actor,
        startedAt: new Date(startedAtMs).toISOString(),
        finishedAt: new Date(finishedAtMs).toISOString(),
        durationMs: finishedAtMs - startedAtMs,
      });
      throw new DiagnosticsError(504, 'diagnostics timed out');
    }
    const message = `plugin unreachable: ${e.message ?? 'unknown transport error'}`;
    await persistRun({
      deviceId,
      pluginId: plugin.id,
      testType,
      params,
      status: 'error',
      result: null,
      error: message,
      executedBy: actor,
      startedAt: new Date(startedAtMs).toISOString(),
      finishedAt: new Date(finishedAtMs).toISOString(),
      durationMs: finishedAtMs - startedAtMs,
    });
    throw new DiagnosticsError(502, message);
  } finally {
    if (acquired.ok) acquired.release(); // every exit path releases — failure included
  }

  // 10. Map + persist ONE row (written after the call settles). The run id is
  //     generated up front so a capture artifact can be named after it
  //     (diagnostic-<runId>.pcap) — the upload happens before the row exists.
  const finishedAtMs = Date.now();
  const mapped = mapPluginOutcome(pluginStatus, pluginBody);
  let result = pluginBody && typeof pluginBody === 'object' ? (pluginBody as Record<string, unknown>) : null;
  let artifactFileId: string | null = null;
  const runId = uuidv4();

  // Capture post-processing (Plan 2 Task 4): the pcap NEVER travels inline —
  // strip pcapBase64 from the result, hand the bytes to the file repo, and
  // persist the STRIPPED result plus the artifact id. The broker never
  // interprets capture content (vendor command knowledge stays inside the
  // plugin); it only strips, uploads, and audits what the plugin returned.
  //
  // Review Minor #2: captureRan tracks "the forward completed without
  // throwing" — INDEPENDENT of body shape. A plugin 200 with a non-object
  // body still reached the device and MUST be audited (spec §7: every
  // capture that reaches the device is audited); only the strip/upload has
  // something to work on when result is an object.
  let captureRan = false;
  if (testType === 'capture') {
    captureRan = true;
    if (result) {
      const { pcapBase64, ...stripped } = result;
      result = stripped;
      if (typeof pcapBase64 === 'string' && pcapBase64.length > 0) {
        try {
          const { entry } = await addRepoFile({
            data: Buffer.from(pcapBase64, 'base64'),
            name: `diagnostic-${runId}.pcap`,
            category: 'diagnostics',
            uploadedBy: actor,
            tags: ['diagnostics', 'capture'],
          });
          artifactFileId = entry.id;
        } catch (err) {
          // The capture DID run — an upload failure must not lose the run row or
          // its audit. Degrade to artifactFileId null (the 200 still carries the
          // summary) and log loudly for ops.
          // eslint-disable-next-line no-console
          console.error('[diagnostics] capture artifact upload failed', { deviceId, runId, err });
        }
      }
    }
  }

  await persistRun(
    {
      deviceId,
      pluginId: plugin.id,
      testType,
      params,
      status: mapped.rowStatus,
      result,
      error: mapped.rowStatus === 'ok' ? null : bodyErrorMessage(pluginBody),
      executedBy: actor,
      startedAt: new Date(startedAtMs).toISOString(),
      finishedAt: new Date(finishedAtMs).toISOString(),
      durationMs: finishedAtMs - startedAtMs,
      artifactFileId,
    },
    runId
  );

  // Every capture that ACTUALLY RAN is audited (spec §7). Rejected runs never
  // reached the device; their `rejected` row IS their audit trail.
  if (captureRan) {
    await auditCaptureRun({
      pluginId: plugin.id,
      deviceId,
      deviceName: device.name,
      runId,
      filter: typeof params.filter === 'string' ? params.filter : '',
      summary:
        result && typeof result.summary === 'object' && result.summary !== null && !Array.isArray(result.summary)
          ? (result.summary as Record<string, unknown>)
          : null,
      runDurationMs: finishedAtMs - startedAtMs,
      artifactFileId,
      actor,
    });
  }

  if (mapped.httpStatus !== 200) {
    // Defensive: 2xx arrived without an axios throw but outside the 200 band.
    throw new DiagnosticsError(mapped.httpStatus, bodyErrorMessage(pluginBody) ?? 'plugin error');
  }
  return { runId, status: mapped.rowStatus, result, artifactFileId };
}