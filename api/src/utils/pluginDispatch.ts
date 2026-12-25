import { pluginAxios } from './pluginHttp';
import { db } from '../db';
import * as schema from '../db/schema';
import { getSecretFresh } from '../secretsProvider';
import { settingsHeaders } from '../pluginSettings';
import { parseExtraCredentials } from '../types/credentialSlots';
import { decryptCredentialSlots, withSlots } from './slotCredentials';
import { getEffectiveSettingValue } from '../systemSettings';
import { parseContainerExtra } from '../workers/appObservability';
import type { ApplicationRef } from '@unm/plugin-sdk';

/**
 * Dispatch a single-device action to one of the device's plugin assignments —
 * the same credential resolution + POST /config contract the plan executor and
 * config-job worker use, factored out so ad-hoc callers (e.g. notification
 * close → appliance alert dismiss) can reuse it without creating a job row.
 *
 * Returns `{ ok: true, result }` on success or `{ ok: false, error }` when the
 * device/assignment/plugin is missing, credentials fail to resolve, or the
 * plugin reports `success: false`. NEVER throws — callers treat this as
 * best-effort side work.
 */
export interface PluginDispatchResult {
  ok: boolean;
  /** The plugin's ActionResult (`result` field of its /config response). */
  result?: Record<string, unknown>;
  error?: string;
}

export async function dispatchPluginAction(
  deviceId: string,
  pluginId: string,
  actionId: string,
  input: Record<string, unknown>,
  timeoutMs?: number
): Promise<PluginDispatchResult> {
  // Default dispatch timeout is a system setting; callers may override explicitly.
  const effectiveTimeout = timeoutMs ?? (Number(await getEffectiveSettingValue('pluginDispatchTimeoutMs')) || 30_000);
  try {
    const device = await db.query.devices.findFirst({ where: (d, { eq }) => eq(d.id, deviceId) });
    if (!device) return { ok: false, error: 'Device not found' };

    const assignment = await db.query.devicePlugins.findFirst({
      where: (a, { and, eq }) => and(eq(a.deviceId, deviceId), eq(a.pluginId, pluginId)),
    });
    if (!assignment) return { ok: false, error: `Plugin ${pluginId} is not assigned to this device` };

    const plugin = await db.query.plugins.findFirst({ where: (p, { eq }) => eq(p.id, pluginId) });
    if (!plugin || !plugin.endpoint) return { ok: false, error: 'Plugin not found or has no endpoint' };

    // FRESH credentials — the action applies to live appliance state.
    let credentials: Record<string, unknown> = {};
    try {
      const decrypted = assignment.secretId ? await getSecretFresh(assignment.secretId) : null;
      if (decrypted?.fields) credentials = { ...decrypted.fields };
      // Bound credential slots (e.g. an API key or SSH slot distinct from the primary secret).
      credentials = withSlots(credentials, await decryptCredentialSlots(parseExtraCredentials(assignment.extraCredentials), { fresh: true }));
    } catch (err) {
      return { ok: false, error: `Credential resolution failed: ${(err as Error).message}` };
    }

    return await dispatchCore({ plugin, device, credentials, actionId, input, timeoutMs: effectiveTimeout });
  } catch (err) {
    const e = err as { response?: { status?: number; data?: { error?: string } }; message?: string };
    if (e.response?.status === 400 && e.response.data?.error) return { ok: false, error: e.response.data.error };
    return { ok: false, error: `Dispatch failed: ${e.message ?? 'unreachable'}` };
  }
}

/**
 * Application-scoped dispatch (Task 4). Same /config contract as the device
 * path, but the credentials come EXCLUSIVELY from the (applicationId,
 * pluginId) binding in application_plugins. F1: a missing binding is an
 * explicit error — never a silent fallback to the device's assignment secret,
 * which could authenticate against the WRONG instance on a multi-instance
 * host. The plugin additionally receives an `application` context
 * (ApplicationRef) with the instance's locator/ips/ports resolved via the
 * containers inventory join; settings stay device-scoped.
 */
export async function dispatchPluginActionForApplication(
  applicationId: string,
  pluginId: string,
  actionId: string,
  input: Record<string, unknown>,
  timeoutMs?: number
): Promise<PluginDispatchResult> {
  // Default dispatch timeout is a system setting; callers may override explicitly.
  const effectiveTimeout = timeoutMs ?? (Number(await getEffectiveSettingValue('pluginDispatchTimeoutMs')) || 30_000);
  try {
    const application = await db.query.applications.findFirst({ where: (a, { eq }) => eq(a.id, applicationId) });
    if (!application) return { ok: false, error: 'Application not found' };

    const sourceDeviceId = application.sourceDeviceId;
    if (!sourceDeviceId) {
      return { ok: false, error: `Application "${application.name}" has no source device (host gone)` };
    }

    // F1: the binding is the ONLY credential source. The devicePlugins
    // (assignment) table is never consulted on this path.
    const binding = await db.query.applicationPlugins.findFirst({
      where: (b, { and, eq }) => and(eq(b.applicationId, applicationId), eq(b.pluginId, pluginId)),
    });
    if (!binding) {
      return { ok: false, error: `Plugin ${pluginId} is not bound to application "${application.name}"` };
    }

    const plugin = await db.query.plugins.findFirst({ where: (p, { eq }) => eq(p.id, pluginId) });
    if (!plugin || !plugin.endpoint) return { ok: false, error: 'Plugin not found or has no endpoint' };

    const device = await db.query.devices.findFirst({ where: (d, { eq }) => eq(d.id, sourceDeviceId) });
    if (!device) return { ok: false, error: 'Device not found' };

    // FRESH credentials — from the BINDING only. A NULL secretId is the
    // schema's explicit "called without credentials" sentinel, never a
    // device-secret fallback.
    let credentials: Record<string, unknown> = {};
    try {
      const decrypted = binding['secretId'] ? await getSecretFresh(binding['secretId']) : null;
      if (decrypted?.fields) credentials = { ...decrypted.fields };
      credentials = withSlots(credentials, await decryptCredentialSlots(parseExtraCredentials(binding.extraCredentials), { fresh: true }));
    } catch (err) {
      return { ok: false, error: `Credential resolution failed: ${(err as Error).message}` };
    }

    // Instance address via the containers join on the app's locator triple
    // (sourceDeviceId, sourcePluginId, sourceLocator). No inventory row →
    // empty ips/ports; dispatch still proceeds.
    let ips: string[] = [];
    let ports: string[] = [];
    const container = await db.query.containers.findFirst({
      where: (c, { and, eq }) =>
        and(
          eq(c.deviceId, sourceDeviceId),
          eq(c.pluginId, application.sourcePluginId),
          eq(c.name, application.sourceLocator)
        ),
    });
    if (container) {
      const target = parseContainerExtra(container.extra);
      ips = target.ips;
      ports = target.ports;
    }

    return await dispatchCore({
      plugin,
      device,
      credentials,
      actionId,
      input,
      timeoutMs: effectiveTimeout,
      application: {
        id: application.id,
        name: application.name,
        locator: application.sourceLocator,
        ips,
        ports,
      },
    });
  } catch (err) {
    const e = err as { response?: { status?: number; data?: { error?: string } }; message?: string };
    if (e.response?.status === 400 && e.response.data?.error) return { ok: false, error: e.response.data.error };
    return { ok: false, error: `Dispatch failed: ${e.message ?? 'unreachable'}` };
  }
}

/** Shared body-building/POST logic for both dispatch scopes (Task 4 extraction). */
interface DispatchCoreParams {
  plugin: { id: string; endpoint: string };
  device: { id: string; managementAddress: string; name: string; model?: string | null };
  credentials: Record<string, unknown>;
  actionId: string;
  input: Record<string, unknown>;
  timeoutMs: number;
  /** Application-scoped path only — additive SDK field; the device path omits it. */
  application?: ApplicationRef;
}

async function dispatchCore(params: DispatchCoreParams): Promise<PluginDispatchResult> {
  const headers = await settingsHeaders(params.plugin.id, params.device.id).catch(() => ({}));

  const response = await pluginAxios(params.plugin.endpoint).post(
    '/config',
    // deviceName/model let plugins label artifacts and verify hardware-specific
    // preconditions (e.g. LX firmware image ↔ selected model match before flashing).
    {
      deviceId: params.device.id,
      managementAddress: params.device.managementAddress,
      credentials: params.credentials,
      actionId: params.actionId,
      input: params.input,
      deviceName: params.device.name,
      model: params.device.model ?? undefined,
      ...(params.application ? { application: params.application } : {}),
    },
    { timeout: params.timeoutMs, headers }
  );
  const body = (response.data ?? {}) as { success?: boolean; result?: Record<string, unknown> };
  if (body.success === false) return { ok: false, error: String(body.result?.error ?? 'Plugin reported failure'), result: body.result };
  return { ok: true, result: body.result ?? {} };
}
