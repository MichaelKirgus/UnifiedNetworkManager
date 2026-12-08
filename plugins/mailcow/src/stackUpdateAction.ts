/**
 * Mailcow plugin — the mailcow.stack.update action: apply a mailcow-dockerized
 * stack update by running the HOST'S OWN update.sh over SSH (detached, root,
 * non-interactive). This is the apply path the Updates-page rows point at
 * (`applyActionId: 'mailcow.stack.update'`), so ITTT `updateAvailable`
 * automations with resolveFromTrigger:'update' fire it without extra wiring.
 *
 * Failure contract: this execute NEVER throws. The /config route marks
 * transport-level failures retryable and the plan executor would re-dispatch a
 * DANGEROUS action blindly — every failure mode (missing SSH credential, SSH
 * down, script missing, update.sh error, budget exceeded) comes back as a
 * plain { success: false, details: { error } } instead.
 *
 * Context note: MailcowActionContext carries host/settings/credentials/deviceId
 * populated by the /config route (see index.ts) — the update action needs all
 * four, the CRUD actions only need `client`.
 */

import { resolveSshCredentials } from '@unm/plugin-sdk';
import type { ActionDescriptor, ActionResult, AutomationTemplate } from '@unm/plugin-sdk';
import type { MailcowActionContext } from './actions';
import { getStatusVersion } from './client/mailcowClient';
import { mailcowSshExec } from './sshClient';
import { stateStore } from './stateStore';
import { runStackUpdate } from './stackUpdate';

/** Local clamp (index.ts's clampInt is not importable from here). */
function clampInt(v: unknown, min: number, max: number, dflt: number): number {
  const n = typeof v === 'string' ? Number(v) : v;
  if (typeof n !== 'number' || !Number.isFinite(n)) return dflt;
  return Math.min(max, Math.max(min, Math.round(n)));
}

/**
 * Ready-made ITTT rule drafts served via /discover → automationTemplates.
 *
 * The built-in nightly auto-update template only matches 'app'/'docker-image'
 * rows — mailcow detection emits a 'firmware' row — so the auto-apply path
 * needs this plugin-scoped template. Shape mirrors the built-in exactly: the
 * API's automation validator is the real gate. The intent action resolves its
 * actionId from the matched row's applyActionId (mailcow.stack.update).
 */
export const MAILCOW_AUTOMATION_TEMPLATES: AutomationTemplate[] = [
  {
    id: 'mailcow-stack-auto-update-nightly',
    name: 'Auto-update mailcow stack (nightly)',
    description:
      'When a newer stable mailcow-dockerized release appears (Updates row, no reboot required), apply it automatically at the next 02:00 daily slot via mailcow.stack.update — the host runs its own update.sh over SSH. All mail containers are recreated (mail briefly down); the host does NOT reboot. Adjust the time or disable before saving if 02:00 is wrong for you.',
    draft: {
      name: 'Auto-update mailcow stack (nightly)',
      description: 'Deferred to 02:00 daily; applies the mailcow stack update via update.sh over SSH.',
      enabled: true,
      cooldownSec: 3600,
      triggers: [
        {
          id: 't-update',
          type: 'updateAvailable',
          condition: 'available',
          kinds: ['firmware'],
          rebootRequired: false,
          defer: { schedule: { kind: 'dailyAt', time: '02:00' } },
        },
      ],
      actions: [
        {
          id: 'a-apply',
          type: 'intent',
          resolveFromTrigger: 'update',
          requireNoReboot: true,
          devices: {},
        },
        {
          id: 'a-note',
          type: 'notification',
          severity: 'info',
          titleTemplate: 'Mailcow stack updated on {{device.name}}',
          messageTemplate: '{{update.name}} updated {{update.currentVersion}} → {{update.latestVersion}} by automation.',
        },
      ],
    },
  },
];

export const stackUpdateAction: ActionDescriptor<MailcowActionContext> = {
  id: 'mailcow.stack.update',
  label: 'Update mailcow stack',
  description:
    "Applies the latest mailcow-dockerized update by running the host's own update.sh (non-interactive, as root) over SSH. All mail containers are recreated — mail is briefly down — but the host does NOT reboot. Requires a root SSH credential bound to the device's \"ssh\" slot; the update.sh path comes from the \"updateScriptPath\" option or auto-detection.",
  module: 'System',
  riskLevel: 'dangerous' as const,
  deviceCount: 1 as const,
  // update.sh pulls images, recreates containers and runs docker garbage
  // collection — it outlives every normal action budget.
  timeoutMs: 900_000,
  // The plan executor must NEVER re-dispatch a dangerous update blindly.
  retryOnDispatchFailure: false,
  inputSchema: {},
  execute: async (ctx: MailcowActionContext, _input: Record<string, unknown>): Promise<ActionResult> => {
    try {
      // slotOnly: the device's PRIMARY secret is the mailcow API key — it must
      // never be used as SSH credentials.
      const ssh = resolveSshCredentials(ctx.credentials, { slotOnly: true });
      if (!ssh) {
        return {
          success: false,
          details: {
            error: 'No SSH credential — bind a username/password or SSH-key secret to the device\'s "ssh" credential slot (required to run update.sh).',
          },
        };
      }

      // managementAddress may carry an API port suffix ("host:8443") — SSH uses
      // the bare host plus the sshPort option.
      const host = ctx.host.split(':')[0].trim();
      const port = clampInt(ctx.settings['sshPort'], 1, 65535, 22);

      // Pre-update version for post-update verification (best-effort).
      const oldVersion = await getStatusVersion(ctx.client).catch(() => null);

      const result = await runStackUpdate({
        host,
        port,
        ssh,
        settings: ctx.settings,
        deviceId: ctx.deviceId ?? null,
        store: stateStore,
        exec: (command, timeoutMs) => mailcowSshExec(host, port, ssh, command, timeoutMs ?? 15_000),
        getVersion: () => getStatusVersion(ctx.client),
        oldVersion,
      });

      if (!result.ok) {
        return {
          success: false,
          details: {
            error: result.error,
            scriptPath: result.scriptPath,
            logTail: result.logTail,
            ...(result.note ? { note: result.note } : {}),
          },
        };
      }

      return {
        success: true,
        applied: true,
        // verified = the API version actually moved (a no-op run reports
        // newVersion === oldVersion with an "already current" note).
        verified: result.newVersion !== null && result.newVersion !== result.oldVersion,
        details: {
          scriptPath: result.scriptPath,
          scriptSource: result.scriptSource,
          oldVersion: result.oldVersion,
          newVersion: result.newVersion,
          logTail: result.logTail,
          ...(result.note ? { note: result.note } : {}),
        },
      };
    } catch (e) {
      // NEVER rethrow — see the failure contract in the file header.
      return { success: false, details: { error: e instanceof Error ? e.message : String(e) } };
    }
  },
};