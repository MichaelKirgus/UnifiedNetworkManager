/**
 * generic-windows action catalog — the plugin's configuration surface.
 *
 * Phase-1 actions (design doc §6):
 *  - windows.update.search  (read)   — on-demand WUA search
 *  - windows.update.install (dangerous) — WUA download+install by update Identities
 *  - system.reboot          (dangerous) — shutdown /r /t <delay> /f (cancellable)
 *  - system.reboot.cancel   (write)  — shutdown /a
 *  - system.info.read       (read)   — fast snapshot echo
 *
 * Firewall-rule actions (firewall.rule.*) are phase 2 per the design doc —
 * they ride the canonical SDK intent schemas then.
 */

import { createRegistry, isDestructiveActionId } from '@unm/plugin-sdk';
import type { ActionDescriptor, ActionResult, InputSchema } from '@unm/plugin-sdk';
import type { WinrmClient } from '@unm/plugin-sdk/winrm';
import {
  buildRebootScript,
  buildWuaInstallScript,
  isValidUpdateId,
  MONITOR_SCRIPT,
  parseMonitorSnapshot,
  parseWuaInstall,
  parseWuaSearch,
  REBOOT_CANCEL_SCRIPT,
  WUA_SEARCH_SCRIPT,
} from '../collect';

// ---------------------------------------------------------------------------
// Context + result helpers
// ---------------------------------------------------------------------------

/** Per-request action context (built by the /config + /plan handlers). */
export interface WindowsActionContext {
  /** Shared pooled client (one per endpoint+credentials). */
  client: WinrmClient;
  host: string;
  port: number;
  deviceId?: string | null;
  credentials: Record<string, unknown>;
  settings?: Record<string, unknown>;
}

function okResult(details?: Record<string, unknown>, verified = false): ActionResult {
  return { success: true, applied: true, verified, ...(details ? { details } : {}) };
}

function failResult(error: string, details?: Record<string, unknown>, retryable = false): ActionResult {
  return { success: false, applied: false, error, ...(details ? { details } : {}), ...(retryable ? { retryable: true } : {}) };
}

/** stdout of a successful powershell() run as text. */
function outText(r: { stdout: Buffer }): string {
  return r.stdout.toString('utf8');
}

// ---------------------------------------------------------------------------
// Actions
// ---------------------------------------------------------------------------

const WINDOWS_ACTIONS = [
  {
    id: 'windows.update.search',
    label: 'Search Windows Updates',
    description: 'Search Windows Update for pending updates (WUA COM; ~80 s on the reference VM).',
    module: 'Windows Update',
    deviceCount: 1 as const,
    riskLevel: 'read' as const,
    timeoutMs: 300_000,
    inputSchema: {} as InputSchema,
    async execute(ctx: WindowsActionContext): Promise<ActionResult> {
      try {
        const r = await ctx.client.powershell(WUA_SEARCH_SCRIPT, { opTimeoutSec: 120, maxWaitSec: 280 });
        if (r.exitCode !== 0) {
          return failResult(`WUA search exited ${r.exitCode}: ${r.stderr.toString('utf8').slice(0, 300)}`);
        }
        const parsed = parseWuaSearch(outText(r));
        return okResult({
          count: parsed.updates.length,
          updates: parsed.updates.map((u) => ({
            name: u.kb ? `KB${u.kb.split(',')[0]}` : u.title.slice(0, 100),
            id: u.id,
            mb: u.mb,
            reboot: u.reboot,
          })),
        });
      } catch (err) {
        return failResult(`WUA search failed: ${(err as Error).message}`);
      }
    },
  },

  {
    id: 'windows.update.install',
    label: 'Install Windows Updates',
    description: 'Download and install Windows Updates by update Identity (long-running; verify re-searches).',
    module: 'Windows Update',
    deviceCount: 1 as const,
    riskLevel: 'dangerous' as const,
    timeoutMs: 900_000,
    inputSchema: {
      updateIds: {
        type: 'array',
        items: { type: 'string' },
        description: 'IUpdate.Identity values (from the update search rows applyInput).',
      },
    } as InputSchema,
    async execute(ctx: WindowsActionContext, input: Record<string, unknown>): Promise<ActionResult> {
      const rawIds = Array.isArray(input.updateIds) ? (input.updateIds as unknown[]) : [];
      const ids = rawIds.map((v) => String(v)).filter(isValidUpdateId);
      if (ids.length === 0) return failResult('No valid update ids supplied');
      try {
        const script = buildWuaInstallScript(ids);
        const r = await ctx.client.powershell(script, { opTimeoutSec: 600, maxWaitSec: 880 });
        if (r.exitCode !== 0) {
          return failResult(`Install exited ${r.exitCode}: ${r.stderr.toString('utf8').slice(0, 300)}`);
        }
        const res = parseWuaInstall(outText(r));
        if (res.installResult === 4) {
          return failResult(`Install FAILED (ResultCode 4); per-update codes: ${res.perUpdate.join(',')}`, { perUpdate: res.perUpdate });
        }
        if (res.installResult !== 2 && res.installResult !== 3) {
          return failResult(`Install returned unexpected ResultCode ${res.installResult}`, { perUpdate: res.perUpdate });
        }
        // Verify: re-search and confirm the installed Identities are gone.
        let verified = false;
        try {
          const rv = await ctx.client.powershell(WUA_SEARCH_SCRIPT, { opTimeoutSec: 120, maxWaitSec: 280 });
          if (rv.exitCode === 0) {
            const after = parseWuaSearch(outText(rv));
            const remaining = new Set(after.updates.map((u) => u.id));
            verified = ids.every((id) => !remaining.has(id));
          }
        } catch {
          /* verification best-effort */
        }
        return okResult(
          {
            installResult: res.installResult,
            matched: res.matched,
            rebootRequired: res.rebootRequired,
            perUpdate: res.perUpdate,
          },
          verified,
        );
      } catch (err) {
        return failResult(`Install failed: ${(err as Error).message}`);
      }
    },
  },

  {
    id: 'system.reboot',
    label: 'Reboot',
    description: 'Reboot the machine (shutdown /r /t <delay> /f — cancellable via system.reboot.cancel).',
    module: 'System',
    deviceCount: 1 as const,
    riskLevel: 'dangerous' as const,
    timeoutMs: 60_000,
    inputSchema: {
      delaySec: { type: 'number', description: 'Seconds to wait before the reboot fires (0 = immediate).', default: 10 },
    } as InputSchema,
    async execute(ctx: WindowsActionContext, input: Record<string, unknown>): Promise<ActionResult> {
      const delaySec = typeof input.delaySec === 'number' ? input.delaySec : 10;
      try {
        const r = await ctx.client.powershell(buildRebootScript(delaySec), { opTimeoutSec: 15, maxWaitSec: 45 });
        if (r.exitCode !== 0) {
          return failResult(`shutdown exited ${r.exitCode}: ${r.stderr.toString('utf8').slice(0, 200)}`);
        }
        // verified=false on purpose: the device drops right after — the plan
        // settle+refresh tail (and the next poll) confirm the reboot happened.
        return okResult({ scheduled: true, delaySec });
      } catch (err) {
        return failResult(`Reboot scheduling failed: ${(err as Error).message}`);
      }
    },
  },

  {
    id: 'system.reboot.cancel',
    label: 'Cancel pending reboot',
    description: 'Cancel a pending scheduled shutdown/reboot (shutdown /a).',
    module: 'System',
    deviceCount: 1 as const,
    riskLevel: 'write' as const,
    timeoutMs: 30_000,
    inputSchema: {} as InputSchema,
    async execute(ctx: WindowsActionContext): Promise<ActionResult> {
      try {
        const r = await ctx.client.powershell(REBOOT_CANCEL_SCRIPT, { opTimeoutSec: 10, maxWaitSec: 25 });
        // shutdown /a: 0 = cancelled, 1116 = no shutdown in progress (idempotent no-op).
        if (r.exitCode === 0) return okResult({ cancelled: true }, true);
        if (r.exitCode === 1116) return okResult({ cancelled: false, note: 'No shutdown in progress' }, true);
        return failResult(`shutdown /a exited ${r.exitCode}: ${r.stderr.toString('utf8').slice(0, 200)}`);
      } catch (err) {
        return failResult(`Reboot cancel failed: ${(err as Error).message}`);
      }
    },
  },

  {
    id: 'system.info.read',
    label: 'Read system info',
    description: 'Read system identity, OS build, uptime and execution mode (fast collector).',
    module: 'System',
    deviceCount: 1 as const,
    riskLevel: 'read' as const,
    timeoutMs: 60_000,
    inputSchema: {} as InputSchema,
    async execute(ctx: WindowsActionContext): Promise<ActionResult> {
      try {
        const r = await ctx.client.powershell(MONITOR_SCRIPT, { opTimeoutSec: 25, maxWaitSec: 45 });
        if (r.exitCode !== 0) {
          return failResult(`Collector exited ${r.exitCode}: ${r.stderr.toString('utf8').slice(0, 300)}`);
        }
        const snap = parseMonitorSnapshot(outText(r));
        return okResult({
          hostname: snap.hostname,
          os: snap.osCaption,
          version: snap.osVersion,
          build: snap.buildNumber,
          uptimeSeconds: snap.uptimeSec,
          privilege: snap.privilege,
        });
      } catch (err) {
        return failResult(`Info read failed: ${(err as Error).message}`);
      }
    },
  },
];

// ---------------------------------------------------------------------------
// Registry
// ---------------------------------------------------------------------------

export type WindowsAction = (typeof WINDOWS_ACTIONS)[number];

/**
 * Writes promoted from `windows:write` to a per-action permission by the D1
 * audit (irreversible data loss / irrecoverable replacement / forced workload
 * termination / security-boundary change). EMPTY for phase 1: the only writes
 * that hit an audit box — `windows.update.install` (WUA download+install
 * replaces running OS software with no rollback path) and `system.reboot`
 * (`shutdown /r /t <delay> /f` force-terminates every workload) — are already
 * `riskLevel: 'dangerous'`, which mechanically forces their per-action id.
 * The mechanism is kept (mirroring plugins/docker) so phase-2 writes (e.g.
 * firewall-rule actions) have an obvious home. One-line rationale for the
 * audit lives in docs/README.md.
 */
const WINDOWS_AUDIT_PROMOTED_WRITES: readonly string[] = [];

/**
 * Derives the fine-grained RBAC declarations (permission namespace `windows`):
 * reads declare nothing; dangerous actions, destructive-id actions and
 * audit-promoted writes declare their own `windows:<actionId>`; every other
 * write shares `windows:write`. Applied to the actions array before
 * createRegistry — its `permissionPrefix` option then runs the SDK validator
 * at module import, so a declaration violation fails the plugin's startup
 * instead of drifting into the persisted catalog. Final values are pinned by
 * src/permissions.test.ts (derivation and contract cannot drift).
 */
function declareWindowsPermissions(
  actions: ActionDescriptor<WindowsActionContext>[],
): ActionDescriptor<WindowsActionContext>[] {
  return actions.map((a) => {
    if (a.riskLevel === 'read') return a;
    const perAction =
      a.riskLevel === 'dangerous' ||
      isDestructiveActionId(a.id) ||
      (WINDOWS_AUDIT_PROMOTED_WRITES as readonly string[]).includes(a.id);
    return { ...a, requiredPermission: perAction ? `windows:${a.id}` : 'windows:write' };
  });
}

export const registry = createRegistry<WindowsActionContext>(declareWindowsPermissions(WINDOWS_ACTIONS), {
  permissionPrefix: 'windows',
});

export function getAction(id: string) {
  return registry.getAction(id);
}

export function listCatalog() {
  return registry.listCatalog();
}