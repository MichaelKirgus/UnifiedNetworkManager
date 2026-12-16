/**
 * Mailcow plugin — stack update application via mailcow's OWN update.sh.
 *
 * update.sh facts (source-verified against master, 2026-12):
 *  - requires root (id -u != 0 → "You need to be root");
 *  - must run from the install dir (it checks for mailcow.conf next to itself);
 *  - prompts "All containers will be stopped?" unless -f/--force is passed;
 *  - self-re-execs (bounded at 3) when the script or _modules changed;
 *  - pings public DNS resolvers unless --skip-ping-check.
 *
 * Execution model (spec §2):
 *  - Script path resolution: `updateScriptPath` option WINS if set → cached
 *    auto-detection (state store, per host) → one-shot detection exec (candidate
 *    dirs + bounded find). A cached path that fails the pre-flight existence
 *    check is cleared and re-detected once.
 *  - Pre-flight (ONE exec): root, script + mailcow.conf present, no update.sh
 *    already running, install dir is a git work tree.
 *  - Launch: SDK buildDetachedUpgradeScript — nohup, stdin /dev/null (a stray
 *    prompt cannot hang the run), log + pid files under /tmp, exit-97 guard
 *    against double-launch. The SSH session may drop afterwards; the update
 *    keeps running.
 *  - Poll: SDK buildUpgradeStatusScript / parseDetachedUpgradeStatus.
 *  - Verify (best-effort): the mailcow API version until it changes.
 *
 * NEVER throws for update failures — every failure mode comes back as
 * { ok: false, error } so the calling action can report it WITHOUT marking the
 * step retryable (the plan executor must never blindly re-dispatch a
 * dangerous update on a transport hiccup).
 */

import {
  buildDetachedUpgradeScript,
  buildUpgradeStatusScript,
  DETACHED_ALREADY_RUNNING_EXIT,
  parseDetachedUpgradeStatus,
  shQuote,
} from '@unm/plugin-sdk';
import type { PluginStateStore, SshCredentials } from '@unm/plugin-sdk';

/** State-store namespace for the cached auto-detected update.sh path. */
export const UPDATE_SCRIPT_STATE_NAMESPACE = 'update-script';

/** Detached-run files — plugin-unique names, no collision with UNM_UPGRADE_*. */
const LOG_FILE = '/tmp/unm-mailcow-update.log';
const PID_FILE = '/tmp/unm-mailcow-update.pid';

/** Candidate install dirs probed before the bounded find fallback. */
const CANDIDATE_DIRS = '/opt/mailcow-dockerized /mailcow-dockerized /root/mailcow-dockerized /home/*/mailcow-dockerized';

/** ONE exec: candidate loop first (exact dirs), then a bounded find fallback. */
const DETECT_SCRIPT = [
  `for d in ${CANDIDATE_DIRS}; do`,
  '  if [ -f "$d/update.sh" ] && [ -f "$d/mailcow.conf" ]; then echo "$d/update.sh"; exit 0; fi',
  'done',
  "find /opt /home /root /srv /data -maxdepth 3 -type f -name update.sh -path '*mailcow*' 2>/dev/null | head -1",
].join('\n');

export interface ScriptPathDeps {
  host: string;
  port: number;
  ssh: SshCredentials;
  settings: Record<string, unknown>;
  deviceId?: string | null;
  store: PluginStateStore;
  /** One SSH command; mirrors the SDK's UpdateExecBackend.exec shape. */
  exec(command: string, timeoutMs?: number): Promise<{ code: number; stdout: string; stderr?: string }>;
}

export interface StackUpdateDeps extends ScriptPathDeps {
  /** Current mailcow version from the API (for post-update verification). */
  getVersion(): Promise<string | null>;
  /** Version captured BEFORE the update (action passes it; enables verify). */
  oldVersion?: string | null;
  pollIntervalMs?: number;
  pollBudgetMs?: number;
  verifyIntervalMs?: number;
  verifyBudgetMs?: number;
}

export interface StackUpdateResult {
  ok: boolean;
  scriptPath: string;
  scriptSource: 'setting' | 'cache' | 'detected';
  oldVersion: string | null;
  newVersion: string | null;
  /** Last 15 lines of the detached update log. */
  logTail: string;
  error?: string;
  /** Informational: "already current", budget caveats, skipped verify. */
  note?: string;
}

const sleep = (ms: number): Promise<void> => new Promise((r) => setTimeout(r, ms));

function dirnameOf(p: string): string {
  const i = p.lastIndexOf('/');
  return i <= 0 ? '/' : p.slice(0, i);
}

// ---------------------------------------------------------------------------
// Pre-flight
// ---------------------------------------------------------------------------

/** Marker-delimited pre-flight: root, script, mailcow.conf, concurrent run, git. */
export function buildPreflightScript(scriptPath: string): string {
  const dir = dirnameOf(scriptPath);
  return [
    'echo UNM_PF_BEGIN',
    'id -u',
    `if [ -f ${shQuote(scriptPath)} ]; then echo SCRIPT=yes; else echo SCRIPT=no; fi`,
    `if [ -f ${shQuote(`${dir}/mailcow.conf`)} ]; then echo CONF=yes; else echo CONF=no; fi`,
    // Bracket trick keeps pgrep from matching this very probe.
    "if pgrep -f '[u]pdate\\.sh' >/dev/null 2>&1; then echo RUNNING=yes; else echo RUNNING=no; fi",
    `if git -C ${shQuote(dir)} rev-parse --is-inside-work-tree >/dev/null 2>&1; then echo GIT=yes; else echo GIT=no; fi`,
    'echo UNM_PF_END',
  ].join('\n');
}

export interface PreflightResult {
  root: boolean;
  script: boolean;
  conf: boolean;
  running: boolean;
  git: boolean;
}

export function parsePreflight(stdout: string): PreflightResult {
  const m = /UNM_PF_BEGIN\n([\s\S]*?)\n?UNM_PF_END/.exec(stdout);
  const lines = (m ? m[1] : '').split('\n').map((l) => l.trim()).filter((l) => l !== '');
  const has = (flag: string): boolean => lines.includes(flag);
  return {
    root: lines[0] === '0',
    script: has('SCRIPT=yes'),
    conf: has('CONF=yes'),
    running: has('RUNNING=yes'),
    git: has('GIT=yes'),
  };
}

// ---------------------------------------------------------------------------
// Script path resolution: setting → cache → detection
// ---------------------------------------------------------------------------

export async function resolveUpdateScriptPath(deps: ScriptPathDeps): Promise<{ path: string; source: 'setting' | 'cache' | 'detected' }> {
  // 1. An explicitly configured path ALWAYS wins — no probing, no cache.
  const configured = typeof deps.settings['updateScriptPath'] === 'string' ? (deps.settings['updateScriptPath'] as string).trim() : '';
  if (configured) return { path: configured, source: 'setting' };

  // 2. Cached detection (written by a previous run) — one store read, no SSH.
  try {
    const cached = await deps.store.get(UPDATE_SCRIPT_STATE_NAMESPACE, deps.host);
    const cachedPath = (cached as { path?: unknown } | undefined)?.path;
    if (typeof cachedPath === 'string' && cachedPath.trim() !== '') return { path: cachedPath.trim(), source: 'cache' };
  } catch {
    /* store unreachable — fall through to detection */
  }

  // 3. Detection: ONE exec (candidate loop + bounded find).
  const { stdout } = await deps.exec(DETECT_SCRIPT, 30_000);
  const found = stdout.split('\n').map((l) => l.trim()).filter((l) => l !== '')[0] ?? '';
  if (found === '') {
    throw new Error(
      `update.sh not found on ${deps.host} (checked ${CANDIDATE_DIRS} plus a bounded find under /opt /home /root /srv /data). ` +
        'Set the "updateScriptPath" plugin option to the absolute path of update.sh.',
    );
  }
  try {
    await deps.store.put([
      {
        namespace: UPDATE_SCRIPT_STATE_NAMESPACE,
        key: deps.host,
        value: { path: found, detectedAt: new Date().toISOString() },
        deviceId: deps.deviceId ?? null,
      },
    ]);
  } catch {
    /* best-effort cache — detection still succeeded this run */
  }
  return { path: found, source: 'detected' };
}

// ---------------------------------------------------------------------------
// The update run
// ---------------------------------------------------------------------------

function fail(resolved: { path: string; source: 'setting' | 'cache' | 'detected' }, oldVersion: string | null, error: string, extra?: Partial<StackUpdateResult>): StackUpdateResult {
  return { ok: false, scriptPath: resolved.path, scriptSource: resolved.source, oldVersion, newVersion: null, logTail: '', error, ...extra };
}

export async function runStackUpdate(deps: StackUpdateDeps): Promise<StackUpdateResult> {
  const oldVersion = deps.oldVersion ?? null;
  try {
    let resolved = await resolveUpdateScriptPath(deps);
    let pf = parsePreflight((await deps.exec(buildPreflightScript(resolved.path), 15_000)).stdout);

    // Stale cache (dir moved/renamed since detection): clear + re-detect once.
    if (!pf.script && resolved.source !== 'setting') {
      try {
        await deps.store.delete(UPDATE_SCRIPT_STATE_NAMESPACE, [deps.host]);
      } catch {
        /* best-effort */
      }
      resolved = await resolveUpdateScriptPath(deps);
      pf = parsePreflight((await deps.exec(buildPreflightScript(resolved.path), 15_000)).stdout);
    }

    const dir = dirnameOf(resolved.path);
    if (!pf.root) {
      return fail(resolved, oldVersion, 'SSH user must be root — mailcow update.sh refuses to run as non-root. Bind a root credential (username/password or SSH key) to the device\'s "ssh" slot.');
    }
    if (!pf.script) {
      return fail(resolved, oldVersion, `update.sh not found at ${resolved.path} — check the "updateScriptPath" option.`);
    }
    if (!pf.conf) {
      return fail(resolved, oldVersion, `mailcow.conf not found next to ${resolved.path} — this does not look like a mailcow install directory.`);
    }
    if (pf.running) {
      return fail(resolved, oldVersion, `an update.sh is already running on ${deps.host} — refusing to start a second one.`);
    }
    if (!pf.git) {
      return fail(resolved, oldVersion, `${dir} is not a git work tree — update.sh needs git to fetch the update.`);
    }

    // Launch detached: nohup + stdin /dev/null + pid-file guard (exit 97).
    const launch = await deps.exec(
      buildDetachedUpgradeScript([`cd ${shQuote(dir)} && ./update.sh -f`], LOG_FILE, PID_FILE),
      30_000,
    );
    if (launch.code === DETACHED_ALREADY_RUNNING_EXIT) {
      return fail(resolved, oldVersion, `an update is already running on ${deps.host} (pid-file guard) — refusing to start a second one.`);
    }
    if (launch.code !== 0) {
      const detail = (launch.stderr || launch.stdout || '').trim().slice(0, 500);
      return fail(resolved, oldVersion, `detached launch failed (exit ${launch.code})${detail ? `: ${detail}` : '.'}`);
    }

    // Poll until done/failed or budget.
    const pollInterval = deps.pollIntervalMs ?? 15_000;
    const pollBudget = deps.pollBudgetMs ?? 12 * 60_000;
    const pollStart = Date.now();
    let state = 'unknown';
    let tail = '';
    for (;;) {
      const res = await deps.exec(buildUpgradeStatusScript(LOG_FILE, PID_FILE), 15_000);
      const parsed = parseDetachedUpgradeStatus(res.stdout);
      state = parsed.state;
      tail = parsed.tail;
      if (state === 'done') break;
      if (state === 'failed') {
        return fail(resolved, oldVersion, 'update.sh exited with an error — see the log tail.', { logTail: tail });
      }
      if (Date.now() - pollStart >= pollBudget) {
        return fail(resolved, oldVersion, 'update did not finish within the budget.', {
          logTail: tail,
          note: `the update may still be running on ${deps.host} — check ${LOG_FILE} before retrying.`,
        });
      }
      await sleep(pollInterval);
    }

    // Post-verify (best-effort): wait for the API version to change.
    let newVersion: string | null = null;
    let note: string | undefined;
    if (oldVersion === null) {
      note = 'version verification skipped — no pre-update version was reported.';
    } else {
      const verifyInterval = deps.verifyIntervalMs ?? 10_000;
      const verifyBudget = deps.verifyBudgetMs ?? 120_000;
      const verifyStart = Date.now();
      let lastSeen: string | null = null;
      for (;;) {
        let v: string | null = null;
        try {
          v = await deps.getVersion();
        } catch {
          v = null; // API hiccup — keep polling within budget
        }
        if (v !== null) lastSeen = v;
        if (v !== null && v !== oldVersion) {
          newVersion = v;
          break;
        }
        if (Date.now() - verifyStart >= verifyBudget) break;
        await sleep(verifyInterval);
      }
      if (newVersion === null) {
        if (lastSeen !== null) {
          // API answered consistently with the OLD version: update.sh no-oped.
          newVersion = lastSeen;
          note = 'stack already current — version unchanged after update.sh.';
        } else {
          note = 'version verification unavailable — the mailcow API did not answer.';
        }
      }
    }

    return { ok: true, scriptPath: resolved.path, scriptSource: resolved.source, oldVersion, newVersion, logTail: tail, ...(note ? { note } : {}) };
  } catch (e) {
    return {
      ok: false,
      scriptPath: '',
      scriptSource: 'detected',
      oldVersion,
      newVersion: null,
      logTail: '',
      error: e instanceof Error ? e.message : String(e),
    };
  }
}