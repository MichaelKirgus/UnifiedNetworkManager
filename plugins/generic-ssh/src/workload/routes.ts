/**
 * Workload access routes (app observability, capability 'workloadAccess'):
 * POST /workload/resolve + POST /workload/exec over the pooled SSH session —
 * the generic-ssh twin of the docker (Engine API) and ix-truenas (appliance
 * SSH) workload routes. resolve = `docker inspect <locator>` → the shared SDK
 * parseDockerInspect mapper; exec = READ-ONLY `docker exec <locator> <argv…>`
 * (shell-quoted, non-TTY), each stream tail-capped.
 *
 * HTTP semantics (same contract as the other two plugins):
 *   - validation / missing-credential failures → 400 `{ error }`, BEFORE any
 *     SSH call;
 *   - unknown container (daemon says "no such object/container") → 404;
 *   - a probe that RAN and failed (non-zero exit) → 200 with the typed
 *     result — the exit code + streams ARE the health signal;
 *   - transport-level failures (SSH connect/auth/host-key/timeout) → 502.
 *
 * Request envelope: `{ managementAddress, credentials, locator, command?,
 * timeoutMs? }` — same shape as POST /probe (see src/index.ts).
 */

import type { Express, Request } from 'express';
import {
  capOutput,
  hostFromAddress,
  parseDockerInspect,
  resolveSshCredentials,
  resolveSshPort,
  type ExecResult,
} from '@unm/plugin-sdk';
import type { SshBackend } from '../client/sshClient';

/** The exec surface the workload routes need — SshBackend satisfies it; tests
 *  fake it (same pattern as diagnostics' DiagnosticsExecBackend). */
export interface WorkloadExecBackend {
  exec(command: string, timeoutMs?: number): Promise<ExecResult>;
}

export interface WorkloadRouteDeps {
  /**
   * Resolves the SSH backend for one request. Returns undefined when the
   * assignment carries no usable credentials (→ 400, no SSH call). Mirrors
   * `backendFor` in src/index.ts; injected here so tests can fake it.
   */
  backendFor(
    host: string,
    port: number,
    credentials: Record<string, unknown>,
    settings?: Record<string, unknown>,
  ): Promise<SshBackend | WorkloadExecBackend | undefined>;
  /**
   * Optional: effective plugin settings for one request (readSettings). Used
   * to honour the per-plugin `sshPort` option, same as POST /probe.
   */
  settingsFor?(req: Request): Record<string, unknown>;
}

interface HandlerOutcome {
  status: number;
  body: unknown;
}

/** Budget for `docker inspect` (one JSON document — fast even on a loaded box). */
const WORKLOAD_RESOLVE_TIMEOUT_MS = 10_000;
/** Output ceiling per exec stream — tail-preserving via the SDK capOutput. */
const WORKLOAD_EXEC_CAP_BYTES = 64 * 1024;
/** Default + ceiling for the caller's timeoutMs (the broker's budget is 15 s). */
const WORKLOAD_EXEC_DEFAULT_TIMEOUT_MS = 10_000;
const WORKLOAD_EXEC_MAX_TIMEOUT_MS = 30_000;
/** Total command-length ceiling (defense in depth — the broker caps too). */
const WORKLOAD_EXEC_MAX_COMMAND_CHARS = 4096;
/** Docker container-name charset ([a-zA-Z0-9][a-zA-Z0-9_.-]*) — anything else
 *  is refused before it ever reaches a shell (injection-safe by construction). */
const CONTAINER_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/;

/** Single-quote an argv element for the remote shell (POSIX-safe: embedded
 *  quotes close, escape, reopen). */
function shQuote(s: string): string {
  return `'${s.replace(/'/g, `'\\''`)}'`;
}

/** A docker failure is a 404 only when the daemon says the object/container
 *  doesn't exist — anything else is a real failure (502). */
function workloadNotFound(errText: string): boolean {
  return /no such (object|container)/i.test(errText);
}

/** Shared preamble: device target → credentials → port → backend. Returns the
 *  backend, or an error outcome (client problems never reach SSH). */
async function resolveBackend(
  envelope: Record<string, unknown>,
  deps: WorkloadRouteDeps,
  settings?: Record<string, unknown>,
): Promise<{ backend: WorkloadExecBackend } | { error: HandlerOutcome }> {
  const managementAddress = typeof envelope.managementAddress === 'string' ? envelope.managementAddress : '';
  const host = hostFromAddress(managementAddress);
  if (!host) {
    return { error: { status: 400, body: { error: `unparseable managementAddress ${JSON.stringify(managementAddress)}` } } };
  }
  const credentials = (envelope.credentials && typeof envelope.credentials === 'object' && !Array.isArray(envelope.credentials)
    ? envelope.credentials
    : {}) as Record<string, unknown>;
  if (!resolveSshCredentials(credentials)) {
    return { error: { status: 400, body: { error: 'credentials required' } } };
  }
  // Port: the per-plugin `sshPort` setting wins (same as POST /probe); an
  // explicit envelope `sshPort` is the fallback; 22 otherwise.
  const port = resolveSshPort(settings?.sshPort ?? envelope.sshPort);
  const backend = await deps.backendFor(host, port, credentials, settings);
  if (!backend) {
    return { error: { status: 400, body: { error: 'credentials required' } } };
  }
  return { backend };
}

/** Pure request → outcome pipeline; the express handler below is thin glue. */
export async function handleWorkloadResolve(
  body: unknown,
  deps: WorkloadRouteDeps,
  settings?: Record<string, unknown>,
): Promise<HandlerOutcome> {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { status: 400, body: { error: 'resolve: request body must be a JSON object' } };
  }
  const envelope = body as Record<string, unknown>;
  const locator = typeof envelope.locator === 'string' ? envelope.locator.trim() : '';
  if (!locator || !CONTAINER_NAME_RE.test(locator)) {
    return { status: 400, body: { error: 'locator must be a valid container name ([a-zA-Z0-9][a-zA-Z0-9_.-]*)' } };
  }
  const resolved = await resolveBackend(envelope, deps, settings);
  if ('error' in resolved) return resolved.error;

  try {
    const r = await resolved.backend.exec(`docker inspect ${locator}`, WORKLOAD_RESOLVE_TIMEOUT_MS);
    if (r.code !== 0) {
      const errText = `${r.stderr ?? ''}\n${r.stdout ?? ''}`;
      return {
        status: workloadNotFound(errText) ? 404 : 502,
        body: { error: (r.stderr ?? '').trim() || (r.stdout ?? '').trim() || `docker inspect exited ${r.code}` },
      };
    }
    // SSH `docker inspect` prints a JSON ARRAY (even for one container); the
    // Engine API returns the single object — unwrap here so the shared SDK
    // mapper sees the same document shape from both paths.
    let doc: unknown;
    try {
      doc = JSON.parse(r.stdout);
    } catch {
      return { status: 502, body: { error: 'Malformed docker inspect output (not JSON)' } };
    }
    return { status: 200, body: parseDockerInspect(Array.isArray(doc) ? doc[0] : doc) };
  } catch (err) {
    return { status: 502, body: { error: err instanceof Error ? err.message : String(err) } };
  }
}

/** Pure request → outcome pipeline; the express handler below is thin glue. */
export async function handleWorkloadExec(
  body: unknown,
  deps: WorkloadRouteDeps,
  settings?: Record<string, unknown>,
): Promise<HandlerOutcome> {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { status: 400, body: { error: 'exec: request body must be a JSON object' } };
  }
  const envelope = body as Record<string, unknown>;
  const locator = typeof envelope.locator === 'string' ? envelope.locator.trim() : '';
  const command = Array.isArray(envelope.command)
    ? envelope.command.filter((c): c is string => typeof c === 'string' && c.length > 0)
    : [];
  if (!locator || !CONTAINER_NAME_RE.test(locator)) {
    return { status: 400, body: { error: 'locator must be a valid container name ([a-zA-Z0-9][a-zA-Z0-9_.-]*)' } };
  }
  if (command.length === 0) {
    return { status: 400, body: { error: 'command (non-empty argv) is required' } };
  }
  if (command.join(' ').length > WORKLOAD_EXEC_MAX_COMMAND_CHARS) {
    return { status: 400, body: { error: `command exceeds the ${WORKLOAD_EXEC_MAX_COMMAND_CHARS}-char ceiling` } };
  }
  const timeoutRaw = typeof envelope.timeoutMs === 'number' && Number.isFinite(envelope.timeoutMs)
    ? Math.floor(envelope.timeoutMs)
    : WORKLOAD_EXEC_DEFAULT_TIMEOUT_MS;
  const timeoutMs = Math.min(WORKLOAD_EXEC_MAX_TIMEOUT_MS, Math.max(1_000, timeoutRaw));

  const resolved = await resolveBackend(envelope, deps, settings);
  if ('error' in resolved) return resolved.error;

  try {
    // READ-ONLY probe: argv (each element shell-quoted), non-TTY — no PTY
    // artifacts, clean exit code + both streams.
    const cmd = `docker exec ${locator} ${command.map(shQuote).join(' ')}`;
    const r = await resolved.backend.exec(cmd, timeoutMs);
    const errText = `${r.stderr ?? ''}\n${r.stdout ?? ''}`;
    if (workloadNotFound(errText)) {
      return { status: 404, body: { error: (r.stderr ?? '').trim() || `No such container: ${locator}` } };
    }
    // A non-zero exit that is NOT "no such container" is a valid probe result
    // (the health engine judges by exit code + output — e.g. a stopped
    // container's "is not running" or a failing `nginx -t`).
    const outCap = capOutput(r.stdout ?? '', WORKLOAD_EXEC_CAP_BYTES);
    const errCap = capOutput(r.stderr ?? '', WORKLOAD_EXEC_CAP_BYTES);
    return {
      status: 200,
      body: { exitCode: r.code, stdout: outCap.text, stderr: errCap.text, truncated: outCap.truncated || errCap.truncated },
    };
  } catch (err) {
    // SSH/transport/pin failures (including exec timeouts) are upstream
    // failures → 502.
    return { status: 502, body: { error: err instanceof Error ? err.message : String(err) } };
  }
}

/** Logs tail defaults/ceiling (lines) + merged-payload byte ceiling + budget
 *  (kept under the broker's 15 s transport timeout). */
const WORKLOAD_LOGS_DEFAULT_TAIL = 200;
const WORKLOAD_LOGS_MAX_TAIL = 1000;
const WORKLOAD_LOGS_CAP_BYTES = 256 * 1024;
const WORKLOAD_LOGS_TIMEOUT_MS = 10_000;
/** File-read defaults: window size (default/ceiling) + per-command budget. */
const WORKLOAD_FILES_DEFAULT_MAX_BYTES = 256 * 1024;
const WORKLOAD_FILES_MAX_BYTES = 1024 * 1024;
const WORKLOAD_FILES_TIMEOUT_MS = 10_000;
/** Absolute, control-char-free file path inside the container's mount
 *  namespace (the SSH slot's allowlist — spec §8 "container-namespace paths").
 *  docker exec confines the read to the container's own filesystem, so an
 *  absolute path here can never escape to the host. */
const FILE_PATH_RE = /^\/[^\x00-\x1f]*$/;

/** Pure request → outcome pipeline; the express handler below is thin glue. */
export async function handleWorkloadLogs(
  body: unknown,
  deps: WorkloadRouteDeps,
  settings?: Record<string, unknown>,
): Promise<HandlerOutcome> {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { status: 400, body: { error: 'logs: request body must be a JSON object' } };
  }
  const envelope = body as Record<string, unknown>;
  const locator = typeof envelope.locator === 'string' ? envelope.locator.trim() : '';
  if (!locator || !CONTAINER_NAME_RE.test(locator)) {
    return { status: 400, body: { error: 'locator must be a valid container name ([a-zA-Z0-9][a-zA-Z0-9_.-]*)' } };
  }
  const tailRaw = typeof envelope.tail === 'number' && Number.isFinite(envelope.tail)
    ? Math.floor(envelope.tail)
    : WORKLOAD_LOGS_DEFAULT_TAIL;
  const tail = Math.min(WORKLOAD_LOGS_MAX_TAIL, Math.max(1, tailRaw));
  // The broker's sinceMs is an epoch-ms cursor from app_log_cursors; docker
  // logs --since takes an absolute unix-seconds timestamp.
  const sinceSeconds = typeof envelope.sinceMs === 'number' && Number.isFinite(envelope.sinceMs)
    ? Math.max(0, Math.floor(envelope.sinceMs / 1000))
    : undefined;

  const resolved = await resolveBackend(envelope, deps, settings);
  if ('error' in resolved) return resolved.error;

  try {
    const cmd = `docker logs --tail ${tail}${sinceSeconds !== undefined ? ` --since ${sinceSeconds}` : ''} ${locator}`;
    const r = await resolved.backend.exec(cmd, WORKLOAD_LOGS_TIMEOUT_MS);
    const errText = `${r.stderr ?? ''}\n${r.stdout ?? ''}`;
    if (workloadNotFound(errText)) {
      return { status: 404, body: { error: (r.stderr ?? '').trim() || `No such container: ${locator}` } };
    }
    if (r.code !== 0) {
      return { status: 502, body: { error: (r.stderr ?? '').trim() || `docker logs exited ${r.code}` } };
    }
    // Merge both streams (the SDK contract is a single lines[] array), then
    // tail-cap the merged payload.
    const stdout = r.stdout ?? '';
    const stderr = r.stderr ?? '';
    const needsSeparator = stdout.length > 0 && !stdout.endsWith('\n');
    const combined = stderr ? stdout + (needsSeparator ? '\n' : '') + stderr : stdout;
    const capped = capOutput(combined, WORKLOAD_LOGS_CAP_BYTES);
    const lines = capped.text.split('\n').filter((line) => line.length > 0);
    return { status: 200, body: { lines, truncated: capped.truncated } };
  } catch (err) {
    return { status: 502, body: { error: err instanceof Error ? err.message : String(err) } };
  }
}

/** Pure request → outcome pipeline; the express handler below is thin glue. */
export async function handleWorkloadFiles(
  body: unknown,
  deps: WorkloadRouteDeps,
  settings?: Record<string, unknown>,
): Promise<HandlerOutcome> {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { status: 400, body: { error: 'files: request body must be a JSON object' } };
  }
  const envelope = body as Record<string, unknown>;
  const locator = typeof envelope.locator === 'string' ? envelope.locator.trim() : '';
  const path = typeof envelope.path === 'string' ? envelope.path.trim() : '';
  if (!locator || !CONTAINER_NAME_RE.test(locator)) {
    return { status: 400, body: { error: 'locator must be a valid container name ([a-zA-Z0-9][a-zA-Z0-9_.-]*)' } };
  }
  if (!path || !FILE_PATH_RE.test(path)) {
    return { status: 400, body: { error: 'path must be an absolute path inside the container namespace' } };
  }
  const maxBytesRaw = typeof envelope.maxBytes === 'number' && Number.isFinite(envelope.maxBytes)
    ? Math.floor(envelope.maxBytes)
    : WORKLOAD_FILES_DEFAULT_MAX_BYTES;
  const maxBytes = Math.min(WORKLOAD_FILES_MAX_BYTES, Math.max(1, maxBytesRaw));
  const offset = typeof envelope.offset === 'number' && Number.isFinite(envelope.offset)
    ? Math.max(0, Math.floor(envelope.offset))
    : 0;
  const callerInode = typeof envelope.inode === 'number' && Number.isFinite(envelope.inode)
    ? Math.floor(envelope.inode)
    : undefined;

  const resolved = await resolveBackend(envelope, deps, settings);
  if ('error' in resolved) return resolved.error;

  try {
    // 1. Stat: inode + size in one exec (ls -di + wc -c — both busybox-safe).
    //    Inside `sh -c` the path is single-quoted by shQuote; the outer script
    //    is quoted as one docker-exec argv element.
    const statScript = `ls -di ${shQuote(path)} | cut -d" " -f1; wc -c < ${shQuote(path)}`;
    const stat = await resolved.backend.exec(
      `docker exec ${locator} sh -c ${shQuote(statScript)}`,
      WORKLOAD_FILES_TIMEOUT_MS,
    );
    const statErr = `${stat.stderr ?? ''}\n${stat.stdout ?? ''}`;
    if (workloadNotFound(statErr) || /no such file/i.test(stat.stderr ?? '')) {
      return { status: 404, body: { error: (stat.stderr ?? '').trim() || `No such file: ${path}` } };
    }
    if (stat.code !== 0) {
      return { status: 502, body: { error: (stat.stderr ?? '').trim() || `stat exited ${stat.code}` } };
    }
    const statLines = (stat.stdout ?? '').split('\n').map((l) => l.trim()).filter((l) => l.length > 0);
    const inode = Number.parseInt(statLines[0] ?? '', 10);
    const size = Number.parseInt(statLines[1] ?? '', 10);
    if (!Number.isFinite(inode) || !Number.isFinite(size)) {
      return { status: 502, body: { error: 'Malformed stat output (expected inode and size lines)' } };
    }
    // 2. Rotation: the caller's inode no longer matches → the file was
    //    rotated/replaced; restart from byte 0 and report the new inode so the
    //    collector resets its cursor.
    const effectiveOffset = callerInode !== undefined && callerInode !== inode ? 0 : offset;
    // 3. Read the window: tail -c is 1-based; head -c bounds the payload.
    const readScript = `tail -c +${effectiveOffset + 1} ${shQuote(path)} | head -c ${maxBytes}`;
    const read = await resolved.backend.exec(
      `docker exec ${locator} sh -c ${shQuote(readScript)}`,
      WORKLOAD_FILES_TIMEOUT_MS,
    );
    const readErr = `${read.stderr ?? ''}\n${read.stdout ?? ''}`;
    if (workloadNotFound(readErr) || /no such file/i.test(read.stderr ?? '')) {
      return { status: 404, body: { error: (read.stderr ?? '').trim() || `No such file: ${path}` } };
    }
    if (read.code !== 0) {
      return { status: 502, body: { error: (read.stderr ?? '').trim() || `read exited ${read.code}` } };
    }
    const content = read.stdout ?? '';
    // truncated when the file has more bytes beyond the read window (size is
    // the stat-time size; growth between stat and read only makes this
    // conservative). nextOffset is content-based — no gaps, no duplicates.
    const truncated = size > effectiveOffset + content.length;
    return {
      status: 200,
      body: { content, truncated, inode, size, nextOffset: effectiveOffset + content.length },
    };
  } catch (err) {
    return { status: 502, body: { error: err instanceof Error ? err.message : String(err) } };
  }
}

/** Mounts POST /workload/resolve + POST /workload/exec + POST /workload/logs
 *  + POST /workload/files. */
export function registerWorkloadRoutes(app: Express, deps: WorkloadRouteDeps): void {
  app.post('/workload/resolve', (req, res) => {
    const settings = deps.settingsFor ? deps.settingsFor(req) : undefined;
    handleWorkloadResolve(req.body, deps, settings)
      .then((outcome) => {
        res.status(outcome.status).json(outcome.body);
      })
      .catch((err) => {
        // Only reachable if res.status/json itself throws; never leave the
        // request hanging.
        if (!res.headersSent) {
          res.status(500).json({ error: err instanceof Error ? err.message : String(err) });
        }
      });
  });

  app.post('/workload/exec', (req, res) => {
    const settings = deps.settingsFor ? deps.settingsFor(req) : undefined;
    handleWorkloadExec(req.body, deps, settings)
      .then((outcome) => {
        res.status(outcome.status).json(outcome.body);
      })
      .catch((err) => {
        if (!res.headersSent) {
          res.status(500).json({ error: err instanceof Error ? err.message : String(err) });
        }
      });
  });

  app.post('/workload/logs', (req, res) => {
    const settings = deps.settingsFor ? deps.settingsFor(req) : undefined;
    handleWorkloadLogs(req.body, deps, settings)
      .then((outcome) => {
        res.status(outcome.status).json(outcome.body);
      })
      .catch((err) => {
        if (!res.headersSent) {
          res.status(500).json({ error: err instanceof Error ? err.message : String(err) });
        }
      });
  });

  app.post('/workload/files', (req, res) => {
    const settings = deps.settingsFor ? deps.settingsFor(req) : undefined;
    handleWorkloadFiles(req.body, deps, settings)
      .then((outcome) => {
        res.status(outcome.status).json(outcome.body);
      })
      .catch((err) => {
        if (!res.headersSent) {
          res.status(500).json({ error: err instanceof Error ? err.message : String(err) });
        }
      });
  });
}