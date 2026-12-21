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

/** Mounts POST /workload/resolve + POST /workload/exec. */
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
}