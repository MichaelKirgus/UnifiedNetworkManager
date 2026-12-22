import axios from 'axios';
import net from 'node:net';
import type { HealthReason } from '@unm/plugin-sdk';
import type { WorkloadExecResult } from '../deviceWorkload';

/**
 * Pure health-evaluation engine (app observability, Plan 2 Task 6).
 *
 * DB-FREE by rule: every input is injected (checks, target, exec gate,
 * transports), so this module is unit-testable without a database or sockets.
 * The worker (Task 7) owns the DB reads/writes; the read surface (Task 8) owns
 * serialization. Derivation contract:
 *   - any HARD FAIL (http non-pass, tcp refused/timeout, exec exit ≠ 0,
 *     exec broker error)  → UNHEALTHY (critical reasons)
 *   - nothing failed but something was UNRUNNABLE (exec gate off, target
 *     missing ip/port)    → UNKNOWN (warning reasons)
 *   - everything passed   → HEALTHY (no reasons)
 */

/** One declared health check on an app profile. `{ip}`/`{port}` placeholders
 *  in `url`/`host` substitute the workload's first resolved ip/port. */
export type AppHealthCheck =
  | { type: 'http'; url: string; expectStatus?: number; timeoutMs?: number }
  | { type: 'tcp'; host?: string; port: number; timeoutMs?: number }
  | { type: 'exec'; command: string[]; timeoutMs?: number };

/** The workload's network identity for check evaluation — from the container
 *  inventory (`containers.extra` live join) or a workload resolve result. */
export interface HealthTarget {
  ips: string[];
  ports: string[];
}

/** The exec gate: whether exec health is enabled (system setting), plus the
 *  broker call the worker binds to the application's locator. */
export interface HealthExecGate {
  enabled: boolean;
  run: (command: string[], timeoutMs: number) => Promise<WorkloadExecResult>;
}

/** Injectable transports — tests use fakes; defaults are axios (http) and
 *  net.connect (tcp). NOTE: the plan said "global fetch" — the api's tsconfig
 *  lib is ES2020 (no DOM/fetch types), so the http default is axios, the
 *  house dependency; the injection seam is identical. */
export interface HealthTransports {
  http?: (url: string, timeoutMs: number) => Promise<number>;
  tcp?: (host: string, port: number, timeoutMs: number) => Promise<void>;
}

export interface HealthEvalResult {
  status: 'HEALTHY' | 'UNHEALTHY' | 'UNKNOWN';
  reasons: HealthReason[];
}

/** Default per-check timeout when a check doesn't declare one. */
export const DEFAULT_CHECK_TIMEOUT_MS = 5_000;

const defaultHttpTransport: NonNullable<HealthTransports['http']> = async (url, timeoutMs) => {
  const res = await axios.get(url, { timeout: timeoutMs, validateStatus: () => true });
  return res.status;
};

const defaultTcpTransport: NonNullable<HealthTransports['tcp']> = (host, port, timeoutMs) =>
  new Promise<void>((resolve, reject) => {
    const socket = net.connect({ host, port });
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error(`tcp connect timed out after ${timeoutMs}ms`));
    }, timeoutMs);
    socket.once('connect', () => {
      clearTimeout(timer);
      socket.destroy();
      resolve();
    });
    socket.once('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });

/**
 * Defensive parse of the profile's healthChecks JSON column. Malformed entries
 * are DROPPED (never thrown into the worker); malformed optional fields are
 * ignored (the entry survives without them).
 */
export function parseHealthChecks(raw: string): AppHealthCheck[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return [];
  }
  if (!Array.isArray(parsed)) return [];
  const checks: AppHealthCheck[] = [];
  for (const entry of parsed) {
    const check = normalizeCheck(entry);
    if (check) checks.push(check);
  }
  return checks;
}

function normalizeCheck(entry: unknown): AppHealthCheck | null {
  if (!entry || typeof entry !== 'object') return null;
  const e = entry as Record<string, unknown>;
  const timeoutMs =
    typeof e.timeoutMs === 'number' && Number.isFinite(e.timeoutMs) && e.timeoutMs > 0 ? e.timeoutMs : undefined;
  switch (e.type) {
    case 'http': {
      if (typeof e.url !== 'string' || e.url.length === 0) return null;
      const expectStatus =
        typeof e.expectStatus === 'number' && Number.isInteger(e.expectStatus) ? e.expectStatus : undefined;
      return {
        type: 'http',
        url: e.url,
        ...(expectStatus !== undefined ? { expectStatus } : {}),
        ...(timeoutMs !== undefined ? { timeoutMs } : {}),
      };
    }
    case 'tcp': {
      if (typeof e.port !== 'number' || !Number.isInteger(e.port) || e.port <= 0 || e.port > 65535) return null;
      const host = typeof e.host === 'string' && e.host.length > 0 ? e.host : undefined;
      return {
        type: 'tcp',
        port: e.port,
        ...(host !== undefined ? { host } : {}),
        ...(timeoutMs !== undefined ? { timeoutMs } : {}),
      };
    }
    case 'exec': {
      if (!Array.isArray(e.command) || e.command.length === 0 || !e.command.every((c) => typeof c === 'string')) {
        return null;
      }
      return { type: 'exec', command: e.command as string[], ...(timeoutMs !== undefined ? { timeoutMs } : {}) };
    }
    default:
      return null;
  }
}

/** Substitute `{ip}`/`{port}`; null when a placeholder has no target value. */
function substitutePlaceholders(template: string, target: HealthTarget): string | null {
  let out = template;
  if (out.includes('{ip}')) {
    const ip = target.ips[0];
    if (!ip) return null;
    out = out.split('{ip}').join(ip);
  }
  if (out.includes('{port}')) {
    const port = target.ports[0];
    if (!port) return null;
    out = out.split('{port}').join(port);
  }
  return out;
}

function shortUrl(url: string): string {
  return url.length > 80 ? `${url.slice(0, 77)}...` : url;
}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

/**
 * Evaluate a profile's checks against a workload target. Pure + injected: the
 * caller decides how exec is gated/bound and which transports run http/tcp.
 */
export async function evaluateHealthChecks(
  checks: AppHealthCheck[],
  target: HealthTarget,
  exec: HealthExecGate,
  transports: HealthTransports = {},
): Promise<HealthEvalResult> {
  const http = transports.http ?? defaultHttpTransport;
  const tcp = transports.tcp ?? defaultTcpTransport;
  const reasons: HealthReason[] = [];
  let hardFail = false;
  let unrunnable = false;

  for (const check of checks) {
    const timeoutMs = check.timeoutMs ?? DEFAULT_CHECK_TIMEOUT_MS;

    if (check.type === 'http') {
      const url = substitutePlaceholders(check.url, target);
      if (url === null) {
        unrunnable = true;
        reasons.push({ severity: 'warning', message: 'http check skipped: target has no ip/port' });
        continue;
      }
      try {
        const status = await http(url, timeoutMs);
        const ok = check.expectStatus !== undefined ? status === check.expectStatus : status >= 200 && status < 300;
        if (!ok) {
          hardFail = true;
          reasons.push({ severity: 'critical', message: `http check failed: ${shortUrl(url)} returned ${status}` });
        }
      } catch (err) {
        hardFail = true;
        reasons.push({ severity: 'critical', message: `http check failed: ${errorMessage(err)}` });
      }
      continue;
    }

    if (check.type === 'tcp') {
      const host = check.host !== undefined ? substitutePlaceholders(check.host, target) : (target.ips[0] ?? null);
      if (host === null) {
        unrunnable = true;
        reasons.push({ severity: 'warning', message: 'tcp check skipped: target has no ip' });
        continue;
      }
      try {
        await tcp(host, check.port, timeoutMs);
      } catch (err) {
        hardFail = true;
        reasons.push({ severity: 'critical', message: `tcp check failed: ${host}:${check.port} — ${errorMessage(err)}` });
      }
      continue;
    }

    // exec
    if (!exec.enabled) {
      unrunnable = true;
      reasons.push({ severity: 'warning', message: 'exec check skipped: exec health disabled' });
      continue;
    }
    try {
      const result = await exec.run(check.command, timeoutMs);
      if (result.exitCode !== 0) {
        hardFail = true;
        reasons.push({ severity: 'critical', message: `exec check failed: exit code ${result.exitCode}` });
      }
    } catch (err) {
      hardFail = true;
      reasons.push({ severity: 'critical', message: `exec check error: ${errorMessage(err)}` });
    }
  }

  const status = hardFail ? 'UNHEALTHY' : unrunnable ? 'UNKNOWN' : 'HEALTHY';
  return { status, reasons };
}