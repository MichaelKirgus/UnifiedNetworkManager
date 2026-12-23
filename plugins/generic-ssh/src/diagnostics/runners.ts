/**
 * Diagnostics runners (Task 2) — one per test type.
 *
 * Each runner: builds the device-side command (commands.ts), execs it over the
 * SSH backend, parses the output (parsers.ts / SDK parsePingOutput) and
 * returns the SDK's typed result. The HTTP semantics live in routes.ts:
 *
 *   - a diagnostic that RAN and failed (non-zero exit, missing tool, timeout)
 *     is a SUCCESSFUL diagnostic call → 200 with `error` set in the result;
 *   - transport-level failures (SSH connect refused/auth/host-key) throw and
 *     become 502 in the route layer;
 *   - `SshTimeoutError` (the whole run overran its budget) is device-side →
 *     folded into a 200 result with `error: 'timed out'`.
 */

import {
  DEFAULT_DIAGNOSTIC_LIMITS,
  SshTimeoutError,
  parsePingOutput,
  type DiagnosticsDnsCheckResult,
  type DiagnosticsPingResult,
  type DiagnosticsPortCheckResult,
  type DiagnosticsRouteLookupResult,
  type DiagnosticsTracerouteResult,
  type ExecResult,
} from '@unm/plugin-sdk';
import {
  buildDnsCheckCommand,
  buildPingCommand,
  buildPortCheckCommand,
  buildRouteLookupCommands,
  buildTracerouteCommand,
} from './commands';
import {
  parseDigOutput,
  parseGetentOutput,
  parseIpNeighOutput,
  parseIpRouteGetOutput,
  parseTracerouteOutput,
} from './parsers';

/** The slice of the SSH backend a runner needs — the real SshBackend satisfies it. */
export interface DiagnosticsExecBackend {
  exec(command: string, timeoutMs?: number): Promise<ExecResult>;
}

export interface PingRunnerParams {
  host: string;
  count: number;
  timeoutMs: number;
}
export interface PortCheckRunnerParams {
  host: string;
  port: number;
  protocol: 'tcp' | 'udp';
  timeoutMs: number;
}
export interface TracerouteRunnerParams {
  target: string;
  maxHops: number;
  timeoutMs: number;
}
export interface DnsCheckRunnerParams {
  name: string;
  server?: string;
  timeoutMs: number;
}
export interface RouteLookupRunnerParams {
  target: string;
  arp?: boolean;
  timeoutMs?: number;
}

/** Whole-command budget in seconds, clamped ≥ 1 (mirrors commands.ts). */
function budgetSec(timeoutMs: number): number {
  return Math.max(1, Math.ceil(timeoutMs / 1000));
}

/** True when the tool itself is missing (shell 127/126, or "not found" on stderr). */
export function isToolMissing(code: number, stderr: string): boolean {
  return code === 127 || code === 126 || /not found/i.test(stderr);
}

/**
 * Runs one exec, returning null when the SSH-level timeout fires — the device
 * answered, the run just overran its budget (device-side semantics per the
 * diagnostics contract → folded into a 200 result with `error`). Anything
 * else that throws (connect refused/auth/host-key) propagates → 502 in the
 * route layer.
 */
export async function execOrTimeout(backend: DiagnosticsExecBackend, command: string, execBudgetMs: number): Promise<ExecResult | null> {
  try {
    return await backend.exec(command, execBudgetMs);
  } catch (err) {
    if (err instanceof SshTimeoutError) return null;
    throw err;
  }
}

// --- ping -------------------------------------------------------------------------------------

/**
 * iputils ping. Exit 1 with partial output is a VALID measurement (icmp
 * semantics — same contract as the icmp plugin): parse whatever came back.
 * Only a missing binary, an exec-level timeout or an unexpected exit code
 * (e.g. 2 = unknown host) sets `error`.
 */
export async function runPing(backend: DiagnosticsExecBackend, p: PingRunnerParams): Promise<DiagnosticsPingResult> {
  const command = buildPingCommand({ host: p.host, count: p.count, timeoutMs: p.timeoutMs });
  // Worst case the run waits ~budgetSec per packet for `count` packets; give
  // the device room to finish naturally, capped so a pathological request
  // cannot hold a pooled session for ten minutes.
  const execBudgetMs = Math.min(p.count * (budgetSec(p.timeoutMs) + 1) * 1000 + 3_000, 180_000);
  const r = await execOrTimeout(backend, command, execBudgetMs);
  if (r === null) {
    return {
      reachable: false,
      avgMs: null,
      jitterMs: null,
      lossPercent: 100,
      sent: p.count,
      received: 0,
      error: 'timed out',
    };
  }
  if (isToolMissing(r.code, r.stderr)) {
    return {
      reachable: false,
      avgMs: null,
      jitterMs: null,
      lossPercent: 100,
      sent: p.count,
      received: 0,
      error: 'ping not installed',
    };
  }
  if (r.code !== 0 && r.code !== 1) {
    return {
      reachable: false,
      avgMs: null,
      jitterMs: null,
      lossPercent: 100,
      sent: p.count,
      received: 0,
      error: r.stderr.trim() || `ping failed (exit ${r.code})`,
    };
  }
  return parsePingOutput(r.stdout, p.count);
}

// --- port-check -------------------------------------------------------------------------------

/**
 * TCP: `timeout <sec> bash -c 'exec 3<>/dev/tcp/…'` — exit 0 = open.
 * UDP: best effort via `nc -z -u` (documented caveat, spec §7); without nc the
 * result says so instead of pretending. A refused/unreachable port is a valid
 * "closed" answer (open:false, no error); only the timeout wrapper's exit 124
 * (or an exec-level timeout) is an error.
 */
export async function runPortCheck(backend: DiagnosticsExecBackend, p: PortCheckRunnerParams): Promise<DiagnosticsPortCheckResult> {
  const protocol = p.protocol ?? 'tcp';
  if (protocol === 'udp') {
    const probe = await backend.exec('command -v nc', 5_000);
    if (probe.code !== 0) {
      return { host: p.host, port: p.port, protocol, open: false, latencyMs: null, error: 'udp-check unsupported: nc not installed' };
    }
  }
  const command = buildPortCheckCommand({ host: p.host, port: p.port, protocol, timeoutMs: p.timeoutMs });
  const started = Date.now();
  const r = await execOrTimeout(backend, command, p.timeoutMs + 5_000);
  if (r === null) return { host: p.host, port: p.port, protocol, open: false, latencyMs: null, error: 'timed out' };
  const latencyMs = Date.now() - started;
  if (r.code === 0) return { host: p.host, port: p.port, protocol, open: true, latencyMs };
  if (r.code === 124) return { host: p.host, port: p.port, protocol, open: false, latencyMs: null, error: 'timed out' };
  if (isToolMissing(r.code, r.stderr)) {
    // `timeout`/`bash` absent (e.g. busybox/minimal images) — a silent
    // {open:false} would be indistinguishable from a genuinely closed port.
    return { host: p.host, port: p.port, protocol, open: false, latencyMs: null, error: r.stderr.trim() || 'port-check tooling unavailable' };
  }
  // Closed / refused / unreachable: a valid diagnostic answer, not an error.
  return { host: p.host, port: p.port, protocol, open: false, latencyMs: null };
}

// --- traceroute -------------------------------------------------------------------------------

/**
 * `timeout <sec> traceroute -n -q 1 -w <perHop> -m <maxHops> <target>`.
 * Exit 0/1 are both normal (1 = the trace ran to maxHops without reaching the
 * target — the `completed` flag carries that). 127 = binary missing; 124 =
 * the whole run overran its budget (partial hops kept, `completed:false`).
 */
export async function runTraceroute(backend: DiagnosticsExecBackend, p: TracerouteRunnerParams): Promise<DiagnosticsTracerouteResult> {
  const command = buildTracerouteCommand({ target: p.target, maxHops: p.maxHops, timeoutMs: p.timeoutMs });
  const r = await execOrTimeout(backend, command, p.timeoutMs + 5_000);
  if (r === null) return { target: p.target, completed: false, hops: [], error: 'timed out' };
  if (isToolMissing(r.code, r.stderr)) {
    return { target: p.target, completed: false, hops: [], error: 'traceroute not installed' };
  }
  const parsed = parseTracerouteOutput(r.stdout, p.maxHops);
  if (r.code === 124) return { target: p.target, completed: false, hops: parsed.hops, error: 'timed out' };
  if (r.code !== 0 && r.code !== 1 && parsed.hops.length === 0) {
    return { target: p.target, completed: false, hops: [], error: r.stderr.trim() || `traceroute failed (exit ${r.code})` };
  }
  return { target: p.target, completed: parsed.completed, hops: parsed.hops };
}

// --- dns-check --------------------------------------------------------------------------------

/**
 * `dig <name> +noall +answer +stats` when dig exists, else the
 * `getent ahostsv4 <name>` fallback (addresses only, `serversUsed: []`).
 * A no-answer reply (NXDOMAIN, getent exit 2) is a valid empty result.
 */
export async function runDnsCheck(backend: DiagnosticsExecBackend, p: DnsCheckRunnerParams): Promise<DiagnosticsDnsCheckResult> {
  const digProbe = await backend.exec('command -v dig', 5_000);
  const tool: 'dig' | 'getent' = digProbe.code === 0 ? 'dig' : 'getent';
  const command = buildDnsCheckCommand({ name: p.name, tool, ...(p.server !== undefined && tool === 'dig' ? { server: p.server } : {}) });
  // Clock starts AFTER the tool probe (mirrors runPortCheck): latencyMs must
  // measure only the dig/getent run, not the probe round-trip — on WAN
  // vantage points one pooled-session exec can add 50-200 ms to the reading.
  const started = Date.now();
  const r = await execOrTimeout(backend, command, p.timeoutMs + 5_000);
  if (r === null) return { name: p.name, addresses: [], serversUsed: [], latencyMs: null, error: 'timed out' };
  const latencyMs = Date.now() - started;
  if (tool === 'dig') {
    const parsed = parseDigOutput(r.stdout);
    if (r.code !== 0) {
      return { name: p.name, ...parsed, latencyMs, error: r.stderr.trim() || `dig failed (exit ${r.code})` };
    }
    return { name: p.name, ...parsed, latencyMs };
  }
  const addresses = parseGetentOutput(r.stdout);
  // getent exit 2 = "not found" — a valid empty answer, not a failure.
  if (r.code !== 0 && r.code !== 2) {
    return { name: p.name, addresses, serversUsed: [], latencyMs, error: r.stderr.trim() || `getent failed (exit ${r.code})` };
  }
  return { name: p.name, addresses, serversUsed: [], latencyMs };
}

// --- route-lookup ------------------------------------------------------------------------------

/**
 * `ip route get <target>` plus — when `arp` is asked for — `ip neigh show
 * <target>` (best effort: a failing/empty ARP table is a valid answer). An
 * unreachable network (iproute2 exit ≠ 0) still reports whatever it parsed,
 * with `error` set.
 */
export async function runRouteLookup(backend: DiagnosticsExecBackend, p: RouteLookupRunnerParams): Promise<DiagnosticsRouteLookupResult> {
  const timeoutMs = p.timeoutMs ?? DEFAULT_DIAGNOSTIC_LIMITS['route-lookup'].defaultTimeoutMs;
  const cmds = buildRouteLookupCommands({ target: p.target, arp: p.arp === true });
  let r: ExecResult;
  try {
    r = await backend.exec(cmds.route, timeoutMs + 5_000);
  } catch (err) {
    if (err instanceof SshTimeoutError) {
      return { target: p.target, route: null, arp: [], error: 'timed out' };
    }
    throw err; // connect/auth/host-key/etc. → 502 in the route layer
  }
  const route = parseIpRouteGetOutput(r.stdout);
  let arp: DiagnosticsRouteLookupResult['arp'] = [];
  if (cmds.neigh !== null) {
    try {
      const nr = await backend.exec(cmds.neigh, 5_000);
      if (nr.code === 0) arp = parseIpNeighOutput(nr.stdout);
    } catch {
      /* best effort — the route answer stands on its own */
    }
  }
  if (r.code !== 0) {
    return { target: p.target, route, arp, error: r.stderr.trim() || `ip route get failed (exit ${r.code})` };
  }
  return { target: p.target, route, arp };
}