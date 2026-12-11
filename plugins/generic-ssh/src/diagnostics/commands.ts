/**
 * Command builders for device-originated network diagnostics (Task 2).
 *
 * Pure string builders — the security boundary for what runs on the device.
 * Every dynamic value goes through the SDK's `shQuote` (defence in depth on
 * top of the SDK request validator's allowlist); `buildPortCheckCommand`
 * additionally refuses unsafe hosts/ports outright, so a malformed value can
 * never reach the SSH layer even if validation were bypassed.
 *
 * Command shapes are pinned by commands.test.ts and mirror the tools shipped
 * with mainstream Linux distributions (iputils ping, coreutils timeout, BIND
 * dig, iproute2 ip, glibc getent).
 */

import { shQuote } from '@unm/plugin-sdk';

/** Same allowlist the SDK request validator enforces (diagnostics.ts). */
const SAFE_VALUE_RE = /^[A-Za-z0-9._:@\-\[\]]+$/;

export interface PingCommandParams {
  host: string;
  count: number;
  timeoutMs: number;
}

export interface PortCheckCommandParams {
  host: string;
  port: number;
  protocol?: 'tcp' | 'udp';
  timeoutMs: number;
}

export interface TracerouteCommandParams {
  target: string;
  maxHops: number;
  timeoutMs: number;
}

export interface DnsCheckCommandParams {
  name: string;
  tool: 'dig' | 'getent';
  server?: string;
}

export interface RouteLookupCommands {
  route: string;
  neigh: string | null;
}

export interface RouteLookupCommandParams {
  target: string;
  arp?: boolean;
}

/** Whole-command budget in seconds, clamped to >= 1 (the tools' own floor). */
function budgetSec(timeoutMs: number): number {
  return Math.max(1, Math.ceil(timeoutMs / 1000));
}

/**
 * Defence in depth: the SDK validator already rejects these upstream, but the
 * builders refuse too, so a caller that skipped validation cannot inject.
 */
function assertSafeHost(host: string): void {
  if (typeof host !== 'string' || !SAFE_VALUE_RE.test(host)) {
    throw new Error(`invalid host for port-check: refusing ${JSON.stringify(host)} (command-injection guard)`);
  }
}

function assertSafePort(port: number): void {
  if (typeof port !== 'number' || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`invalid port for port-check: ${JSON.stringify(port)} — must be an integer between 1 and 65535`);
  }
}

/**
 * iputils ping, same shape the icmp plugin uses:
 * `ping -c <count> -W <sec> <host>` — `-W` is the per-reply wait; even a
 * sub-second budget waits at least 1 s (ping's own floor).
 */
export function buildPingCommand(p: PingCommandParams): string {
  return `ping -c ${p.count} -W ${budgetSec(p.timeoutMs)} ${shQuote(p.host)}`;
}

/**
 * TCP: `timeout <sec> bash -c 'exec 3<>/dev/tcp/<host>/<port>'` — the whole
 * script is single-quoted for `bash -c`; exit 0 = open.
 * UDP: `timeout <sec> nc -z -u -w <sec> <host> <port>` — best effort, since
 * UDP is connectionless (documented caveat, spec §7).
 */
export function buildPortCheckCommand(p: PortCheckCommandParams): string {
  assertSafeHost(p.host);
  assertSafePort(p.port);
  const sec = budgetSec(p.timeoutMs);
  const protocol = p.protocol ?? 'tcp';
  if (protocol === 'udp') {
    return `timeout ${sec} nc -z -u -w ${sec} ${shQuote(p.host)} ${p.port}`;
  }
  return `timeout ${sec} bash -c ${shQuote(`exec 3<>/dev/tcp/${p.host}/${p.port}`)}`;
}

/**
 * `timeout <wrapper> traceroute -n -q 1 -w <perHop> -m <maxHops> <target>`.
 * The per-hop wait splits the request budget across the hop count (clamped to
 * >= 1 s); the outer `timeout` bounds the whole run.
 */
export function buildTracerouteCommand(p: TracerouteCommandParams): string {
  const wrapperSec = budgetSec(p.timeoutMs);
  const perHopSec = Math.max(1, Math.ceil(p.timeoutMs / Math.max(1, p.maxHops) / 1000));
  return `timeout ${wrapperSec} traceroute -n -q 1 -w ${perHopSec} -m ${p.maxHops} ${shQuote(p.target)}`;
}

/**
 * dig with the pinned flags (`+noall +answer +stats` — answer lines plus the
 * SERVER/stats trailer only), or the `getent ahostsv4` fallback for devices
 * without the BIND tools.
 */
export function buildDnsCheckCommand(p: DnsCheckCommandParams): string {
  if (p.tool === 'getent') {
    return `getent ahostsv4 ${shQuote(p.name)}`;
  }
  const server = p.server ? `@${shQuote(p.server)} ` : '';
  return `dig ${server}${shQuote(p.name)} +noall +answer +stats`;
}

/**
 * `ip route get <target>` plus — when `arp` is asked for —
 * `ip neigh show <target>`. The neigh probe is best effort: an empty or
 * failing ARP table is a valid answer, not an error.
 */
export function buildRouteLookupCommands(p: RouteLookupCommandParams): RouteLookupCommands {
  return {
    route: `ip route get ${shQuote(p.target)}`,
    neigh: p.arp === true ? `ip neigh show ${shQuote(p.target)}` : null,
  };
}

// --- capture (Task 3) ----------------------------------------------------------------------------

export interface CaptureCommandParams {
  /** BPF filter — free-form; see `captureFilterProblem` for the guard rules. */
  filter: string;
  /** Capture interface; defaults to 'any'. Validator-allowlisted + shQuoted. */
  interface?: string;
  /** Capture window; drives the device-side `timeout` wrapper (ceil → seconds). */
  durationMs: number;
  /** tcpdump -c packet cap. */
  maxPackets: number;
  /** Plugin-generated device temp path (`/tmp/unm-capture-<uuid>.pcap`). */
  tmpPath: string;
}

/**
 * Filter-shape guard — the decided defence-in-depth for the free-form BPF
 * filter (the SDK validator only enforces non-empty-after-trim, by design).
 *
 * DECISION: `shQuote` alone IS sufficient against SHELL injection — POSIX
 * single-quote wrapping turns the filter into one opaque argv token, so no
 * metacharacter (`;`, `|`, `$(`, backtick, quote) can ever reach the shell;
 * the `'; rm -rf /` case is pinned in capture.test.ts against the exact
 * command string. What shQuote does NOT protect against, and this guard
 * refuses instead:
 *   1. tcpdump OPTION injection — a filter starting with '-' would be parsed
 *      as a tcpdump option by the device binary (shell quoting is invisible
 *      to argv parsing). BPF expressions never legitimately start with '-',
 *      so refuse it.
 *   2. Control characters (NUL/newline/DEL …) — meaningless in a BPF filter
 *      and unsafe inside an SSH exec channel string. Refuse them.
 * No broader character allowlist is applied: legitimate BPF needs spaces,
 * parens, dots and comparison operators, which SAFE_VALUE_RE would reject.
 *
 * The route enforces this as a 400 BEFORE any SSH call; `buildCaptureCommand`
 * re-asserts it (house defence-in-depth pattern, cf. `assertSafeHost`).
 * Returns a human-readable problem description, or null when acceptable.
 */
export function captureFilterProblem(filter: string): string | null {
  if (typeof filter !== 'string' || filter.trim().length === 0) {
    return 'filter is required and must be a non-empty BPF expression';
  }
  if (filter.startsWith('-')) {
    return 'filter must not start with "-" (tcpdump option-injection guard)';
  }
  if (/[\x00-\x1f\x7f]/.test(filter)) {
    return 'filter must not contain control characters (SSH channel-safety guard)';
  }
  return null;
}

function assertSafeCaptureFilter(filter: string): void {
  const problem = captureFilterProblem(filter);
  if (problem) {
    throw new Error(`invalid capture filter: ${problem}`);
  }
}

/**
 * The pinned capture command (task-3 brief): the device-side `timeout`
 * wrapper bounds the window even if the SSH channel stalls; `-s 0` snapshots
 * whole packets; the filter is the LAST token, shQuoted, so it can only ever
 * be the BPF expression.
 */
export function buildCaptureCommand(p: CaptureCommandParams): string {
  assertSafeCaptureFilter(p.filter);
  // Defence in depth (validator-checked upstream; re-asserted here like
  // assertSafeHost): every interpolated value must be a plain number/token.
  if (!Number.isInteger(p.maxPackets) || p.maxPackets < 1) {
    throw new Error(`invalid capture maxPackets: ${JSON.stringify(p.maxPackets)} — must be a positive integer (command-injection guard)`);
  }
  if (!Number.isFinite(p.durationMs) || p.durationMs <= 0) {
    throw new Error(`invalid capture durationMs: ${JSON.stringify(p.durationMs)} — must be a positive number (command-injection guard)`);
  }
  if (p.interface !== undefined && !SAFE_VALUE_RE.test(p.interface)) {
    throw new Error(`invalid capture interface: ${JSON.stringify(p.interface)} — outside the allowed set (command-injection guard)`);
  }
  const iface = shQuote(p.interface ?? 'any');
  return `timeout ${budgetSec(p.durationMs)} tcpdump -s 0 -c ${p.maxPackets} -i ${iface} -w ${shQuote(p.tmpPath)} ${shQuote(p.filter)}`;
}

/** Exact byte size of the capture file (`stat -c %s` — coreutils + busybox). */
export function buildCaptureSizeCommand(tmpPath: string): string {
  return `stat -c %s ${shQuote(tmpPath)}`;
}

/**
 * Bound on the summary pass's text window. A full `tcpdump -r` text dump of a
 * 10 MiB-class pcap is many MiB over SSH; 2 MiB covers the default 20k-packet
 * capture at ~100 B/line. packetCount/topTalkers/protocols are best-effort
 * over the scanned prefix; byteCount (stat) and the pcap itself are exact.
 */
export const CAPTURE_SUMMARY_TEXT_CAP_BYTES = 2 * 1024 * 1024;

/** Best-effort summary pass: text dump of the capture, bounded, stderr dropped. */
export function buildCaptureSummaryCommand(tmpPath: string): string {
  return `tcpdump -nn -r ${shQuote(tmpPath)} 2>/dev/null | head -c ${CAPTURE_SUMMARY_TEXT_CAP_BYTES}`;
}

/** Temp-file cleanup — runs on EVERY exit path (never leave artifacts behind). */
export function buildCaptureCleanupCommand(tmpPath: string): string {
  return `rm -f ${shQuote(tmpPath)}`;
}