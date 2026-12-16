/**
 * @unm/plugin-sdk — device-originated network diagnostics (capability
 * 'diagnostics').
 *
 * Typed contract for running network tests FROM a managed device (the device
 * is the vantage point): ping, TCP/UDP port checks, traceroute, DNS checks,
 * route/ARP lookups, and packet captures. Plugins that advertise the
 * 'diagnostics' capability serve POST /diagnostics/<type> and describe their
 * supported test types + hard limits in the `diagnostics` block of /discover
 * (PluginDiagnosticsDescriptor); the API validates every request against
 * those limits before forwarding (validateDiagnosticsRequest below is the
 * shared implementation the plugins and the API both use).
 *
 * This module is PURE CONTRACT + PURE LOGIC: no exec, no network, no
 * child_process — so it is unit-testable as-is and safe to import from the
 * API side. Result shapes are persisted verbatim by the API; keep them
 * JSON-serializable and stable.
 */

// ---------------------------------------------------------------------------
// Test types + request params (params only; the plugin envelope adds
// credentials/limits around them)
// ---------------------------------------------------------------------------

export type DiagnosticsTestType = 'ping' | 'port-check' | 'traceroute' | 'dns-check' | 'route-lookup' | 'capture';

export interface DiagnosticsPingParams { host: string; count?: number; timeoutMs?: number }
export interface DiagnosticsPortCheckParams { host: string; port: number; protocol?: 'tcp' | 'udp'; timeoutMs?: number }
export interface DiagnosticsTracerouteParams { target: string; maxHops?: number; timeoutMs?: number }
export interface DiagnosticsDnsCheckParams { name: string; server?: string; timeoutMs?: number }
export interface DiagnosticsRouteLookupParams { target: string; arp?: boolean }
export interface DiagnosticsCaptureParams { filter: string; interface?: string; durationMs?: number; maxPackets?: number; maxBytes?: number }

// ---------------------------------------------------------------------------
// Results (persisted verbatim by the API — keep JSON-serializable & stable)
// ---------------------------------------------------------------------------

export interface DiagnosticsPingResult { reachable: boolean; avgMs: number | null; jitterMs: number | null; lossPercent: number; sent: number; received: number; error?: string }
export interface DiagnosticsPortCheckResult { host: string; port: number; protocol: 'tcp' | 'udp'; open: boolean; latencyMs: number | null; error?: string }
export interface DiagnosticsTracerouteResult { target: string; completed: boolean; hops: DiagnosticsTracerouteHop[]; error?: string }
export interface DiagnosticsTracerouteHop { hop: number; ip: string | null; rttMs: [number, number, number] | null } // null = timed out (*)
export interface DiagnosticsDnsCheckResult { name: string; addresses: string[]; serversUsed: string[]; latencyMs: number | null; error?: string }
export interface DiagnosticsRouteLookupResult { target: string; route: { interface?: string; gateway?: string; source?: string } | null; arp: { ip: string; mac: string | null; interface?: string }[]; error?: string }
export interface DiagnosticsCaptureSummary { packetCount: number; byteCount: number; durationMs: number; filter: string; truncated: boolean; topTalkers: { ip: string; count: number }[]; protocols: { proto: string; count: number }[] }
export interface DiagnosticsCaptureResult { summary: DiagnosticsCaptureSummary; pcapBase64: string; error?: string }

// ---------------------------------------------------------------------------
// Default hard limits
// ---------------------------------------------------------------------------

/**
 * Default hard limits per test type. Plugins advertise (possibly stricter or
 * looser) values in the `limits` block of their /discover `diagnostics`
 * descriptor; the API validates request params against the EFFECTIVE limits
 * before forwarding. `defaultTimeoutMs` is the timeout applied when a request
 * omits one — it is not a cap.
 */
export const DEFAULT_DIAGNOSTIC_LIMITS: Record<DiagnosticsTestType, { maxCount?: number; maxHops?: number; maxPort?: number; maxDurationMs?: number; maxPackets?: number; maxBytes?: number; defaultTimeoutMs: number }> = {
  ping: { maxCount: 20, defaultTimeoutMs: 30000 },
  'port-check': { maxPort: 65535, defaultTimeoutMs: 10000 },
  traceroute: { maxHops: 30, defaultTimeoutMs: 60000 },
  'dns-check': { defaultTimeoutMs: 15000 },
  'route-lookup': { defaultTimeoutMs: 10000 },
  capture: { maxDurationMs: 60000, maxPackets: 20000, maxBytes: 10485760, defaultTimeoutMs: 60000 },
};

// ---------------------------------------------------------------------------
// Descriptor advertised in /discover
// ---------------------------------------------------------------------------

export interface PluginDiagnosticsDescriptor {
  types: DiagnosticsTestType[];
  limits?: Partial<Record<DiagnosticsTestType, Partial<typeof DEFAULT_DIAGNOSTIC_LIMITS[DiagnosticsTestType]>>>;
}

// ---------------------------------------------------------------------------
// Request validation (shared pure helper)
// ---------------------------------------------------------------------------

/**
 * Allowlist for host/target/name/server/interface values: hostnames, IPv4/IPv6
 * literals (bracketed or bare), and host:port shapes. Anything outside it —
 * shell metacharacters, whitespace, quotes, control chars — is rejected
 * outright. These values get interpolated into device-side commands, so this
 * allowlist IS the command-injection guard; never relax it to "sanitize".
 */
const SAFE_VALUE_RE = /^[A-Za-z0-9._:@\-[\]]+$/;

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/** Validate a hostname-like value; returns an error message, or null when OK. */
function checkSafeValue(field: string, value: unknown): string | null {
  if (typeof value !== 'string' || value.length === 0) {
    return `${field} is required and must be a non-empty string`;
  }
  if (!SAFE_VALUE_RE.test(value)) {
    return `${field} contains characters outside the allowed set [A-Za-z0-9._:@-[]] (command-injection guard)`;
  }
  return null;
}

/** Validate an integer within [min, max]; returns an error message, or null when OK. */
function checkIntRange(field: string, value: unknown, min: number, max: number): string | null {
  if (typeof value !== 'number' || !Number.isInteger(value)) {
    return `${field} must be an integer`;
  }
  if (value < min || value > max) {
    return `${field} must be between ${min} and ${max} (got ${value})`;
  }
  return null;
}

/** Validate a positive finite timeout in ms; returns an error message, or null when OK. */
function checkTimeout(field: string, value: unknown): string | null {
  if (typeof value !== 'number' || !Number.isFinite(value) || value <= 0) {
    return `${field} must be a positive number of milliseconds`;
  }
  return null;
}

/**
 * Validate + normalize one diagnostics request. `limits` carries the EFFECTIVE
 * per-type limits (descriptor overrides merged over DEFAULT_DIAGNOSTIC_LIMITS)
 * as a flat record of numeric caps; unknown keys are ignored.
 *
 * Out-of-range numeric params are REJECTED with a descriptive error — never
 * silently clamped. The single exception (per the diagnostics design): an
 * oversize capture `maxBytes` is accepted here and enforced at capture time by
 * keeping the captured file and marking `summary.truncated: true`.
 *
 * On success returns the normalized params with defaults applied (ping `count`
 * 4, traceroute `maxHops` 30, `timeoutMs` = the type's defaultTimeoutMs,
 * port-check `protocol` 'tcp', capture `filter` trimmed).
 */
export function validateDiagnosticsRequest(
  type: DiagnosticsTestType,
  params: unknown,
  limits?: Record<string, number>
): { ok: true; params: any } | { ok: false; error: string } {
  if (!isRecord(params)) {
    return { ok: false, error: `${type}: params must be a plain object` };
  }
  const p = params;
  const eff = { ...DEFAULT_DIAGNOSTIC_LIMITS[type], ...(limits ?? {}) };
  const fail = (msg: string): { ok: false; error: string } => ({ ok: false, error: `${type}: ${msg}` });

  switch (type) {
    case 'ping': {
      const hostErr = checkSafeValue('host', p.host);
      if (hostErr) return fail(hostErr);
      if (p.count !== undefined) {
        const e = checkIntRange('count', p.count, 1, eff.maxCount ?? 20);
        if (e) return fail(e);
      }
      if (p.timeoutMs !== undefined) {
        const e = checkTimeout('timeoutMs', p.timeoutMs);
        if (e) return fail(e);
      }
      return { ok: true, params: { host: p.host, count: p.count ?? 4, timeoutMs: p.timeoutMs ?? eff.defaultTimeoutMs } };
    }
    case 'port-check': {
      const hostErr = checkSafeValue('host', p.host);
      if (hostErr) return fail(hostErr);
      const maxPort = Math.min(65535, eff.maxPort ?? 65535);
      const portErr =
        p.port === undefined
          ? 'port is required and must be an integer between 1 and 65535'
          : checkIntRange('port', p.port, 1, maxPort);
      if (portErr) return fail(portErr);
      if (p.protocol !== undefined && p.protocol !== 'tcp' && p.protocol !== 'udp') {
        return fail("protocol must be 'tcp' or 'udp'");
      }
      if (p.timeoutMs !== undefined) {
        const e = checkTimeout('timeoutMs', p.timeoutMs);
        if (e) return fail(e);
      }
      return {
        ok: true,
        params: { host: p.host, port: p.port, protocol: p.protocol ?? 'tcp', timeoutMs: p.timeoutMs ?? eff.defaultTimeoutMs },
      };
    }
    case 'traceroute': {
      const targetErr = checkSafeValue('target', p.target);
      if (targetErr) return fail(targetErr);
      if (p.maxHops !== undefined) {
        const e = checkIntRange('maxHops', p.maxHops, 1, eff.maxHops ?? 30);
        if (e) return fail(e);
      }
      if (p.timeoutMs !== undefined) {
        const e = checkTimeout('timeoutMs', p.timeoutMs);
        if (e) return fail(e);
      }
      return { ok: true, params: { target: p.target, maxHops: p.maxHops ?? 30, timeoutMs: p.timeoutMs ?? eff.defaultTimeoutMs } };
    }
    case 'dns-check': {
      const nameErr = checkSafeValue('name', p.name);
      if (nameErr) return fail(nameErr);
      if (p.server !== undefined) {
        const e = checkSafeValue('server', p.server);
        if (e) return fail(e);
      }
      if (p.timeoutMs !== undefined) {
        const e = checkTimeout('timeoutMs', p.timeoutMs);
        if (e) return fail(e);
      }
      return {
        ok: true,
        params: { name: p.name, ...(p.server !== undefined ? { server: p.server } : {}), timeoutMs: p.timeoutMs ?? eff.defaultTimeoutMs },
      };
    }
    case 'route-lookup': {
      const targetErr = checkSafeValue('target', p.target);
      if (targetErr) return fail(targetErr);
      if (p.arp !== undefined && typeof p.arp !== 'boolean') {
        return fail('arp must be a boolean');
      }
      return { ok: true, params: { target: p.target, ...(p.arp !== undefined ? { arp: p.arp } : {}) } };
    }
    case 'capture': {
      if (typeof p.filter !== 'string' || p.filter.trim().length === 0) {
        return fail('filter is required and must be a non-empty BPF filter expression');
      }
      if (p.interface !== undefined) {
        const e = checkSafeValue('interface', p.interface);
        if (e) return fail(e);
      }
      if (p.durationMs !== undefined) {
        const e = checkIntRange('durationMs', p.durationMs, 1, eff.maxDurationMs ?? 60000);
        if (e) return fail(e);
      }
      if (p.maxPackets !== undefined) {
        const e = checkIntRange('maxPackets', p.maxPackets, 1, eff.maxPackets ?? 20000);
        if (e) return fail(e);
      }
      // maxBytes is deliberately NOT capped here: an oversize maxBytes keeps
      // the captured file and marks summary.truncated (runtime enforcement per
      // the diagnostics design) — only the value's shape is validated.
      if (p.maxBytes !== undefined && (typeof p.maxBytes !== 'number' || !Number.isFinite(p.maxBytes) || p.maxBytes <= 0)) {
        return fail('maxBytes must be a positive number of bytes');
      }
      return {
        ok: true,
        params: {
          filter: (p.filter as string).trim(),
          ...(p.interface !== undefined ? { interface: p.interface } : {}),
          ...(p.durationMs !== undefined ? { durationMs: p.durationMs } : {}),
          ...(p.maxPackets !== undefined ? { maxPackets: p.maxPackets } : {}),
          ...(p.maxBytes !== undefined ? { maxBytes: p.maxBytes } : {}),
        },
      };
    }
    default:
      return fail(`unknown diagnostics test type "${String(type)}"`);
  }
}

// ---------------------------------------------------------------------------
// Shared ping-output parser (pure)
// ---------------------------------------------------------------------------

function round2(n: number): number {
  return Math.round(n * 100) / 100;
}

/**
 * Parse the stdout of an iputils/GNU `ping -c <count>` run into a
 * DiagnosticsPingResult. Pure function over text — no exec, no child_process.
 *
 * Ported from plugins/icmp/src/ping.ts (the icmp plugin keeps its own copy for
 * now; unifying the two is a later cleanup, NOT part of the diagnostics plan).
 * Semantics:
 *   - per-reply "time=NN.N ms" lines feed avg (mean) and jitter (population
 *     standard deviation, only with ≥ 2 samples);
 *   - the summary line ("4 packets transmitted, 2 received, 50% packet loss")
 *     feeds sent/received/lossPercent — so an exit-code-1 run WITH partial
 *     output is still a valid measurement (reachable whenever anything came
 *     back); lossPercent falls back to (sent-received)/sent when the summary
 *     omits it;
 *   - with no summary line at all, sent falls back to `count` and received to
 *     the number of RTT samples.
 */
export function parsePingOutput(stdout: string, count: number): DiagnosticsPingResult {
  // Per-reply RTT samples: "64 bytes from ... icmp_seq=1 ttl=64 time=12.3 ms"
  const rttValues: number[] = [];
  for (const m of stdout.matchAll(/time[=<]\s*([0-9]+(?:\.[0-9]+)?)\s*ms/g)) {
    const v = Number(m[1]);
    if (Number.isFinite(v)) rttValues.push(v);
  }

  // Summary line: "4 packets transmitted, 3 received, 25.0% packet loss"
  let sent = count;
  let received = rttValues.length;
  let lossPercent = 100;
  const summary = stdout.match(/(\d+)\s+packets?\s+transmitted,\s*(\d+)\s+(?:\(.*?,\s*)?received(?:,|\s)/);
  if (summary) {
    sent = Number(summary[1]) || count;
    received = Number(summary[2]);
  }
  const lossMatch = stdout.match(/([0-9]+(?:\.[0-9]+)?)\s*%\s+packet\s+loss/);
  if (lossMatch) {
    lossPercent = Number(lossMatch[1]);
  } else if (sent > 0) {
    lossPercent = Math.round(((sent - received) / sent) * 1000) / 10;
  }

  const avgMs = rttValues.length > 0 ? round2(rttValues.reduce((a, b) => a + b, 0) / rttValues.length) : null;
  let jitterMs: number | null = null;
  if (rttValues.length >= 2 && avgMs !== null) {
    const variance = rttValues.reduce((acc, v) => acc + (v - avgMs) ** 2, 0) / rttValues.length;
    jitterMs = round2(Math.sqrt(variance));
  }

  return {
    reachable: received > 0,
    avgMs,
    jitterMs,
    lossPercent: Math.min(100, Math.max(0, lossPercent)),
    sent,
    received,
  };
}