/**
 * Diagnostics HTTP routes (Task 2 + Task 3): POST /diagnostics/<type> for the
 * six test types this plugin serves — capture is mounted through the same
 * `registerDiagnosticsRoutes(app, deps)` entry point as the other five.
 *
 * HTTP semantics (diagnostics contract):
 *   - validation / missing-credential failures → 400 `{ error }`, BEFORE any
 *     SSH call (credentials are checked up front so a misrouted request never
 *     touches the device);
 *   - a diagnostic that ran and failed (non-zero exit, missing tool, timeout)
 *     → 200 with `error` set in the typed result — a diagnostic that ran is a
 *     successful diagnostic call (matches the ICMP plugin's contract);
 *   - transport-level failures (SSH connect refused/auth/host-key) → 502
 *     `{ error }`.
 *
 * Request envelope: `{ managementAddress, credentials, …params, limits? }` —
 * same shape as POST /probe (see src/index.ts).
 */

import type { Express, Request } from 'express';
import {
  hostFromAddress,
  resolveSshCredentials,
  resolveSshPort,
  validateDiagnosticsRequest,
  type DiagnosticsTestType,
} from '@unm/plugin-sdk';
import type { SshBackend } from '../client/sshClient';
import { runCapture, type CaptureSftpSession } from './capture';
import { captureFilterProblem } from './commands';
import { runDnsCheck, runPing, runPortCheck, runRouteLookup, runTraceroute, type DiagnosticsExecBackend } from './runners';

export type { DiagnosticsExecBackend };

/** The six test types this plugin serves (Task 2's five + Task 3's capture). */
export const DIAGNOSTICS_TYPES: readonly DiagnosticsTestType[] = ['ping', 'port-check', 'traceroute', 'dns-check', 'route-lookup', 'capture'];

export interface DiagnosticsRouteDeps {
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
  ): Promise<SshBackend | DiagnosticsExecBackend | undefined>;
  /**
   * Optional: effective plugin settings for one request (readSettings). Used
   * to honour the per-plugin `sshPort` option, same as POST /probe.
   */
  settingsFor?(req: Request): Record<string, unknown>;
  /**
   * Optional (Task 3): resolves an SFTP session for fetching the captured
   * pcap bytes — the same SDK SFTP pool POST /filesystem uses (wired in
   * src/index.ts). Returns undefined when the assignment carries no usable
   * credentials (→ 400, no SSH call). Without it /diagnostics/capture cannot
   * run (→ 500, internal wiring error).
   */
  sftpFor?(
    host: string,
    port: number,
    credentials: Record<string, unknown>,
    settings?: Record<string, unknown>,
  ): Promise<CaptureSftpSession | undefined>;
}

interface HandlerOutcome {
  status: number;
  body: unknown;
}

/** Pure request → outcome pipeline; the express handler below is thin glue. */
export async function handleDiagnosticsRequest(
  type: DiagnosticsTestType,
  body: unknown,
  deps: DiagnosticsRouteDeps,
  settings?: Record<string, unknown>,
): Promise<HandlerOutcome> {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { status: 400, body: { error: `${type}: request body must be a JSON object` } };
  }
  const envelope = body as Record<string, unknown>;

  // 1. Param validation (SDK shared validator — injection allowlist, ranges,
  //    defaults). Runs BEFORE credentials so a bad request never touches SSH.
  const limits =
    envelope.limits && typeof envelope.limits === 'object' && !Array.isArray(envelope.limits)
      ? (envelope.limits as Record<string, number>)
      : undefined;
  const validated = validateDiagnosticsRequest(type, envelope, limits);
  if (!validated.ok) {
    return { status: 400, body: { error: validated.error } };
  }
  const params = validated.params as Record<string, unknown>;

  // 1b. Capture-only filter-shape guard (leading '-' / control characters —
  //     the SDK validator deliberately does NOT restrict filter characters;
  //     see commands.ts `captureFilterProblem`). A client-input problem →
  //     400 before any SSH call. shQuote in the builder stays the shell-
  //     injection barrier for everything else.
  if (type === 'capture') {
    const problem = captureFilterProblem(params.filter as string);
    if (problem) {
      return { status: 400, body: { error: `invalid capture filter: ${problem}` } };
    }
  }

  // 2. Device target + credentials — 400 BEFORE any SSH call.
  const managementAddress = typeof envelope.managementAddress === 'string' ? envelope.managementAddress : '';
  const host = hostFromAddress(managementAddress);
  if (!host) {
    return { status: 400, body: { error: `unparseable managementAddress ${JSON.stringify(managementAddress)}` } };
  }
  const credentials = (envelope.credentials && typeof envelope.credentials === 'object' && !Array.isArray(envelope.credentials)
    ? envelope.credentials
    : {}) as Record<string, unknown>;
  if (!resolveSshCredentials(credentials)) {
    return { status: 400, body: { error: 'credentials required' } };
  }
  // Port: the per-plugin `sshPort` setting wins (same as POST /probe); an
  // explicit envelope `sshPort` is the fallback; 22 otherwise.
  const port = resolveSshPort(settings?.sshPort ?? envelope.sshPort);
  const backend = await deps.backendFor(host, port, credentials, settings);
  if (!backend) {
    return { status: 400, body: { error: 'credentials required' } };
  }

  // 3. Run the diagnostic. Device-side failures are folded into the typed
  //    result by the runners; anything that escapes is transport-level → 502.
  try {
    if (type === 'capture') {
      // Capture is the one type that also needs the SFTP side channel (the
      // pcap fetch); resolved here so a wiring/credential problem still maps
      // to 400/500. A transport problem that ESCAPES runCapture (SSH
      // connect/auth/host-key) becomes 502 below; an SFTP FETCH failure does
      // NOT — runCapture folds it into a 200 result with `error`, since the
      // capture and summary already succeeded and a bare 502 would discard
      // them.
      if (!deps.sftpFor) {
        return { status: 500, body: { error: 'capture: this plugin instance has no SFTP wiring' } };
      }
      const sftp = await deps.sftpFor(host, port, credentials, settings);
      if (!sftp) {
        return { status: 400, body: { error: 'credentials required' } };
      }
      const sshCreds = resolveSshCredentials(credentials);
      if (!sshCreds) {
        return { status: 400, body: { error: 'credentials required' } };
      }
      const result = await runCapture(backend, sftp, sshCreds, {
        filter: params.filter as string,
        ...(params.interface !== undefined ? { interface: params.interface as string } : {}),
        ...(params.durationMs !== undefined ? { durationMs: params.durationMs as number } : {}),
        ...(params.maxPackets !== undefined ? { maxPackets: params.maxPackets as number } : {}),
        ...(params.maxBytes !== undefined ? { maxBytes: params.maxBytes as number } : {}),
      });
      return { status: 200, body: result };
    }
    const result = await runOne(type, backend, params);
    return { status: 200, body: result };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return { status: 502, body: { error: message } };
  }
}

async function runOne(type: DiagnosticsTestType, backend: DiagnosticsExecBackend, params: Record<string, unknown>): Promise<unknown> {
  switch (type) {
    case 'ping':
      return runPing(backend, {
        host: params.host as string,
        count: params.count as number,
        timeoutMs: params.timeoutMs as number,
      });
    case 'port-check':
      return runPortCheck(backend, {
        host: params.host as string,
        port: params.port as number,
        protocol: (params.protocol as 'tcp' | 'udp') ?? 'tcp',
        timeoutMs: params.timeoutMs as number,
      });
    case 'traceroute':
      return runTraceroute(backend, {
        target: params.target as string,
        maxHops: params.maxHops as number,
        timeoutMs: params.timeoutMs as number,
      });
    case 'dns-check':
      return runDnsCheck(backend, {
        name: params.name as string,
        ...(params.server !== undefined ? { server: params.server as string } : {}),
        timeoutMs: params.timeoutMs as number,
      });
    case 'route-lookup':
      return runRouteLookup(backend, {
        target: params.target as string,
        ...(params.arp !== undefined ? { arp: params.arp as boolean } : {}),
      });
    default:
      // 'capture' is dispatched above (it needs the SFTP side channel); this
      // default keeps the switch exhaustive-safe for any future type.
      throw new Error(`diagnostics type "${type}" is not served by this plugin`);
  }
}

/** Mounts POST /diagnostics/<type> for every type in DIAGNOSTICS_TYPES. */
export function registerDiagnosticsRoutes(app: Express, deps: DiagnosticsRouteDeps): void {
  for (const type of DIAGNOSTICS_TYPES) {
    app.post(`/diagnostics/${type}`, (req, res) => {
      const settings = deps.settingsFor ? deps.settingsFor(req) : undefined;
      handleDiagnosticsRequest(type, req.body, deps, settings)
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
  }
}