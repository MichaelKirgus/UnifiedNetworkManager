/**
 * Diagnostics HTTP routes (Task 5): POST /diagnostics/<type> for the six test
 * types this plugin serves — the appliance is the vantage point and every
 * result is a typed SDK shape.
 *
 * HTTP semantics (diagnostics contract — mirrors plugins/generic-ssh):
 *   - validation / missing-credential failures → 400 `{ error }`, BEFORE any
 *     device call (a bad request never touches the appliance);
 *   - a diagnostic that ran and failed on the device (JobError, unrecognisable
 *     payload) → 200 with `error` set in the typed result — a diagnostic that
 *     ran is a successful diagnostic call;
 *   - transport-level failures (axios throws, certificate pinning) → 502
 *     `{ error }`.
 *
 * Request envelope (sent by the API's diagnostics broker):
 *   `{ …params, managementAddress, credentials: { apiKey, apiSecret, … }, limits? }`
 * — the same shape POST /monitoring receives. `credentials` carries the
 * assignment's decrypted fields (plus an ignorable `slots` sub-object); the
 * legacy top-level placement (cf. POST /config) is accepted as a fallback.
 * Transport/ports are NOT in the envelope — the wired client factory derives
 * them from the request's settings header exactly like POST /monitoring, and
 * runs the certificate-pinning guard BEFORE any credentials are transmitted.
 *
 * Timeout budget: the routes add NO timeout of their own — each runner owns
 * its budget (ping deadline default 30 s, capture window ≤ 30 s + ZIP
 * download, sync probes 10–15 s) and the broker allows the SDK's
 * defaultTimeoutMs + 10 s. A route-level cap shorter than a runner's budget
 * would make the routes the bottleneck (plan ruling, Task 5).
 */

import type { AxiosInstance } from 'axios';
import type { Express, Request } from 'express';
import { validateDiagnosticsRequest, type DiagnosticsTestType } from '@unm/plugin-sdk';
import type { OpnsenseCredentials as OpnsenseDeviceApi } from '../client/http';
import { runCapture, CaptureValidationError } from './capture';
import { translateCaptureFilter } from './filter';
import { JobError } from './jobs';
import { runDnsCheck, runPing, runPortCheck, runRouteLookup, runTraceroute } from './probes';

/** The six test types this plugin serves (descriptor order = manifest order). */
export const DIAGNOSTICS_TYPES: readonly DiagnosticsTestType[] = [
  'ping',
  'port-check',
  'traceroute',
  'dns-check',
  'route-lookup',
  'capture',
];

export interface DiagnosticsClientOptions {
  /**
   * The incoming HTTP request — the wired factory reads the settings header
   * (transport/ports) from it and runs the certificate-pinning guard BEFORE
   * any credentials are transmitted, exactly like POST /monitoring.
   */
  req?: Request;
}

export interface DiagnosticsRouteDeps {
  /**
   * Resolves the axios client for one request — the exact client-creation
   * path POST /monitoring uses (settings-derived transport/ports, pinning
   * guard, then createClient). Throws (transport/pinning) → the route maps
   * them to 502. Injected so tests can fake it.
   */
  clientFor(
    managementAddress: string,
    credentials: OpnsenseDeviceApi,
    options?: DiagnosticsClientOptions,
  ): Promise<AxiosInstance>;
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
  req?: Request,
): Promise<HandlerOutcome> {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return { status: 400, body: { error: `${type}: request body must be a JSON object` } };
  }
  const envelope = body as Record<string, unknown>;

  // 1. Param validation (SDK shared validator — injection allowlist, ranges,
  //    defaults). Runs BEFORE credentials so a bad request never touches the
  //    device. The broker sends its effective limits; absent → SDK defaults.
  const limits =
    envelope.limits && typeof envelope.limits === 'object' && !Array.isArray(envelope.limits)
      ? (envelope.limits as Record<string, number>)
      : undefined;
  const validated = validateDiagnosticsRequest(type, envelope, limits);
  if (!validated.ok) {
    return { status: 400, body: { error: validated.error } };
  }
  const params = validated.params as Record<string, unknown>;

  // 2. OPNsense-specific guards — all BEFORE any device call.
  // R-T3: the firmware portprobe runs `nc` TCP-only; never probe TCP and lie
  // about a udp check (the runner answers udp as defence in depth, but the
  // 400 shape is the contract).
  if (type === 'port-check' && params.protocol === 'udp') {
    return { status: 400, body: { error: 'OPNsense portprobe is TCP-only' } };
  }
  if (type === 'capture') {
    // The runner re-validates the filter (CaptureValidationError → 400 as
    // well); the pre-check here gives the 400 shape before any device call.
    const translation = translateCaptureFilter(params.filter as string);
    if (!translation.ok) {
      return { status: 400, body: { error: translation.error } };
    }
    // The packet_capture model REQUIRES an interface — surface it as a 400
    // client-input problem before the device call (the runner would throw
    // CaptureValidationError with the same message).
    const iface = typeof params.interface === 'string' ? params.interface.trim() : '';
    if (iface === '') {
      return { status: 400, body: { error: 'OPNsense packet capture requires an interface — specify one' } };
    }
  }

  // 3. Device target + credentials — 400 BEFORE any device call.
  const managementAddress =
    typeof envelope.managementAddress === 'string' ? envelope.managementAddress.trim() : '';
  if (managementAddress === '') {
    return { status: 400, body: { error: 'managementAddress is required' } };
  }
  const creds =
    envelope.credentials && typeof envelope.credentials === 'object' && !Array.isArray(envelope.credentials)
      ? (envelope.credentials as Record<string, unknown>)
      : {};
  // The broker sends the decrypted assignment fields in `credentials`; the
  // legacy top-level placement (cf. POST /config) is accepted as a fallback.
  const apiKey =
    typeof envelope.apiKey === 'string' && envelope.apiKey !== ''
      ? envelope.apiKey
      : typeof creds['apiKey'] === 'string'
        ? (creds['apiKey'] as string)
        : '';
  const apiSecret =
    typeof envelope.apiSecret === 'string' && envelope.apiSecret !== ''
      ? envelope.apiSecret
      : typeof creds['apiSecret'] === 'string'
        ? (creds['apiSecret'] as string)
        : '';
  if (apiKey === '' || apiSecret === '') {
    return { status: 400, body: { error: 'credentials required' } };
  }

  // 4. Run the diagnostic. Device-side failures surface as JobError /
  //    CaptureValidationError from the runners; anything else that escapes is
  //    transport-level (axios throw, pinning rejection from clientFor) → 502.
  try {
    const client = await deps.clientFor(managementAddress, { apiKey, apiSecret }, { req });
    const result = await runOne(type, client, params);
    return { status: 200, body: result };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    if (err instanceof CaptureValidationError) {
      // Anything wrong with the capture itself (an archive without a pcap, a
      // filter shape the runner re-checks) → client-input 400.
      return { status: 400, body: { error: message } };
    }
    if (err instanceof JobError) {
      // The diagnostic ran but the device answered a failure / an
      // unrecognisable shape → 200 with `error` in the typed result (the API's
      // broker keys its row status on the top-level error field).
      return { status: 200, body: jobErrorResult(type, params, message) };
    }
    return { status: 502, body: { error: message } };
  }
}

/**
 * Synthesises the typed result for a JobError — the runner threw before it
 * could fold a device failure into a result. Each shape mirrors the
 * corresponding runner's own no-data convention, so the webapp sees one
 * consistent result family per type; the top-level `error` is what the API's
 * broker keys its row status on.
 */
function jobErrorResult(type: DiagnosticsTestType, params: Record<string, unknown>, message: string): unknown {
  switch (type) {
    case 'ping':
      // Mirrors the runner's deadline-no-measurements shape: the requested
      // count was sent, nothing was received.
      return {
        reachable: false,
        avgMs: null,
        jitterMs: null,
        lossPercent: 100,
        sent: typeof params.count === 'number' ? params.count : 4,
        received: 0,
        error: message,
      };
    case 'port-check':
      return {
        host: params.host,
        port: params.port,
        protocol: params.protocol ?? 'tcp',
        open: false,
        latencyMs: null,
        error: message,
      };
    case 'traceroute':
      return { target: params.target, completed: false, hops: [], error: message };
    case 'dns-check':
      return { name: params.name, addresses: [], serversUsed: [], latencyMs: null, error: message };
    case 'route-lookup':
      return { target: params.target, route: null, arp: [], error: message };
    case 'capture':
      // No runner summary exists (the device call itself failed) — the
      // zeroed summary mirrors the runner's own R1 parse-failure shape.
      // R-T4b: the runner's summary is NEVER recomputed here; this branch
      // only runs when there is no summary to pass through.
      return {
        summary: {
          packetCount: 0,
          byteCount: 0,
          durationMs: 0,
          filter: params.filter,
          truncated: false,
          topTalkers: [],
          protocols: [],
        },
        pcapBase64: '',
        error: message,
      };
    default:
      return { error: message };
  }
}

/** Dispatch to the runner for the given type (validated params). */
async function runOne(type: DiagnosticsTestType, client: AxiosInstance, params: Record<string, unknown>): Promise<unknown> {
  switch (type) {
    case 'ping':
      return runPing(client, {
        host: params.host as string,
        count: params.count as number,
        timeoutMs: params.timeoutMs as number,
      });
    case 'port-check':
      return runPortCheck(client, {
        host: params.host as string,
        port: params.port as number,
        protocol: (params.protocol as 'tcp' | 'udp') ?? 'tcp',
        timeoutMs: params.timeoutMs as number,
      });
    case 'traceroute':
      return runTraceroute(client, {
        target: params.target as string,
        maxHops: params.maxHops as number,
        timeoutMs: params.timeoutMs as number,
      });
    case 'dns-check':
      return runDnsCheck(client, {
        name: params.name as string,
        ...(params.server !== undefined ? { server: params.server as string } : {}),
        timeoutMs: params.timeoutMs as number,
      });
    case 'route-lookup':
      return runRouteLookup(client, {
        target: params.target as string,
        ...(params.arp !== undefined ? { arp: params.arp as boolean } : {}),
      });
    case 'capture':
      return runCapture(client, {
        filter: params.filter as string,
        ...(params.interface !== undefined ? { interface: params.interface as string } : {}),
        ...(params.durationMs !== undefined ? { durationMs: params.durationMs as number } : {}),
        ...(params.maxPackets !== undefined ? { maxPackets: params.maxPackets as number } : {}),
        ...(params.maxBytes !== undefined ? { maxBytes: params.maxBytes as number } : {}),
      });
    default:
      throw new Error(`diagnostics type "${type}" is not served by this plugin`);
  }
}

/** Mounts POST /diagnostics/<type> for every type in DIAGNOSTICS_TYPES. */
export function registerOpnsenseDiagnosticsRoutes(app: Express, deps: DiagnosticsRouteDeps): void {
  for (const type of DIAGNOSTICS_TYPES) {
    app.post(`/diagnostics/${type}`, (req, res) => {
      handleDiagnosticsRequest(type, req.body, deps, req)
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