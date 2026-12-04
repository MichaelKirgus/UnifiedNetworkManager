/**
 * Core transport for the Shelly device client.
 *
 * Shelly devices speak two protocols depending on generation, both plain HTTP:
 *   - Gen1 (ESP8266, fw 3.x–4.x): legacy REST — GET /shelly, GET /status,
 *     GET /settings/sta, GET /ota[?update=true], POST /reboot.
 *   - Gen2+ (Plus/Pro/Wave/Gen3/Gen4, fw 1.x & 2.x+): JSON-RPC 2.0 over a
 *     single POST /rpc endpoint. We send ONE single-object request per method,
 *     in parallel: some devices (notably the Shelly Wall Display, fw 2.x) close
 *     the socket on multi-request ARRAY bodies ("socket hang up"), which drops
 *     every metric — the canonical single-object form works on all of them.
 *
 * This module is transport-only: it resolves the base URL (shared SDK resolver,
 * explicit scheme in the address wins), sends requests with a hard timeout cap
 * below the ~10 s poll budget, and never throws for HTTP-level failures —
 * those come back as typed `{ ok:false }` results so callers can distinguish
 * "device unreachable" from "authentication rejected" (both are critical
 * health, but with different messages).
 */

import axios, { AxiosError } from 'axios';
import { insecureHttpsAgent, resolveEndpointCandidates } from '@unm/plugin-sdk';

/** Transport choice owned by this plugin via its `transport` option. */
export type ShellyTransport = 'auto' | 'http' | 'https';

/** Everything the transport needs to reach one device. */
export interface ShellyClientOptions {
  /** Device address: `host`, `host:port`, or an explicit `http(s)://...` URL. */
  address: string;
  /** Endpoint scheme selection (default: plain http — Shelly serves HTTP). */
  transport?: ShellyTransport;
  /** Plain-HTTP management port when the address has no explicit port (default 80). */
  httpPort?: number;
  /** HTTPS management port when the address has no explicit port (default 443). */
  httpsPort?: number;
  /** Per-request timeout in ms (clamped to [100, MAX_TIMEOUT_MS]). */
  timeoutMs?: number;
}

export const DEFAULT_HTTP_PORT = 80;
export const DEFAULT_HTTPS_PORT = 443;
export const DEFAULT_TIMEOUT_MS = 5_000;
/** Hard cap — must stay below the ~10 s per-poll budget. */
export const MAX_TIMEOUT_MS = 9_000;

/** Failure classes callers can branch on (health verdicts, retry logic). */
export type ShellyErrorKind = 'unreachable' | 'auth-rejected';

/** Result of one Gen1 REST call. On non-2xx the raw body (if any) is still
 *  surfaced in `data` so callers can inspect error payloads; on transport
 *  failure it is null. */
export interface ShellyResult<T = unknown> {
  ok: boolean;
  /** HTTP status, or 0 for transport-level failure (no response at all). */
  status: number;
  data: T | null;
  errorKind?: ShellyErrorKind;
  error?: string;
}

/** Structural auth interface — implemented by AuthSession in auth.ts. */
export interface ShellyAuth {
  /** Headers for an outbound request (Basic and/or captured cookie). */
  headers(): Record<string, string>;
  /** Feed the response back so sessions can capture/expire cookies. */
  onResponse(status: number, setCookies: string[]): void;
}

/** Resolves the absolute base URL — shared SDK resolver. Explicit scheme in
 *  the address wins; configured default ports applied; HTTPS preferred in auto. */
export function resolveBase(
  opts: Pick<ShellyClientOptions, 'address' | 'transport' | 'httpPort' | 'httpsPort'>,
): string {
  return (
    resolveEndpointCandidates(opts.address, {
      transport: opts.transport ?? 'auto',
      ports: {
        httpPort: opts.httpPort ?? DEFAULT_HTTP_PORT,
        httpsPort: opts.httpsPort ?? DEFAULT_HTTPS_PORT,
      },
    })[0] ?? ''
  );
}

function timeoutOf(opts: ShellyClientOptions): number {
  const t = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  return Math.max(100, Math.min(Math.floor(t), MAX_TIMEOUT_MS));
}

/** One raw HTTP exchange. `setCookies` is surfaced for session capture. */
async function doRequest<T>(
  opts: ShellyClientOptions,
  method: 'get' | 'post',
  path: string,
  body?: unknown,
  auth?: ShellyAuth,
): Promise<ShellyResult<T> & { setCookies: string[] }> {
  const base = resolveBase(opts);
  if (!base) {
    return {
      ok: false,
      status: 0,
      data: null,
      errorKind: 'unreachable',
      error: `no endpoint candidates for address "${opts.address}"`,
      setCookies: [],
    };
  }

  try {
    const response = await axios.request<T>({
      method,
      url: `${base}${path}`,
      data: body,
      headers: auth?.headers() ?? {},
      timeout: timeoutOf(opts),
      validateStatus: () => true, // non-2xx becomes ok:false, never an exception
      ...(base.startsWith('https://') ? { httpsAgent: insecureHttpsAgent() } : {}),
    });
    const setCookies = (response.headers['set-cookie'] as string[] | undefined) ?? [];
    auth?.onResponse(response.status, setCookies);

    const result: ShellyResult<T> = {
      ok: response.status >= 200 && response.status < 300,
      status: response.status,
      data: (response.data as T) ?? null,
    };
    if (response.status === 401 || response.status === 403) {
      result.errorKind = 'auth-rejected';
      result.error = `authentication rejected by device (HTTP ${response.status})`;
    } else if (!result.ok) {
      result.error = `device answered HTTP ${response.status}`;
    }
    return { ...result, setCookies };
  } catch (err) {
    const msg = err instanceof AxiosError ? err.message : String(err);
    return {
      ok: false,
      status: 0,
      data: null,
      errorKind: 'unreachable',
      error: `device unreachable (${msg})`,
      setCookies: [],
    };
  }
}

/** One Gen1 REST GET (e.g. `/status`, `/ota`, `/settings/sta`). */
export async function gen1Get<T = unknown>(
  opts: ShellyClientOptions,
  path: string,
  auth?: ShellyAuth,
): Promise<ShellyResult<T>> {
  const r = await doRequest<T>(opts, 'get', path, undefined, auth);
  const { setCookies: _cookies, ...rest } = r;
  return rest;
}

/** One Gen1 REST POST (e.g. `/reboot`, `POST /settings` with a JSON body). */
export async function gen1Post<T = unknown>(
  opts: ShellyClientOptions,
  path: string,
  auth?: ShellyAuth,
  body?: unknown,
): Promise<ShellyResult<T>> {
  const r = await doRequest<T>(opts, 'post', path, body, auth);
  const { setCookies: _cookies, ...rest } = r;
  return rest;
}

// ---------------------------------------------------------------------------
// JSON-RPC (Gen2+)
// ---------------------------------------------------------------------------

/** One method call inside a batch. */
export interface RpcMethodCall {
  method: string;
  params?: Record<string, unknown>;
}

/** Per-method outcome inside a batch response. */
export interface RpcMethodResult {
  ok: boolean;
  result?: unknown;
  error?: { code: number; message: string };
}

/** Outcome of a set of POST /rpc calls — one single-object request per method,
 *  fired in parallel. */
export interface ShellyRpcResponse {
  /** true when at least one call reached the device and answered well-formed. */
  ok: boolean;
  status: number;
  /** Per-method results in CALL ORDER. */
  results: RpcMethodResult[];
  setCookies: string[];
  errorKind?: ShellyErrorKind;
  error?: string;
}

/** Discriminated outcome of one per-method POST /rpc call. */
type RpcSettled =
  | { kind: 'transport'; status: number; errorKind?: ShellyErrorKind; error?: string }
  | { kind: 'malformed'; status: number }
  | { kind: 'ok'; item: Record<string, unknown>; setCookies: string[] };

/**
 * Executes `methods` against POST /rpc — ONE single-object request per method,
 * fired in PARALLEL (the canonical JSON-RPC 2.0 form). Results come back in
 * CALL ORDER. A transport failure on EVERY method is reported as a top-level
 * unreachable/auth-rejected; a failure on some methods degrades only those
 * metrics while the rest still populate.
 *
 * Why not one batched array? Some Gen2+ devices — notably the Shelly Wall
 * Display (fw 2.x) — close the socket on multi-request ARRAY bodies ("empty
 * reply" / "socket hang up"), so a single batched poll drops every metric and
 * the firmware check fails. They DO accept the standard single-object form, as
 * do all other Gen2+ devices (arrays are an optional extension). Firing one
 * object per method in parallel keeps wall-clock latency ≈ one round-trip.
 */
export async function rpc(
  opts: ShellyClientOptions,
  methods: RpcMethodCall[],
  auth?: ShellyAuth,
): Promise<ShellyRpcResponse> {
  if (methods.length === 0) return { ok: true, status: 200, results: [], setCookies: [] };

  const settled = await Promise.all(
    methods.map(async (m, i): Promise<RpcSettled> => {
      const body = { jsonrpc: '2.0', id: i + 1, method: m.method, params: m.params ?? {} };
      const r = await doRequest<unknown>(opts, 'post', '/rpc', body, auth);
      if (r.errorKind) return { kind: 'transport', status: r.status, errorKind: r.errorKind, error: r.error };
      if (!r.ok) return { kind: 'malformed', status: r.status };
      // A single-object request is answered with a single object — or, on devices
      // that echo the batch shape, a one-element array. Either carries result|error.
      const item = Array.isArray(r.data) ? r.data[0] : r.data;
      if (!item || typeof item !== 'object') return { kind: 'malformed', status: r.status };
      // A valid JSON-RPC 2.0 response carries exactly one of result|error.
      if (!('result' in item) && !('error' in item)) return { kind: 'malformed', status: r.status };
      return { kind: 'ok', item: item as Record<string, unknown>, setCookies: r.setCookies };
    }),
  );

  const transports = settled.filter((c) => c.kind === 'transport');
  if (transports.length === settled.length) {
    const first = transports[0];
    return { ok: false, status: first.status, results: [], setCookies: [], errorKind: first.errorKind, error: first.error };
  }

  const results: RpcMethodResult[] = settled.map((c): RpcMethodResult => {
    if (c.kind === 'transport') return { ok: false, error: { code: -32000, message: c.error ?? 'no response for method' } };
    if (c.kind === 'malformed') return { ok: false, error: { code: -32603, message: 'malformed JSON-RPC response (expected a result or error object)' } };
    const err = c.item.error;
    if (err && typeof err === 'object') {
      const e = err as { code?: number; message?: string };
      return { ok: false, error: { code: typeof e.code === 'number' ? e.code : -32603, message: e.message ?? 'RPC error' } };
    }
    return { ok: true, result: c.item.result };
  });

  const setCookies = settled.flatMap((c) => (c.kind === 'ok' ? c.setCookies : []));
  return { ok: true, status: 200, results, setCookies };
}
