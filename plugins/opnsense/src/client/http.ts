import axios, { AxiosInstance } from 'axios';
import { resolveEndpointCandidates, insecureHttpsAgent } from '@unm/plugin-sdk';

/**
 * Core transport for the OPNsense API client library.
 *
 * The OPNsense REST API (docs.opnsense.org/development/api.html) is addressed
 * as `https://host/api/<module>/<controller>/<command>/[param1/[param2...]]`
 * using exactly two verbs: GET retrieves data, POST creates/updates/executes.
 * Credentials are the API key + secret pair sent as HTTP Basic auth (username =
 * key, password = secret). Appliances almost always present a self-signed TLS
 * certificate, so the https agent accepts it unless the caller forces plain
 * http via the transport option.
 */

/**
 * Result of one OPNsense API call. Stricter than the SDK's `DeviceApiResult`:
 * `data` is ALWAYS present (the transport fills it with whatever body came back,
 * even on non-2xx) so callers can inspect error payloads without narrowing.
 */
export interface OpnsenseApiResult<T = unknown> {
  ok: boolean;
  status: number;
  data: T;
}

/** Transport choice owned by this plugin via its `transport` option. */
export type OpnsenseTransport = 'auto' | 'http' | 'https';

/** Configurable endpoint ports (plugin options httpsPort/httpPort, defaults 443/80). */
export interface OpnsensePorts {
  /** HTTPS management port when the address has no explicit port (default 443). */
  httpsPort?: number;
  /** Plain-HTTP management port (default 80). */
  httpPort?: number;
}

/** Default per-request timeout; long-running actions may override per call. */
export const DEFAULT_TIMEOUT_MS = 10_000;

/**
 * Resolves the absolute base URL for a device address given the transport
 * option — shared SDK resolver (explicit scheme in the address wins, configured
 * default ports applied, HTTPS preferred in auto mode). OPNsense appliances
 * almost always present a self-signed TLS certificate, so https candidates are
 * used with an agent that accepts it (see createClient below).
 */
export function resolveBase(host: string, transport?: OpnsenseTransport, ports?: OpnsensePorts): string {
  return resolveEndpointCandidates(host, { transport, ports })[0] ?? '';
}

/** Credentials for one appliance: the API key/secret pair (Basic auth). */
export interface OpnsenseCredentials {
  apiKey: string;
  apiSecret: string;
}

export interface RequestOptions {
  /** Per-call timeout override (ms). Defaults to DEFAULT_TIMEOUT_MS. */
  timeoutMs?: number;
  /** Query parameters for GET requests (stringified into the URL). */
  query?: Record<string, unknown>;
}

/**
 * Builds a bound client for one appliance. All module clients receive this so
 * credentials/transport stay out of every individual call signature. `ports`
 * carries the configured https/http ports (defaults 443/80) — an explicit port
 * in the management address always wins.
 */
export function createClient(
  host: string,
  credentials: OpnsenseCredentials,
  transport?: OpnsenseTransport,
  ports?: OpnsensePorts
): AxiosInstance {
  const base = resolveBase(host, transport, ports);
  return axios.create({
    baseURL: base,
    auth: { username: credentials.apiKey, password: credentials.apiSecret },
    timeout: DEFAULT_TIMEOUT_MS,
    validateStatus: () => true, // we surface non-2xx as ok:false results, not exceptions
    ...(base.startsWith('https://') ? { httpsAgent: insecureHttpsAgent() } : {}),
  });
}

/**
 * Serializes a nested body object into PHP `$_POST` bracket notation:
 * `{ client: { psk: 'x' } }` → `client[psk]=x`, arrays → `client[list][0]=a`.
 *
 * OPNsense reads POST bodies through Phalcon's `getPost()` (PHP `$_POST`
 * semantics), which is populated ONLY for form-urlencoded/multipart bodies —
 * a JSON body is invisible to it and every model write silently no-ops or
 * fails (opnsense/core#7313; the curated dadl-registry opnsense.dadl warns
 * about exactly this). Every POST therefore goes out form-encoded.
 */
export function toPhpForm(data: unknown): string {
  if (data === null || data === undefined || typeof data !== 'object') return '';
  const parts: string[] = [];
  const walk = (prefix: string, value: unknown): void => {
    if (value === undefined || value === null) return;
    if (Array.isArray(value)) {
      value.forEach((v, i) => walk(prefix ? `${prefix}[${i}]` : `${i}`, v));
    } else if (typeof value === 'object') {
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        walk(prefix ? `${prefix}[${k}]` : k, v);
      }
    } else {
      // PHP casts 'false' (non-empty string) to TRUE — booleans must cross
      // the wire as '1'/'0', the OPNsense BooleanField contract.
      const s = typeof value === 'boolean' ? (value ? '1' : '0') : String(value);
      parts.push(`${prefix}=${encodeURIComponent(s)}`);
    }
  };
  walk('', data);
  return parts.join('&');
}

/**
 * Inverse of toPhpForm: parses a form-encoded body back into a nested object
 * (bracket keys → objects/arrays). Values are always strings — form semantics;
 * the appliance casts them per model field type. Used by the unit tests to
 * assert the wire format and to inspect captured POST bodies.
 */
export function parsePhpForm(body: string): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of new URLSearchParams(body)) {
    const keys = k.replace(/\]/g, '').split('[').filter((s) => s.length > 0);
    if (keys.length === 0) continue;
    let cur = out as Record<string, unknown>;
    for (let i = 0; i < keys.length - 1; i++) {
      const key = keys[i];
      const nextIsIndex = /^\d+$/.test(keys[i + 1]);
      const existing = cur[key];
      if (existing === undefined || existing === null || typeof existing !== 'object') {
        cur[key] = nextIsIndex ? [] : {};
      }
      cur = cur[key] as Record<string, unknown>;
    }
    const last = keys[keys.length - 1];
    if (Array.isArray(cur)) cur[Number(last)] = v;
    else cur[last] = v;
  }
  return out;
}

/**
 * Executes one OPNsense API call. `path` is the full `/api/...` path (path
 * params already interpolated). GET sends `query`; POST sends a
 * form-urlencoded body in PHP bracket notation (see toPhpForm — JSON bodies
 * are invisible to OPNsense's getPost()).
 * Never throws for HTTP-level failures — those come back as `{ ok:false }`.
 */
export async function request<T = unknown>(
  client: AxiosInstance,
  method: 'get' | 'post',
  path: string,
  bodyOrQuery?: unknown,
  options: RequestOptions = {}
): Promise<OpnsenseApiResult<T>> {
  const config: Record<string, unknown> = {};
  if (options.timeoutMs) config.timeout = options.timeoutMs;

  let response;
  if (method === 'get') {
    // OPNsense search endpoints accept query params (current/rowCount/sort/searchPhrase).
    const cleanQuery: Record<string, string | number> = {};
    for (const [k, v] of Object.entries((bodyOrQuery as Record<string, unknown>) ?? {})) {
      if (v === undefined || v === null) continue;
      cleanQuery[k] = String(v);
    }
    response = await client.get<T>(path, { params: cleanQuery, ...config });
  } else {
    // Form-encoded PHP bracket notation — OPNsense's getPost() ignores JSON.
    response = await client.post<T>(path, toPhpForm(bodyOrQuery), {
      ...config,
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    });
  }

  return {
    ok: response.status >= 200 && response.status < 300,
    status: response.status,
    data: response.data as T,
  };
}

/** Convenience wrapper for GET calls. */
export function get<T = unknown>(client: AxiosInstance, path: string, query?: Record<string, unknown>, options?: RequestOptions): Promise<OpnsenseApiResult<T>> {
  return request(client, 'get', path, query, options);
}

/** Convenience wrapper for POST calls (form-urlencoded body, see toPhpForm). */
export function post<T = unknown>(client: AxiosInstance, path: string, body?: unknown, options?: RequestOptions): Promise<OpnsenseApiResult<T>> {
  return request(client, 'post', path, body, options);
}
