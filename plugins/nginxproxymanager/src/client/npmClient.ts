/**
 * Nginx Proxy Manager REST API client (Plan 4c Task 2).
 *
 * Wire contract pinned from the vendor swagger (NginxProxyManager/nginx-proxy-manager,
 * backend/schema/, develop branch):
 *   POST /api/tokens {identity, secret} -> {token, expires} | {requires_2fa, challenge_token}
 *   GET  /api/nginx/proxy-hosts            -> array
 *   POST /api/nginx/proxy-hosts            -> create
 *   GET|PUT|DELETE /api/nginx/proxy-hosts/{hostID}
 *   POST /api/nginx/proxy-hosts/{hostID}/enable | /disable -> 200 true
 *
 * Auth model: the device's bound primary secret carries the NPM login
 * (email identity + password). Tokens are JWT Bearer; on a 401 mid-call the
 * token is refreshed ONCE and the call retried ONCE — never a retry storm.
 * A 2FA challenge (requires_2fa) raises NpmTwoFactorError: UNM does not
 * implement the NPM TOTP flow (Plan 4c ruling C4) — the message tells the
 * operator to use a dedicated non-2FA API account.
 */

import axios from 'axios';

// --- Error hierarchy --------------------------------------------------------------

export class NpmClientError extends Error {
  readonly status?: number;
  constructor(message: string, status?: number) {
    super(message);
    this.name = 'NpmClientError';
    this.status = status;
  }
}

/** Credentials rejected, or the API token kept being rejected after re-auth. */
export class NpmAuthError extends NpmClientError {
  constructor(message: string) {
    super(message, 401);
    this.name = 'NpmAuthError';
  }
}

/** The NPM account requires 2FA — unsupported (ruling C4); actionable message. */
export class NpmTwoFactorError extends NpmClientError {
  constructor(message: string) {
    super(message);
    this.name = 'NpmTwoFactorError';
  }
}

/** Resource (proxy host) not found. */
export class NpmNotFoundError extends NpmClientError {
  constructor(message: string) {
    super(message, 404);
    this.name = 'NpmNotFoundError';
  }
}

// --- Wire types (swagger-pinned) ----------------------------------------------------

export interface NpmProxyHost {
  id: number;
  created_on?: string;
  modified_on?: string;
  owner_user_id?: number;
  domain_names: string[];
  forward_scheme: 'http' | 'https';
  forward_host: string;
  forward_port: number;
  access_list_id?: number;
  certificate_id?: number;
  ssl_forced?: boolean;
  caching_enabled?: boolean;
  block_exploits?: boolean;
  advanced_config?: string;
  allow_websocket_upgrade?: boolean;
  http2_support?: boolean;
  enabled?: boolean;
  locations?: unknown[];
  hsts_enabled?: boolean;
  hsts_subdomains?: boolean;
  trust_forwarded_proto?: boolean;
  meta?: { nginx_online?: boolean; nginx_err?: string };
}

/** Create body — required fields per swagger; the rest are optional passthrough. */
export interface NpmProxyHostCreate {
  domain_names: string[];
  forward_scheme: 'http' | 'https';
  forward_host: string;
  forward_port: number;
  access_list_id?: number;
  certificate_id?: number;
  ssl_forced?: boolean;
  caching_enabled?: boolean;
  block_exploits?: boolean;
  advanced_config?: string;
  allow_websocket_upgrade?: boolean;
  http2_support?: boolean;
  hsts_enabled?: boolean;
  hsts_subdomains?: boolean;
  trust_forwarded_proto?: boolean;
}

export type NpmProxyHostUpdate = Partial<NpmProxyHostCreate>;

/**
 * NPM certificate `meta` — vendor metadata as returned by GET /api/nginx/certificates.
 * SECURITY: NPM strips the private-key and DNS-provider-credential fields server-side;
 * this type deliberately does not name them, and nothing here may ever reference them.
 */
export interface NpmCertificateMeta {
  certificate?: string;                  // leaf PEM
  intermediate_certificate?: string;     // optional PEM
  key_type?: string;
  dns_challenge?: string;
  letsencrypt_certificate?: Record<string, unknown>;
  propagation_seconds?: number;
}

export interface NpmCertificate {
  id: number;
  created_on?: string;
  modified_on?: string;
  owner_user_id?: number;
  provider?: string;                     // 'letsencrypt' | 'custom'
  nice_name?: string;
  domain_names?: string[];
  expires_on?: string;                   // ISO
  meta?: NpmCertificateMeta;
}

export interface NpmClientOptions {
  /** Base URL of the NPM API (no trailing slash required — normalized). */
  baseUrl: string;
  /** NPM login identity (email). */
  identity: string;
  /** NPM login secret (password) — from the device's bound primary secret. */
  secret: string;
  /** Per-request timeout; defaults to 15s. */
  timeoutMs?: number;
}

export interface NpmClient {
  /** Force a fresh token request (also used by the health check — Task 5). */
  authenticate(): Promise<string>;
  listProxyHosts(): Promise<NpmProxyHost[]>;
  /**
   * List all certificates (read-only; Bearer scope certificates.view).
   * A 200 whose body is not an array throws NpmClientError — an odd shape must
   * never masquerade as "0 certs" (that would wipe existing rows on ingest).
   */
  listCertificates(): Promise<NpmCertificate[]>;
  getProxyHost(hostId: number | string): Promise<NpmProxyHost>;
  createProxyHost(input: NpmProxyHostCreate): Promise<NpmProxyHost>;
  updateProxyHost(hostId: number | string, input: NpmProxyHostUpdate): Promise<NpmProxyHost>;
  deleteProxyHost(hostId: number | string): Promise<void>;
  enableProxyHost(hostId: number | string): Promise<boolean>;
  disableProxyHost(hostId: number | string): Promise<boolean>;
}

// --- Implementation ------------------------------------------------------------------

const DEFAULT_TIMEOUT_MS = 15_000;

function describeAxiosError(err: unknown): string {
  const e = err as { code?: string; message?: string };
  if (e?.code === 'ECONNABORTED') return 'request timed out';
  if (e?.code === 'ECONNREFUSED') return 'connection refused';
  return e?.message ?? String(err);
}

function errorTextFrom(data: unknown): string {
  if (data && typeof data === 'object' && typeof (data as { error?: unknown }).error === 'string') {
    return ` — ${(data as { error: string }).error}`;
  }
  return '';
}

export function createNpmClient(options: NpmClientOptions): NpmClient {
  const baseUrl = options.baseUrl.replace(/\/+$/, '');
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  let token: string | null = null;

  async function postTokens(): Promise<string> {
    let res;
    try {
      res = await axios.post(
        `${baseUrl}/api/tokens`,
        { identity: options.identity, secret: options.secret },
        { timeout: timeoutMs, validateStatus: () => true },
      );
    } catch (err) {
      throw new NpmClientError(`NPM token request failed: ${describeAxiosError(err)}`);
    }
    if (res.status === 401) {
      throw new NpmAuthError(
        'NPM rejected the login credentials (401) — check the NPM identity/password on the device assignment',
      );
    }
    if (res.status !== 200) {
      throw new NpmClientError(
        `NPM token request failed with HTTP ${res.status}${errorTextFrom(res.data)}`,
        res.status,
      );
    }
    const body = res.data as { token?: string; requires_2fa?: boolean } | undefined;
    if (body?.requires_2fa) {
      throw new NpmTwoFactorError(
        'The NPM account requires 2FA. UNM does not implement the NPM TOTP flow — use a dedicated non-2FA API account for this plugin (Plan 4c ruling C4).',
      );
    }
    if (!body?.token) {
      throw new NpmClientError('NPM token response contained no token');
    }
    return body.token;
  }

  async function ensureToken(): Promise<string> {
    if (!token) token = await postTokens();
    return token;
  }

  /**
   * Authenticated request with a single 401 refresh+retry. Returns the parsed
   * body; throws NpmClientError/NpmAuthError/NpmNotFoundError otherwise.
   */
  async function request<T>(
    method: 'GET' | 'POST' | 'PUT' | 'DELETE',
    path: string,
    body?: unknown,
  ): Promise<T> {
    for (let attempt = 0; attempt < 2; attempt++) {
      const authToken = await ensureToken();
      let res;
      try {
        res = await axios({
          method,
          url: `${baseUrl}${path}`,
          data: body,
          timeout: timeoutMs,
          validateStatus: () => true,
          headers: { Authorization: `Bearer ${authToken}` },
        });
      } catch (err) {
        throw new NpmClientError(`NPM ${method} ${path} failed: ${describeAxiosError(err)}`);
      }
      if (res.status === 401) {
        if (attempt === 0) {
          token = null; // force re-authentication, retry once
          continue;
        }
        throw new NpmAuthError('NPM still rejects the API token after re-authentication (401)');
      }
      if (res.status === 404) {
        throw new NpmNotFoundError(`NPM resource not found (404): ${path}`);
      }
      if (res.status >= 400) {
        throw new NpmClientError(
          `NPM ${method} ${path} failed with HTTP ${res.status}${errorTextFrom(res.data)}`,
          res.status,
        );
      }
      return res.data as T;
    }
    throw new NpmClientError(`NPM ${method} ${path} failed: retry loop exhausted`);
  }

  const hostPath = (hostId: number | string): string =>
    `/api/nginx/proxy-hosts/${encodeURIComponent(String(hostId))}`;

  return {
    authenticate: async (): Promise<string> => {
      const fresh = await postTokens();
      token = fresh;
      return fresh;
    },
    listProxyHosts: (): Promise<NpmProxyHost[]> => request<NpmProxyHost[]>('GET', '/api/nginx/proxy-hosts'),
    listCertificates: async (): Promise<NpmCertificate[]> => {
      const body = await request<unknown>('GET', '/api/nginx/certificates');
      if (!Array.isArray(body)) {
        // A 200 with an odd shape must NOT masquerade as "0 certs" — that would
        // wipe existing certificate rows on ingest.
        throw new NpmClientError('unexpected certificate list response shape');
      }
      return body as NpmCertificate[];
    },
    getProxyHost: (hostId: number | string): Promise<NpmProxyHost> =>
      request<NpmProxyHost>('GET', hostPath(hostId)),
    createProxyHost: (input: NpmProxyHostCreate): Promise<NpmProxyHost> =>
      request<NpmProxyHost>('POST', '/api/nginx/proxy-hosts', input),
    updateProxyHost: (hostId: number | string, input: NpmProxyHostUpdate): Promise<NpmProxyHost> =>
      request<NpmProxyHost>('PUT', hostPath(hostId), input),
    deleteProxyHost: async (hostId: number | string): Promise<void> => {
      await request<unknown>('DELETE', hostPath(hostId));
    },
    enableProxyHost: (hostId: number | string): Promise<boolean> =>
      request<boolean>('POST', `${hostPath(hostId)}/enable`),
    disableProxyHost: (hostId: number | string): Promise<boolean> =>
      request<boolean>('POST', `${hostPath(hostId)}/disable`),
  };
}