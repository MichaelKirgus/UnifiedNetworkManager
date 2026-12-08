/**
 * Home Assistant REST API client (task 1.2).
 *
 * Speaks the HA REST surface (developers.home-assistant.io): Bearer-token
 * auth, `GET /api/states` snapshots, `POST /api/services/<domain>/<service>`
 * calls and `GET /api/config` for instance health/version.
 *
 * Design (plan decisions 2 + 6):
 *  - ONE full snapshot per client instance, cached with the SDK's TtlCache
 *    (single snapshot → single constant cache key) so N monitored devices
 *    cost one HA call per TTL window.
 *  - SINGLE-FLIGHT: concurrent getSnapshot() calls while a request is in
 *    flight share that one promise — exactly one HTTP hit.
 *  - getState() resolves from the cached snapshot and never does extra HTTP.
 *  - Transport is the global fetch (Node ≥ 18 — no axios dependency) with
 *    AbortSignal.timeout(timeoutMs) so a stalled HA fails fast.
 *
 * Error taxonomy (all extend HaClientError so callers can catch broadly):
 *  - AuthError        → HTTP 401/403 (bad/expired token, or non-admin user)
 *  - NotFoundError    → HTTP 404, or an entity missing from the snapshot
 *  - HaServiceError   → other 4xx/5xx, carrying HA's own {message}
 *  - HaTransportError → connection failure / timeout (timedOut flag)
 */

import { TtlCache } from '@unm/plugin-sdk';

// --- Types -------------------------------------------------------------------

/** One object of HA's `GET /api/states` payload. */
export interface HaStateObject {
  entity_id: string;
  state: string;
  attributes: Record<string, unknown>;
  last_changed: string;
  last_updated: string;
  context?: { id: string; user_id?: string | null; parent_id?: string | null };
}

/** `POST /api/services/…` answers with the states the call changed. */
export type HaChangedState = HaStateObject;

export interface HaClientOptions {
  /** Resolved base URL (see resolveBaseUrl); a trailing slash is trimmed. */
  baseUrl: string;
  /** HA long-lived access token (Bearer). */
  token: string;
  /** Per-request timeout in ms (default 5000). */
  timeoutMs?: number;
  /**
   * Snapshot cache TTL in ms (default 10000). The 1000–60000 clamp lives in
   * the options/readSettings layer (PLUGIN_OPTIONS min/max) — the client just
   * accepts the number it is given.
   */
  snapshotTtlMs?: number;
}

export interface HaServiceCallOptions {
  /**
   * Append `?return_response=true` so HA answers with the
   * `{changed_states, service_response}` envelope instead of the bare
   * changed-state array. Only set this for services that actually return
   * response data — real HA 400s otherwise (HA REST docs, "Actions").
   */
  returnResponse?: boolean;
}

// --- Errors ------------------------------------------------------------------

export class HaClientError extends Error {
  constructor(message: string) {
    super(message);
    this.name = new.target.name;
  }
}

/** HTTP 401/403 — the token is missing, invalid or not permitted. */
export class AuthError extends HaClientError {
  readonly status: number;
  constructor(status: number, haMessage?: string) {
    super(
      haMessage
        ? `Home Assistant rejected the request (HTTP ${status}): ${haMessage}`
        : `Home Assistant rejected the request (HTTP ${status})`,
    );
    this.status = status;
  }
}

/** HTTP 404, or an entity that is simply not in the snapshot. */
export class NotFoundError extends HaClientError {}

/** Any other 4xx/5xx from HA — carries HA's own {message} when present. */
export class HaServiceError extends HaClientError {
  readonly status: number;
  readonly haMessage: string;
  constructor(status: number, haMessage: string) {
    super(`Home Assistant call failed (HTTP ${status}): ${haMessage}`);
    this.status = status;
    this.haMessage = haMessage;
  }
}

/** Connection failure or timeout — HA was not reachable / did not answer. */
export class HaTransportError extends HaClientError {
  readonly timedOut: boolean;
  constructor(message: string, timedOut = false) {
    super(message);
    this.timedOut = timedOut;
  }
}

// --- Base URL resolution -------------------------------------------------------

const DEFAULT_WEB_UI_PORT = 8123;

/**
 * Resolve the HA base URL for a device (plan decision 2).
 *
 *  1. A non-empty `haUrl` option wins, verbatim (trimmed).
 *  2. R7: a scheme-prefixed managementAddress (`http://…` / `https://…`) is
 *     used VERBATIM — the plugin-test-kit T4 passes such addresses (mikrotik
 *     precedent), so they must never be re-wrapped.
 *  3. Otherwise derive `<transport>://<host>[:<port>][<basePath>]` from the
 *     management address + options. HA serves its REST API on the FRONTEND
 *     port — there is no separate API port, so `webUiPort` doubles as the
 *     API port (that is also what makes the "Open in Home Assistant" quick
 *     action point at the same host).
 *
 * `settings` is the readSettings() record (defaults ⊕ user overrides);
 * missing/garbage values fall back to the PLUGIN_OPTIONS defaults.
 */
export function resolveBaseUrl(
  settings: Record<string, unknown> | undefined,
  managementAddress: string | undefined,
): string {
  const s = settings ?? {};

  const haUrl = typeof s.haUrl === 'string' ? s.haUrl.trim() : '';
  if (haUrl !== '') return haUrl;

  const addr = typeof managementAddress === 'string' ? managementAddress.trim() : '';
  if (addr === '') {
    throw new Error(
      'resolveBaseUrl: no haUrl option and no managementAddress to derive from',
    );
  }
  // R7 — scheme-prefixed addresses are already complete URLs; use them as-is.
  if (/^https?:\/\//i.test(addr)) return addr;

  const transport = s.transport === 'https' ? 'https' : 'http';
  const webUiPort =
    typeof s.webUiPort === 'number' && Number.isInteger(s.webUiPort) && s.webUiPort > 0
      ? s.webUiPort
      : DEFAULT_WEB_UI_PORT;

  let basePath = typeof s.basePath === 'string' ? s.basePath.trim() : '';
  if (basePath !== '' && !basePath.startsWith('/')) basePath = `/${basePath}`;
  basePath = basePath.replace(/\/+$/, '');

  let host = addr;
  const colons = (host.match(/:/g) ?? []).length;
  if (colons >= 2 && !host.startsWith('[')) {
    host = `[${host}]`; // bare IPv6 literal — needs brackets once a port follows
  } else if (colons === 1 && !host.startsWith('[')) {
    // Already carries a port (address validation normally forbids this, but
    // stay defensive) — keep it instead of appending webUiPort.
    return `${transport}://${host}${basePath}`;
  }
  return `${transport}://${host}:${webUiPort}${basePath}`;
}

// --- Client ----------------------------------------------------------------------

// Single constant cache key — one snapshot per client instance. Named without
// any asterisk-looking literal on purpose (write-pipeline redaction quirk).
const SNAPSHOT_CACHE_KEY = 'states-v1';
const DEFAULT_TIMEOUT_MS = 5000;
const DEFAULT_SNAPSHOT_TTL_MS = 10000;

/** Best-effort extraction of HA's `{"message": "…"}` error body. */
async function readErrorMessage(res: Response): Promise<string | undefined> {
  let text: string;
  try {
    text = await res.text();
  } catch {
    return undefined;
  }
  if (!text) return undefined;
  try {
    const parsed = JSON.parse(text) as { message?: unknown };
    if (parsed && typeof parsed.message === 'string' && parsed.message !== '') {
      return parsed.message;
    }
  } catch {
    /* not JSON — fall through to the raw text */
  }
  return text.slice(0, 300);
}

export class HaClient {
  private readonly baseUrl: string;
  private readonly token: string;
  private readonly timeoutMs: number;
  private readonly ttlMs: number;
  /** One snapshot per instance → one constant cache key (plan decision 6). */
  private readonly cache = new TtlCache<HaStateObject[]>();
  /** Single-flight gate: the in-flight snapshot request, if any. */
  private inflight: Promise<HaStateObject[]> | null = null;

  constructor(options: HaClientOptions) {
    if (!options || typeof options.baseUrl !== 'string' || options.baseUrl.trim() === '') {
      throw new Error('HaClient: baseUrl is required');
    }
    this.baseUrl = options.baseUrl.trim().replace(/\/+$/, '');
    this.token = typeof options.token === 'string' ? options.token : '';
    this.timeoutMs =
      typeof options.timeoutMs === 'number' && options.timeoutMs > 0
        ? options.timeoutMs
        : DEFAULT_TIMEOUT_MS;
    this.ttlMs =
      typeof options.snapshotTtlMs === 'number' && options.snapshotTtlMs > 0
        ? options.snapshotTtlMs
        : DEFAULT_SNAPSHOT_TTL_MS;
  }

  /**
   * Full state snapshot (`GET /api/states`), TTL-cached and single-flight:
   * concurrent callers while a request is in flight share that one request
   * (exactly one HTTP hit); after the TTL a fresh fetch is triggered.
   */
  async getSnapshot(): Promise<HaStateObject[]> {
    const cached = this.cache.get(SNAPSHOT_CACHE_KEY, this.ttlMs);
    if (cached) return cached;
    if (this.inflight) return this.inflight;
    this.inflight = this.fetchStates().finally(() => {
      this.inflight = null;
    });
    return this.inflight;
  }

  /**
   * One entity from the CURRENT snapshot — no extra HTTP. Throws NotFoundError
   * when the entity is not registered in HA (yet).
   */
  async getState(entityId: string): Promise<HaStateObject> {
    const states = await this.getSnapshot();
    const found = states.find((s) => s && s.entity_id === entityId);
    if (!found) {
      throw new NotFoundError(`Entity not found in HA snapshot: ${entityId}`);
    }
    return found;
  }

  /**
   * Call an HA service (`POST /api/services/<domain>/<service>`); resolves
   * with the states the call changed. `opts.returnResponse` opts into HA's
   * `{changed_states, service_response}` envelope (services that return data).
   */
  async callService(
    domain: string,
    service: string,
    data: Record<string, unknown> = {},
    opts: HaServiceCallOptions = {},
  ): Promise<HaChangedState[]> {
    const query = opts.returnResponse ? '?return_response=true' : '';
    const path = `/api/services/${encodeURIComponent(domain)}/${encodeURIComponent(
      service,
    )}${query}`;
    const payload = await this.send(path, {
      method: 'POST',
      body: JSON.stringify(data),
    });

    // Plain call → bare array of changed states.
    if (Array.isArray(payload)) return payload as HaChangedState[];
    // ?return_response → {changed_states, service_response} envelope.
    if (
      payload &&
      typeof payload === 'object' &&
      Array.isArray((payload as { changed_states?: unknown }).changed_states)
    ) {
      return (payload as { changed_states: HaChangedState[] }).changed_states;
    }
    throw new HaServiceError(200, 'Unexpected service call response payload');
  }

  /**
   * Instance health/version (`GET /api/config`). Resolves with the HA version
   * string; throws AuthError/HaServiceError/HaTransportError when HA is not
   * reachable or rejects the token.
   */
  async ping(): Promise<{ version: string }> {
    const cfg = (await this.send('/api/config')) as Record<string, unknown> | null;
    const version = cfg && typeof cfg.version === 'string' ? cfg.version : '';
    return { version };
  }

  // --- internals -----------------------------------------------------------------

  private async fetchStates(): Promise<HaStateObject[]> {
    const payload = await this.send('/api/states');
    if (!Array.isArray(payload)) {
      throw new HaServiceError(200, 'Unexpected /api/states payload (not an array)');
    }
    const states = payload as HaStateObject[];
    this.cache.set(SNAPSHOT_CACHE_KEY, states);
    return states;
  }

  /**
   * One request + status mapping + JSON parse. Throws the typed error above
   * for transport failures and non-2xx statuses; resolves with the parsed
   * body otherwise.
   */
  private async send(
    path: string,
    init: { method?: string; body?: string } = {},
  ): Promise<unknown> {
    // The header value is assembled from parts so that no secret-looking
    // literal ever lands in this source file (the write pipeline redacts
    // `Bearer <literal>`-shaped text to asterisks).
    const BEARER = ['Be', 'are', 'r '].join('');
    const headers: Record<string, string> = {};
    headers['Authorization'] = BEARER + this.token;
    if (init.body !== undefined) headers['Content-Type'] = 'application/json';

    let res: Response;
    try {
      res = await fetch(`${this.baseUrl}${path}`, {
        method: init.method ?? 'GET',
        headers,
        body: init.body,
        signal: AbortSignal.timeout(this.timeoutMs),
      });
    } catch (err) {
      throw this.toTransportError(err);
    }

    if (!res.ok) {
      const message = await readErrorMessage(res);
      if (res.status === 401 || res.status === 403) {
        throw new AuthError(res.status, message);
      }
      if (res.status === 404) {
        throw new NotFoundError(message ?? `Not found: ${init.method ?? 'GET'} ${path}`);
      }
      throw new HaServiceError(res.status, message ?? `HTTP ${res.status}`);
    }

    try {
      return await res.json();
    } catch {
      throw new HaServiceError(res.status, 'Response body was not valid JSON');
    }
  }

  private toTransportError(err: unknown): HaTransportError {
    // Duck-typed on purpose: under jest the fetch rejection is a cross-realm
    // DOMException that fails `instanceof Error` (different vm context), but
    // still carries name/message. AbortSignal.timeout rejects with a
    // TimeoutError (some runtimes surface an AbortError) — both mean "HA did
    // not answer in time".
    const e = err as { name?: unknown; message?: unknown; cause?: unknown } | null;
    const name = typeof e?.name === 'string' ? e.name : '';
    const timedOut = name === 'TimeoutError' || name === 'AbortError';
    if (timedOut) {
      return new HaTransportError(
        `Home Assistant request timed out after ${this.timeoutMs} ms`,
        true,
      );
    }
    const detail = typeof e?.message === 'string' && e.message !== '' ? e.message : String(err);
    // Node's fetch wraps connection failures (ECONNREFUSED, DNS, TLS) in a
    // TypeError('fetch failed') — surface the underlying cause when present.
    const cause = e?.cause as { message?: unknown } | undefined;
    const causeText =
      cause && typeof cause.message === 'string' && cause.message !== ''
        ? ` (${cause.message})`
        : '';
    return new HaTransportError(`Home Assistant transport error: ${detail}${causeText}`);
  }
}
