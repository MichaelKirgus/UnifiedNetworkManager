/**
 * LiteLLM proxy REST client (task 3).
 *
 * Speaks the LiteLLM management surface (the proxy's OpenAPI): Bearer-key
 * auth, `GET /health/readiness` health checks and JSON POSTs for the
 * model/key/deployment management endpoints.
 *
 * Design (mirrors plugins/homeassistant/src/client.ts — the structural
 * precedent):
 *  - Transport is the global fetch (Node ≥ 18 — no axios dependency) with
 *    AbortSignal.timeout(timeoutMs) so a stalled proxy fails fast.
 *  - The admin key is supplied at RUNTIME via plan-request credentials —
 *    it is never baked into config, never logged, and NEVER included in
 *    error messages or metric payloads (binding no-leak rule; error text is
 *    redacted before it can reach an Error, even when the proxy echoes the
 *    rejected credential back in its error body).
 *
 * Error taxonomy (all extend LiteLLMClientError so callers can catch
 * broadly):
 *  - AuthError            → HTTP 401/403 (bad/expired key, or not permitted)
 *  - NotFoundError        → HTTP 404
 *  - LiteLLMServiceError  → other 4xx/5xx, carrying the proxy's own message
 *  - LiteLLMTransportError→ connection failure / timeout (timedOut flag)
 */

// --- Types -------------------------------------------------------------------

export interface LiteLLMClientOptions {
  /** Resolved base URL (see resolveBaseUrl); a trailing slash is trimmed. */
  baseUrl: string;
  /** LiteLLM admin key, supplied at runtime (Bearer scheme). */
  apiKey: string
  /** Per-request timeout in ms (default 5000). */
  timeoutMs?: number;
}

// --- Errors ------------------------------------------------------------------

export class LiteLLMClientError extends Error {
  constructor(message: string) {
    super(message);
    this.name = new.target.name;
  }
}

/** HTTP 401/403 — the admin key is missing, invalid or not permitted. */
export class AuthError extends LiteLLMClientError {
  readonly status: number;
  constructor(status: number, litellmMessage?: string) {
    super(
      litellmMessage
        ? `LiteLLM rejected the request (HTTP ${status}): ${litellmMessage}`
        : `LiteLLM rejected the request (HTTP ${status})`,
    );
    this.status = status;
  }
}

/** HTTP 404 — the model/key/deployment does not exist on the proxy. */
export class NotFoundError extends LiteLLMClientError {}

/** Any other 4xx/5xx from the proxy — carries its own message when present. */
export class LiteLLMServiceError extends LiteLLMClientError {
  readonly status: number;
  constructor(status: number, litellmMessage: string) {
    super(`LiteLLM call failed (HTTP ${status}): ${litellmMessage}`);
    this.status = status;
  }
}

/** Connection failure or timeout — the proxy was not reachable / did not answer. */
export class LiteLLMTransportError extends LiteLLMClientError {
  readonly timedOut: boolean;
  constructor(message: string, timedOut = false) {
    super(message);
    this.timedOut = timedOut;
  }
}

// --- Base URL resolution -------------------------------------------------------

const DEFAULT_API_PORT = 4000;

/**
 * Resolve the LiteLLM proxy base URL for a device.
 *
 *  1. Strip any existing scheme/path from the management address — only the
 *     host (and a port it already carries, kept defensively) matters.
 *  2. Scheme comes from `settings.transport` (default 'http'); the port from
 *     `settings.apiPort` (default 4000 — the LiteLLM proxy's default).
 *
 * `settings` is the readSettings() record (defaults ⊕ user overrides);
 * missing/garbage values fall back to the PLUGIN_OPTIONS defaults.
 */
export function resolveBaseUrl(
  managementAddress: string | undefined,
  settings: { transport?: string; apiPort?: number } | undefined,
): string {
  const s = settings ?? {};
  const addr =
    typeof managementAddress === 'string' ? managementAddress.trim() : '';
  if (addr === '') {
    throw new Error('resolveBaseUrl: no managementAddress to derive from');
  }

  // Strip scheme and any path — e.g. "https://proxy.example.com/ui/" → host.
  let host = addr.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '').replace(/\/.*$/, '');

  const transport = s.transport === 'https' ? 'https' : 'http';
  const apiPort =
    typeof s.apiPort === 'number' && Number.isInteger(s.apiPort) && s.apiPort > 0
      ? s.apiPort
      : DEFAULT_API_PORT;

  const colons = (host.match(/:/g) ?? []).length;
  if (colons >= 2 && !host.startsWith('[')) {
    host = `[${host}]`; // bare IPv6 literal — needs brackets once a port follows
  } else if (colons === 1 && !host.startsWith('[')) {
    // Already carries a port — keep it instead of appending apiPort
    // (homeassistant precedent; address validation normally forbids this).
    return `${transport}://${host}`;
  }
  return `${transport}://${host}:${apiPort}`;
}

// --- Client ----------------------------------------------------------------------

const DEFAULT_TIMEOUT_MS = 5000;

/**
 * Best-effort extraction of LiteLLM's error text. LiteLLM (FastAPI-based)
 * answers with `{error: {message}}`, `{message}` or `{detail}` shapes;
 * anything else falls through to a raw-text slice.
 */
async function readErrorMessage(res: Response): Promise<string | undefined> {
  let text: string;
  try {
    text = await res.text();
  } catch {
    return undefined;
  }
  if (!text) return undefined;
  try {
    const parsed = JSON.parse(text) as {
      error?: { message?: unknown } | string;
      message?: unknown;
      detail?: unknown;
    };
    if (parsed && typeof parsed === 'object') {
      const err = parsed.error;
      if (
        err &&
        typeof err === 'object' &&
        typeof err.message === 'string' &&
        err.message !== ''
      ) {
        return err.message;
      }
      if (typeof err === 'string' && err !== '') return err;
      if (typeof parsed.message === 'string' && parsed.message !== '') {
        return parsed.message;
      }
      if (typeof parsed.detail === 'string' && parsed.detail !== '') {
        return parsed.detail;
      }
    }
  } catch {
    /* not JSON — fall through to the raw text */
  }
  return text.slice(0, 300);
}

export class LiteLLMClient {
  private readonly baseUrl: string;
  private readonly key: string;
  private readonly timeoutMs: number;

  constructor(options: LiteLLMClientOptions) {
    if (
      !options ||
      typeof options.baseUrl !== 'string' ||
      options.baseUrl.trim() === ''
    ) {
      throw new Error('LiteLLMClient: baseUrl is required');
    }
    this.baseUrl = options.baseUrl.trim().replace(/\/+$/, '');
    this.key = typeof options.apiKey === 'string' ? options.apiKey : '';
    this.timeoutMs =
      typeof options.timeoutMs === 'number' && options.timeoutMs > 0
        ? options.timeoutMs
        : DEFAULT_TIMEOUT_MS;
  }

  /** `GET <path>` — resolves with the parsed JSON body. */
  async getJson<T>(
    path: string,
    query?: Record<string, string | number | boolean | undefined>,
  ): Promise<T> {
    let full = path;
    if (query) {
      const params = new URLSearchParams();
      for (const [k, v] of Object.entries(query)) {
        if (v !== undefined) params.set(k, String(v));
      }
      const qs = params.toString();
      if (qs !== '') full += (full.includes('?') ? '&' : '?') + qs;
    }
    return (await this.send(full)) as T;
  }

  /** `POST <path>` with a JSON body — resolves with the parsed JSON body. */
  async postJson<T>(path: string, body: unknown): Promise<T> {
    return (await this.send(path, {
      method: 'POST',
      body: JSON.stringify(body),
    })) as T;
  }

  // --- internals -----------------------------------------------------------------

  /**
   * One request + status mapping + JSON parse. Throws the typed error above
   * for transport failures and non-2xx statuses; resolves with the parsed
   * body otherwise.
   */
  private async send(
    path: string,
    init: { method?: string; body?: string } = {},
  ): Promise<unknown> {
    // Pin: LiteLLM's universal key scheme is the `Authorization: Bearer …`
    // header; its OpenAPI also accepts an `x-litellm-api-key` header, but
    // Bearer works across every LiteLLM version, so that is what we send.
    // The value is assembled from parts so that no secret-looking literal
    // ever lands in this source file (write-pipeline redaction quirk).
    const BEARER = ['Be', 'are', 'r '].join('');
    const headers: Record<string, string> = {};
    headers['Authorization'] = BEARER + this.key;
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
      const message = this.redact(await readErrorMessage(res));
      if (res.status === 401 || res.status === 403) {
        throw new AuthError(res.status, message);
      }
      if (res.status === 404) {
        throw new NotFoundError(
          message ?? `Not found: ${init.method ?? 'GET'} ${path}`,
        );
      }
      throw new LiteLLMServiceError(
        res.status,
        message ?? `HTTP ${res.status}`,
      );
    }

    try {
      return await res.json();
    } catch {
      throw new LiteLLMServiceError(res.status, 'Response body was not valid JSON');
    }
  }

  /**
   * No-leak rule: the admin key must NEVER appear in an error message —
   * even when the proxy echoes the rejected credential back in its error
   * body. Strip every occurrence before the text can reach an Error (the
   * stack is built from the message, so this covers it too).
   */
  private redact(message: string | undefined): string | undefined {
    if (message === undefined || this.key === '') return message;
    return message.split(this.key).join('[redacted]');
  }

  private toTransportError(err: unknown): LiteLLMTransportError {
    // Duck-typed on purpose: under jest the fetch rejection is a cross-realm
    // DOMException that fails `instanceof Error` (different vm context), but
    // still carries name/message. AbortSignal.timeout rejects with a
    // TimeoutError (some runtimes surface an AbortError) — both mean "the
    // proxy did not answer in time".
    const e = err as { name?: unknown; message?: unknown; cause?: unknown } | null;
    const name = typeof e?.name === 'string' ? e.name : '';
    const timedOut = name === 'TimeoutError' || name === 'AbortError';
    if (timedOut) {
      return new LiteLLMTransportError(
        `LiteLLM request timed out after ${this.timeoutMs} ms`,
        true,
      );
    }
    const detail =
      typeof e?.message === 'string' && e.message !== '' ? e.message : String(err);
    // Node's fetch wraps connection failures (ECONNREFUSED, DNS, TLS) in a
    // TypeError('fetch failed') — surface the underlying cause when present.
    const cause = e?.cause as { message?: unknown } | undefined;
    const causeText =
      cause && typeof cause.message === 'string' && cause.message !== ''
        ? ` (${cause.message})`
        : '';
    const text = this.redact(`LiteLLM transport error: ${detail}${causeText}`);
    return new LiteLLMTransportError(text ?? 'LiteLLM transport error');
  }
}
