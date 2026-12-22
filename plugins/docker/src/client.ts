/**
 * Transport layer for the generic Docker monitoring plugin.
 *
 * Talks to the Docker Engine REST API (https://docs.docker.com/engine/api/)
 * over one of three transports, chosen per device via the `transport` option:
 *   - tcp    → http://<host>:<port>          (unauthenticated TCP, trusted LANs)
 *   - tls    → https://<host>:2376           (client-cert TLS; CA/cert/key come
 *                                             from a bound `dockerTls` secret slot)
 *   - socket → unix:///var/run/docker.sock   (daemon on the UNM host itself;
 *                                             the socket is mounted into this container)
 *   - auto   → try tcp first, then tls when a dockerTls slot is bound.
 *
 * The SDK provides no outbound-HTTP helper (its apiClient only talks back to
 * the UNM API), so — like plugins/opnsense/src/client/http.ts — we build our
 * own axios instance per transport and surface non-2xx as { ok:false } results
 * instead of throwing.
 */

import axios, { AxiosInstance } from 'axios';
import http from 'http';
import https from 'https';
import type { DeviceApiResult } from '@unm/plugin-sdk';

/** Transport choice owned by this plugin via its `transport` option. */
export type DockerTransport = 'auto' | 'tcp' | 'tls' | 'socket';

/** TLS material from a bound `dockerTls` secret slot (PEM strings). */
export interface DockerTlsMaterial {
  ca?: string;
  cert?: string;
  key?: string;
}

export interface DockerClientOptions {
  /** Device management address — bare host or host:port. */
  host: string;
  transport: DockerTransport;
  /** TCP port (default 2375). TLS uses 2376 unless the host already carries a port. */
  tcpPort?: number;
  tlsPort?: number;
  /** Unix socket path for `socket` transport (inside THIS container). */
  localSocketPath?: string;
  tls?: DockerTlsMaterial | undefined;
  timeoutMs?: number;
}

/**
 * Result of one Docker Engine API call — the SDK's canonical device-API envelope
 * with `data` always present (the transport fills it even on failure) plus the
 * transport actually used in auto mode.
 */
export interface DockerApiResult<T = unknown> extends DeviceApiResult<T> {
  data: T;
  /** Transport actually used (useful for health detail in auto mode). */
  transportUsed?: 'tcp' | 'tls' | 'socket';
}

const DEFAULT_TIMEOUT_MS = 8_000; // the API gives the whole poll a hard 10 s budget

/** Timeout for mutating action calls (start/stop/restart/delete). Docker's
 * default stop grace period is 10 s — `docker stop` blocks until it elapses or
 * the container exits, so these need a longer budget than reads. The config-job
 * worker has no hard per-call deadline like /monitoring does. */
const ACTION_TIMEOUT_MS = 35_000;

/** Splits `host` into { host, port? } — tolerates bare hosts and explicit ports. */
function splitHostPort(host: string): { host: string; port?: number } {
  const h = (host ?? '').trim().replace(/\/+$/, '');
  if (!h) return { host: '' };
  // Strip a scheme if the user pasted one in.
  const bare = h.replace(/^https?:\/\//i, '');
  const lastColon = bare.lastIndexOf(':');
  const slashAfterColon = bare.indexOf('/', lastColon);
  if (lastColon > -1 && (slashAfterColon === -1 || lastColon < slashAfterColon)) {
    const maybePort = Number(bare.slice(lastColon + 1));
    if (Number.isInteger(maybePort) && maybePort > 0 && maybePort < 65536) {
      return { host: bare.slice(0, lastColon), port: maybePort };
    }
  }
  return { host: bare };
}

/** Builds the https.Agent for TLS transport from PEM material. */
function buildTlsAgent(tls: DockerTlsMaterial): https.Agent {
  const opts: https.AgentOptions = {};
  if (tls.ca) opts.ca = tls.ca;
  if (tls.cert) opts.cert = tls.cert;
  if (tls.key) opts.key = tls.key;
  // No rejectUnauthorized:false — a Docker TLS endpoint that fails verification
  // is a real misconfiguration we want surfaced, not silently accepted.
  return new https.Agent(opts);
}

/** One bound client for one transport. */
interface BoundClient {
  kind: 'tcp' | 'tls' | 'socket';
  axios?: AxiosInstance;
  socketPath?: string;
}

function buildBound(o: DockerClientOptions): BoundClient {
  const { host, port } = splitHostPort(o.host);
  if (!host) throw new Error('No target address — set the device management address.');

  switch (o.transport) {
    case 'socket': {
      const p = o.localSocketPath || '/var/run/docker.sock';
      return { kind: 'socket', socketPath: p };
    }
    case 'tls': {
      if (!o.tls?.ca && !o.tls?.cert) throw new Error('TLS transport selected but no dockerTls secret is bound to this device.');
      const tlsPort = port ?? o.tlsPort ?? 2376;
      return {
        kind: 'tls',
        axios: axios.create({
          baseURL: `https://${host}:${tlsPort}`,
          timeout: o.timeoutMs ?? DEFAULT_TIMEOUT_MS,
          validateStatus: () => true,
          httpsAgent: buildTlsAgent(o.tls ?? {}),
        }),
      };
    }
    case 'tcp':
    default: {
      const tcpPort = port ?? o.tcpPort ?? 2375;
      return {
        kind: 'tcp',
        axios: axios.create({
          baseURL: `http://${host}:${tcpPort}`,
          timeout: o.timeoutMs ?? DEFAULT_TIMEOUT_MS,
          validateStatus: () => true,
        }),
      };
    }
  }
}

/** HTTP verbs the Engine API needs. GET = reads; POST/DELETE = actions + image removal. */
export type DockerMethod = 'GET' | 'POST' | 'DELETE';

/** Executes one request against the Docker Engine API. Never throws for HTTP-level failures. */
async function request<T>(bound: BoundClient, method: DockerMethod, path: string, body?: unknown, timeoutMs = DEFAULT_TIMEOUT_MS): Promise<DockerApiResult<T>> {
  try {
    if (bound.kind === 'socket') {
      // Unix-socket request via raw node http — keeps the plugin dependency-light
      // (no axios adapter package needed).
      const payload = body !== undefined ? JSON.stringify(body) : null;
      const data = await new Promise<string>((resolve, reject) => {
        const req = http.request(
          { socketPath: bound.socketPath!, path, method, timeout: timeoutMs },
          (res) => {
            let bodyText = '';
            res.on('data', (c) => (bodyText += c));
            res.on('end', () => resolve(JSON.stringify({ status: res.statusCode ?? 0, body: bodyText })));
          }
        );
        req.on('timeout', () => req.destroy(new Error(`socket request timed out after ${timeoutMs} ms`)));
        req.on('error', reject);
        if (payload !== null) {
          req.setHeader('Content-Type', 'application/json');
          req.setHeader('Content-Length', Buffer.byteLength(payload));
          req.write(payload);
        }
        req.end();
      });
      const parsed = JSON.parse(data) as { status: number; body: string };
      let json: T;
      try {
        json = (parsed.body ? JSON.parse(parsed.body) : {}) as T;
      } catch {
        return { ok: false, status: parsed.status, data: undefined as unknown as T, transportUsed: 'socket', error: `non-JSON response from socket (${parsed.status})` };
      }
      return { ok: parsed.status >= 200 && parsed.status < 300, status: parsed.status, data: json, transportUsed: 'socket' };
    }

    const res = await bound.axios!.request<T>({ method, url: path, timeout: timeoutMs, ...(body !== undefined ? { data: body } : {}) });
    return {
      ok: res.status >= 200 && res.status < 300,
      status: res.status,
      data: res.data as T,
      transportUsed: bound.kind === 'tls' ? 'tls' : 'tcp',
    };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      data: undefined as unknown as T,
      transportUsed: bound.kind === 'tls' ? 'tls' : bound.kind === 'socket' ? 'socket' : 'tcp',
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

/**
 * Runs one request across the transports implied by `transport` (auto = tcp,
 * then tls when material is available) and returns the first success.
 * Connection-level failures on one transport fall through to the next; an HTTP
 * error from a reachable daemon is authoritative (no fallback — it answered).
 */
export async function dockerRequest<T>(o: DockerClientOptions, method: DockerMethod, path: string, body?: unknown, timeoutMs = DEFAULT_TIMEOUT_MS): Promise<DockerApiResult<T>> {
  const attempts: BoundClient[] = [];
  if (o.transport === 'auto') {
    try {
      attempts.push(buildBound({ ...o, transport: 'tcp' }));
    } catch { /* no host — handled below */ }
    if (o.tls?.ca || o.tls?.cert) {
      try {
        attempts.push(buildBound({ ...o, transport: 'tls' }));
      } catch { /* missing material — skip tls leg */ }
    }
  } else {
    attempts.push(buildBound(o));
  }

  if (attempts.length === 0) return { ok: false, status: 0, data: undefined as unknown as T, error: 'No target address — set the device management address.' };

  let last: DockerApiResult<T> | null = null;
  for (const bound of attempts) {
    const r = await request<T>(bound, method, path, body, timeoutMs);
    if (r.ok) return r;
    // A reachable daemon that answered with an HTTP error is authoritative.
    if (r.status >= 400 && r.status < 600) return r;
    last = r; // connection-level failure — try the next transport
  }
  return last ?? { ok: false, status: 0, data: undefined as unknown as T, error: 'no transports attempted' };
}

/** GET convenience wrapper over dockerRequest. */
export function dockerGet<T>(o: DockerClientOptions, path: string): Promise<DockerApiResult<T>> {
  return dockerRequest<T>(o, 'GET', path);
}

/**
 * POST convenience wrapper (container start/stop/restart). Uses the LONGER
 * action timeout — `docker stop`/`restart` block for up to Docker's default
 * 10 s graceful-stop period before force-killing, so the read budget is too short.
 */
export function dockerPost<T = unknown>(o: DockerClientOptions, path: string): Promise<DockerApiResult<T>> {
  return dockerRequest<T>(o, 'POST', path, undefined, ACTION_TIMEOUT_MS);
}

/** DELETE convenience wrapper (container removal, image removal). Same longer action budget. */
export function dockerDelete<T = unknown>(o: DockerClientOptions, path: string): Promise<DockerApiResult<T>> {
  return dockerRequest<T>(o, 'DELETE', path, undefined, ACTION_TIMEOUT_MS);
}

/** POST /images/create streams NDJSON progress lines (one JSON object per line),
 * NOT a single JSON document — the generic `request()` helper would reject it as
 * "non-JSON" on socket transport. This dedicated streaming variant collects the
 * body as text and scans for an `err` entry: the daemon reports pull failures
 * INSIDE a 2xx stream, so status alone is not enough. */
export async function pullImageStream(o: DockerClientOptions, path: string, timeoutMs = 300_000): Promise<{ ok: boolean; error?: string }> {
  let bound: BoundClient;
  try {
    bound = buildBound(o);
  } catch (e) {
    return { ok: false, error: e instanceof Error ? e.message : String(e) };
  }

  const parseNdjson = (status: number, text: string): { ok: boolean; error?: string } => {
    if (status >= 200 && status < 300) {
      for (const line of text.split('\n')) {
        const s = line.trim();
        if (!s) continue;
        try {
          const j = JSON.parse(s) as Record<string, unknown>;
          if (Array.isArray(j['err'])) return { ok: false, error: (j['err'] as string[]).join(' ') };
          const d = j['errorDetail'];
          if (d && typeof d === 'object') {
            const dd = d as Record<string, unknown>;
            return { ok: false, error: typeof dd['message'] === 'string' ? dd['message'] : JSON.stringify(dd) };
          }
        } catch { /* non-JSON line — ignore */ }
      }
      return { ok: true };
    }
    try {
      const j = JSON.parse(text) as Record<string, unknown>;
      if (typeof j['message'] === 'string') return { ok: false, error: `HTTP ${status}: ${j['message']}` };
    } catch { /* fall through */ }
    return { ok: false, error: `HTTP ${status}` };
  };

  try {
    if (bound.kind === 'socket') {
      const out = await new Promise<{ status: number; text: string }>((resolve, reject) => {
        const req = http.request({ socketPath: bound.socketPath!, path, method: 'POST', timeout: timeoutMs }, (res) => {
          let t = '';
          res.on('data', (c) => (t += c));
          res.on('end', () => resolve({ status: res.statusCode ?? 0, text: t }));
        });
        req.on('timeout', () => req.destroy(new Error(`pull timed out after ${timeoutMs} ms`)));
        req.on('error', reject);
        req.end();
      });
      return parseNdjson(out.status, out.text);
    }
    const res = await bound.axios!.request<string>({ method: 'POST', url: path, timeout: timeoutMs, responseType: 'text' });
    return parseNdjson(res.status, typeof res.data === 'string' ? res.data : JSON.stringify(res.data));
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

/** GET /containers/json?all=true — the full container list with network + mount detail. */
export function listContainers(o: DockerClientOptions): Promise<DockerApiResult<unknown[]>> {
  return dockerGet<unknown[]>(o, '/containers/json?all=true&limit=500');
}

/** GET /images/json — the local image inventory (tags, sizes, dangling flag). */
export function listImages(o: DockerClientOptions): Promise<DockerApiResult<unknown[]>> {
  return dockerGet<unknown[]>(o, '/images/json?all=true');
}

/** GET /version — daemon version info (used for the device overview + health detail). */
export function engineVersion(o: DockerClientOptions): Promise<DockerApiResult<{ Version?: string; ApiVersion?: string; Os?: string; Arch?: string }>> {
  return dockerGet<{ Version?: string; ApiVersion?: string; Os?: string; Arch?: string }>(o, '/version');
}

/** GET /containers/{id}/stats?stream=false — one non-streaming stats sample. */
export function containerStats(o: DockerClientOptions, idOrName: string): Promise<DockerApiResult<Record<string, unknown>>> {
  return dockerGet<Record<string, unknown>>(o, `/containers/${encodeURIComponent(idOrName)}/stats?stream=false`);
}

/** GET /containers/json filtered by a compose project label — member resolution. */
export function listComposeMembers(o: DockerClientOptions, project: string): Promise<DockerApiResult<unknown[]>> {
  return dockerGet<unknown[]>(o, `/containers/json?all=true&filters=${encodeURIComponent(JSON.stringify({ label: [`com.docker.compose.project=${project}`] }))}`);
}

/**
 * GET /containers/{id}/logs — RAW byte stream (NOT JSON). With both stdout and
 * stderr requested the Engine returns multiplexed frames (8-byte header +
 * payload per line); with a single stream it's plain text. Returns the raw body
 * so the caller can demux (see demuxDockerLogs in actions.ts). Longer budget —
 * tailing large logs from a remote daemon can take a while.
 */
export async function containerLogsRaw(o: DockerClientOptions, idOrName: string, opts: { tail?: number; sinceSeconds?: number } = {}): Promise<DockerApiResult<Buffer>> {
  const q = new URLSearchParams();
  q.set('stdout', '1');
  q.set('stderr', '1');
  if (typeof opts.tail === 'number' && Number.isFinite(opts.tail)) q.set('tail', String(Math.max(1, Math.floor(opts.tail))));
  else q.set('all', '0'); // bounded by default — the caller passes tail explicitly
  if (typeof opts.sinceSeconds === 'number') q.set('since', String(Math.max(0, Math.floor(opts.sinceSeconds))));
  const path = `/containers/${encodeURIComponent(idOrName)}/logs?${q.toString()}`;

  // Build the transport list exactly like dockerRequest does.
  const attempts: BoundClient[] = [];
  if (o.transport === 'auto') {
    try { attempts.push(buildBound({ ...o, transport: 'tcp' })); } catch { /* no host */ }
    if (o.tls?.ca || o.tls?.cert) {
      try { attempts.push(buildBound({ ...o, transport: 'tls' })); } catch { /* missing material */ }
    }
  } else {
    attempts.push(buildBound(o));
  }
  if (attempts.length === 0) return { ok: false, status: 0, data: Buffer.alloc(0), error: 'No target address — set the device management address.' };

  const timeoutMs = 30_000;
  let last: DockerApiResult<Buffer> | null = null;
  for (const bound of attempts) {
    try {
      if (bound.kind === 'socket') {
        const { status, body } = await new Promise<{ status: number; body: Buffer }>((resolve, reject) => {
          const req = http.request({ socketPath: bound.socketPath!, path, method: 'GET', timeout: timeoutMs }, (res) => {
            const chunks: Buffer[] = [];
            res.on('data', (c: Buffer) => chunks.push(c));
            res.on('end', () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks) }));
          });
          req.on('timeout', () => req.destroy(new Error(`socket request timed out after ${timeoutMs} ms`)));
          req.on('error', reject);
          req.end();
        });
        if (status >= 200 && status < 300) return { ok: true, status, data: body, transportUsed: 'socket' };
        // Daemon error bodies are JSON ({message}) — surface the message.
        let msg = `HTTP ${status}`;
        try { const j = JSON.parse(body.toString('utf8')); if (j && typeof j.message === 'string') msg = j.message; } catch { /* not JSON */ }
        return { ok: false, status, data: Buffer.alloc(0), transportUsed: 'socket', error: msg };
      }
      const res = await bound.axios!.request<Buffer>({ method: 'GET', url: path, timeout: timeoutMs, responseType: 'arraybuffer' });
      if (res.status >= 200 && res.status < 300) {
        return { ok: true, status: res.status, data: Buffer.isBuffer(res.data) ? res.data : Buffer.from(res.data as ArrayBuffer), transportUsed: bound.kind === 'tls' ? 'tls' : 'tcp' };
      }
      // A reachable daemon that answered with an HTTP error is authoritative.
      if (res.status >= 400 && res.status < 600) {
        return { ok: false, status: res.status, data: Buffer.alloc(0), transportUsed: bound.kind === 'tls' ? 'tls' : 'tcp', error: `HTTP ${res.status}` };
      }
    } catch (err) {
      last = { ok: false, status: 0, data: Buffer.alloc(0), transportUsed: bound.kind === 'tls' ? 'tls' : 'socket', error: err instanceof Error ? err.message : String(err) };
    }
  }
  return last ?? { ok: false, status: 0, data: Buffer.alloc(0), error: 'no transports attempted' };
}

// --- Exec (container BOM probe) ----------------------------------------------------

/** POST /containers/{id}/exec — create an exec instance. Returns `{Id}` on success;
 * the caller then starts it via containerExecStartRaw. `opts.stderr` attaches
 * stderr too (the BOM probe reads stdout only; workload exec probes need both
 * streams — the health engine judges by stdout + exit code, stderr carries the
 * failure reason). */
export function containerExecCreate(o: DockerClientOptions, idOrName: string, cmd: string[], opts: { stderr?: boolean } = {}): Promise<DockerApiResult<{ Id?: string }>> {
  return dockerRequest<{ Id?: string }>(o, 'POST', `/containers/${encodeURIComponent(idOrName)}/exec`, {
    Cmd: cmd,
    AttachStdout: true,
    AttachStderr: opts.stderr === true,
    Tty: false,
  });
}

/** POST /exec/{id}/start — RAW byte stream (NOT JSON). With Tty=false the daemon
 * multiplexes stdout into 8-byte-header frames even when stderr is not attached;
 * returns the raw body so the caller can demux (see demuxDockerStream).
 * `opts.timeoutMs` overrides the default 30 s read budget (workload exec probes
 * pass their caller-supplied timeout). */
export async function containerExecStartRaw(o: DockerClientOptions, execId: string, opts: { timeoutMs?: number } = {}): Promise<DockerApiResult<Buffer>> {
  const path = `/exec/${encodeURIComponent(execId)}/start`;
  const attempts: BoundClient[] = [];
  if (o.transport === 'auto') {
    try { attempts.push(buildBound({ ...o, transport: 'tcp' })); } catch { /* no host */ }
    if (o.tls?.ca || o.tls?.cert) {
      try { attempts.push(buildBound({ ...o, transport: 'tls' })); } catch { /* missing material */ }
    }
  } else {
    attempts.push(buildBound(o));
  }
  if (attempts.length === 0) return { ok: false, status: 0, data: Buffer.alloc(0), error: 'No target address — set the device management address.' };

  const timeoutMs = opts.timeoutMs ?? 30_000; // a slow container's package listing can take a while
  let last: DockerApiResult<Buffer> | null = null;
  for (const bound of attempts) {
    try {
      if (bound.kind === 'socket') {
        const payload = JSON.stringify({ Tty: false });
        const { status, body } = await new Promise<{ status: number; body: Buffer }>((resolve, reject) => {
          const req = http.request(
            { socketPath: bound.socketPath!, path, method: 'POST', timeout: timeoutMs },
            (res) => {
              const chunks: Buffer[] = [];
              res.on('data', (c: Buffer) => chunks.push(c));
              res.on('end', () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks) }));
            }
          );
          req.setHeader('Content-Type', 'application/json');
          req.on('timeout', () => req.destroy(new Error(`socket request timed out after ${timeoutMs} ms`)));
          req.on('error', reject);
          req.write(payload);
          req.end();
        });
        if (status >= 200 && status < 300) return { ok: true, status, data: body, transportUsed: 'socket' };
        let msg = `HTTP ${status}`;
        try { const j = JSON.parse(body.toString('utf8')); if (j && typeof j.message === 'string') msg = j.message; } catch { /* not JSON */ }
        return { ok: false, status, data: Buffer.alloc(0), transportUsed: 'socket', error: msg };
      }
      const res = await bound.axios!.request<Buffer>({ method: 'POST', url: path, timeout: timeoutMs, responseType: 'arraybuffer', data: { Tty: false } });
      if (res.status >= 200 && res.status < 300) {
        return { ok: true, status: res.status, data: Buffer.isBuffer(res.data) ? res.data : Buffer.from(res.data as ArrayBuffer), transportUsed: bound.kind === 'tls' ? 'tls' : 'tcp' };
      }
      if (res.status >= 400 && res.status < 600) {
        return { ok: false, status: res.status, data: Buffer.alloc(0), transportUsed: bound.kind === 'tls' ? 'tls' : 'tcp', error: `HTTP ${res.status}` };
      }
    } catch (err) {
      last = { ok: false, status: 0, data: Buffer.alloc(0), transportUsed: bound.kind === 'tls' ? 'tls' : 'socket', error: err instanceof Error ? err.message : String(err) };
    }
  }
  return last ?? { ok: false, status: 0, data: Buffer.alloc(0), error: 'no transports attempted' };
}

/** GET /exec/{id}/json — exec instance state after start completes: the exit
 * code of a workload health probe (plus Running, for diagnostics). */
export function containerExecInspect(o: DockerClientOptions, execId: string): Promise<DockerApiResult<{ ExitCode?: number; Running?: boolean }>> {
  return dockerGet<{ ExitCode?: number; Running?: boolean }>(o, `/exec/${encodeURIComponent(execId)}/json`);
}

/**
 * Demuxes a Docker Engine stream (logs OR exec attach). With Tty=false the
 * daemon multiplexes: each frame = 8-byte header (stream-type byte + 3-byte
 * zero pad + uint32 BE payload length) + payload, and frames may be split or
 * coalesced across TCP chunks — so we walk a cursor over the buffer. A body
 * that does NOT start with a valid header is treated as plain text (single
 * stream / older daemons). Returns the reassembled stdout+stderr text.
 */
export function demuxDockerStream(buf: Buffer): string {
  if (buf.length === 0) return '';
  // Plain-text heuristic: first byte must be a known stream type (1=stdout, 2=stderr).
  const looksMultiplexed = buf.length >= 8 && (buf[0] === 1 || buf[0] === 2);
  if (!looksMultiplexed) return buf.toString('utf8').replace(/\n$/, '');

  let cursor = 0;
  const out: string[] = [];
  while (cursor + 8 <= buf.length) {
    const streamType = buf[cursor]; // 1=stdout, 2=stderr
    if (streamType !== 1 && streamType !== 2) break; // not a frame — stop demuxing
    const len = buf.readUInt32BE(cursor + 4);
    if (cursor + 8 + len > buf.length) {
      // Truncated final frame (daemon cut the stream mid-frame) — take what's left.
      out.push(buf.slice(cursor + 8).toString('utf8'));
      break;
    }
    const payload = buf.slice(cursor + 8, cursor + 8 + len);
    if (payload.length > 0) {
      // Tag stderr lines so callers can distinguish them; stdout stays untagged.
      out.push(streamType === 2 ? `[err] ${payload.toString('utf8')}` : payload.toString('utf8'));
    }
    cursor += 8 + len;
  }
  return out.join('').replace(/\n$/, '');
}

/**
 * Like demuxDockerStream, but keeps stdout and stderr SEPARATE — the workload
 * exec contract (WorkloadExecResult) needs both streams distinct. Same
 * frame-walking rules: 8-byte-header frames when multiplexed; a body that
 * does NOT start with a valid header is plain text (→ stdout, single-stream
 * daemons); a truncated final frame is appended to stdout (same call as the
 * combined demuxer).
 */
export function demuxDockerStreamSplit(buf: Buffer): { stdout: string; stderr: string } {
  if (buf.length === 0) return { stdout: '', stderr: '' };
  // Plain-text heuristic: first byte must be a known stream type (1=stdout, 2=stderr).
  const looksMultiplexed = buf.length >= 8 && (buf[0] === 1 || buf[0] === 2);
  if (!looksMultiplexed) return { stdout: buf.toString('utf8').replace(/\n$/, ''), stderr: '' };

  let cursor = 0;
  let stdout = '';
  let stderr = '';
  while (cursor + 8 <= buf.length) {
    const streamType = buf[cursor]; // 1=stdout, 2=stderr
    if (streamType !== 1 && streamType !== 2) break; // not a frame — stop demuxing
    const len = buf.readUInt32BE(cursor + 4);
    if (cursor + 8 + len > buf.length) {
      // Truncated final frame (daemon cut the stream mid-frame) — take what's left.
      stdout += buf.slice(cursor + 8).toString('utf8');
      break;
    }
    const payload = buf.slice(cursor + 8, cursor + 8 + len);
    if (payload.length > 0) {
      if (streamType === 2) stderr += payload.toString('utf8');
      else stdout += payload.toString('utf8');
    }
    cursor += 8 + len;
  }
  return { stdout: stdout.replace(/\n$/, ''), stderr: stderr.replace(/\n$/, '') };
}
