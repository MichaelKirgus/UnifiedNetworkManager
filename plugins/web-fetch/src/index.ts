/**
 * UNM web-fetch service (capability `webFetch`).
 *
 * A GLOBAL service plugin (no device assignment, no credentials): it downloads
 * files and web content from the internet ON BEHALF of UNM. The API's GeoIP
 * worker calls POST /fetch to pull database files (MMDB/CSV) into the central
 * file repository; any future feature that needs outbound web data can reuse
 * the same endpoint.
 *
 * Why a plugin at all: in enterprise environments plain egress TLS is often
 * not allowed — every request must go through an egress proxy server, and the
 * API container may live on a network segment WITHOUT internet access while a
 * small box WITH access sits elsewhere. By pushing the outbound HTTP into its
 * own plugin (deployed wherever egress exists), UNM's core stays agnostic of
 * proxies/egress: the API only ever talks to this plugin over the compose
 * network, and this plugin does the internet hop — plain or through a proxy
 * with CONNECT tunneling for HTTPS targets.
 *
 * Contract (POST /fetch):
 *   body  { url, proxyUrl?, timeoutMs?, maxBytes?, extract?: 'auto'|'none'|'tar.gz'|'zip',
 *           member?, bundle?, headers?, method?: 'GET'|'POST', body? }
 *         `method` defaults to GET. With method POST + a JSON-serializable `body`,
 *         the request is sent as application/json (axios serializes it) — needed
 *         for APIs that only accept POST, e.g. OSV.dev's batch vulnerability query.
 *   resp  raw octet-stream of the downloaded (and optionally extracted) bytes;
 *         metadata rides in response headers:
 *           x-webfetch-status          — origin HTTP status code
 *           x-webfetch-content-type    — origin Content-Type
 *           x-webfetch-extracted-from  — archive member name, when extraction ran
 *   errors are JSON { error } with a meaningful status (502 upstream failure /
 *   bad content, 504 timeout). The caller (the API broker) streams the body
 *   straight into file-repo's PUT /store — nothing is buffered end-to-end.
 *
 * Extraction (see src/extract.ts): GeoIP vendors ship databases in archives of
 * very different shapes, and detection is by MAGIC BYTES, never the URL name:
 *   - gzip 1f8b → peek inside: a valid tar header means "tar.gz" (MaxMind),
 *     otherwise it is a PLAIN single-file gzip (e.g. ipinfo's
 *     `ipinfo_lite.csv.gz`) and the decompressed content is delivered as-is;
 *   - zip PK\x03\x04 → member selection: with no `member` option every
 *     *.mmdb/*.csv member is a candidate — exactly ONE may remain, otherwise
 *     the request fails (502) instead of silently taking the first entry in
 *     archive order; with `member` (glob or exact name, matched against full
 *     path AND basename) only matching members are extracted;
 *   - `bundle: true` re-packs several matched members into ONE .tar.gz so the
 *     single-file response contract is kept for multi-member databases (e.g.
 *     MaxMind's GeoLite2-Country CSV edition with its Blocks-IPv4/IPv6 +
 *     localized Locations files);
 *   - `extract: 'none'` serves the raw bytes untouched (the API's GeoIP engine
 *     can parse every format itself, so it stores raw and parses there).
 */

import fs from 'fs';
import fsp from 'fs/promises';
import os from 'os';
import path from 'path';
import { randomUUID } from 'crypto';
import axios, { AxiosError, type AxiosProxyConfig } from 'axios';
import type { Health, MetricDescriptor } from '@unm/plugin-sdk';
import { WEB_FETCH_DEVICE_SUPPORT } from './deviceSupport';
import { bundleFiles, extractArchive, sniffArchive, type ArchiveKind } from './extract';
import {
  createPluginLogger,
  createPluginServer,
  requirePluginKey,
  resolvePluginIdentity,
} from '@unm/plugin-sdk';

export const PLUGIN_UUID = '00000000-0000-4000-8000-0000000013';
export const PLUGIN_NAME = 'Web Fetch (Internet Egress)';

const identity = resolvePluginIdentity({
  uuid: PLUGIN_UUID,
  name: PLUGIN_NAME,
  description:
    'Internet egress service — downloads files/web content (optionally through a proxy, GET or POST+JSON body) so UNM and plugins never handle outbound TLS themselves.',
  version: '0.3.0',
  vendors: ['unm'],
  // No device-facing capabilities — this is a pull-based egress service. The
  // API's plugin-metrics worker still polls GET /metrics (SDK auto-mounted)
  // for runtime health; the custom gauges below carry fetch stats.
  capabilities: ['webFetch'],
});

// ── Runtime configuration (env — global service, no per-device settings) ────

/** Default egress proxy (empty = direct connection). Per-request `proxyUrl` wins. */
const DEFAULT_PROXY_URL = (process.env.WEBFETCH_PROXY_URL ?? '').trim();
/** Default request timeout in ms when the caller does not pass one. */
const DEFAULT_TIMEOUT_MS = Math.max(5_000, Number(process.env.WEBFETCH_TIMEOUT_MS ?? 120_000));
/** Hard ceiling for a single download (default 512 MiB — GeoIP DBs are <100 MiB). */
const MAX_BYTES_CEILING = Math.max(1_048_576, Number(process.env.WEBFETCH_MAX_BYTES ?? 512 * 1024 * 1024));

/** Hop-by-hop / request-defining headers a caller must never override. */
const FORBIDDEN_HEADERS = new Set(['host', 'content-length', 'connection', 'proxy-authorization']);

interface FetchRequest {
  url: string;
  proxyUrl?: string;
  timeoutMs?: number;
  maxBytes?: number;
  extract?: 'auto' | 'none' | 'tar.gz' | 'zip';
  /** Glob or exact archive-member name (matched against full path AND basename). */
  member?: string;
  /** Re-pack all matched members into one .tar.gz (multi-member databases). */
  bundle?: boolean;
  headers?: Record<string, string>;
  /** HTTP method for the origin request. Defaults to GET (the historical behavior). */
  method?: 'GET' | 'POST';
  /** JSON-serializable body sent with a POST request (axios serializes it as application/json). */
  body?: unknown;
}

const stats = {
  fetchesTotal: 0,
  fetchFailuresTotal: 0,
  bytesFetchedTotal: 0,
  lastFetchMs: null as number | null,
};

// ── Metric descriptors (rendered on the Plugins page) ───────────────────────

const METRIC_DESCRIPTORS: MetricDescriptor[] = [
  { key: 'webfetch.fetchesTotal', label: 'Fetches (total)', type: 'number', visualization: 'text', group: 'Web Fetch' },
  { key: 'webfetch.fetchFailuresTotal', label: 'Failed fetches (total)', type: 'number', visualization: 'text', group: 'Web Fetch' },
  { key: 'webfetch.bytesFetchedTotal', label: 'Bytes fetched (total)', type: 'number', visualization: 'plot', group: 'Web Fetch', color: '#3b82f6' },
];

const server = createPluginServer({
  identity,
  logTag: 'web-fetch-plugin',
  // Static doc/license assets served at /assets/* (proxied by the API's
  // GET /plugins/:id/asset) — referenced from discovery.deviceSupport.
  assetsDir: path.join(__dirname, '../..'),
  discovery: {
    requiredSecretType: null,
    metrics: METRIC_DESCRIPTORS,
    options: [],
    // License/help/docs metadata for UNM's Plugins page (see ./deviceSupport.ts).
    deviceSupport: WEB_FETCH_DEVICE_SUPPORT,
  },
  selfMetricsExtra: () => ({
    webfetchFetchesTotal: stats.fetchesTotal,
    webfetchFetchFailuresTotal: stats.fetchFailuresTotal,
    webfetchBytesFetchedTotal: stats.bytesFetchedTotal,
    webfetchLastFetchMs: stats.lastFetchMs ?? 0,
  }),
});

// Structured logs shipped to the API (boot errors, fetch failures).
const logger = createPluginLogger(identity);

/** Normalizes a proxy URL string into axios's AxiosProxyConfig (axios tunnels CONNECT for https targets). */
function normalizeProxy(raw: string | undefined): AxiosProxyConfig | undefined {
  const value = (raw ?? '').trim();
  if (!value) return undefined;
  let u: URL;
  try {
    u = new URL(value);
  } catch {
    throw Object.assign(new Error(`Invalid proxyUrl: ${value}`), { status: 400 });
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    throw Object.assign(new Error(`Unsupported proxy protocol: ${u.protocol}`), { status: 400 });
  }
  const cfg: AxiosProxyConfig = {
    host: u.hostname,
    port: Number(u.port) || (u.protocol === 'https:' ? 443 : 80),
    protocol: u.protocol.replace(/:$/, ''),
  };
  if (u.username || u.password) cfg.auth = { username: decodeURIComponent(u.username), password: decodeURIComponent(u.password) };
  return cfg;
}

/** Sanitizes caller-supplied headers — hop-by-hop and identity headers are dropped. */
function sanitizeHeaders(headers: Record<string, string> | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers ?? {})) {
    if (FORBIDDEN_HEADERS.has(k.toLowerCase())) continue;
    if (typeof v === 'string') out[k] = v;
  }
  return out;
}

/**
 * Streams a response body into a temp file, enforcing the byte ceiling on
 * chunked responses too (maxContentLength only fires when Content-Length is
 * known). Returns the path + received size.
 */
async function downloadToTempFile(stream: fs.ReadStream, tmpDir: string, maxBytes: number): Promise<{ archivePath: string; received: number }> {
  const archivePath = path.join(tmpDir, 'download');
  let received = 0;
  await new Promise<void>((resolve, reject) => {
    const out = fs.createWriteStream(archivePath);
    // pipe() does the actual writing (with backpressure); this listener only
    // counts bytes so chunked responses without Content-Length are bounded too.
    stream.on('data', (chunk: string | Buffer) => {
      received += Buffer.isBuffer(chunk) ? chunk.length : Buffer.byteLength(chunk);
      if (received > maxBytes) {
        out.destroy();
        stream.destroy();
        reject(Object.assign(new Error(`Response exceeds maxBytes (${maxBytes})`), { status: 502 }));
      }
    });
    stream.on('error', reject);
    out.on('finish', resolve);
    out.on('error', reject);
    stream.pipe(out, { end: true });
  });
  return { archivePath, received };
}

/** Pipes a local file into the HTTP response as octet-stream. */
function streamFileToResponse(res: import('express').Response, filePath: string): void {
  const fileStream = fs.createReadStream(filePath);
  fileStream.pipe(res);
  fileStream.on('error', () => {
    if (!res.headersSent) res.status(502).json({ error: 'Failed to stream the download' });
    else res.destroy();
  });
}

/**
 * Resolves which archive kind to extract, given the requested mode and the
 * magic-byte sniff. Forced modes must agree with what the bytes actually say —
 * never "extract" a plain file into garbage.
 */
function resolveKind(requested: 'auto' | 'none' | 'tar.gz' | 'zip', sniffed: ArchiveKind): { kind: ArchiveKind; error?: string } {
  if (requested === 'none') return { kind: null };
  if (requested === 'auto') return { kind: sniffed };
  if (sniffed === null) return { kind: null, error: `extract:'${requested}' requested but the download is not an archive` };
  if (requested === 'zip' && sniffed !== 'zip') return { kind: null, error: `extract:'zip' requested but the file is a ${sniffed} stream` };
  if (requested === 'tar.gz' && sniffed !== 'tar.gz' && sniffed !== 'tar') return { kind: null, error: `extract:'tar.gz' requested but the file is a ${sniffed} stream` };
  return { kind: sniffed };
}

/**
 * POST /fetch — download `url` (plain or via proxy), optionally extract the
 * database file(s) from an archive, and stream the bytes back as octet-stream.
 */
server.app.post('/fetch', requirePluginKey, async (req, res) => {
  const body = req.body as FetchRequest;
  let tmpDir: string | null = null;

  try {
    // ── Validate + clamp inputs ────────────────────────────────────────────
    if (!body?.url || typeof body.url !== 'string') throw Object.assign(new Error('Missing url'), { status: 400 });
    let target: URL;
    try {
      target = new URL(body.url);
    } catch {
      throw Object.assign(new Error(`Invalid url: ${body.url}`), { status: 400 });
    }
    if (target.protocol !== 'http:' && target.protocol !== 'https:') {
      throw Object.assign(new Error(`Unsupported protocol: ${target.protocol}`), { status: 400 });
    }

    const proxy = normalizeProxy(body.proxyUrl ?? DEFAULT_PROXY_URL);
    const timeoutMs = Math.min(Math.max(5_000, Number(body.timeoutMs) || DEFAULT_TIMEOUT_MS), 3_600_000);
    const maxBytes = Math.min(Number(body.maxBytes) > 0 ? Number(body.maxBytes) : MAX_BYTES_CEILING, MAX_BYTES_CEILING);
    const extract: 'auto' | 'none' | 'tar.gz' | 'zip' =
      body.extract === 'none' || body.extract === 'tar.gz' || body.extract === 'zip' ? body.extract : 'auto';
    const member = typeof body.member === 'string' && body.member.trim() ? body.member.trim() : undefined;
    const bundle = body.bundle === true;
    // POST support (OSV.dev's batch query and similar APIs): the caller passes a
    // JSON-serializable `body`; axios serializes it as application/json. GET is
    // the default — every pre-existing caller keeps working unchanged.
    const method: 'GET' | 'POST' = body.method === 'POST' ? 'POST' : 'GET';

    // ── Download (streamed; byte-counted so chunked responses are bounded too) ──
    let response;
    try {
      response = await axios.request<fs.ReadStream>({
        url: body.url,
        method,
        data: method === 'POST' ? body.body : undefined,
        responseType: 'stream',
        timeout: timeoutMs,
        proxy: proxy ?? false,
        maxContentLength: maxBytes, // rejects early when Content-Length is known
        headers: sanitizeHeaders(body.headers),
        validateStatus: (s) => s >= 200 && s < 300,
      });
    } catch (e) {
      const ax = e as AxiosError;
      if (ax.response) {
        stats.fetchFailuresTotal += 1;
        throw Object.assign(new Error(`Upstream returned HTTP ${ax.response.status}`), { status: 502 });
      }
      if (ax.code === 'ECONNABORTED' || ax.code === 'ETIMEDOUT') {
        stats.fetchFailuresTotal += 1;
        throw Object.assign(new Error(`Fetch timed out after ${timeoutMs} ms`), { status: 504 });
      }
      if (ax.code === 'ERR_BAD_RESPONSE') {
        stats.fetchFailuresTotal += 1;
        throw Object.assign(new Error(`Response exceeds maxBytes (${maxBytes})`), { status: 502 });
      }
      // Proxy CONNECT failures, DNS errors, refused connections — all surface here.
      stats.fetchFailuresTotal += 1;
      logger.warn(`Fetch failed for ${body.url}: ${ax.message ?? String(e)}`);
      throw Object.assign(new Error(`Fetch failed: ${ax.message ?? String(e)}`), { status: 502 });
    }

    const originStatus = response.status;
    const contentType = String(response.headers['content-type'] ?? 'application/octet-stream');
    const stream = response.data as unknown as fs.ReadStream;

    // Buffer to a temp file — extraction needs the whole archive, and even the
    // plain-file path is bounded by maxBytes (GeoIP DBs are <100 MiB).
    tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), `webfetch-${randomUUID()}`));
    const { archivePath, received } = await downloadToTempFile(stream, tmpDir, maxBytes);

    // Decide: plain file (passthrough), single member, or a multi-member bundle.
    let payloadPath = archivePath; // default: the raw download itself
    let extractedFrom: string | undefined;

    if (extract !== 'none') {
      const sniffed = await sniffArchive(archivePath);
      const { kind, error } = resolveKind(extract, sniffed);
      if (error) throw Object.assign(new Error(error), { status: 502 });

      if (kind) {
        const outDir = path.join(tmpDir, 'extracted');
        try {
          const result = await extractArchive(archivePath, outDir, { member, bundle });
          if (result.files.length === 0) {
            throw new Error(member
              ? `No archive member matches '${member}'`
              : 'No .mmdb/.csv member found in archive');
          }
          if (result.files.length > 1 && !bundle) {
            // Refuse to silently pick one — that is how a localized names file
            // once became "the" database. The caller must select or bundle.
            const names = result.files.map((f) => f.name).slice(0, 5).join(', ');
            throw new Error(`Archive contains ${result.files.length} candidate members (${names}${result.files.length > 5 ? ', …' : ''}) — pass a "member" glob to select one or set bundle:true`);
          }
          if (result.files.length === 1) {
            payloadPath = result.files[0].path;
            extractedFrom = path.basename(result.files[0].name);
          } else {
            // Multi-member bundle — re-tar into ONE file, named after the archive.
            const base = path.basename(target.pathname).replace(/\.(zip|tar\.gz|tgz|gz)$/i, '') || 'bundle';
            const bundlePath = path.join(tmpDir, `${base}.tar.gz`);
            await bundleFiles(result.files, bundlePath);
            payloadPath = bundlePath;
            extractedFrom = `${base}.tar.gz`;
          }
        } catch (e) {
          stats.fetchFailuresTotal += 1;
          throw Object.assign(new Error((e as Error).message), { status: 502 });
        }
      }
    }

    stats.fetchesTotal += 1;
    stats.bytesFetchedTotal += received;
    stats.lastFetchMs = Date.now();
    res.status(200);
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('x-webfetch-status', String(originStatus));
    res.setHeader('x-webfetch-content-type', contentType);
    if (extractedFrom) res.setHeader('x-webfetch-extracted-from', extractedFrom);
    streamFileToResponse(res, payloadPath);
  } catch (err) {
    const e = err as Error & { status?: number };
    const status = e.status ?? 500;
    if (!res.headersSent) res.status(status).json({ error: e.message });
    else res.destroy();
  } finally {
    if (tmpDir) await fsp.rm(tmpDir, { recursive: true, force: true }).catch(() => undefined);
  }
});

/** POST /monitoring — no device-facing work; reports fetch-service health. */
server.app.post('/monitoring', (_req, res) => {
  const metrics: Record<string, unknown> = {
    'webfetch.fetchesTotal': stats.fetchesTotal,
    'webfetch.fetchFailuresTotal': stats.fetchFailuresTotal,
    'webfetch.bytesFetchedTotal': stats.bytesFetchedTotal,
  };
  res.status(200).json({
    collectedAt: new Date().toISOString(),
    health: (stats.fetchFailuresTotal > 0 ? 'warning' : 'ok') as Health,
    metrics,
    metricDescriptors: METRIC_DESCRIPTORS,
  });
});

server.listen().catch((err) => {
  // eslint-disable-next-line no-console
  console.error('[web-fetch] failed to start HTTP server:', err.message);
  process.exit(1);
});
