/**
 * Connection helpers for the nginxproxymanager plugin (Plan 4c Task 5).
 *
 * - resolveNpmCredentials: the device's bound `usernamePassword` primary
 *   secret carries the NPM login (username = email identity, password =
 *   secret). Decrypted fields arrive at the top level of `credentials`.
 * - urlCandidates: ordered base-URL candidates from the management address +
 *   transport/port options. NPM's web UI defaults to HTTP :81; `auto` prefers
 *   HTTPS (accepting self-signed certs, common on NPM) and falls back to HTTP.
 * - isTransportError / withTransportFallback: connection-level failures (incl.
 *   TLS-handshake noise when a plain-HTTP NPM answers a TLS client) advance to
 *   the next candidate; HTTP-status/auth errors do not.
 */

import { NpmClientError, createNpmClient, type NpmClient } from './client/npmClient';

export interface NpmCredentials {
  /** NPM login identity (email). */
  identity: string;
  /** NPM login secret (password). */
  secret: string;
}

export type NpmTransport = 'auto' | 'http' | 'https';

export interface NpmEndpointSettings {
  transport?: NpmTransport;
  httpPort?: number;
  httpsPort?: number;
}

function pickString(obj: Record<string, unknown>, keys: string[]): string | undefined {
  for (const key of keys) {
    const v = obj[key];
    if (typeof v === 'string' && v.length > 0) return v;
  }
  return undefined;
}

/** Resolves the NPM login from the request's credentials body (primary secret). */
export function resolveNpmCredentials(
  creds: Record<string, unknown> | undefined,
): { creds?: NpmCredentials; error?: string } {
  const c = creds && typeof creds === 'object' ? creds : {};
  const identity = pickString(c, ['username', 'identity', 'email']);
  const secret = pickString(c, ['password', 'secret']);
  if (identity && secret) return { creds: { identity, secret } };
  return {
    error: 'No credentials — assign a Username/Password secret (the NPM login) to this device',
  };
}

/**
 * Ordered base-URL candidates for one management address.
 * - Full URL (http:// or https://) → used as-is (trailing slash trimmed).
 * - Bare host → scheme(s) from `transport`, port from the address (when it
 *   carries one) or from the http/https port options (defaults 81/443).
 * - `auto` → [https, http] (https first, http fallback).
 */
export function urlCandidates(managementAddress: string, settings: NpmEndpointSettings): string[] {
  const addr = (managementAddress ?? '').trim();
  if (!addr) return [];
  if (/^https?:\/\//i.test(addr)) return [addr.replace(/\/+$/, '')];

  // host[:port] — the port is the trailing numeric segment (plain IPv4/hostnames;
  // bracketed IPv6 addresses are not supported here — use a full URL for those).
  const colon = addr.lastIndexOf(':');
  const maybePort = colon >= 0 ? addr.slice(colon + 1) : '';
  const host = colon >= 0 && /^\d+$/.test(maybePort) ? addr.slice(0, colon) : addr;
  const explicitPort = colon >= 0 && /^\d+$/.test(maybePort) ? maybePort : undefined;

  const transport: NpmTransport =
    settings.transport === 'http' || settings.transport === 'https' ? settings.transport : 'auto';
  const httpPort = explicitPort ?? String(settings.httpPort ?? 81);
  const httpsPort = explicitPort ?? String(settings.httpsPort ?? 443);

  const httpUrl = `http://${host}:${httpPort}`;
  const httpsUrl = `https://${host}:${httpsPort}`;
  if (transport === 'http') return [httpUrl];
  if (transport === 'https') return [httpsUrl];
  return [httpsUrl, httpUrl];
}

/**
 * Ordered base-URL candidates preferring the application instance's own
 * address (per-app bindings Task 5).
 * - `app.ips[0]` present → build candidates from THAT host with the same
 *   port/transport semantics as urlCandidates (defaults 81/443, `auto` =
 *   https-first); bare IPv6 literals get brackets (litellm resolveBaseUrl
 *   precedent, plugins/litellm/src/client.ts).
 * - otherwise (no application context, or empty ips — the no-inventory-row
 *   dispatch shape) → delegate to urlCandidates(managementAddress, settings),
 *   so host-level derivation is byte-identical to before.
 */
export function urlCandidatesForApplication(
  app: { ips?: string[]; ports?: string[] },
  managementAddress: string,
  settings: NpmEndpointSettings,
): string[] {
  const raw = app.ips?.[0];
  const ip = typeof raw === 'string' ? raw.trim() : '';
  if (!ip) return urlCandidates(managementAddress, settings);
  // Bare IPv6 literal → bracket it once a port follows (colons >= 2 and not
  // already bracketed); everything else passes through to urlCandidates,
  // which applies the settings' port/transport semantics to the host.
  const colons = (ip.match(/:/g) ?? []).length;
  const host = colons >= 2 && !ip.startsWith('[') ? `[${ip}]` : ip;
  return urlCandidates(host, settings);
}

/**
 * True for connection-level failures — including TLS-handshake noise when a
 * plain-HTTP NPM answers a TLS client (self-signed/cert/version-number errors).
 * HTTP-status errors (status set) and auth errors are NOT transport errors.
 */
const TRANSPORT_ERROR_PATTERN =
  /timed out|connection refused|ECONN|ENOTFOUND|EHOSTUNREACH|EPIPE|socket hang up|EPROTO|wrong version number|certificate|self-signed|unable to verify|handshake|ssl|tls/i;

export function isTransportError(e: unknown): boolean {
  return (
    e instanceof NpmClientError &&
    e.status === undefined &&
    TRANSPORT_ERROR_PATTERN.test(e.message)
  );
}

/** Tries candidates in order; transport errors advance, everything else throws. */
export async function withTransportFallback<T>(
  candidates: string[],
  fn: (baseUrl: string) => Promise<T>,
): Promise<T> {
  if (candidates.length === 0) throw new NpmClientError('Missing managementAddress');
  let last: unknown;
  for (const baseUrl of candidates) {
    try {
      return await fn(baseUrl);
    } catch (e) {
      if (isTransportError(e)) {
        last = e;
        continue;
      }
      throw e;
    }
  }
  throw last;
}

/** Builds a bound NPM client for one candidate base URL. */
export function buildNpmClient(
  baseUrl: string,
  creds: NpmCredentials,
  timeoutMs: number,
): NpmClient {
  return createNpmClient({
    baseUrl,
    identity: creds.identity,
    secret: creds.secret,
    timeoutMs,
  });
}