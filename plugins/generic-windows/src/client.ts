/**
 * WinRM client pool — one WinrmClient per (endpoint, credentials) pair,
 * shared across requests (skill: build once per endpoint+creds, cache in a
 * module-level map). The SDK client (packages/plugin-sdk/src/winrm) is the
 * proven port of the Python spike client: NTLM dance + per-message MS-WSMV
 * encryption + full shell lifecycle, live-verified against Win 11 build 26300.
 */

import { WinrmClient } from '@unm/plugin-sdk/winrm';

const clients = new Map<string, WinrmClient>();

function clientKey(host: string, port: number, user: string): string {
  return `${host}:${port}|${user}`;
}

/**
 * Get (or create) the shared client for one endpoint+credentials. The client
 * is stateless per request (each powershell() call opens its own shell), so
 * sharing across concurrent requests is safe.
 */
export function getClient(host: string, port: number, user: string, password: string): WinrmClient {
  const key = clientKey(host, port, user);
  let c = clients.get(key);
  if (!c) {
    c = new WinrmClient({ host, port, user, password });
    clients.set(key, c);
  }
  return c;
}

/** Drop a cached client (e.g. after auth failures — forces a fresh dance). */
export function dropClient(host: string, port: number, user: string): void {
  clients.delete(clientKey(host, port, user));
}