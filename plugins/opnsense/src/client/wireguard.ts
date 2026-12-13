import { AxiosInstance } from 'axios';
import { get, post, OpnsenseApiResult } from './http';

/**
 * WireGuard module: servers (tunnels), peers/clients, general settings and the
 * wireguard service. Docs: development/api/core/wireguard.html.
 *
 * ROUTE NAMES ARE CAMELCASE — they are the Phalcon controller action names
 * (getClient, setClient, searchServer, …). Snake_case variants 404, and the
 * 404 body is easy to miss: the first live peer.set run failed with an opaque
 * "unknown error" because every write route here was snake_case. GET-only
 * routes that look fine (`/client/get`, `/service/show`) are single words.
 *
 * Key material is NOT generated here — key pairs are provisioned by the
 * secrets provider plugin and arrive as step credentials; this client only
 * writes them to the appliance (server.set / peer.add). The appliance's own
 * `keyPair` endpoint exists but is intentionally unused so all key material
 * stays in the UNM backend.
 */

// --- Servers -------------------------------------------------------------------

/**
 * GET /api/wireguard/client/listServers — all wireguard servers (uuid+name rows).
 * NOTE: despite the name this route lives on the CLIENT controller, not the
 * server one — /server/list_servers 404s (that was the servers.read 502).
 */
export function listServers(client: AxiosInstance): Promise<OpnsenseApiResult> {
  return get(client, '/api/wireguard/client/listServers');
}

/** GET /api/wireguard/server/getServer/$uuid — one server (or the first when uuid omitted). */
export function getServer(client: AxiosInstance, uuid?: string): Promise<OpnsenseApiResult> {
  return get(client, `/api/wireguard/server/getServer${uuid ? `/${encodeURIComponent(uuid)}` : ''}`);
}

/** GET /api/wireguard/server/searchServer — search servers (rows[]). */
export function searchServers(client: AxiosInstance, query?: Record<string, unknown>): Promise<OpnsenseApiResult> {
  return get(client, '/api/wireguard/server/searchServer', query);
}

/**
 * POST /api/wireguard/server/addServer — add a server (staged).
 * OPNsense's addBase() reads the body from POST[post_field], where post_field is
 * the model name ('server'), so the object must be nested: { server: {…} }.
 */
export function addServer(client: AxiosInstance, server: Record<string, unknown>): Promise<OpnsenseApiResult> {
  return post(client, '/api/wireguard/server/addServer', { server });
}

/** POST /api/wireguard/server/setServer/$uuid — update a server (staged). Body: { server: {…} }. */
export function setServer(client: AxiosInstance, uuid: string, server: Record<string, unknown>): Promise<OpnsenseApiResult> {
  return post(client, `/api/wireguard/server/setServer/${encodeURIComponent(uuid)}`, { server });
}

/** POST /api/wireguard/server/delServer/$uuid — delete a server (staged). */
export function deleteServer(client: AxiosInstance, uuid: string): Promise<OpnsenseApiResult> {
  return post(client, `/api/wireguard/server/delServer/${encodeURIComponent(uuid)}`, {});
}

/** POST /api/wireguard/server/toggleServer/$uuid — enable/disable a server (staged). */
export function toggleServer(client: AxiosInstance, uuid: string): Promise<OpnsenseApiResult> {
  return post(client, `/api/wireguard/server/toggleServer/${encodeURIComponent(uuid)}`, {});
}

// --- Peers / clients ---------------------------------------------------------------

/** GET /api/wireguard/client/get — all peers across servers (entries keyed by uuid). */
export function getPeers(client: AxiosInstance): Promise<OpnsenseApiResult> {
  return get(client, '/api/wireguard/client/get');
}

/** GET /api/wireguard/client/getClient/$uuid — one peer (or the first when uuid omitted). */
export function getPeer(client: AxiosInstance, uuid?: string): Promise<OpnsenseApiResult> {
  return get(client, `/api/wireguard/client/getClient${uuid ? `/${encodeURIComponent(uuid)}` : ''}`);
}

/** GET /api/wireguard/client/searchClient — search peers (rows[]). */
export function searchPeers(client: AxiosInstance, query?: Record<string, unknown>): Promise<OpnsenseApiResult> {
  return get(client, '/api/wireguard/client/searchClient', query);
}

/**
 * POST /api/wireguard/client/addClientBuilder — add a peer (staged).
 * The builder endpoint reads POST['configbuilder'] and links the new peer to
 * configbuilder.server (a server uuid), so the peer object is nested there.
 */
export function addPeer(client: AxiosInstance, peer: Record<string, unknown>): Promise<OpnsenseApiResult> {
  return post(client, '/api/wireguard/client/addClientBuilder', { configbuilder: peer });
}

/**
 * POST /api/wireguard/client/setClient/$uuid — update a peer (staged).
 * Body: { client: {…} }. IMPORTANT: setClientAction syncs the peer's server
 * assignment from POST['client']['servers'] (comma-separated server uuids, a
 * volatile ModelRelationField). A body WITHOUT that field unassigns the peer
 * from every WireGuard instance — callers must echo the peer's current
 * assignment (the `servers` relation of the list read) to keep it intact.
 */
export function setPeer(client: AxiosInstance, uuid: string, peer: Record<string, unknown>): Promise<OpnsenseApiResult> {
  return post(client, `/api/wireguard/client/setClient/${encodeURIComponent(uuid)}`, { client: peer });
}

/** POST /api/wireguard/client/delClient/$uuid — delete a peer (staged). */
export function deletePeer(client: AxiosInstance, uuid: string): Promise<OpnsenseApiResult> {
  return post(client, `/api/wireguard/client/delClient/${encodeURIComponent(uuid)}`, {});
}

/** POST /api/wireguard/client/toggleClient/$uuid — enable/disable a peer (staged). */
export function togglePeer(client: AxiosInstance, uuid: string): Promise<OpnsenseApiResult> {
  return post(client, `/api/wireguard/client/toggleClient/${encodeURIComponent(uuid)}`, {});
}

/** GET /api/wireguard/client/getServerInfo/$uuid — server info incl. its public key (for peer wiring). */
export function getServerInfo(client: AxiosInstance, uuid?: string): Promise<OpnsenseApiResult> {
  return get(client, `/api/wireguard/client/getServerInfo${uuid ? `/${encodeURIComponent(uuid)}` : ''}`);
}

// --- General + service -----------------------------------------------------------------

/** GET /api/wireguard/general/get — general wireguard settings. */
export function getGeneralSettings(client: AxiosInstance): Promise<OpnsenseApiResult> {
  return get(client, '/api/wireguard/general/get');
}

/** POST /api/wireguard/general/set — update general settings (staged). Body: the settings object. */
export function setGeneralSettings(client: AxiosInstance, settings: Record<string, unknown>): Promise<OpnsenseApiResult> {
  return post(client, '/api/wireguard/general/set', settings);
}

/** GET /api/wireguard/service/status — wireguard service status. */
export function getServiceStatus(client: AxiosInstance): Promise<OpnsenseApiResult> {
  return get(client, '/api/wireguard/service/status');
}

/**
 * GET /api/wireguard/service/show — LIVE runtime state (the data behind the
 * web UI's WireGuard → Status/diagnostics page). Returns rows[] with two row
 * types: `interface` (one per wg interface) and `peer` (one per connected peer),
 * carrying `endpoint`, `latest-handshake-age` (seconds), `latest-handshake-epoch`,
 * `transfer-rx`/`transfer-tx` (cumulative bytes) and `peer-status` (online/offline).
 */
export function getServiceShow(client: AxiosInstance): Promise<OpnsenseApiResult> {
  return get(client, '/api/wireguard/service/show');
}

/** POST /api/wireguard/service/reconfigure — ACTIVATE staged wireguard changes (reload the service). */
export function reconfigureService(client: AxiosInstance): Promise<OpnsenseApiResult> {
  return post(client, '/api/wireguard/service/reconfigure', {});
}