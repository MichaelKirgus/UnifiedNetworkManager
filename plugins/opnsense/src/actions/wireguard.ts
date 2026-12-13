import * as wg from '../client/wireguard';
import {
  buildWgDiagnostics,
  extractKeyedPeers,
  extractServerNames,
  extractShowRows,
  isRecord,
} from './wireguardDiagnostics';
import { ActionDescriptor } from './types';

/**
 * WireGuard actions. Key material is NOT generated here — it is provisioned by
 * the secrets provider and arrives in `ctx.credentials` under a namespace named
 * after the plan's secretRef (e.g. credentials['keyA'] = { publicKey, privateKey },
 * credentials['psk'] = { psk }). Actions reference those namespaces via
 * `input.credentialRef` / `input.pskRef`, so the same action works for whichever
 * endpoint's material was injected. This is what makes the multi-device tunnel
 * intent possible: each side's peer step receives the REMOTE side's public key
 * and the SHARED pre-shared key as resolved credentials at execution time (the
 * plugin never sees key values during planning).
 *
 * Field names + body shape follow OPNsense's authoritative models:
 *   - server: Server.xml — name, pubkey, privkey, port, tunneladdress, enabled.
 *     `instance` is an AutoNumberField the appliance assigns (the wgN interface
 *     number), so it is deliberately never sent.
 *   - peer:   Client.xml — enabled, name, pubkey, psk, tunneladdress (the
 *     AllowedIPs list), serveraddress/serverport (the remote endpoint), keepalive.
 *     `server` carries the parent server uuid and is read by the
 *     addClientBuilder endpoint to link the peer.
 * The client wraps these objects in the model-name keys OPNsense's addBase /
 * setBase require ({ server: {...} } / { configbuilder: {...} }).
 *
 * Route names are camelCase (Phalcon action names) — see client/wireguard.ts.
 * A snake_case route 404s, and the http client never throws on non-2xx, so the
 * failure surfaces as an opaque success:false — hence the httpStatus/httpBody
 * capture on every write below.
 */

function dataOf(res: { ok: boolean; status: number; data: unknown }): Record<string, unknown> | undefined {
  return res.ok && res.data !== null && typeof res.data === 'object' ? (res.data as Record<string, unknown>) : undefined;
}

/**
 * Truncated, stringified copy of a response body for failure diagnostics.
 * Non-2xx bodies (OPNsense 404 route errors, 5xx PHP errors) used to be
 * dropped entirely — the plan executor then reported a bare "unknown error".
 */
function responseExcerpt(data: unknown): string {
  let s: string;
  try {
    s = typeof data === 'string' ? data : JSON.stringify(data ?? '');
  } catch {
    s = String(data ?? '');
  }
  return s.length > 300 ? `${s.slice(0, 300)}…` : s;
}

/** Reads a provisioned keypair from the step credentials by ref name. */
function keypairOf(ctx: { credentials: Record<string, unknown> }, ref: string): { publicKey?: string; privateKey?: string } | undefined {
  const v = ctx.credentials[ref];
  return v && typeof v === 'object' ? (v as { publicKey?: string; privateKey?: string }) : undefined;
}

/** Reads a provisioned pre-shared key from the step credentials by ref name. */
function pskOf(ctx: { credentials: Record<string, unknown> }, ref: string): string | undefined {
  const v = ctx.credentials[ref];
  if (v && typeof v === 'object') {
    const psk = (v as { psk?: unknown }).psk;
    if (typeof psk === 'string' && psk.length > 0) return psk;
  }
  return undefined;
}

export const wireguardActions: ActionDescriptor[] = [
  // --- Reads -----------------------------------------------------------------

  {
    id: 'wireguard.servers.read',
    label: 'Read WireGuard servers',
    module: 'WireGuard',
    riskLevel: 'read',
    deviceCount: 1,
    inputSchema: {},
    execute: async (ctx) => {
      const res = await wg.listServers(ctx.client);
      return { success: res.ok, details: dataOf(res) ?? {} };
    },
  },
  {
    id: 'wireguard.peers.read',
    label: 'Read WireGuard peers',
    module: 'WireGuard',
    riskLevel: 'read',
    deviceCount: 1,
    inputSchema: {},
    execute: async (ctx) => {
      const res = await wg.getPeers(ctx.client);
      return { success: res.ok, details: dataOf(res) ?? {} };
    },
  },
  {
    id: 'wireguard.tunnel.verify',
    label: 'Read WireGuard runtime state (handshakes)',
    description:
      'Reads the live WireGuard service state (per-peer handshake age, transfers, status) via service/show. Use after a tunnel plan to confirm the peers actually handshook — gateway/dpinger status is NOT authoritative for tunnels.',
    module: 'WireGuard',
    riskLevel: 'read',
    deviceCount: 1,
    inputSchema: {},
    execute: async (ctx) => {
      const res = await wg.getServiceShow(ctx.client);
      return { success: res.ok, details: dataOf(res) ?? {} };
    },
  },

  // --- Server ------------------------------------------------------------------

  {
    id: 'wireguard.server.set',
    label: 'Create WireGuard server (staged)',
    module: 'WireGuard',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: {
      name: { type: 'string', required: true },
      /** This endpoint's tunnel IP with prefix, e.g. '10.255.0.1/30' or 'fd42:1:1:9::1/127'. */
      tunnelAddress: { type: 'string', required: true },
      listenPort: { type: 'number', min: 1, max: 65535, default: 51820 },
      /** Namespace in step credentials holding THIS endpoint's keypair (default 'self'). */
      credentialRef: { type: 'string', default: 'self' },
    },
    execute: async (ctx, input) => {
      const ref = typeof input.credentialRef === 'string' ? input.credentialRef : 'self';
      const keys = keypairOf(ctx, ref);
      if (!keys?.publicKey || !keys.privateKey) {
        return { success: false, error: `No WireGuard keypair found under credentials["${ref}"] — the plan must provision one for this step` };
      }
      // OPNsense Server.xml fields. `instance` is deliberately omitted — it is an
      // AutoNumberField the appliance assigns; sending a value would fight it.
      const server: Record<string, unknown> = {
        name: String(input.name),
        pubkey: keys.publicKey,
        privkey: keys.privateKey,
        port: typeof input.listenPort === 'number' ? input.listenPort : 51820,
        tunneladdress: String(input.tunnelAddress),
        enabled: '1',
      };
      const res = await wg.addServer(ctx.client, server);
      const d = dataOf(res);
      // Surface the created uuid so a later peer step can bind to it via
      // output-ref substitution (${steps[N].result.details.uuid}).
      return { success: res.ok, applied: false, details: { ...(d ?? {}), uuid: typeof d?.['uuid'] === 'string' ? (d['uuid'] as string) : undefined } };
    },
  },
  {
    id: 'wireguard.server.delete',
    label: 'Delete WireGuard server (staged)',
    module: 'WireGuard',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: { uuid: { type: 'string', required: true } },
    execute: async (ctx, input) => {
      const res = await wg.deleteServer(ctx.client, String(input.uuid));
      return { success: res.ok, applied: false, details: dataOf(res) ?? {} };
    },
  },
  {
    id: 'wireguard.server.update',
    label: 'Update WireGuard server (staged)',
    description:
      'Updates fields of an EXISTING server in place — no delete/recreate, the uuid is preserved. ' +
      'OPNsense setBase applies only the fields you send; everything else is untouched. ' +
      'Key rotation: credentialRef writes pubkey+privkey together. Naming note: wireguard.server.set ' +
      'CREATEs (legacy); this action UPDATES. Staged: run wireguard.service.reconfigure to activate.',
    module: 'WireGuard',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: {
      /** uuid of the server to update (must already exist on this appliance). */
      uuid: { type: 'string', required: true },
      name: { type: 'string' },
      /** This endpoint's tunnel IP with prefix → Server.xml 'tunneladdress'. */
      tunnelAddress: { type: 'string' },
      /** Listen port → Server.xml 'port'. */
      listenPort: { type: 'number', min: 1, max: 65535 },
      /** Enable/disable without deleting (false → disabled server, config preserved). */
      enabled: { type: 'boolean' },
      /** Namespace holding THIS endpoint's keypair — rotation writes pubkey+privkey. */
      credentialRef: { type: 'string' },
    },
    execute: async (ctx, input) => {
      const uuid = String(input.uuid);
      // Partial update: ONLY the fields the caller provided.
      const server: Record<string, unknown> = {};
      if (typeof input.name === 'string' && input.name.length > 0) server['name'] = input.name;
      if (typeof input.tunnelAddress === 'string' && input.tunnelAddress.length > 0) server['tunneladdress'] = input.tunnelAddress;
      if (typeof input.listenPort === 'number') server['port'] = input.listenPort;
      if (typeof input.enabled === 'boolean') server['enabled'] = input.enabled ? '1' : '0';
      if (typeof input.credentialRef === 'string' && input.credentialRef.length > 0) {
        const keys = keypairOf(ctx, input.credentialRef);
        if (!keys?.publicKey || !keys.privateKey) {
          return { success: false, error: `No complete WireGuard keypair found under credentials["${input.credentialRef}"] — key rotation needs both publicKey and privateKey` };
        }
        server['pubkey'] = keys.publicKey;
        server['privkey'] = keys.privateKey;
      }
      if (Object.keys(server).length === 0) {
        return { success: false, error: 'server.update requires at least one field to update (name/tunnelAddress/listenPort/enabled/credentialRef)' };
      }
      // Existence guard — same setBase upsert trap as peer.set. Uses searchServer
      // (the standard mutable-model route, camelCase). servers.read's listServers
      // lives on the CLIENT controller (/api/wireguard/client/listServers) — the
      // old /server/list_servers call 404'd, which surfaced as the 502 in
      // backlog #11; the client now targets the correct route.
      const list = await wg.searchServers(ctx.client);
      if (!list.ok) {
        return { success: false, error: `Cannot verify server ${uuid} exists (search read failed: HTTP ${list.status}) — refusing to POST blind (setBase upserts unknown uuids)` };
      }
      if (!JSON.stringify(list.data ?? '').includes(uuid)) {
        return { success: false, error: `Server ${uuid} not found on this appliance — refusing to POST (setBase would create it as a ghost server)` };
      }
      const res = await wg.setServer(ctx.client, uuid, server);
      const d = dataOf(res);
      const rejected = d !== undefined && d['result'] === 'failed';
      return {
        success: res.ok && !rejected,
        applied: false,
        details: {
          ...(d ?? {}),
          uuid,
          updatedFields: Object.keys(server),
          ...(res.ok ? {} : { httpStatus: res.status, httpBody: responseExcerpt(res.data) }),
        },
        ...(rejected ? { error: 'The appliance rejected the update (validation failed) — see details for the field errors' } : {}),
        ...(!res.ok ? { error: `The appliance returned HTTP ${res.status} for setServer — see details.httpBody` } : {}),
      };
    },
  },
  {
    id: 'wireguard.server.toggle',
    label: 'Toggle WireGuard server enabled state (staged)',
    description:
      'Flips the enabled flag of an existing server — same behaviour as the OPNsense UI button, ' +
      'no delete/recreate, uuid preserved. For deterministic enable/disable use wireguard.server.update ' +
      'with an explicit `enabled` field. Unknown uuids are a no-op (toggle never creates). ' +
      'Staged: run wireguard.service.reconfigure to activate.',
    module: 'WireGuard',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: { uuid: { type: 'string', required: true } },
    execute: async (ctx, input) => {
      const res = await wg.toggleServer(ctx.client, String(input.uuid));
      const d = dataOf(res);
      const rejected = d !== undefined && d['result'] === 'failed';
      return {
        success: res.ok && !rejected,
        applied: false,
        details: {
          ...(d ?? {}),
          uuid: String(input.uuid),
          ...(res.ok ? {} : { httpStatus: res.status, httpBody: responseExcerpt(res.data) }),
        },
        ...(rejected ? { error: 'The appliance rejected the toggle — see details' } : {}),
        ...(!res.ok ? { error: `The appliance returned HTTP ${res.status} for toggleServer — see details.httpBody` } : {}),
      };
    },
  },

  // --- Peers ---------------------------------------------------------------------

  {
    id: 'wireguard.peer.add',
    label: 'Add WireGuard peer (staged)',
    module: 'WireGuard',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: {
      name: { type: 'string', required: true },
      /** The REMOTE endpoint's public host (e.g. its WAN IP or hostname). */
      endpointHost: { type: 'string', required: true },
      /** The REMOTE endpoint's port (the remote server's listen port). */
      endpointPort: { type: 'number', min: 1, max: 65535 },
      /** CIDRs this peer may reach — OPNsense 'tunneladdress' (AllowedIPs). Defaults to route-everything when empty. */
      allowedSubnets: { type: 'array', items: { type: 'string' } },
      /** Namespace in step credentials holding the REMOTE endpoint's keypair (its publicKey is used). */
      credentialRef: { type: 'string', required: true },
      /** Namespace in step credentials holding the shared pre-shared key (optional but recommended). */
      pskRef: { type: 'string' },
      /** uuid of the LOCAL server this peer belongs to (links via configbuilder.server). */
      serverUuid: { type: 'string', required: true },
      keepalive: { type: 'number', min: 1, max: 65535 },
    },
    execute: async (ctx, input) => {
      const ref = String(input.credentialRef);
      const keys = keypairOf(ctx, ref);
      if (!keys?.publicKey) {
        return { success: false, error: `No public key found under credentials["${ref}"] — the plan must provision the remote endpoint's keypair for this step` };
      }
      // Optional shared pre-shared key (WireGuard PSK, base64). When the plan
      // provisions one, BOTH sides write the identical value — a mismatch makes
      // the handshake fail forever with no error surfaced anywhere, so the two
      // sides must never diverge.
      let psk: string | undefined;
      if (typeof input.pskRef === 'string' && input.pskRef.length > 0) {
        const p = pskOf(ctx, input.pskRef);
        if (!p) {
          return { success: false, error: `No pre-shared key found under credentials["${input.pskRef}"] — the plan must provision one for this step` };
        }
        psk = p;
      }
      // OPNsense Client.xml fields. 'tunneladdress' carries the AllowedIPs list;
      // 'server' links the parent server uuid (read by add_client_builder).
      const provided = Array.isArray(input.allowedSubnets) ? (input.allowedSubnets as string[]).filter((s) => typeof s === 'string' && s.length > 0) : [];
      const allowed = provided.length > 0 ? provided : ['0.0.0.0/0', '::/0'];
      const peer: Record<string, unknown> = {
        enabled: '1',
        name: String(input.name),
        pubkey: keys.publicKey,
        tunneladdress: allowed,
        serveraddress: String(input.endpointHost),
        server: String(input.serverUuid),
      };
      if (typeof input.endpointPort === 'number') peer['serverport'] = input.endpointPort;
      if (psk) peer['psk'] = psk;
      if (typeof input.keepalive === 'number') peer['keepalive'] = input.keepalive;
      const res = await wg.addPeer(ctx.client, peer);
      return { success: res.ok, applied: false, details: dataOf(res) ?? {} };
    },
  },
  {
    id: 'wireguard.peer.set',
    label: 'Update WireGuard peer (staged)',
    description:
      'Updates fields of an EXISTING peer in place — no delete/recreate, the peer uuid is preserved. ' +
      "OPNsense setBase applies only the fields you send; everything else on the peer is untouched. " +
      "The peer's server assignment is read from the live config and echoed back in the POST, so an " +
      'in-place update never unassigns the peer from its WireGuard instance (setClientAction drops the ' +
      'assignment when the `servers` field is missing). Secret material (remote public key, shared PSK) ' +
      'comes from provisioned credential namespaces (credentialRef/pskRef) exactly like peer.add. ' +
      'Staged: run wireguard.service.reconfigure to activate.',
    module: 'WireGuard',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: {
      /** uuid of the peer to update (must already exist on this appliance). */
      uuid: { type: 'string', required: true },
      name: { type: 'string' },
      /** The REMOTE endpoint's public host → Client.xml 'serveraddress'. */
      endpointHost: { type: 'string' },
      /** The REMOTE endpoint's port → Client.xml 'serverport'. */
      endpointPort: { type: 'number', min: 1, max: 65535 },
      /** CIDRs this peer may reach → Client.xml 'tunneladdress' (AllowedIPs). Empty = leave unchanged. */
      allowedSubnets: { type: 'array', items: { type: 'string' } },
      keepalive: { type: 'number', min: 1, max: 65535 },
      /** Enable/disable without deleting (false → disabled peer, config preserved). */
      enabled: { type: 'boolean' },
      /** Namespace holding the REMOTE endpoint's keypair — only its publicKey is written. */
      credentialRef: { type: 'string' },
      /** Namespace holding the shared pre-shared key. */
      pskRef: { type: 'string' },
    },
    execute: async (ctx, input) => {
      const uuid = String(input.uuid);
      // Build the partial update: ONLY the fields the caller provided — setBase
      // leaves every un-posted field of the loaded peer untouched.
      const peer: Record<string, unknown> = {};
      if (typeof input.name === 'string' && input.name.length > 0) peer['name'] = input.name;
      if (typeof input.endpointHost === 'string' && input.endpointHost.length > 0) peer['serveraddress'] = input.endpointHost;
      if (typeof input.endpointPort === 'number') peer['serverport'] = input.endpointPort;
      if (Array.isArray(input.allowedSubnets)) {
        const subnets = (input.allowedSubnets as unknown[]).filter((s): s is string => typeof s === 'string' && s.length > 0);
        if (subnets.length > 0) peer['tunneladdress'] = subnets;
      }
      if (typeof input.keepalive === 'number') peer['keepalive'] = input.keepalive;
      if (typeof input.enabled === 'boolean') peer['enabled'] = input.enabled ? '1' : '0';
      if (typeof input.credentialRef === 'string' && input.credentialRef.length > 0) {
        const keys = keypairOf(ctx, input.credentialRef);
        if (!keys?.publicKey) {
          return { success: false, error: `No public key found under credentials["${input.credentialRef}"] — the plan must provision the remote endpoint's keypair for this step` };
        }
        peer['pubkey'] = keys.publicKey;
      }
      if (typeof input.pskRef === 'string' && input.pskRef.length > 0) {
        const p = pskOf(ctx, input.pskRef);
        if (!p) {
          return { success: false, error: `No pre-shared key found under credentials["${input.pskRef}"] — the plan must provision one for this step` };
        }
        peer['psk'] = p;
      }
      if (Object.keys(peer).length === 0) {
        return { success: false, error: 'peer.set requires at least one field to update (name/endpointHost/endpointPort/allowedSubnets/keepalive/enabled/credentialRef/pskRef)' };
      }
      // Existence + assignment guard. OPNsense's setBase UPSERTS — a well-formed
      // but unknown uuid would CREATE a ghost peer instead of failing. Worse,
      // setClientAction syncs the peer's server assignment from
      // POST['client']['servers'] (a volatile ModelRelationField): a body
      // WITHOUT that field removes the peer from every server's peers list,
      // silently unassigning it from its WireGuard instance. One list read
      // therefore has to prove BOTH: the peer exists, and what its current
      // assignment is so we can echo it back exactly like the OPNsense UI does.
      const list = await wg.getPeers(ctx.client);
      if (!list.ok) {
        return { success: false, error: `Cannot verify peer ${uuid} exists (list read failed: HTTP ${list.status}) — refusing to POST blind (setBase upserts unknown uuids)` };
      }
      // Live shape (verified on OPNsense 26.x): data.client.clients.client is an
      // object keyed by peer uuid; each entry carries the hydrated `servers`
      // relation { <server-uuid>: { selected: 0|1, value: <server-name> }, … }
      // covering ALL servers of the appliance.
      const entries = (list.data as { client?: { clients?: { client?: unknown } } } | undefined)?.client?.clients?.client;
      const entry =
        entries !== null && typeof entries === 'object' && !Array.isArray(entries)
          ? (entries as Record<string, unknown>)[uuid]
          : undefined;
      if (entry === undefined || entry === null || typeof entry !== 'object') {
        return { success: false, error: `Peer ${uuid} not found on this appliance — refusing to POST (setBase would create it as a ghost peer)` };
      }
      const relation = (entry as Record<string, unknown>)['servers'];
      if (relation === undefined || relation === null || typeof relation !== 'object' || Array.isArray(relation)) {
        return {
          success: false,
          error: `Peer ${uuid} carries no parsable \`servers\` relation in the list read — refusing to POST (setClientAction would unassign the peer from its WireGuard instance)`,
        };
      }
      const assigned = Object.entries(relation as Record<string, unknown>)
        .filter(([, v]) => {
          const sel = v !== null && typeof v === 'object' ? (v as { selected?: unknown }).selected : undefined;
          return sel === 1 || sel === '1' || sel === true;
        })
        .map(([serverUuid]) => serverUuid);
      // Echo the assignment back (comma-separated server uuids). An unassigned
      // peer (nothing selected) omits the field — the appliance-side sync loop
      // is then a no-op because the uuid appears in no server's peers list.
      const body: Record<string, unknown> = { ...peer };
      if (assigned.length > 0) body['servers'] = assigned.join(',');
      // setBase answers HTTP 200 with {result:'failed'} on validation errors —
      // detect it instead of reporting a silent success. (The older write
      // actions keep their shipped res.ok semantics; hardening them is a
      // separate follow-up.)
      const res = await wg.setPeer(ctx.client, uuid, body);
      const d = dataOf(res);
      const rejected = d !== undefined && d['result'] === 'failed';
      return {
        success: res.ok && !rejected,
        applied: false,
        details: {
          ...(d ?? {}),
          uuid,
          updatedFields: Object.keys(peer),
          ...(res.ok ? {} : { httpStatus: res.status, httpBody: responseExcerpt(res.data) }),
        },
        ...(rejected ? { error: 'The appliance rejected the update (validation failed) — see details for the field errors' } : {}),
        ...(!res.ok ? { error: `The appliance returned HTTP ${res.status} for setClient — see details.httpBody` } : {}),
      };
    },
  },
  {
    id: 'wireguard.peer.toggle',
    label: 'Toggle WireGuard peer enabled state (staged)',
    description:
      'Flips the enabled flag of an existing peer — same behaviour as the OPNsense UI button, ' +
      'no delete/recreate, uuid preserved. For deterministic enable/disable use wireguard.peer.set ' +
      'with an explicit `enabled` field. Unknown uuids are a no-op (toggle never creates). ' +
      'Staged: run wireguard.service.reconfigure to activate.',
    module: 'WireGuard',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: { uuid: { type: 'string', required: true } },
    execute: async (ctx, input) => {
      const res = await wg.togglePeer(ctx.client, String(input.uuid));
      const d = dataOf(res);
      const rejected = d !== undefined && d['result'] === 'failed';
      return {
        success: res.ok && !rejected,
        applied: false,
        details: {
          ...(d ?? {}),
          uuid: String(input.uuid),
          ...(res.ok ? {} : { httpStatus: res.status, httpBody: responseExcerpt(res.data) }),
        },
        ...(rejected ? { error: 'The appliance rejected the toggle — see details' } : {}),
        ...(!res.ok ? { error: `The appliance returned HTTP ${res.status} for toggleClient — see details.httpBody` } : {}),
      };
    },
  },
  {
    id: 'wireguard.peer.delete',
    label: 'Delete WireGuard peer (staged)',
    module: 'WireGuard',
    riskLevel: 'write',
    staged: true,
    deviceCount: 1,
    inputSchema: { uuid: { type: 'string', required: true } },
    execute: async (ctx, input) => {
      const res = await wg.deletePeer(ctx.client, String(input.uuid));
      return { success: res.ok, applied: false, details: dataOf(res) ?? {} };
    },
  },

  // --- Service -----------------------------------------------------------------------

  {
    id: 'wireguard.service.reconfigure',
    label: 'Apply staged WireGuard changes (reload service)',
    module: 'WireGuard',
    riskLevel: 'write',
    deviceCount: 1,
    inputSchema: {},
    execute: async (ctx) => {
      const res = await wg.reconfigureService(ctx.client);
      return { success: res.ok, applied: res.ok, details: dataOf(res) ?? {} };
    },
  },
  {
    id: 'wireguard.tunnel.diagnose',
    label: 'Diagnose WireGuard tunnels',
    description:
      'Joins configured WireGuard state (servers/peers) with the live runtime state (service/show) and reports a per-peer verdict — healthy / stale / no-handshake / not-running / disabled / unconfigured — with human-readable findings. Read-only. Degrades gracefully: when the configured-state reads fail, verdicts reflect runtime state only and the gap is reported in findings.',
    module: 'WireGuard',
    riskLevel: 'read',
    deviceCount: 1,
    inputSchema: {},
    execute: async (ctx) => {
      // Transport-level rejections (timeout, ECONNREFUSED) must degrade like
      // HTTP-level failures: the http client pins validateStatus so non-2xx
      // never rejects, but axios still rejects on transport errors — without
      // this wrapper a single slow read would sink the whole diagnose via
      // Promise.all, contradicting the action's own degradation contract.
      interface SettledRead { ok: boolean; status: number; data: unknown; transportError?: string }
      const settle = async (p: Promise<{ ok: boolean; status: number; data: unknown }>): Promise<SettledRead> => {
        try {
          return await p;
        } catch (e) {
          return { ok: false, status: 0, data: null, transportError: e instanceof Error ? e.message : String(e) };
        }
      };
      const readLabel = (r: SettledRead, what: string): string =>
        r.transportError !== undefined
          ? `${what} read failed (transport): ${r.transportError}`
          : `${what} read failed: HTTP ${r.status}`;
      const [statusRes, showRes, peersRes, serversRes] = await Promise.all([
        settle(wg.getServiceStatus(ctx.client)),
        settle(wg.getServiceShow(ctx.client)),
        settle(wg.getPeers(ctx.client)),
        settle(wg.listServers(ctx.client)),
      ]);
      // service/show is the core data source — without it there is nothing to
      // interpret, so a failure here is fatal (with the #236 body-diagnostic).
      if (!showRes.ok) {
        return {
          success: false,
          error:
            showRes.transportError !== undefined
              ? `WireGuard service/show read failed (transport): ${showRes.transportError}`
              : `The appliance returned HTTP ${showRes.status} for service/show — see details.httpBody`,
          details: { httpStatus: showRes.status, httpBody: responseExcerpt(showRes.data) },
        };
      }
      const rawRows = extractShowRows(showRes.data);
      if (rawRows === null) {
        return {
          success: false,
          error: 'service/show returned an unrecognisable envelope (expected {rows: [...]}) — refusing to guess',
          details: { httpBody: responseExcerpt(showRes.data) },
        };
      }
      // The other three reads degrade independently, with a finding each.
      const failures: string[] = [];
      const rows = rawRows.filter((r): r is Record<string, unknown> => isRecord(r));
      const skipped = rawRows.length - rows.length;
      if (skipped > 0) {
        failures.push(`${skipped} service/show row(s) were not objects — skipped`);
      }
      let serviceStatus: Record<string, unknown> | null = null;
      if (!statusRes.ok) {
        failures.push(`${readLabel(statusRes, 'WireGuard service/status')} — service state unknown`);
      } else if (isRecord(statusRes.data)) {
        serviceStatus = statusRes.data;
      } else {
        failures.push('WireGuard service/status returned an unrecognisable envelope — service state unknown');
      }
      if (!peersRes.ok) {
        failures.push(`${readLabel(peersRes, 'configured peer list')} — reporting runtime state only`);
      }
      if (!serversRes.ok) {
        failures.push(`${readLabel(serversRes, 'WireGuard server list')} — server names unavailable`);
      }
      let configuredPeers: Record<string, Record<string, unknown>> | null = null;
      if (peersRes.ok) {
        configuredPeers = extractKeyedPeers(peersRes.data);
        if (configuredPeers === null) {
          failures.push('configured peer list returned an unrecognisable envelope — reporting runtime state only');
        }
      }
      let serverNames: Record<string, string> | null = null;
      if (serversRes.ok) {
        serverNames = extractServerNames(serversRes.data);
        if (serverNames === null) {
          failures.push('WireGuard server list returned an unrecognisable envelope — server names unavailable');
        }
      }
      const result = buildWgDiagnostics({
        serviceStatus,
        runtimeRows: rows,
        configuredPeers,
        serverNames,
        failures,
      });
      return { success: true, details: result as unknown as Record<string, unknown> };
    },
  },
];
