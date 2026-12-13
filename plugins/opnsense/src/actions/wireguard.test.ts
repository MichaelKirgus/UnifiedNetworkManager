/**
 * Unit tests for the WireGuard write actions — they pin the EXACT request body
 * sent to OPNsense.
 *
 * Why this matters: OPNsense's addBase()/setBase() read the payload from
 * POST[post_field] (a nested model object) and Server.xml / Client.xml fix the
 * field names. A flat body, a wrong field name, or a stray volatile field is
 * rejected server-side — and because the appliance answers HTTP 200 with
 * {result:'failed'} on validation errors, a wrong body fails SILENTLY. That is
 * precisely the class of bug behind the GWST02 outage investigation, so these
 * assertions are the pre-merge contract (no live appliance is available here).
 *
 * Route names are camelCase (Phalcon actions). The first live peer.set run
 * failed with an opaque "unknown error" because the client targeted snake_case
 * routes that 404 — the URL assertions below pin the camelCase contract.
 *
 * Pure logic — a recording axios stand-in captures the POST bodies; no network.
 */
import type { AxiosInstance } from 'axios';
import { wireguardActions } from './wireguard';
import type { ActionContext, StepCredentials } from './types';

/** Recording axios stand-in: captures POST(path,body) + GET(path), canned response. */
function recordingClient(
  response: { status?: number; data?: unknown } = {},
  getResponse?: { status?: number; data?: unknown },
): {
  client: AxiosInstance;
  posts: { path: string; body: unknown }[];
  gets: string[];
} {
  const posts: { path: string; body: unknown }[] = [];
  const gets: string[] = [];
  const client = {
    post: async (path: string, body: unknown): Promise<{ status: number; data: unknown }> => {
      posts.push({ path, body });
      return { status: response.status ?? 200, data: response.data ?? { result: 'saved', uuid: 'uuid-abc' } };
    },
    get: async (path: string): Promise<{ status: number; data: unknown }> => {
      gets.push(path);
      const r = getResponse ?? response;
      return { status: r.status ?? 200, data: r.data ?? { rows: [] } };
    },
  } as unknown as AxiosInstance;
  return { client, posts, gets };
}

/**
 * Canned /client/get response in the live 26.x shape: entries keyed by peer
 * uuid, each carrying the hydrated `servers` relation
 * { <server-uuid>: { selected: 0|1, value: <server-name> }, … } — the same
 * data the OPNsense UI uses to pre-check the instance assignment.
 */
function peersListResponse(peerUuid: string, selected: Record<string, 0 | 1>): { status: number; data: unknown } {
  const relation: Record<string, { selected: number; value: string }> = {};
  for (const [serverUuid, sel] of Object.entries(selected)) {
    relation[serverUuid] = { selected: sel, value: `srv-name-${serverUuid}` };
  }
  return {
    status: 200,
    data: { client: { clients: { client: { [peerUuid]: { name: 'p', servers: relation } } } } },
  };
}

/** Step credentials as the planner would inject them: namespaced keypairs + one shared PSK. */
const CREDS: StepCredentials = {
  apiKey: 'test-a…cret',
  apiSecret: 'test-secret',
  keyA: { publicKey: 'PUB_A', privateKey: 'PRIV_A' },
  keyB: { publicKey: 'PUB_B', privateKey: 'PRIV_B' },
  psk: { psk: 'SHARED_PSK_B64=' },
};

function ctx(client: AxiosInstance): ActionContext {
  return {
    client,
    host: 'https://fw.example',
    deviceId: 'dev-1',
    credentials: CREDS,
    edition: 'ce',
    dnsBackend: 'unbound',
    dhcpBackend: 'kea',
  };
}

function act(id: string) {
  const a = wireguardActions.find((x) => x.id === id);
  if (!a) throw new Error(`action not found: ${id}`);
  return a;
}

describe('wireguard.server.set — OPNsense request body', () => {
  it('POSTs addServer with the body nested under { server } and Server.xml field names', async () => {
    const { client, posts } = recordingClient({ data: { result: 'saved', uuid: 'srv-uuid-1' } });
    const res = await act('wireguard.server.set').execute(ctx(client), {
      name: 's2s-tunnel',
      tunnelAddress: '10.255.0.1/30',
      listenPort: 51820,
      credentialRef: 'keyA',
    });
    expect(res.success).toBe(true);
    expect(posts).toHaveLength(1);
    expect(posts[0].path).toBe('/api/wireguard/server/addServer');
    const body = posts[0].body as { server: Record<string, unknown> };
    // Exact shape: Server.xml fields, nested under the model name 'server'.
    expect(body.server).toEqual({
      name: 's2s-tunnel',
      pubkey: 'PUB_A',
      privkey: 'PRIV_A',
      port: 51820,
      tunneladdress: '10.255.0.1/30',
      enabled: '1',
    });
    // `instance` is an AutoNumberField the appliance assigns — never send it.
    expect(body.server).not.toHaveProperty('instance');
  });

  it('defaults the listen port to 51820 and pulls the keypair from credentialRef', async () => {
    const { client, posts } = recordingClient();
    await act('wireguard.server.set').execute(ctx(client), { name: 'x', tunnelAddress: 'fd42:1:1:9::1/127', credentialRef: 'keyB' });
    const body = posts[0].body as { server: Record<string, unknown> };
    expect(body.server.port).toBe(51820);
    expect(body.server.pubkey).toBe('PUB_B');
    expect(body.server.privkey).toBe('PRIV_B');
    expect(body.server.tunneladdress).toBe('fd42:1:1:9::1/127');
  });

  it('fails without provisioning a keypair (no request made)', async () => {
    const { client, posts } = recordingClient();
    const res = await act('wireguard.server.set').execute(ctx(client), { name: 'x', tunnelAddress: '10.0.0.1/30' });
    expect(res.success).toBe(false);
    expect(posts).toHaveLength(0);
  });

  it('reports failure when the appliance rejects the write (non-2xx)', async () => {
    const { client } = recordingClient({ status: 500, data: { error: 'boom' } });
    const res = await act('wireguard.server.set').execute(ctx(client), { name: 'x', tunnelAddress: '10.0.0.1/30', credentialRef: 'keyA' });
    expect(res.success).toBe(false);
  });
});

describe('wireguard.peer.add — OPNsense request body', () => {
  it('POSTs addClientBuilder with the body nested under { configbuilder } and Client.xml field names', async () => {
    const { client, posts } = recordingClient({ data: { result: 'saved', uuid: 'peer-uuid-1' } });
    const res = await act('wireguard.peer.add').execute(ctx(client), {
      name: 's2s-to-B',
      endpointHost: '203.0.113.2',
      endpointPort: 51820,
      allowedSubnets: ['10.10.0.0/16'],
      credentialRef: 'keyB',
      pskRef: 'psk',
      serverUuid: 'srv-uuid-1',
      keepalive: 25,
    });
    expect(res.success).toBe(true);
    expect(posts).toHaveLength(1);
    expect(posts[0].path).toBe('/api/wireguard/client/addClientBuilder');
    const body = posts[0].body as { configbuilder: Record<string, unknown> };
    // Exact shape: Client.xml fields, nested under 'configbuilder'; `server` links the parent.
    expect(body.configbuilder).toEqual({
      enabled: '1',
      name: 's2s-to-B',
      pubkey: 'PUB_B',
      tunneladdress: ['10.10.0.0/16'],
      serveraddress: '203.0.113.2',
      server: 'srv-uuid-1',
      serverport: 51820,
      psk: 'SHARED_PSK_B64=',
      keepalive: 25,
    });
    // `endpoint` is volatile on the Client model (OPNsense derives it) — never send it.
    expect(body.configbuilder).not.toHaveProperty('endpoint');
  });

  it('writes the SHARED PSK from the pskRef namespace (the mismatch-proofing)', async () => {
    const { client, posts } = recordingClient();
    await act('wireguard.peer.add').execute(ctx(client), {
      name: 'p', endpointHost: 'h', endpointPort: 1, allowedSubnets: ['0.0.0.0/0'], credentialRef: 'keyB', pskRef: 'psk', serverUuid: 'u',
    });
    const body = posts[0].body as { configbuilder: Record<string, unknown> };
    expect(body.configbuilder.psk).toBe('SHARED_PSK_B64=');
  });

  it('defaults AllowedIPs to 0.0.0.0/0 + ::/0 when no subnets are given', async () => {
    const { client, posts } = recordingClient();
    await act('wireguard.peer.add').execute(ctx(client), {
      name: 'p', endpointHost: 'h', endpointPort: 1, allowedSubnets: [], credentialRef: 'keyB', pskRef: 'psk', serverUuid: 'u',
    });
    const body = posts[0].body as { configbuilder: Record<string, unknown> };
    expect(body.configbuilder.tunneladdress).toEqual(['0.0.0.0/0', '::/0']);
  });

  it('omits psk / serverport / keepalive when not provided', async () => {
    const { client, posts } = recordingClient();
    await act('wireguard.peer.add').execute(ctx(client), {
      name: 'p', endpointHost: 'h', allowedSubnets: ['0.0.0.0/0'], credentialRef: 'keyB', serverUuid: 'u',
    });
    const body = posts[0].body as { configbuilder: Record<string, unknown> };
    expect(body.configbuilder).not.toHaveProperty('psk');
    expect(body.configbuilder).not.toHaveProperty('serverport');
    expect(body.configbuilder).not.toHaveProperty('keepalive');
  });

  it('fails when the remote keypair is missing (no request made)', async () => {
    const { client, posts } = recordingClient();
    const res = await act('wireguard.peer.add').execute(ctx(client), {
      name: 'p', endpointHost: 'h', credentialRef: 'nope', serverUuid: 'u',
    });
    expect(res.success).toBe(false);
    expect(posts).toHaveLength(0);
  });

  it('fails when a pskRef is named but no PSK was provisioned (no request made)', async () => {
    const { client, posts } = recordingClient();
    const res = await act('wireguard.peer.add').execute(ctx(client), {
      name: 'p', endpointHost: 'h', credentialRef: 'keyB', pskRef: 'missing', serverUuid: 'u',
    });
    expect(res.success).toBe(false);
    expect(posts).toHaveLength(0);
  });
});

describe('wireguard.peer.set — in-place update (no delete/recreate)', () => {
  const PEER_UUID = 'peer-uuid-1';

  it('POSTs setClient/$uuid with ONLY the provided fields nested under { client }', async () => {
    // The canned list response carries the peer (uuid-keyed) plus its server
    // assignment, so the existence+assignment guard passes.
    const { client, posts, gets } = recordingClient(
      { data: { result: 'saved', uuid: PEER_UUID } },
      peersListResponse(PEER_UUID, { 'srv-1': 1, 'srv-2': 0, 'srv-3': 1 }),
    );
    const res = await act('wireguard.peer.set').execute(ctx(client), { uuid: PEER_UUID, pskRef: 'psk' });
    expect(res.success).toBe(true);
    // Existence guard ran first (list endpoint), then exactly one POST.
    expect(gets).toEqual(['/api/wireguard/client/get']);
    expect(posts).toHaveLength(1);
    expect(posts[0].path).toBe(`/api/wireguard/client/setClient/${PEER_UUID}`);
    const body = posts[0].body as { client: Record<string, unknown> };
    // Partial update: only the PSK (+ the assignment echo; srv-2 unselected) —
    // every other peer field stays untouched server-side.
    expect(body.client).toEqual({ psk: 'SHARED_PSK_B64=', servers: 'srv-1,srv-3' });
  });

  it('writes the remote pubkey from credentialRef (key rotation without recreate)', async () => {
    const { client, posts } = recordingClient(
      { data: { result: 'saved', uuid: PEER_UUID } },
      peersListResponse(PEER_UUID, { 'srv-1': 1 }),
    );
    await act('wireguard.peer.set').execute(ctx(client), { uuid: PEER_UUID, credentialRef: 'keyB' });
    const body = posts[0].body as { client: Record<string, unknown> };
    expect(body.client).toEqual({ pubkey: 'PUB_B', servers: 'srv-1' });
    // A peer never carries a private key.
    expect(body.client).not.toHaveProperty('privkey');
  });

  it('maps the plain fields to Client.xml names (serveraddress/serverport/tunneladdress/keepalive/enabled)', async () => {
    const { client, posts } = recordingClient(
      { data: { result: 'saved', uuid: PEER_UUID } },
      peersListResponse(PEER_UUID, { 'srv-1': 1 }),
    );
    await act('wireguard.peer.set').execute(ctx(client), {
      uuid: PEER_UUID,
      name: 'renamed',
      endpointHost: '203.0.113.9',
      endpointPort: 51830,
      allowedSubnets: ['::/0'],
      keepalive: 25,
      enabled: false,
    });
    const body = posts[0].body as { client: Record<string, unknown> };
    expect(body.client).toEqual({
      name: 'renamed',
      serveraddress: '203.0.113.9',
      serverport: 51830,
      tunneladdress: ['::/0'],
      keepalive: 25,
      enabled: '0',
      servers: 'srv-1',
    });
  });

  it('refuses to POST when the peer is absent (setBase would upsert a ghost)', async () => {
    // Default get response { rows: [] } — the uuid appears nowhere.
    const { client, posts, gets } = recordingClient();
    const res = await act('wireguard.peer.set').execute(ctx(client), { uuid: PEER_UUID, pskRef: 'psk' });
    expect(res.success).toBe(false);
    expect(gets).toHaveLength(1); // the guard ran…
    expect(posts).toHaveLength(0); // …and blocked the POST
  });

  it('refuses to POST when the existence read itself fails', async () => {
    const { client, posts } = recordingClient({ status: 500, data: { error: 'boom' } });
    const res = await act('wireguard.peer.set').execute(ctx(client), { uuid: PEER_UUID, pskRef: 'psk' });
    expect(res.success).toBe(false);
    expect(posts).toHaveLength(0);
  });

  it('fails when no field to update is provided (no requests at all)', async () => {
    const { client, posts, gets } = recordingClient();
    const res = await act('wireguard.peer.set').execute(ctx(client), { uuid: PEER_UUID });
    expect(res.success).toBe(false);
    expect(posts).toHaveLength(0);
    expect(gets).toHaveLength(0); // fail fast before any network call
  });

  it('fails when a pskRef is named but nothing was provisioned (no POST)', async () => {
    const { client, posts } = recordingClient({ data: { result: 'saved', uuid: PEER_UUID } });
    const res = await act('wireguard.peer.set').execute(ctx(client), { uuid: PEER_UUID, pskRef: 'missing' });
    expect(res.success).toBe(false);
    expect(posts).toHaveLength(0);
  });

  it('detects the silent validation rejection (200 + result:failed → success:false)', async () => {
    const { client, posts } = recordingClient(
      { data: { result: 'failed', uuid: PEER_UUID } },
      peersListResponse(PEER_UUID, { 'srv-1': 1 }),
    );
    const res = await act('wireguard.peer.set').execute(ctx(client), { uuid: PEER_UUID, pskRef: 'psk' });
    expect(posts).toHaveLength(1);
    expect(res.success).toBe(false); // NOT res.ok alone — the appliance said failed
    expect(res.error).toBeTruthy();
  });

  it('echoes only the SELECTED servers back (assignment preservation)', async () => {
    // setClientAction removes the peer from every server's peers list when the
    // POST body lacks `servers` — the action must echo the live assignment
    // (selected servers only, comma-separated uuids) back verbatim.
    const { client, posts } = recordingClient(
      { data: { result: 'saved', uuid: PEER_UUID } },
      peersListResponse(PEER_UUID, { 'srv-a': 1, 'srv-b': 0, 'srv-c': 1 }),
    );
    const res = await act('wireguard.peer.set').execute(ctx(client), { uuid: PEER_UUID, pskRef: 'psk' });
    expect(res.success).toBe(true);
    const body = posts[0].body as { client: Record<string, unknown> };
    expect(body.client['servers']).toBe('srv-a,srv-c');
  });

  it('omits `servers` for an unassigned peer (nothing selected)', async () => {
    const { client, posts } = recordingClient(
      { data: { result: 'saved', uuid: PEER_UUID } },
      peersListResponse(PEER_UUID, { 'srv-a': 0 }),
    );
    const res = await act('wireguard.peer.set').execute(ctx(client), { uuid: PEER_UUID, pskRef: 'psk' });
    expect(res.success).toBe(true);
    const body = posts[0].body as { client: Record<string, unknown> };
    expect(body.client).toEqual({ psk: 'SHARED_PSK_B64=' });
    expect(body.client).not.toHaveProperty('servers');
  });

  it('refuses to POST when the entry carries no parsable `servers` relation', async () => {
    // Without the assignment we cannot echo it — posting blind would unassign
    // the peer from its instance, so the action must fail BEFORE any POST.
    const { client, posts } = recordingClient(
      { data: { result: 'saved', uuid: PEER_UUID } },
      { status: 200, data: { client: { clients: { client: { [PEER_UUID]: { name: 'p' } } } } } },
    );
    const res = await act('wireguard.peer.set').execute(ctx(client), { uuid: PEER_UUID, pskRef: 'psk' });
    expect(res.success).toBe(false);
    expect(res.error).toMatch(/servers/);
    expect(posts).toHaveLength(0);
  });

  it('captures httpStatus + body excerpt when the appliance returns non-2xx', async () => {
    // The original failure mode: a 404 (snake_case route) surfaced only as
    // "unknown error" because the response was dropped. Now it is captured.
    const { client, posts } = recordingClient(
      { status: 404, data: { status: 'error', messages: ['No route found'] } },
      peersListResponse(PEER_UUID, { 'srv-1': 1 }),
    );
    const res = await act('wireguard.peer.set').execute(ctx(client), { uuid: PEER_UUID, pskRef: 'psk' });
    expect(res.success).toBe(false);
    expect(posts).toHaveLength(1);
    const details = res.details as Record<string, unknown>;
    expect(details['httpStatus']).toBe(404);
    expect(String(details['httpBody'])).toContain('No route found');
    expect(res.error).toMatch(/HTTP 404/);
  });
});

describe('wireguard.server.update — in-place update (no delete/recreate)', () => {
  const SRV_UUID = 'server-uuid-1';

  it('POSTs setServer/$uuid with ONLY the provided fields nested under { server }', async () => {
    // The canned data carries the uuid so the existence guard (searchServer) sees it.
    const { client, posts, gets } = recordingClient({ data: { result: 'saved', uuid: SRV_UUID } });
    const res = await act('wireguard.server.update').execute(ctx(client), { uuid: SRV_UUID, listenPort: 51999 });
    expect(res.success).toBe(true);
    expect(gets).toEqual(['/api/wireguard/server/searchServer']);
    expect(posts).toHaveLength(1);
    expect(posts[0].path).toBe(`/api/wireguard/server/setServer/${SRV_UUID}`);
    const body = posts[0].body as { server: Record<string, unknown> };
    expect(body.server).toEqual({ port: 51999 });
  });

  it('rotates the keypair from credentialRef (pubkey + privkey written together)', async () => {
    const { client, posts } = recordingClient({ data: { result: 'saved', uuid: SRV_UUID } });
    await act('wireguard.server.update').execute(ctx(client), { uuid: SRV_UUID, credentialRef: 'keyA' });
    const body = posts[0].body as { server: Record<string, unknown> };
    expect(body.server).toEqual({ pubkey: 'PUB_A', privkey: 'PRIV_A' });
    expect(body.server).not.toHaveProperty('instance');
  });

  it('maps tunnelAddress/enabled/name to Server.xml names', async () => {
    const { client, posts } = recordingClient({ data: { result: 'saved', uuid: SRV_UUID } });
    await act('wireguard.server.update').execute(ctx(client), {
      uuid: SRV_UUID,
      name: 'renamed',
      tunnelAddress: 'fd42:1:1:9::1/127',
      enabled: false,
    });
    const body = posts[0].body as { server: Record<string, unknown> };
    expect(body.server).toEqual({ name: 'renamed', tunneladdress: 'fd42:1:1:9::1/127', enabled: '0' });
  });

  it('refuses to POST when the server is absent (setBase would upsert a ghost)', async () => {
    const { client, posts, gets } = recordingClient();
    const res = await act('wireguard.server.update').execute(ctx(client), { uuid: SRV_UUID, listenPort: 51999 });
    expect(res.success).toBe(false);
    expect(gets).toHaveLength(1); // the guard ran…
    expect(posts).toHaveLength(0); // …and blocked the POST
  });

  it('refuses to POST when the existence read itself fails', async () => {
    const { client, posts } = recordingClient({ status: 500, data: { error: 'boom' } });
    const res = await act('wireguard.server.update').execute(ctx(client), { uuid: SRV_UUID, listenPort: 51999 });
    expect(res.success).toBe(false);
    expect(posts).toHaveLength(0);
  });

  it('fails when no field to update is provided (no requests at all)', async () => {
    const { client, posts, gets } = recordingClient();
    const res = await act('wireguard.server.update').execute(ctx(client), { uuid: SRV_UUID });
    expect(res.success).toBe(false);
    expect(posts).toHaveLength(0);
    expect(gets).toHaveLength(0);
  });

  it('fails when credentialRef names an unknown/incomplete keypair (no POST)', async () => {
    const { client, posts, gets } = recordingClient({ data: { result: 'saved', uuid: SRV_UUID } });
    const res = await act('wireguard.server.update').execute(ctx(client), { uuid: SRV_UUID, credentialRef: 'nope' });
    expect(res.success).toBe(false);
    expect(posts).toHaveLength(0);
    expect(gets).toHaveLength(0); // fail fast before the guard read
  });

  it('detects the silent validation rejection (200 + result:failed → success:false)', async () => {
    const { client, posts } = recordingClient({ data: { result: 'failed', uuid: SRV_UUID } });
    const res = await act('wireguard.server.update').execute(ctx(client), { uuid: SRV_UUID, listenPort: 51999 });
    expect(posts).toHaveLength(1);
    expect(res.success).toBe(false);
    expect(res.error).toBeTruthy();
  });
});

describe('wireguard.peer.toggle / wireguard.server.toggle — flip without recreate', () => {
  it('peer.toggle POSTs toggleClient/$uuid with an empty body and no guard reads', async () => {
    const { client, posts, gets } = recordingClient();
    const res = await act('wireguard.peer.toggle').execute(ctx(client), { uuid: 'peer-uuid-1' });
    expect(res.success).toBe(true);
    expect(posts).toHaveLength(1);
    expect(posts[0].path).toBe('/api/wireguard/client/toggleClient/peer-uuid-1');
    expect(posts[0].body).toEqual({});
    // No existence guard: toggle cannot create (toggleBase never Adds).
    expect(gets).toHaveLength(0);
  });

  it('server.toggle POSTs toggleServer/$uuid with an empty body and no guard reads', async () => {
    const { client, posts, gets } = recordingClient();
    const res = await act('wireguard.server.toggle').execute(ctx(client), { uuid: 'server-uuid-1' });
    expect(res.success).toBe(true);
    expect(posts).toHaveLength(1);
    expect(posts[0].path).toBe('/api/wireguard/server/toggleServer/server-uuid-1');
    expect(posts[0].body).toEqual({});
    expect(gets).toHaveLength(0);
  });

  it('toggles detect the silent rejection (200 + result:failed → success:false)', async () => {
    const { client } = recordingClient({ data: { result: 'failed' } });
    const res = await act('wireguard.peer.toggle').execute(ctx(client), { uuid: 'peer-uuid-1' });
    expect(res.success).toBe(false);
    expect(res.error).toBeTruthy();
  });
});

describe('wireguard.tunnel.verify — live runtime read', () => {
  it('reads /api/wireguard/service/show (handshake state, not gateway status)', async () => {
    const { client, gets } = recordingClient({ data: { rows: [{ 'public-key': 'PUB_A', 'latest-handshake-age': 5, 'peer-status': 'online' }] } });
    const res = await act('wireguard.tunnel.verify').execute(ctx(client), {});
    expect(res.success).toBe(true);
    expect(gets).toEqual(['/api/wireguard/service/show']);
    expect((res.details as { rows: unknown[] }).rows).toHaveLength(1);
  });
});
describe('wireguard.tunnel.diagnose — configured/runtime join', () => {
  /** Per-path stub: each of the four reads gets its own canned response. */
  function diagnoseClient(routes: Record<string, { status?: number; data?: unknown }>): AxiosInstance {
    return {
      get: async (path: string): Promise<{ status: number; data: unknown }> => {
        const r = routes[path];
        if (!r) return { status: 404, data: { message: `unrouted: ${path}` } };
        return { status: r.status ?? 200, data: r.data ?? {} };
      },
    } as unknown as AxiosInstance;
  }

  const STATUS = '/api/wireguard/service/status';
  const SHOW = '/api/wireguard/service/show';
  const CLIENT_GET = '/api/wireguard/client/get';
  const LIST_SERVERS = '/api/wireguard/client/listServers';

  it('joins the four reads into per-peer verdicts', async () => {
    const client = diagnoseClient({
      [STATUS]: { data: { status: 'running' } },
      [SHOW]: {
        data: {
          rows: [
            { type: 'interface', if: 'wg1', ifname: 'HQ', 'public-key': 'SRV_PUB', 'listen-port': 51820 },
            {
              type: 'peer', if: 'wg1', ifname: 'HQ', name: 'peer-a', 'public-key': 'PUB_A',
              endpoint: '203.0.113.10:51820', 'latest-handshake-age': 42,
              'transfer-rx': 10, 'transfer-tx': 20, 'peer-status': 'online',
            },
          ],
        },
      },
      [CLIENT_GET]: {
        data: {
          'peer-uuid-1': {
            enabled: '1',
            name: 'peer-a',
            pubkey: 'PUB_A',
            tunneladdress: ['10.255.0.2/32'],
            servers: { 'srv-uuid-1': { selected: 1, value: 'HQ' } },
          },
        },
      },
      [LIST_SERVERS]: { data: { rows: [{ uuid: 'srv-uuid-1', name: 'HQ' }] } },
    });
    const res = await act('wireguard.tunnel.diagnose').execute(ctx(client), {});
    expect(res.success).toBe(true);
    const d = res.details as {
      peers: { verdict: string; servers: string[] }[];
      summary: { healthy: number };
      service: { status: string };
    };
    expect(d.service.status).toBe('running');
    expect(d.peers).toHaveLength(1);
    expect(d.peers[0].verdict).toBe('healthy');
    expect(d.peers[0].servers).toEqual(['HQ']);
    expect(d.summary.healthy).toBe(1);
  });

  it('service/show HTTP failure is fatal with the body diagnostic', async () => {
    const client = diagnoseClient({ [SHOW]: { status: 500, data: { message: 'boom' } } });
    const res = await act('wireguard.tunnel.diagnose').execute(ctx(client), {});
    expect(res.success).toBe(false);
    expect(res.error).toContain('HTTP 500');
    expect((res.details as { httpStatus: number; httpBody: string }).httpStatus).toBe(500);
    expect((res.details as { httpBody: string }).httpBody).toContain('boom');
  });

  it('unrecognisable service/show envelope is refused, not guessed', async () => {
    const client = diagnoseClient({ [SHOW]: { data: 'not an envelope' } });
    const res = await act('wireguard.tunnel.diagnose').execute(ctx(client), {});
    expect(res.success).toBe(false);
    expect(res.error).toContain('unrecognisable envelope');
  });

  it('peer-list failure degrades to runtime-only with a finding', async () => {
    const client = diagnoseClient({
      [STATUS]: { data: { status: 'running' } },
      [SHOW]: {
        data: {
          rows: [
            {
              type: 'peer', if: 'wg1', ifname: 'HQ', name: 'peer-a', 'public-key': 'PUB_A',
              'latest-handshake-age': 5, 'peer-status': 'online',
            },
          ],
        },
      },
      [CLIENT_GET]: { status: 502, data: { message: 'bad gateway' } },
      [LIST_SERVERS]: { data: { rows: [] } },
    });
    const res = await act('wireguard.tunnel.diagnose').execute(ctx(client), {});
    expect(res.success).toBe(true);
    const d = res.details as { peers: { verdict: string; enabled: null }[]; findings: string[] };
    expect(d.peers[0].verdict).toBe('healthy');
    expect(d.peers[0].enabled).toBeNull();
    expect(d.findings.join('\n')).toContain('configured peer list read failed');
  });

  it('status failure leaves service.status null with a finding', async () => {
    const client = diagnoseClient({
      [STATUS]: { status: 500, data: {} },
      [SHOW]: { data: { rows: [] } },
      [CLIENT_GET]: { data: {} },
      [LIST_SERVERS]: { data: { rows: [] } },
    });
    const res = await act('wireguard.tunnel.diagnose').execute(ctx(client), {});
    expect(res.success).toBe(true);
    const d = res.details as { service: { status: null }; findings: string[] };
    expect(d.service.status).toBeNull();
    expect(d.findings.join('\n')).toContain('service/status read failed');
  });

  it('server-list failure keeps raw uuids in the assignment display', async () => {
    const client = diagnoseClient({
      [STATUS]: { data: { status: 'running' } },
      [SHOW]: { data: { rows: [] } },
      [CLIENT_GET]: {
        data: { 'peer-uuid-1': { enabled: '1', name: 'peer-a', pubkey: 'PUB_A', server: 'srv-uuid-1' } },
      },
      [LIST_SERVERS]: { status: 500, data: {} },
    });
    const res = await act('wireguard.tunnel.diagnose').execute(ctx(client), {});
    expect(res.success).toBe(true);
    const d = res.details as { peers: { servers: string[] }[]; findings: string[] };
    expect(d.peers[0].servers).toEqual(['srv-uuid-1']);
    expect(d.findings.join('\n')).toContain('server list read failed');
  });
});

describe('wireguard.tunnel.diagnose — transport + malformed-input handling', () => {
  const STATUS = '/api/wireguard/service/status';
  const SHOW = '/api/wireguard/service/show';
  const CLIENT_GET = '/api/wireguard/client/get';
  const LIST_SERVERS = '/api/wireguard/client/listServers';

  function routesClient(
    routes: Record<string, { status?: number; data?: unknown }>,
    throwOn?: Record<string, string>,
  ): AxiosInstance {
    return {
      get: async (path: string): Promise<{ status: number; data: unknown }> => {
        if (throwOn && path in throwOn) throw new Error(throwOn[path]);
        const r = routes[path];
        if (!r) return { status: 404, data: { message: `unrouted: ${path}` } };
        return { status: r.status ?? 200, data: r.data ?? {} };
      },
    } as unknown as AxiosInstance;
  }

  it('transport rejection on a secondary read degrades with a finding', async () => {
    const client = routesClient(
      {
        [STATUS]: { data: { status: 'running' } },
        [SHOW]: {
          data: {
            rows: [
              {
                type: 'peer', if: 'wg1', ifname: 'HQ', name: 'peer-a', 'public-key': 'PUB_A',
                'latest-handshake-age': 5, 'peer-status': 'online',
              },
            ],
          },
        },
        [LIST_SERVERS]: { data: { rows: [] } },
      },
      { [CLIENT_GET]: 'ECONNREFUSED' },
    );
    const res = await act('wireguard.tunnel.diagnose').execute(ctx(client), {});
    expect(res.success).toBe(true);
    const d = res.details as { peers: { verdict: string }[]; findings: string[] };
    expect(d.peers[0].verdict).toBe('healthy');
    expect(d.findings.join('\n')).toContain('read failed (transport): ECONNREFUSED');
  });

  it('transport rejection on service/show is fatal', async () => {
    const client = routesClient({}, { [SHOW]: 'timeout of 30000ms exceeded' });
    const res = await act('wireguard.tunnel.diagnose').execute(ctx(client), {});
    expect(res.success).toBe(false);
    expect(res.error).toContain('transport');
    expect(res.error).toContain('timeout');
  });

  it('ok-but-malformed server list degrades with a finding', async () => {
    const client = routesClient({
      [STATUS]: { data: { status: 'running' } },
      [SHOW]: { data: { rows: [] } },
      [CLIENT_GET]: { data: {} },
      [LIST_SERVERS]: { data: 'not an envelope' },
    });
    const res = await act('wireguard.tunnel.diagnose').execute(ctx(client), {});
    expect(res.success).toBe(true);
    const d = res.details as { findings: string[] };
    expect(d.findings.join('\n')).toContain('server list returned an unrecognisable envelope');
  });

  it('non-object rows in service/show are skipped with a finding', async () => {
    const client = routesClient({
      [STATUS]: { data: { status: 'running' } },
      [SHOW]: {
        data: {
          rows: [
            null,
            { type: 'peer', if: 'wg1', 'public-key': 'PUB_A', 'latest-handshake-age': 5, 'peer-status': 'online' },
            42,
          ],
        },
      },
      [CLIENT_GET]: { data: {} },
      [LIST_SERVERS]: { data: { rows: [] } },
    });
    const res = await act('wireguard.tunnel.diagnose').execute(ctx(client), {});
    expect(res.success).toBe(true);
    const d = res.details as { peers: { verdict: string }[]; findings: string[] };
    expect(d.findings.join('\n')).toContain('were not objects');
    // The one valid row surfaces as drift (configured list is empty).
    expect(d.peers).toHaveLength(1);
    expect(d.peers[0].verdict).toBe('unconfigured');
  });
});
