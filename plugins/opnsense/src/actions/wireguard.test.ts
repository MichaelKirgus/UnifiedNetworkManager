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
 * Pure logic — a recording axios stand-in captures the POST bodies; no network.
 */
import type { AxiosInstance } from 'axios';
import { wireguardActions } from './wireguard';
import type { ActionContext, StepCredentials } from './types';

/** Recording axios stand-in: captures POST(path,body) + GET(path), canned response. */
function recordingClient(response: { status?: number; data?: unknown } = {}): {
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
      return { status: response.status ?? 200, data: response.data ?? { rows: [] } };
    },
  } as unknown as AxiosInstance;
  return { client, posts, gets };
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
  it('POSTs add_server with the body nested under { server } and Server.xml field names', async () => {
    const { client, posts } = recordingClient({ data: { result: 'saved', uuid: 'srv-uuid-1' } });
    const res = await act('wireguard.server.set').execute(ctx(client), {
      name: 's2s-tunnel',
      tunnelAddress: '10.255.0.1/30',
      listenPort: 51820,
      credentialRef: 'keyA',
    });
    expect(res.success).toBe(true);
    expect(posts).toHaveLength(1);
    expect(posts[0].path).toBe('/api/wireguard/server/add_server');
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
  it('POSTs add_client_builder with the body nested under { configbuilder } and Client.xml field names', async () => {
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
    expect(posts[0].path).toBe('/api/wireguard/client/add_client_builder');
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

  it('POSTs set_client/$uuid with ONLY the provided fields nested under { client }', async () => {
    // The canned data carries the uuid so the existence guard sees the peer.
    const { client, posts, gets } = recordingClient({ data: { result: 'saved', uuid: PEER_UUID } });
    const res = await act('wireguard.peer.set').execute(ctx(client), { uuid: PEER_UUID, pskRef: 'psk' });
    expect(res.success).toBe(true);
    // Existence guard ran first (list endpoint), then exactly one POST.
    expect(gets).toEqual(['/api/wireguard/client/get']);
    expect(posts).toHaveLength(1);
    expect(posts[0].path).toBe(`/api/wireguard/client/set_client/${PEER_UUID}`);
    const body = posts[0].body as { client: Record<string, unknown> };
    // Partial update: only the PSK — every other field stays untouched server-side.
    expect(body.client).toEqual({ psk: 'SHARED_PSK_B64=' });
  });

  it('writes the remote pubkey from credentialRef (key rotation without recreate)', async () => {
    const { client, posts } = recordingClient({ data: { result: 'saved', uuid: PEER_UUID } });
    await act('wireguard.peer.set').execute(ctx(client), { uuid: PEER_UUID, credentialRef: 'keyB' });
    const body = posts[0].body as { client: Record<string, unknown> };
    expect(body.client).toEqual({ pubkey: 'PUB_B' });
    // A peer never carries a private key.
    expect(body.client).not.toHaveProperty('privkey');
  });

  it('maps the plain fields to Client.xml names (serveraddress/serverport/tunneladdress/keepalive/enabled)', async () => {
    const { client, posts } = recordingClient({ data: { result: 'saved', uuid: PEER_UUID } });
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
    const { client, posts } = recordingClient({ data: { result: 'failed', uuid: PEER_UUID } });
    const res = await act('wireguard.peer.set').execute(ctx(client), { uuid: PEER_UUID, pskRef: 'psk' });
    expect(posts).toHaveLength(1);
    expect(res.success).toBe(false); // NOT res.ok alone — the appliance said failed
    expect(res.error).toBeTruthy();
  });
});

describe('wireguard.server.update — in-place update (no delete/recreate)', () => {
  const SRV_UUID = 'server-uuid-1';

  it('POSTs set_server/$uuid with ONLY the provided fields nested under { server }', async () => {
    // The canned data carries the uuid so the existence guard (search_server) sees it.
    const { client, posts, gets } = recordingClient({ data: { result: 'saved', uuid: SRV_UUID } });
    const res = await act('wireguard.server.update').execute(ctx(client), { uuid: SRV_UUID, listenPort: 51999 });
    expect(res.success).toBe(true);
    expect(gets).toEqual(['/api/wireguard/server/search_server']);
    expect(posts).toHaveLength(1);
    expect(posts[0].path).toBe(`/api/wireguard/server/set_server/${SRV_UUID}`);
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
  it('peer.toggle POSTs toggle_client/$uuid with an empty body and no guard reads', async () => {
    const { client, posts, gets } = recordingClient();
    const res = await act('wireguard.peer.toggle').execute(ctx(client), { uuid: 'peer-uuid-1' });
    expect(res.success).toBe(true);
    expect(posts).toHaveLength(1);
    expect(posts[0].path).toBe('/api/wireguard/client/toggle_client/peer-uuid-1');
    expect(posts[0].body).toEqual({});
    // No existence guard: toggle cannot create (toggleBase never Adds).
    expect(gets).toHaveLength(0);
  });

  it('server.toggle POSTs toggle_server/$uuid with an empty body and no guard reads', async () => {
    const { client, posts, gets } = recordingClient();
    const res = await act('wireguard.server.toggle').execute(ctx(client), { uuid: 'server-uuid-1' });
    expect(res.success).toBe(true);
    expect(posts).toHaveLength(1);
    expect(posts[0].path).toBe('/api/wireguard/server/toggle_server/server-uuid-1');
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