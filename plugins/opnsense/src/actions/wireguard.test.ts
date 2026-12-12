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

describe('wireguard.tunnel.verify — live runtime read', () => {
  it('reads /api/wireguard/service/show (handshake state, not gateway status)', async () => {
    const { client, gets } = recordingClient({ data: { rows: [{ 'public-key': 'PUB_A', 'latest-handshake-age': 5, 'peer-status': 'online' }] } });
    const res = await act('wireguard.tunnel.verify').execute(ctx(client), {});
    expect(res.success).toBe(true);
    expect(gets).toEqual(['/api/wireguard/service/show']);
    expect((res.details as { rows: unknown[] }).rows).toHaveLength(1);
  });
});