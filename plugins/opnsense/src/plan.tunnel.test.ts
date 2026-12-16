/**
 * Unit tests for the tunnel abstraction: the canonical `tunnel.create` dispatcher
 * and the WireGuard intent's provision/buildSteps.
 *
 * These pin the structural guarantees the GWST02 outage proved we need:
 *  - exactly ONE shared PSK is provisioned (both peers write the identical value,
 *    so a mismatch is structurally impossible),
 *  - each side gets its OWN tunnel address (never a shared subnet),
 *  - the dispatcher rejects unknown tunnel types cleanly (IPsec slots in later).
 *
 * Pure logic — no appliance, no network.
 */
import { MULTI_DEVICE_INTENTS, checkSharedPsk } from './plan';
import type { PlanDevice } from './plan';
import type { PlanStep } from '@unm/plugin-sdk';

const wgIntent = MULTI_DEVICE_INTENTS.find((i) => i.id === 'wireguard.tunnel.create');
const tunnelIntent = MULTI_DEVICE_INTENTS.find((i) => i.id === 'tunnel.create');

const devices = [
  { deviceId: 'dev-a', managementAddress: '192.0.2.1' },
  { deviceId: 'dev-b', managementAddress: '198.51.100.2' },
] as unknown as PlanDevice[];

const inp = (s: { input: unknown }) => s.input as Record<string, unknown>;

describe('wireguard.tunnel.create intent', () => {
  it('provisions one keypair per endpoint AND exactly one shared PSK', () => {
    expect(wgIntent).toBeDefined();
    const reqs = wgIntent!.provision({});
    const byType = reqs.reduce<Record<string, number>>((acc, r) => {
      acc[r.type] = (acc[r.type] ?? 0) + 1;
      return acc;
    }, {});
    expect(byType['wireguardKeyPair']).toBe(2);
    expect(byType['wireguardPsk']).toBe(1); // ONE shared PSK — the mismatch-proofing
    const refs = reqs.map((r) => r.ref);
    expect(refs).toContain('keyA');
    expect(refs).toContain('keyB');
    expect(refs).toContain('psk');
  });

  it('gives each side its OWN tunnel address (never a shared subnet)', () => {
    const steps = wgIntent!.buildSteps(
      { name: 's2s', tunnelAddressA: '10.255.0.1/30', tunnelAddressB: '10.255.0.2/30', listenPort: 51820 },
      devices,
    );
    const serverA = steps.find((s) => s.actionId === 'wireguard.server.set' && s.deviceId === 'dev-a')!;
    const serverB = steps.find((s) => s.actionId === 'wireguard.server.set' && s.deviceId === 'dev-b')!;
    expect(inp(serverA).tunnelAddress).toBe('10.255.0.1/30');
    expect(inp(serverB).tunnelAddress).toBe('10.255.0.2/30');
    expect(inp(serverA).tunnelAddress).not.toBe(inp(serverB).tunnelAddress);
  });

  it('peer steps carry the shared PSK ref, the REMOTE key, and the explicit endpoint', () => {
    const steps = wgIntent!.buildSteps(
      { name: 's2s', tunnelAddressA: '10.255.0.1/30', tunnelAddressB: '10.255.0.2/30', endpointA: '203.0.113.1', endpointB: '203.0.113.2', keepalive: 25 },
      devices,
    );
    const peerA = steps.find((s) => s.actionId === 'wireguard.peer.add' && s.deviceId === 'dev-a')!;
    expect(inp(peerA).pskRef).toBe('psk');
    expect(inp(peerA).credentialRef).toBe('keyB'); // A's peer uses B's public key
    expect(inp(peerA).endpointHost).toBe('203.0.113.2'); // B's endpoint
    expect(inp(peerA).keepalive).toBe(25);
    expect(peerA.secretRefs).toEqual(['keyB', 'psk']);
  });

  it('defaults endpoints to the management address when not given', () => {
    const steps = wgIntent!.buildSteps(
      { name: 's2s', tunnelAddressA: '10.255.0.1/30', tunnelAddressB: '10.255.0.2/30' },
      devices,
    );
    const peerA = steps.find((s) => s.actionId === 'wireguard.peer.add' && s.deviceId === 'dev-a')!;
    expect(inp(peerA).endpointHost).toBe('198.51.100.2'); // B's management address
  });

  it('emits the two-sided write layout followed by a settle+verify tail on both', () => {
    const steps = wgIntent!.buildSteps(
      { name: 's2s', tunnelAddressA: '10.255.0.1/30', tunnelAddressB: '10.255.0.2/30' },
      devices,
    );
    expect(steps.map((s) => s.actionId)).toEqual([
      'wireguard.server.set',
      'wireguard.server.set',
      'wireguard.peer.add',
      'wireguard.peer.add',
      'wireguard.service.reconfigure',
      'wireguard.service.reconfigure',
      // Per-side settle + handshake-verify tail — the authoritative post-apply
      // signal is `wg show` (service/show), NOT gateway/dpinger status.
      'unm.wait',
      'wireguard.tunnel.verify',
      'unm.wait',
      'wireguard.tunnel.verify',
    ]);
  });
});

describe('tunnel.create canonical dispatcher', () => {
  it('is registered as a two-device write intent', () => {
    expect(tunnelIntent).toBeDefined();
    expect(tunnelIntent!.deviceCount).toBe(2);
    expect(tunnelIntent!.riskLevel).toBe('write');
  });

  it('provisions WireGuard secrets when tunnelType=wireguard', () => {
    const reqs = tunnelIntent!.provision({ tunnelType: 'wireguard' });
    const types = reqs.map((r) => r.type).sort();
    expect(types).toEqual(['wireguardKeyPair', 'wireguardKeyPair', 'wireguardPsk']);
  });

  it('rejects an unknown tunnel type with a clear error (IPsec slots in later)', () => {
    expect(() => tunnelIntent!.provision({ tunnelType: 'ipsec' })).toThrow(/Unknown tunnel type/);
    expect(() => tunnelIntent!.buildSteps({ tunnelType: 'ipsec' }, devices)).toThrow(/Unknown tunnel type/);
  });

  it('delegates step building to the WireGuard kind', () => {
    const steps = tunnelIntent!.buildSteps(
      { tunnelType: 'wireguard', name: 's2s', tunnelAddressA: '10.255.0.1/30', tunnelAddressB: '10.255.0.2/30' },
      devices,
    );
    expect(steps).toHaveLength(10); // 6 writes + 4 tail (settle+verify per side)
  });
});

describe('checkSharedPsk — the validation gate behind the GWST02 outage', () => {
  // A PSK mismatch makes the WireGuard handshake fail forever without surfacing
  // any error anywhere (dpinger still calls the gateway "Online"). The gate
  // rejects any plan whose peers would not all write ONE shared PSK.
  const raw = (actionId: string, input: Record<string, unknown>): Omit<PlanStep, 'stepIndex'> =>
    ({ deviceId: 'dev-x', actionId, input } as Omit<PlanStep, 'stepIndex'>);

  it('passes when every peer references the same shared PSK namespace', () => {
    const steps = [
      raw('wireguard.peer.add', { name: 'to-A', pskRef: 'psk' }),
      raw('wireguard.peer.add', { name: 'to-B', pskRef: 'psk' }),
    ];
    expect(checkSharedPsk(steps)).toEqual([]);
  });

  it('rejects a peer with no pskRef (that side would never handshake)', () => {
    const issues = checkSharedPsk([
      raw('wireguard.peer.add', { name: 'to-A', pskRef: 'psk' }),
      raw('wireguard.peer.add', { name: 'to-B' }),
    ]);
    expect(issues).toHaveLength(1);
    expect(issues[0]).toMatch(/no pskRef/);
  });

  it('rejects peers pointing at DIFFERENT PSK namespaces (the outage failure mode)', () => {
    const issues = checkSharedPsk([
      raw('wireguard.peer.add', { name: 'to-A', pskRef: 'psk' }),
      raw('wireguard.peer.add', { name: 'to-B', pskRef: 'other-psk' }),
    ]);
    expect(issues).toHaveLength(1);
    expect(issues[0]).toMatch(/different PSK namespaces/);
  });

  it('rejects a plan with no peer steps (not two-sided)', () => {
    const issues = checkSharedPsk([raw('wireguard.server.set', { name: 's' })]);
    expect(issues).toHaveLength(1);
    expect(issues[0]).toMatch(/no peer steps/);
  });

  it('the real WireGuard intent passes the gate', () => {
    const steps = wgIntent!.buildSteps(
      { name: 's2s', tunnelAddressA: '10.255.0.1/30', tunnelAddressB: '10.255.0.2/30' },
      devices,
    );
    expect(checkSharedPsk(steps)).toEqual([]);
  });
});

describe('WireGuard tunnel verify tail', () => {
  const steps = wgIntent!.buildSteps(
    { name: 's2s', tunnelAddressA: '10.255.0.1/30', tunnelAddressB: '10.255.0.2/30' },
    devices,
  );

  it('appends a settle wait + handshake verify per side (not dpinger)', () => {
    expect(steps.filter((s) => s.actionId === 'unm.wait')).toHaveLength(2);
    expect(steps.filter((s) => s.actionId === 'wireguard.tunnel.verify')).toHaveLength(2);
  });

  it('orders the tail so each verify follows its own settle wait', () => {
    // Raw layout (pre-finalize): 6=A.wait, 7=A.verify, 8=B.wait, 9=B.verify.
    expect(steps[6].actionId).toBe('unm.wait');
    expect(steps[7].actionId).toBe('wireguard.tunnel.verify');
    expect(steps[8].actionId).toBe('unm.wait');
    expect(steps[9].actionId).toBe('wireguard.tunnel.verify');
    expect(steps[7].dependsOn).toEqual([6]);
    expect(steps[9].dependsOn).toEqual([8]);
  });

  it('waits before verifying and marks the whole tail best-effort', () => {
    for (const s of steps.slice(6)) expect(s.bestEffort).toBe(true);
    expect(inp(steps[6]).ms).toBe(15000);
    expect(inp(steps[8]).ms).toBe(15000);
  });

  it("verifies each side on that side's own device", () => {
    const verifies = steps.filter((s) => s.actionId === 'wireguard.tunnel.verify');
    expect(verifies.map((v) => v.deviceId).sort()).toEqual(['dev-a', 'dev-b']);
  });
});