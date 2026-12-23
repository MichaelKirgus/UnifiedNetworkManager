/**
 * Unit tests for firewall address enrichment (see firewallEnrichment.ts).
 * Index rows are constructed directly via the exported structural types —
 * no database or device mocks needed.
 */
import {
  buildFirewallInventoryIndex,
  enrichFirewallAddress,
  type HostIndexRow,
  type NetworkIndexRow,
} from './firewallEnrichment';

/** Host row with sensible defaults — only override what the case cares about. */
function hostRow(overrides: Partial<HostIndexRow> = {}): HostIndexRow {
  return {
    deviceId: 'dev-1',
    mac: 'aa:bb:cc:dd:ee:ff',
    ip: '',
    source: 'arp',
    hostname: null,
    manufacturer: null,
    intf: null,
    ...overrides,
  };
}

/** Network row with sensible defaults — only override what the case cares about. */
function networkRow(overrides: Partial<NetworkIndexRow> = {}): NetworkIndexRow {
  return {
    deviceId: 'dev-1',
    name: 'lan',
    ip: '10.0.0.1',
    prefix: 24,
    ...overrides,
  };
}

describe('buildFirewallInventoryIndex — hostnameToMac', () => {
  test('keys hostnames lowercase and collects multiple MACs per hostname into a Set', () => {
    const index = buildFirewallInventoryIndex([], [
      hostRow({ mac: 'aa:bb:cc:dd:ee:01', ip: '10.0.0.5', hostname: 'NAS01' }),
      hostRow({ mac: 'aa:bb:cc:dd:ee:02', ip: '10.0.0.6', hostname: 'nas01' }),
      hostRow({ mac: '11:22:33:44:55:66', ip: '10.0.0.7', hostname: 'printer-2' }),
      hostRow({ mac: '99:99:99:99:99:99', ip: '10.0.0.8', hostname: null }), // no hostname → no entry
    ]);

    expect(Array.from(index.hostnameToMac.keys()).sort()).toEqual(['nas01', 'printer-2']);
    expect(index.hostnameToMac.get('nas01')).toEqual(
      new Set(['aa:bb:cc:dd:ee:01', 'aa:bb:cc:dd:ee:02'])
    );
    expect(index.hostnameToMac.get('printer-2')).toEqual(new Set(['11:22:33:44:55:66']));
    expect(index.hostnameToMac.has('')).toBe(false);
  });
});

describe('enrichFirewallAddress — hostname/FQDN tokens', () => {
  test('matches a lowercase token against a mixed-case hostname row (case-insensitive)', () => {
    const index = buildFirewallInventoryIndex([], [
      hostRow({ mac: 'aa:bb:cc:dd:ee:01', ip: '10.0.0.5', hostname: 'NAS01' }),
    ]);

    const res = enrichFirewallAddress('nas01', index);

    expect(res).not.toBeNull();
    expect(res!.unresolved).toEqual([]);
    expect(res!.hostCount).toBe(1);
    expect(res!.hosts.map((h) => h.mac)).toEqual(['aa:bb:cc:dd:ee:01']);
    expect(res!.hosts[0]?.hostname).toBe('NAS01');
  });

  test('matches a prod-shaped FQDN alias member against a hostname row', () => {
    const fqdn = '01-static-bonding-gwdemo.management.example.internal';
    const index = buildFirewallInventoryIndex([], [
      hostRow({ mac: 'aa:bb:cc:dd:ee:03', ip: '10.10.0.4', hostname: fqdn }),
    ]);

    const res = enrichFirewallAddress(fqdn, index);

    expect(res).not.toBeNull();
    expect(res!.unresolved).toEqual([]);
    expect(res!.hosts.map((h) => h.mac)).toEqual(['aa:bb:cc:dd:ee:03']);
  });

  test('unknown tokens stay unresolved (regression)', () => {
    const index = buildFirewallInventoryIndex([], [
      hostRow({ mac: 'aa:bb:cc:dd:ee:01', ip: '10.0.0.5', hostname: 'NAS01' }),
    ]);

    const res = enrichFirewallAddress('bogons', index);

    expect(res).not.toBeNull();
    expect(res!.unresolved).toEqual(['bogons']);
    expect(res!.hostCount).toBe(0);
    expect(res!.hosts).toEqual([]);
  });

  test('mixed value "10.0.0.0/24, NAS01" resolves subnet AND host', () => {
    // NAS01's IP sits OUTSIDE the rule's CIDR on purpose: the host can only be
    // matched through the hostname lookup, proving both branches contribute.
    const index = buildFirewallInventoryIndex(
      [networkRow({ deviceId: 'dev-1', name: 'lan', ip: '10.0.0.1', prefix: 24 })],
      [hostRow({ deviceId: 'dev-1', mac: 'aa:bb:cc:dd:ee:01', ip: '192.168.5.10', hostname: 'NAS01' })]
    );

    const res = enrichFirewallAddress('10.0.0.0/24, NAS01', index);

    expect(res).not.toBeNull();
    expect(res!.subnets).toContain('10.0.0.0/24');
    expect(res!.hosts.map((h) => h.mac)).toContain('aa:bb:cc:dd:ee:01');
    expect(res!.unresolved).toEqual([]);
  });

  test('interface-name token wins over a hostname of the same name (device-scoped path)', () => {
    // Device dev-1 has an interface named "lan" carrying 10.10.0.0/24 with a
    // host learned on it; a DIFFERENT host is merely NAMED "lan". The token must
    // resolve via the interface path — the hostname lookup must never run.
    const index = buildFirewallInventoryIndex(
      [networkRow({ deviceId: 'dev-1', name: 'lan', ip: '10.10.0.1', prefix: 24 })],
      [
        hostRow({ deviceId: 'dev-1', mac: 'cc:cc:cc:cc:cc:01', ip: '10.10.0.9', intf: 'lan' }),
        hostRow({ deviceId: 'dev-2', mac: 'bb:bb:bb:bb:bb:01', ip: '192.168.9.9', hostname: 'lan' }),
      ]
    );

    const res = enrichFirewallAddress('lan', index, new Map([['dev-1', 'Router A']]), 'dev-1');

    expect(res).not.toBeNull();
    expect(res!.subnets).toContain('10.10.0.0/24');
    expect(res!.hosts.map((h) => h.mac)).toContain('cc:cc:cc:cc:cc:01');
    expect(res!.hosts.map((h) => h.mac)).not.toContain('bb:bb:bb:bb:bb:01');
    expect(res!.unresolved).toEqual([]);
  });
});
