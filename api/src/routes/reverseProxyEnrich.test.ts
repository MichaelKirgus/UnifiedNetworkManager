/**
 * Pure-function tests for the reverse-proxy enrichment (plan Task 8): the
 * resolveUpstream six-rung ladder and dnsCheckFor's per-domain DNS verdicts.
 *
 * DB-free by construction — the pure functions take the EnrichCtx, so the
 * fixtures are synthetic rows mirroring the measured prod shapes (nginx-proxy-
 * manager hosts, docker container extras, OPNsense/RouterOS dnat rules, netcup
 * DNS zones/records). No db mock is needed (cf. reverseProxy.gate.test.ts, which
 * reads route source as text; this file imports only the pure module).
 */
import { resolveUpstream, dnsCheckFor, type EnrichCtx } from './reverseProxyEnrich';
import type { ReverseProxyHostRow } from './reverseProxy';

type Device = EnrichCtx['devices'][number];
type DeviceIp = EnrichCtx['deviceIps'][number];
type Container = EnrichCtx['containers'][number];
type Application = EnrichCtx['applications'][number];
type DocumentedHost = EnrichCtx['documentedHosts'][number];
type DnsZone = EnrichCtx['dnsZones'][number];
type DnsRecord = EnrichCtx['dnsRecords'][number];
type FirewallRule = EnrichCtx['firewallRules'][number];

const T = '2026-12-30T00:00:00.000Z';

function device(over: Partial<Device> & Pick<Device, 'id' | 'name' | 'managementAddress'>): Device {
  return {
    vendor: 'test', deviceType: null, deviceTypes: '[]', tags: '[]', siteId: null,
    groupId: null, status: 'unknown', healthReasons: null, model: null, firmwareVersion: null,
    layerOverride: null, pollIntervalMs: null, enabled: true, createdAt: T, ...over,
  } as Device;
}
function deviceIp(over: Partial<DeviceIp> & Pick<DeviceIp, 'id' | 'deviceId' | 'address'>): DeviceIp {
  return { createdAt: T, ...over } as DeviceIp;
}
function container(over: Partial<Container> & Pick<Container, 'deviceId' | 'pluginId' | 'name'>): Container {
  return {
    state: 'RUNNING', image: null, version: null, upgradeAvailable: null, startedAt: null,
    extra: '{}', collectedAt: T, ...over,
  } as Container;
}
function app(
  over: Partial<Application> & Pick<Application, 'id' | 'name' | 'sourcePluginId' | 'sourceLocator'>,
): Application {
  return {
    profileId: null, sourceKind: 'container', sourceDeviceId: null, image: null, status: 'UNKNOWN',
    healthReasons: '[]', lastSeenAt: null, staleSince: null, extra: '{}', createdAt: T, updatedAt: T,
    ...over,
  } as Application;
}
function documentedHost(over: Partial<DocumentedHost> & Pick<DocumentedHost, 'id' | 'dnsNames'>): DocumentedHost {
  return {
    friendlyName: null, description: null, siteId: null, layerId: null, tags: '[]', macs: '[]',
    isActive: true, createdAt: T, updatedAt: T, ...over,
  } as DocumentedHost;
}
function dnsZone(over: Partial<DnsZone> & Pick<DnsZone, 'deviceId' | 'pluginId' | 'domain'>): DnsZone {
  return {
    serial: null, ttl: null, refresh: null, retry: null, expire: null, dnssec: null, collectedAt: T, ...over,
  } as DnsZone;
}
function dnsRecord(
  over: Partial<DnsRecord> &
    Pick<DnsRecord, 'deviceId' | 'pluginId' | 'domain' | 'hostname' | 'type' | 'destination'>,
): DnsRecord {
  return { priority: null, ttl: null, state: null, vendorRecordId: null, collectedAt: T, ...over } as DnsRecord;
}
function firewallRule(
  over: Partial<FirewallRule> & Pick<FirewallRule, 'deviceId' | 'pluginId' | 'vendorRuleId'>,
): FirewallRule {
  return {
    ruleType: 'dnat', position: 0, ipVersion: 'v4', protocol: '', sourceIp: '', destIp: '',
    sourcePort: null, destPort: null, action: 'other', enabled: true, description: '', scope: '',
    gateway: '', replyTo: '', packets: null, bytes: null, states: null, extra: '{}', collectedAt: T,
    ...over,
  } as FirewallRule;
}
function makeCtx(over: Partial<EnrichCtx> = {}): EnrichCtx {
  return {
    devices: [], deviceIps: [], containers: [], applications: [], documentedHosts: [],
    dnsZones: [], dnsRecords: [], firewallRules: [], ...over,
  };
}
function hostRow(
  over: Partial<ReverseProxyHostRow> & Pick<ReverseProxyHostRow, 'deviceId' | 'vendorHostId'>,
): ReverseProxyHostRow {
  return {
    pluginId: 'nginxproxymanager', domains: [], forwardScheme: 'https', forwardHost: '', forwardPort: 0,
    enabled: true, certificateName: '', meta: null, collectedAt: new Date(T),
    deviceName: 'proxy', managementAddress: null, siteName: null, pluginName: 'nginxproxymanager',
    ...over,
  } as ReverseProxyHostRow;
}

describe('resolveUpstream', () => {
  it('rung 1 — published-port match on the proxy device', () => {
    const proxy = device({ id: 'P', name: 'npm-host', managementAddress: '10.0.0.1' });
    const c = container({
      deviceId: 'P', pluginId: 'npm', name: 'radius05',
      extra: JSON.stringify({ ips: ['172.17.0.2'], ports: ['443'], exposedPorts: ['443'] }),
    });
    const a = app({ id: 'app-1', name: 'radius05', sourceDeviceId: 'P', sourcePluginId: 'npm', sourceLocator: 'radius05', status: 'HEALTHY' });
    const row = hostRow({ deviceId: 'P', vendorHostId: '1', forwardHost: '10.0.0.1', forwardPort: 443 });
    const res = resolveUpstream(row, makeCtx({ devices: [proxy], containers: [c], applications: [a] }));
    expect(res.kind).toBe('application');
    expect(res.basis).toBe('published-port');
    expect(res.applicationId).toBe('app-1');
    expect(res.appName).toBe('radius05');
    expect(res.appStatus).toBe('HEALTHY');
  });

  it('rung 2 — container-ip single device with exposedPorts corroboration → app join', () => {
    const proxy = device({ id: 'P', name: 'npm-host', managementAddress: '10.0.0.1' });
    // Upstream container lives on a DIFFERENT device (Q); corroboration via exposedPorts.
    const c = container({
      deviceId: 'Q', pluginId: 'npm', name: 'radius05',
      extra: JSON.stringify({ ips: ['172.17.0.5'], ports: [], exposedPorts: ['443'] }),
    });
    const a = app({ id: 'app-2', name: 'radius05', sourceDeviceId: 'Q', sourcePluginId: 'npm', sourceLocator: 'radius05' });
    const row = hostRow({ deviceId: 'P', vendorHostId: '1', forwardHost: '172.17.0.5', forwardPort: 443 });
    const res = resolveUpstream(row, makeCtx({ devices: [proxy], containers: [c], applications: [a] }));
    expect(res.kind).toBe('application');
    expect(res.basis).toBe('container-ip');
    expect(res.applicationId).toBe('app-2');
    expect(res.appName).toBe('radius05');
  });

  it('rung 3 — multi-device container-IP match → ambiguous with candidates (Review Focus 2)', () => {
    const d1 = device({ id: 'D1', name: 'docker-one', managementAddress: '10.0.0.11' });
    const d2 = device({ id: 'D2', name: 'docker-two', managementAddress: '10.0.0.12' });
    const c1 = container({ deviceId: 'D1', pluginId: 'npm', name: 'svc-a', extra: JSON.stringify({ ips: ['172.17.0.5'] }) });
    const c2 = container({ deviceId: 'D2', pluginId: 'npm', name: 'svc-b', extra: JSON.stringify({ ips: ['172.17.0.5'] }) });
    const a1 = app({ id: 'app-a', name: 'svc-a', sourceDeviceId: 'D1', sourcePluginId: 'npm', sourceLocator: 'svc-a' });
    const a2 = app({ id: 'app-b', name: 'svc-b', sourceDeviceId: 'D2', sourcePluginId: 'npm', sourceLocator: 'svc-b' });
    const row = hostRow({ deviceId: 'P', vendorHostId: '1', forwardHost: '172.17.0.5', forwardPort: 0 });
    const res = resolveUpstream(row, makeCtx({ devices: [d1, d2], containers: [c1, c2], applications: [a1, a2] }));
    expect(res.kind).toBe('ambiguous');
    expect(res.candidates?.map((c) => c.deviceName).sort()).toEqual(['docker-one', 'docker-two']);
    expect(res.candidates?.map((c) => c.appName).sort()).toEqual(['svc-a', 'svc-b']);
  });

  it('rung 4 — device fallback (forwardHost is a device address, no container)', () => {
    const proxy = device({ id: 'P', name: 'npm-host', managementAddress: '10.0.0.1' });
    const target = device({ id: 'D', name: 'nas', managementAddress: '10.0.0.9' });
    const a = app({ id: 'app-nas', name: 'smb', sourceDeviceId: 'D', sourcePluginId: 'snmp', sourceLocator: 'smb' });
    const row = hostRow({ deviceId: 'P', vendorHostId: '1', forwardHost: '10.0.0.9', forwardPort: 445 });
    const res = resolveUpstream(row, makeCtx({ devices: [proxy, target], applications: [a] }));
    expect(res.kind).toBe('device');
    expect(res.basis).toBe('device-ip');
    expect(res.deviceName).toBe('nas');
    expect(res.candidates?.map((c) => c.appName)).toContain('smb');
  });

  it('rung 5 — documented-host (FQDN matches a documented host dnsNames entry)', () => {
    const proxy = device({ id: 'P', name: 'npm-host', managementAddress: '10.0.0.1' });
    const dh = documentedHost({ id: 'dh-1', dnsNames: JSON.stringify(['nas.example.com', 'nas']) });
    const row = hostRow({ deviceId: 'P', vendorHostId: '1', forwardHost: 'nas.example.com' });
    const res = resolveUpstream(row, makeCtx({ devices: [proxy], documentedHosts: [dh] }));
    expect(res.kind).toBe('documented-host');
    expect(res.basis).toBe('documented-host');
  });

  it('rung 6 — unknown (forwardHost matches nothing)', () => {
    const proxy = device({ id: 'P', name: 'npm-host', managementAddress: '10.0.0.1' });
    const row = hostRow({ deviceId: 'P', vendorHostId: '1', forwardHost: '192.0.2.99', forwardPort: 80 });
    const res = resolveUpstream(row, makeCtx({ devices: [proxy] }));
    expect(res.kind).toBe('unknown');
    expect(res.basis).toBeUndefined();
  });
});

describe('dnsCheckFor', () => {
  it('wildcard domain → informational wildcard, no fix fields (Review Focus 3)', () => {
    const proxy = device({ id: 'P', name: 'npm-host', managementAddress: '10.0.0.1' });
    const row = hostRow({ deviceId: 'P', vendorHostId: '1', domains: ['*.example.com'] });
    const res = dnsCheckFor(row, makeCtx({ devices: [proxy] }));
    expect(res).toHaveLength(1);
    expect(res[0]).toEqual({ domain: '*.example.com', status: 'wildcard' });
  });

  it('apex FQDN → hostname @ (Review Focus 3)', () => {
    const proxy = device({ id: 'P', name: 'npm-host', managementAddress: '10.0.0.1' });
    const zone = dnsZone({ deviceId: 'DNS', pluginId: 'netcup', domain: 'example.com' });
    const rec = dnsRecord({
      deviceId: 'DNS', pluginId: 'netcup', domain: 'example.com', hostname: '@', type: 'A',
      destination: '10.0.0.1', vendorRecordId: 'rec-1',
    });
    const row = hostRow({ deviceId: 'P', vendorHostId: '1', domains: ['example.com'] });
    const res = dnsCheckFor(row, makeCtx({ devices: [proxy], dnsZones: [zone], dnsRecords: [rec] }));
    expect(res[0].hostname).toBe('@');
    expect(res[0].zoneDomain).toBe('example.com');
    expect(res[0].status).toBe('ok');
  });

  it('no-record when the zone has no A/AAAA for the hostname', () => {
    const proxy = device({ id: 'P', name: 'npm-host', managementAddress: '10.0.0.1' });
    const zone = dnsZone({ deviceId: 'DNS', pluginId: 'netcup', domain: 'example.com' });
    const row = hostRow({ deviceId: 'P', vendorHostId: '1', domains: ['app.example.com'] });
    const res = dnsCheckFor(row, makeCtx({ devices: [proxy], dnsZones: [zone] }));
    expect(res[0]).toEqual({
      domain: 'app.example.com',
      status: 'no-record',
      hostname: 'app',
      zoneDomain: 'example.com',
      suggestedType: 'A',
      targetDeviceId: 'DNS',
      targetPluginId: 'netcup',
    });
  });

  it('points-elsewhere when the record destination is not an ingress address', () => {
    const proxy = device({ id: 'P', name: 'npm-host', managementAddress: '10.0.0.1' });
    const zone = dnsZone({ deviceId: 'DNS', pluginId: 'netcup', domain: 'example.com' });
    const rec = dnsRecord({
      deviceId: 'DNS', pluginId: 'netcup', domain: 'example.com', hostname: 'app', type: 'A',
      destination: '203.0.113.99', vendorRecordId: 'rec-9',
    });
    const row = hostRow({ deviceId: 'P', vendorHostId: '1', domains: ['app.example.com'] });
    const res = dnsCheckFor(row, makeCtx({ devices: [proxy], dnsZones: [zone], dnsRecords: [rec] }));
    expect(res[0].status).toBe('points-elsewhere');
    expect(res[0].destination).toBe('203.0.113.99');
    expect(res[0].vendorRecordId).toBe('rec-9');
    expect(res[0].suggestedType).toBe('A');
  });

  it('dNat public destination → ok (Review Focus 4, OPNsense forwardTo)', () => {
    const proxy = device({ id: 'P', name: 'npm-host', managementAddress: '10.0.0.1' });
    // OPNsense dNat: public dest 203.0.113.10 forwarded to the proxy's private IP.
    const dnat = firewallRule({
      deviceId: 'FW', pluginId: 'opnsense', vendorRuleId: 'nat-1', ruleType: 'dnat',
      destIp: '203.0.113.10', extra: JSON.stringify({ uuid: 'nat-1', forwardTo: '10.0.0.1' }),
    });
    const zone = dnsZone({ deviceId: 'DNS', pluginId: 'netcup', domain: 'example.com' });
    const rec = dnsRecord({
      deviceId: 'DNS', pluginId: 'netcup', domain: 'example.com', hostname: 'www', type: 'A',
      destination: '203.0.113.10', vendorRecordId: 'rec-w',
    });
    const row = hostRow({ deviceId: 'P', vendorHostId: '1', domains: ['www.example.com'] });
    const res = dnsCheckFor(row, makeCtx({ devices: [proxy], firewallRules: [dnat], dnsZones: [zone], dnsRecords: [rec] }));
    expect(res[0].status).toBe('ok');
    expect(res[0].destination).toBe('203.0.113.10');
  });

  it('dNat public destination → ok (RouterOS to-addresses)', () => {
    const proxy = device({ id: 'P', name: 'npm-host', managementAddress: '10.0.0.1' });
    const dnat = firewallRule({
      deviceId: 'FW', pluginId: 'mikrotik-routeros', vendorRuleId: 'nat-2', ruleType: 'dnat',
      destIp: '203.0.113.11', extra: JSON.stringify({ 'to-addresses': '10.0.0.1', 'to-ports': '443' }),
    });
    const zone = dnsZone({ deviceId: 'DNS', pluginId: 'netcup', domain: 'example.com' });
    const rec = dnsRecord({
      deviceId: 'DNS', pluginId: 'netcup', domain: 'example.com', hostname: 'www', type: 'A',
      destination: '203.0.113.11',
    });
    const row = hostRow({ deviceId: 'P', vendorHostId: '1', domains: ['www.example.com'] });
    const res = dnsCheckFor(row, makeCtx({ devices: [proxy], firewallRules: [dnat], dnsZones: [zone], dnsRecords: [rec] }));
    expect(res[0].status).toBe('ok');
  });

  it('dNat ALIAS destIp → ok via extra.resolvedDest expansion (no fix suggested)', () => {
    const proxy = device({ id: 'P', name: 'npm-host', managementAddress: '10.0.0.1' });
    // OPNsense dNat whose destination is an ADDRESS ALIAS: destIp holds the alias
    // name, the collection-time expansion (comma-joined public IPs) lives in
    // extra.resolvedDest, and the redirect target lands on the proxy's IP.
    const dnat = firewallRule({
      deviceId: 'FW', pluginId: 'opnsense', vendorRuleId: 'nat-alias', ruleType: 'dnat',
      destIp: 'WAN_VIPS',
      extra: JSON.stringify({ uuid: 'nat-alias', forwardTo: '10.0.0.1', resolvedDest: '203.0.113.10, 203.0.113.11' }),
    });
    const zone = dnsZone({ deviceId: 'DNS', pluginId: 'netcup', domain: 'example.com' });
    const rec = dnsRecord({
      deviceId: 'DNS', pluginId: 'netcup', domain: 'example.com', hostname: 'www', type: 'A',
      destination: '203.0.113.10', vendorRecordId: 'rec-alias',
    });
    const row = hostRow({ deviceId: 'P', vendorHostId: '1', domains: ['www.example.com'] });
    const res = dnsCheckFor(row, makeCtx({ devices: [proxy], firewallRules: [dnat], dnsZones: [zone], dnsRecords: [rec] }));
    // The record points at an expanded public IP of the alias → correctly 'ok' with
    // NO suggested-fix fields. Pre-fix the literal alias 'WAN_VIPS' was the only
    // ingress added, so this correct record was misdiagnosed 'points-elsewhere' and
    // shipped suggestedType/target* telling the admin to "fix" a working record.
    expect(res[0].status).toBe('ok');
    expect(res[0].destination).toBe('203.0.113.10');
    expect(res[0].suggestedType).toBeUndefined();
    expect(res[0].targetDeviceId).toBeUndefined();
    expect(res[0].targetPluginId).toBeUndefined();
  });

  it('dNat RouterOS dstAddressLists → ok (list contents folded into ingress)', () => {
    const proxy = device({ id: 'P', name: 'npm-host', managementAddress: '10.0.0.1' });
    // RouterOS dNat referencing an address LIST: contents stored in
    // extra.dstAddressLists (listName → string[]).
    const dnat = firewallRule({
      deviceId: 'FW', pluginId: 'mikrotik-routeros', vendorRuleId: 'nat-list', ruleType: 'dnat',
      destIp: 'WAN_VIPS',
      extra: JSON.stringify({
        'to-addresses': '10.0.0.1',
        dstAddressLists: { WAN_VIPS: ['203.0.113.20', '203.0.113.21'] },
      }),
    });
    const zone = dnsZone({ deviceId: 'DNS', pluginId: 'netcup', domain: 'example.com' });
    const rec = dnsRecord({
      deviceId: 'DNS', pluginId: 'netcup', domain: 'example.com', hostname: 'www', type: 'A',
      destination: '203.0.113.20',
    });
    const row = hostRow({ deviceId: 'P', vendorHostId: '1', domains: ['www.example.com'] });
    const res = dnsCheckFor(row, makeCtx({ devices: [proxy], firewallRules: [dnat], dnsZones: [zone], dnsRecords: [rec] }));
    expect(res[0].status).toBe('ok');
    expect(res[0].suggestedType).toBeUndefined();
    expect(res[0].targetDeviceId).toBeUndefined();
    expect(res[0].targetPluginId).toBeUndefined();
  });

  it('not-in-zones when no zone matches the domain', () => {
    const proxy = device({ id: 'P', name: 'npm-host', managementAddress: '10.0.0.1' });
    const row = hostRow({ deviceId: 'P', vendorHostId: '1', domains: ['app.unknown-tld'] });
    const res = dnsCheckFor(row, makeCtx({ devices: [proxy] }));
    expect(res[0]).toEqual({ domain: 'app.unknown-tld', status: 'not-in-zones' });
  });

  it('suggestedType A when a v4 ingress address exists via a secondary deviceIp', () => {
    const proxy = device({ id: 'P', name: 'npm-host', managementAddress: 'fd00::1' }); // v6 primary
    const v4 = deviceIp({ id: 'ip-1', deviceId: 'P', address: '10.0.0.1' }); // v4 secondary
    const zone = dnsZone({ deviceId: 'DNS', pluginId: 'netcup', domain: 'example.com' });
    const row = hostRow({ deviceId: 'P', vendorHostId: '1', domains: ['app.example.com'] });
    const res = dnsCheckFor(row, makeCtx({ devices: [proxy], deviceIps: [v4], dnsZones: [zone] }));
    expect(res[0].suggestedType).toBe('A');
  });

  it('suggestedType AAAA when the proxy device is v6-only', () => {
    const proxy = device({ id: 'P', name: 'npm-host', managementAddress: 'fd00::1' });
    const zone = dnsZone({ deviceId: 'DNS', pluginId: 'netcup', domain: 'example.com' });
    const row = hostRow({ deviceId: 'P', vendorHostId: '1', domains: ['app.example.com'] });
    const res = dnsCheckFor(row, makeCtx({ devices: [proxy], dnsZones: [zone] }));
    expect(res[0].suggestedType).toBe('AAAA');
  });

  it('longest zone-apex suffix wins; target* is the zone row device, never the proxy', () => {
    const proxy = device({ id: 'P', name: 'npm-host', managementAddress: '10.0.0.1' });
    const parent = dnsZone({ deviceId: 'DNS-parent', pluginId: 'netcup', domain: 'example.com' });
    const child = dnsZone({ deviceId: 'DNS-child', pluginId: 'netcup', domain: 'sub.example.com' });
    const rec = dnsRecord({
      deviceId: 'DNS-child', pluginId: 'netcup', domain: 'sub.example.com', hostname: 'app',
      type: 'A', destination: '203.0.113.50',
    });
    const row = hostRow({ deviceId: 'P', vendorHostId: '1', domains: ['app.sub.example.com'] });
    const res = dnsCheckFor(row, makeCtx({ devices: [proxy], dnsZones: [parent, child], dnsRecords: [rec] }));
    expect(res[0].zoneDomain).toBe('sub.example.com');
    expect(res[0].hostname).toBe('app');
    expect(res[0].targetDeviceId).toBe('DNS-child');
    expect(res[0].targetDeviceId).not.toBe('P');
  });

  it('domain matching is case-insensitive; entry.domain kept as proxied', () => {
    const proxy = device({ id: 'P', name: 'npm-host', managementAddress: '10.0.0.1' });
    const zone = dnsZone({ deviceId: 'DNS', pluginId: 'netcup', domain: 'example.com' });
    const rec = dnsRecord({
      deviceId: 'DNS', pluginId: 'netcup', domain: 'example.com', hostname: 'app', type: 'A',
      destination: '10.0.0.1',
    });
    const row = hostRow({ deviceId: 'P', vendorHostId: '1', domains: ['APP.Example.COM'] });
    const res = dnsCheckFor(row, makeCtx({ devices: [proxy], dnsZones: [zone], dnsRecords: [rec] }));
    expect(res[0].domain).toBe('APP.Example.COM');
    expect(res[0].hostname).toBe('app');
    expect(res[0].zoneDomain).toBe('example.com');
    expect(res[0].status).toBe('ok');
  });
});
