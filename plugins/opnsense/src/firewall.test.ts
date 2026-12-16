/**
 * Unit tests for firewall rule collection + vendor-neutral alias resolution
 * (firewall-alias-resolution Task 2).
 *
 * Pure logic — no appliance, no network. The pure builders and the five row
 * mappers are exercised directly; `collectFirewallRules` is exercised against
 * a fake axios client to pin the best-effort contract: a failing aliases or
 * interfaces endpoint must degrade to pass-through resolution, never sink the
 * snapshot.
 */
import type { AxiosInstance } from 'axios';
import { createAliasResolver } from '@unm/plugin-sdk';
import type { AliasResolver } from '@unm/plugin-sdk';
import {
  buildAliasDefsFromRows,
  collectFirewallRules,
  mapDnatRule,
  mapFilterRule,
  mapNptRule,
  mapOneToOneRule,
  mapSourceNatRule,
} from './firewall';

/** Resolver built through the production path (rows → defs → SDK resolver). */
function resolverFor(rows: Record<string, unknown>[], interfaceNames: string[] = []): AliasResolver {
  return createAliasResolver(buildAliasDefsFromRows(rows, interfaceNames));
}

// The nested prod shape: `servers` is a networkgroup whose content references
// another alias. `__cp_zone` stands in for the captive-portal zone alias that
// rules reference with <angle-bracket> wrappers.
const NESTED_ROWS: Record<string, unknown>[] = [
  { name: 'critical_servers', type: 'host', content: '10.0.0.1\n10.0.0.2' },
  { name: 'servers', type: 'networkgroup', content: 'critical_servers\n10.0.0.9' },
  { name: 'HG_A', type: 'host', content: '10.1.0.1' },
  { name: 'HG_B', type: 'host', content: '10.2.0.1' },
  { name: '__cp_zone', type: 'network', content: '10.99.0.0/16' },
];

describe('buildAliasDefsFromRows', () => {
  it('splits newline content into members and maps OPNsense types', () => {
    const out = buildAliasDefsFromRows(
      [
        { name: 'crit', type: 'host', content: '10.0.0.1\n10.0.0.2' },
        { name: 'net', type: 'network', content: '10.1.0.0/16' },
        { name: 'grp', type: 'networkgroup', content: 'crit\n10.0.0.9' },
        { name: 'ports', type: 'port', content: '80,443' },
        { name: 'ut', type: 'urltable', content: 'evil.example' },
        { name: 'u1', type: 'url', content: 'one.example' },
        { name: 'u2', type: 'urltable_json', content: 'two.example' },
        { name: 'bogons', type: 'internal', content: 'internal junk' },
        { name: 'mystery', type: 'something_new', content: 'x' },
        { name: 'notype', content: '10.5.0.1' },
      ],
      [],
    );
    const byName = new Map(out.map((d) => [d.name, d]));
    expect(byName.get('crit')).toEqual({ name: 'crit', members: ['10.0.0.1', '10.0.0.2'], type: 'hosts' });
    expect(byName.get('net')?.type).toBe('networks');
    expect(byName.get('grp')?.type).toBe('networks');
    expect(byName.get('ports')?.type).toBe('ports');
    expect(byName.get('ut')?.type).toBe('urltable');
    expect(byName.get('u1')?.type).toBe('urltable');
    expect(byName.get('u2')?.type).toBe('urltable');
    expect(byName.get('bogons')?.type).toBe('unknown'); // internal → unknown
    expect(byName.get('mystery')?.type).toBe('unknown'); // unrecognized → unknown
    expect(byName.get('notype')?.type).toBe('unknown'); // absent type → unknown
  });

  it('falls back to the legacy `address` field and skips empty rows', () => {
    const out = buildAliasDefsFromRows(
      [
        { name: 'legacy', type: 'host', address: '10.9.0.1' },
        { name: 'both', content: '10.8.0.1', address: 'ignored' },
        { name: 'empty', type: 'host', content: '' },
        { name: 'blank', type: 'host', content: '   ' },
        { type: 'host', content: '10.0.0.1' }, // no name → skipped
      ],
      [],
    );
    expect(out.map((d) => d.name)).toEqual(['legacy', 'both']);
    expect(out[0].members).toEqual(['10.9.0.1']);
    expect(out[1].members).toEqual(['10.8.0.1']);
  });

  it('adds synthetic <iface>ip defs that resolve to the interface name', () => {
    const out = buildAliasDefsFromRows([], ['lan', 'wan', 'opt15', '', '  ']);
    expect(out).toEqual([
      { name: 'lanip', members: ['lan'], type: 'networks' },
      { name: 'wanip', members: ['wan'], type: 'networks' },
      { name: 'opt15ip', members: ['opt15'], type: 'networks' },
    ]);
    // Literal member content counts as expansion — this is what makes the
    // synthetic defs work at all (lookup is case-insensitive too).
    const r = createAliasResolver(out);
    expect(r.resolveRef('wanip')).toBe('wan');
    expect(r.resolveRef('OPT15IP')).toBe('opt15');
  });

  it('skips the synthetic def when a real alias owns the name (real wins)', () => {
    const out = buildAliasDefsFromRows(
      [{ name: 'WanIP', type: 'internal', content: '203.0.113.9' }],
      ['wan'],
    );
    expect(out).toHaveLength(1);
    expect(out[0]).toEqual({ name: 'WanIP', members: ['203.0.113.9'], type: 'unknown' });
    expect(createAliasResolver(out).resolveRef('wanip')).toBe('203.0.113.9');
  });

  it('a content-less real alias still blocks the synthetic def (prod built-in shape)', () => {
    const out = buildAliasDefsFromRows([{ name: 'wanip', type: 'internal', content: '' }], ['wan']);
    expect(out).toHaveLength(0);
    // …and the resolver passes the ref through unchanged (bogons/wanip shape).
    expect(createAliasResolver(out).resolveRef('wanip')).toBe('wanip');
  });
});

describe('mapFilterRule', () => {
  const base = { uuid: 'r1', action: 'pass', interface: 'lan', protocol: 'TCP', disabled: '0' };

  it('expands a nested alias group in source_net', () => {
    const row = mapFilterRule({ ...base, source_net: 'servers', destination_net: 'any' }, 0, resolverFor(NESTED_ROWS));
    expect(row?.extra['resolvedSource']).toBe('10.0.0.1, 10.0.0.2, 10.0.0.9');
    expect(row?.sourceIp).toBe('servers'); // the raw ref stays on the row
  });

  it('expands every part of a comma list', () => {
    const row = mapFilterRule({ ...base, source_net: 'HG_A,HG_B' }, 0, resolverFor(NESTED_ROWS));
    expect(row?.extra['resolvedSource']).toBe('10.1.0.1, 10.2.0.1');
  });

  it('expands <angle-bracket> wrapped refs', () => {
    const row = mapFilterRule({ ...base, source_net: '<__cp_zone>' }, 0, resolverFor(NESTED_ROWS));
    expect(row?.extra['resolvedSource']).toBe('10.99.0.0/16');
  });

  it('sets NO resolved key for unknown refs (bogons, missing wrapped alias)', () => {
    const row = mapFilterRule(
      { ...base, source_net: 'bogons', destination_net: '<__cp_zone_missing>' },
      0,
      resolverFor(NESTED_ROWS),
    );
    expect(row?.extra['resolvedSource']).toBeUndefined();
    expect(row?.extra['resolvedDest']).toBeUndefined();
    expect(Object.keys(row?.extra ?? {})).toEqual(['uuid']);
  });

  it('resolves destination_net into resolvedDest independently', () => {
    const row = mapFilterRule({ ...base, source_net: 'HG_A', destination_net: 'servers' }, 0, resolverFor(NESTED_ROWS));
    expect(row?.extra['resolvedSource']).toBe('10.1.0.1');
    expect(row?.extra['resolvedDest']).toBe('10.0.0.1, 10.0.0.2, 10.0.0.9');
  });

  it('keeps the row shape + pf-stats merge (regression guard)', () => {
    const stats = new Map([['r1', { packets: 5, bytes: 500, states: 2 }]]);
    const row = mapFilterRule({ ...base, source_net: '10.0.0.1' }, 3, resolverFor([]), stats);
    expect(row?.ruleType).toBe('filter');
    expect(row?.position).toBe(3);
    expect(row?.action).toBe('allow');
    expect(row?.enabled).toBe(true); // disabled:'0'
    expect(row?.ipVersion).toBe('v4');
    expect(row?.packets).toBe(5);
    expect(row?.bytes).toBe(500);
    expect(row?.states).toBe(2);
    expect(mapFilterRule({ source_net: 'x' }, 0, resolverFor([]))).toBeNull(); // no uuid → null
  });

  it('maps gateway + replyto onto the canonical fields (trim; empty/absent/non-string → "")', () => {
    const row = mapFilterRule({ ...base, gateway: ' V6_GROUP ', replyto: 'WAN_GW' }, 0, resolverFor([]));
    expect(row?.gateway).toBe('V6_GROUP');
    expect(row?.replyTo).toBe('WAN_GW');
    const empty = mapFilterRule({ ...base, gateway: '', replyto: '' }, 0, resolverFor([]));
    expect(empty?.gateway).toBe('');
    expect(empty?.replyTo).toBe('');
    const absent = mapFilterRule({ ...base }, 0, resolverFor([]));
    expect(absent?.gateway).toBe('');
    expect(absent?.replyTo).toBe('');
    const weird = mapFilterRule(
      { ...base, gateway: { a: 1 }, replyto: 42 },
      0,
      resolverFor([]),
    );
    expect(weird?.gateway).toBe('');
    expect(weird?.replyTo).toBe('');
  });
});

describe('mapDnatRule', () => {
  it('resolves a synthetic interface-address destination (lanip → lan)', () => {
    const row = mapDnatRule(
      {
        uuid: 'd1',
        'source.network': '',
        'source.address': '',
        'destination.network': '',
        'destination.address': 'lanip',
        target: 'opt15ip',
        'local-port': '443',
        protocol: 'TCP',
        disabled: '0',
      },
      0,
      resolverFor([], ['lan', 'opt15']),
    );
    expect(row?.destIp).toBe('lanip');
    expect(row?.extra['resolvedDest']).toBe('lan');
    expect(row?.extra['forwardTo']).toBe('opt15'); // prod case: opt15ip → opt15
    expect(row?.extra['forwardPort']).toBe('443');
  });

  it('keeps plain-IP targets and destinations unchanged', () => {
    const row = mapDnatRule({ uuid: 'd2', target: '10.0.0.5', 'destination.address': '10.0.0.0/24' }, 0, resolverFor([], ['lan']));
    expect(row?.extra['forwardTo']).toBe('10.0.0.5');
    expect(row?.extra['resolvedDest']).toBeUndefined();
  });

  it('resolves the source side (source.network + source.address)', () => {
    const row = mapDnatRule({ uuid: 'd3', 'source.network': 'HG_SRC' }, 0, resolverFor([{ name: 'HG_SRC', type: 'host', content: '10.7.0.0/16' }], []));
    expect(row?.sourceIp).toBe('HG_SRC');
    expect(row?.extra['resolvedSource']).toBe('10.7.0.0/16');
  });
});

describe('mapSourceNatRule', () => {
  it("maps '*' to 'auto' and expands interface-address targets (wanip → wan)", () => {
    const resolver = resolverFor([], ['wan']);
    const star = mapSourceNatRule({ uuid: 's1', target: '*', source_net: '10.0.0.0/24', enabled: '1' }, 0, resolver);
    expect(star?.extra['snatAddress']).toBe('auto');
    const wanip = mapSourceNatRule({ uuid: 's2', target: 'wanip', enabled: '1' }, 1, resolver);
    expect(wanip?.extra['snatAddress']).toBe('wan');
  });

  it('expands alias targets and source/dest refs', () => {
    const resolver = resolverFor(
      [
        { name: 'HG_NAT', type: 'host', content: '10.50.0.1' },
        { name: 'HG_SRC', type: 'network', content: '10.60.0.0/16' },
      ],
      [],
    );
    const row = mapSourceNatRule({ uuid: 's3', target: 'HG_NAT', source_net: 'HG_SRC', destination_net: '10.0.0.0/8', enabled: '0' }, 0, resolver);
    expect(row?.extra['snatAddress']).toBe('10.50.0.1');
    expect(row?.extra['resolvedSource']).toBe('10.60.0.0/16');
    expect(row?.extra['resolvedDest']).toBeUndefined(); // literal CIDR passes through
    expect(row?.enabled).toBe(false); // enabled:'0'
  });
});

describe('mapOneToOneRule / mapNptRule', () => {
  const ALIASES: Record<string, unknown>[] = [
    { name: 'EXT_POOL', type: 'network', content: '203.0.113.0/28' },
    { name: 'INT_HOST', type: 'host', content: '10.0.0.50' },
  ];

  it('resolves alias external/internal into resolvedSource/resolvedDest', () => {
    const resolver = resolverFor(ALIASES);
    const o2o = mapOneToOneRule({ uuid: 'o1', external: 'EXT_POOL', internal: 'INT_HOST', interface: 'wan', disabled: '0' }, 0, resolver);
    expect(o2o?.ruleType).toBe('one-to-one');
    expect(o2o?.sourceIp).toBe('EXT_POOL');
    expect(o2o?.extra['resolvedSource']).toBe('203.0.113.0/28');
    expect(o2o?.extra['resolvedDest']).toBe('10.0.0.50');
    const npt = mapNptRule({ uuid: 'n1', external: 'EXT_POOL', internal: 'INT_HOST', disabled: '0' }, 0, resolver);
    expect(npt?.ruleType).toBe('npt');
    expect(npt?.extra['resolvedSource']).toBe('203.0.113.0/28');
    expect(npt?.extra['resolvedDest']).toBe('10.0.0.50');
  });

  it('leaves literal addresses without resolved keys', () => {
    const resolver = resolverFor(ALIASES);
    const o2o = mapOneToOneRule({ uuid: 'o2', external: '203.0.113.9', internal: '10.0.0.9', disabled: '0' }, 0, resolver);
    expect(o2o?.extra['resolvedSource']).toBeUndefined();
    expect(o2o?.extra['resolvedDest']).toBeUndefined();
    const npt = mapNptRule({ uuid: 'n2', external: '2001:db8::/64', internal: 'fd00::50', disabled: '0' }, 0, resolver);
    expect(npt?.extra['resolvedSource']).toBeUndefined();
    expect(npt?.extra['resolvedDest']).toBeUndefined();
  });
});

describe('collectFirewallRules (best-effort collection)', () => {
  type FakeRoute = { status?: number; data?: unknown } | Error;

  /** Minimal axios stand-in — `request()` only reads response.status/data. */
  function fakeClient(routes: Record<string, FakeRoute>): AxiosInstance {
    return {
      get: async (path: string): Promise<{ status: number; data: unknown }> => {
        const hit: FakeRoute | undefined = routes[path];
        if (!hit) return { status: 404, data: { error: 'not found' } };
        if (hit instanceof Error) throw hit;
        return { status: hit.status ?? 200, data: hit.data };
      },
    } as unknown as AxiosInstance;
  }

  const ALIAS_ROWS: Record<string, unknown>[] = [
    { name: 'critical_servers', type: 'host', content: '10.0.0.1\n10.0.0.2' },
    { name: 'servers', type: 'networkgroup', content: 'critical_servers\n10.0.0.9' },
  ];
  const IFACE_INFO = { rows: [{ identifier: 'lan' }, { identifier: 'wan' }, { identifier: 'opt15' }] };
  const FILTER_ROWS: Record<string, unknown>[] = [
    { uuid: 'f1', source_net: 'servers', destination_net: 'any', action: 'pass', interface: 'lan', protocol: 'TCP', disabled: '0' },
  ];

  it('resolves aliases across rule kinds end-to-end (real + synthetic defs)', async () => {
    const client = fakeClient({
      '/api/firewall/alias/search_item': { data: { rows: ALIAS_ROWS } },
      '/api/interfaces/overview/interfaces_info': { data: IFACE_INFO },
      '/api/firewall/filter/search_rule': { data: { rows: FILTER_ROWS } },
      '/api/firewall/d_nat/search_rule': { data: { rows: [{ uuid: 'd1', 'destination.address': 'lanip', target: 'opt15ip' }] } },
      '/api/firewall/source_nat/search_rule': { data: { rows: [] } },
      '/api/firewall/one_to_one/search_rule': { data: { rows: [] } },
      '/api/firewall/npt/search_rule': { data: { rows: [] } },
    });
    const rows = await collectFirewallRules(client);
    expect(rows).toHaveLength(2);
    const filter = rows.find((r) => r.ruleType === 'filter');
    expect(filter?.extra['resolvedSource']).toBe('10.0.0.1, 10.0.0.2, 10.0.0.9');
    const dnat = rows.find((r) => r.ruleType === 'dnat');
    expect(dnat?.extra['resolvedDest']).toBe('lan');
    expect(dnat?.extra['forwardTo']).toBe('opt15');
  });

  it('still succeeds when the interfaces endpoint fails (no synthetic defs, real aliases resolve)', async () => {
    const client = fakeClient({
      '/api/firewall/alias/search_item': { data: { rows: ALIAS_ROWS } },
      '/api/interfaces/overview/interfaces_info': new Error('interfaces boom'),
      '/api/firewall/filter/search_rule': {
        data: { rows: [{ uuid: 'f2', source_net: 'lanip', action: 'pass', disabled: '0' }, ...FILTER_ROWS] },
      },
    });
    const rows = await collectFirewallRules(client);
    expect(rows).toHaveLength(2);
    const servers = rows.find((r) => r.sourceIp === 'servers');
    expect(servers?.extra['resolvedSource']).toBe('10.0.0.1, 10.0.0.2, 10.0.0.9');
    const lanip = rows.find((r) => r.sourceIp === 'lanip');
    expect(lanip?.extra['resolvedSource']).toBeUndefined(); // no synthetic def → passes through
  });

  it('still resolves synthetic defs when the alias endpoint fails', async () => {
    const client = fakeClient({
      '/api/firewall/alias/search_item': new Error('aliases boom'),
      '/api/interfaces/overview/interfaces_info': { data: IFACE_INFO },
      '/api/firewall/filter/search_rule': { data: { rows: FILTER_ROWS } },
      '/api/firewall/d_nat/search_rule': { data: { rows: [{ uuid: 'd2', target: 'wanip' }] } },
    });
    const rows = await collectFirewallRules(client);
    const dnat = rows.find((r) => r.ruleType === 'dnat');
    expect(dnat?.extra['forwardTo']).toBe('wan');
    const filter = rows.find((r) => r.ruleType === 'filter');
    expect(filter?.extra['resolvedSource']).toBeUndefined(); // real alias gone → passes through
  });

  it('never sinks the snapshot when every endpoint fails', async () => {
    const rows = await collectFirewallRules(fakeClient({})); // everything 404s
    expect(rows).toEqual([]);
  });
});
