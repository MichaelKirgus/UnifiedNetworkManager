/**
 * Tests for the vendor-neutral firewall alias resolution wiring in monitoring.ts:
 * - buildAddressListDefs: grouped AliasDefs from /ip/firewall/address-list rows
 *   (pins the multi-row overwrite bug fix),
 * - parseFilterRule / parseNatRule: unified extra.resolvedSource/resolvedDest
 *   keys via the shared @unm/plugin-sdk resolver (no legacy srcAddressLists/
 *   dstAddressLists keys), including mixed known/unknown list refs.
 */
import { createAliasResolver } from '@unm/plugin-sdk';
import type { AliasResolver } from '@unm/plugin-sdk';
import { buildAddressListDefs, parseFilterRule, parseNatRule } from './monitoring';

/** Raw /ip/firewall/address-list rows used across the parser tests. */
const RAW_ADDR_LISTS = [
  { '.id': '*A1', list: 'LAN_LIST', address: '192.168.88.0/24' },
  { '.id': '*A2', list: 'LAN_LIST', address: '10.0.0.5' },
  { '.id': '*A3', list: 'GUESTS', address: '192.168.99.0/24, 172.16.0.0/16' },
];

/** Resolver built through the real pipeline (rows → defs → resolver). */
function makeResolver(): AliasResolver {
  return createAliasResolver(buildAddressListDefs(RAW_ADDR_LISTS));
}

/** Minimal filter row — only the fields under test vary. */
function filterRow(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return { '.id': '*1', chain: 'forward', action: 'accept', ...overrides };
}

/** Minimal NAT row for the given chain. */
function natRow(chain: string, overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return { '.id': '*2', chain, ...overrides };
}

describe('buildAddressListDefs', () => {
  it('groups multiple rows of the same list into ONE def with all members (multi-row overwrite bug pin)', () => {
    const defs = buildAddressListDefs([
      { '.id': '*A1', list: 'LAN_LIST', address: '192.168.88.0/24' },
      { '.id': '*A2', list: 'LAN_LIST', address: '10.0.0.5' },
    ]);
    expect(defs).toHaveLength(1);
    expect(defs[0].name).toBe('LAN_LIST');
    expect(defs[0].members).toEqual(['192.168.88.0/24', '10.0.0.5']);
  });

  it('splits comma-containing addresses into trimmed members', () => {
    const defs = buildAddressListDefs([{ list: 'GUESTS', address: '192.168.99.0/24, 172.16.0.0/16' }]);
    expect(defs).toHaveLength(1);
    expect(defs[0].members).toEqual(['192.168.99.0/24', '172.16.0.0/16']);
  });

  it('drops empty members from comma lists', () => {
    const defs = buildAddressListDefs([{ list: 'MIXED', address: '10.0.0.1,, 10.0.0.2,' }]);
    expect(defs[0].members).toEqual(['10.0.0.1', '10.0.0.2']);
  });

  it('skips rows without list or without address', () => {
    const defs = buildAddressListDefs([
      { '.id': '*A1', address: '10.0.0.1' }, // no list
      { '.id': '*A2', list: 'NO_ADDR' }, // no address
      { '.id': '*A3', list: '', address: '10.0.0.2' }, // empty list
      { '.id': '*A4', list: 'OK', address: '10.0.0.3' },
      null,
      'garbage',
    ]);
    expect(defs).toHaveLength(1);
    expect(defs[0].name).toBe('OK');
  });

  it('groups case-insensitively; the first-seen name wins', () => {
    const defs = buildAddressListDefs([
      { list: 'LAN_LIST', address: '192.168.88.0/24' },
      { list: 'Lan_List', address: '10.0.0.5' },
    ]);
    expect(defs).toHaveLength(1);
    expect(defs[0].name).toBe('LAN_LIST');
    expect(defs[0].members).toEqual(['192.168.88.0/24', '10.0.0.5']);
  });

  it('preserves first-seen list order', () => {
    const defs = buildAddressListDefs([
      { list: 'ZEBRA', address: '10.0.0.1' },
      { list: 'ALPHA', address: '10.0.0.2' },
    ]);
    expect(defs.map((d) => d.name)).toEqual(['ZEBRA', 'ALPHA']);
  });

  it('emits no type field (RouterOS lists are untyped)', () => {
    const defs = buildAddressListDefs([{ list: 'LAN_LIST', address: '10.0.0.1' }]);
    expect(defs[0].type).toBeUndefined();
  });

  it('returns [] for non-array input (failed address-list fetch degrades to pass-through)', () => {
    expect(buildAddressListDefs(undefined)).toEqual([]);
    expect(buildAddressListDefs('oops')).toEqual([]);
    expect(buildAddressListDefs(null)).toEqual([]);
  });
});

describe('parseFilterRule + alias resolver', () => {
  it('resolves src-address-list into extra.resolvedSource', () => {
    const rule = parseFilterRule(filterRow({ 'src-address-list': 'LAN_LIST' }), 0, makeResolver());
    expect(rule).not.toBeNull();
    expect(rule!.extra.resolvedSource).toBe('192.168.88.0/24, 10.0.0.5');
  });

  it('resolves dst-address-list into extra.resolvedDest', () => {
    const rule = parseFilterRule(filterRow({ 'dst-address-list': 'GUESTS' }), 0, makeResolver());
    expect(rule!.extra.resolvedDest).toBe('192.168.99.0/24, 172.16.0.0/16');
  });

  it('does NOT emit legacy srcAddressLists/dstAddressLists keys', () => {
    const rule = parseFilterRule(
      filterRow({ 'src-address-list': 'LAN_LIST', 'dst-address-list': 'GUESTS' }),
      0,
      makeResolver()
    );
    expect(rule!.extra.srcAddressLists).toBeUndefined();
    expect(rule!.extra.dstAddressLists).toBeUndefined();
    expect(Object.keys(rule!.extra)).not.toContain('srcAddressLists');
    expect(Object.keys(rule!.extra)).not.toContain('dstAddressLists');
  });

  it('mixed known/unknown refs: known list expands, unknown name passes through', () => {
    const rule = parseFilterRule(filterRow({ 'src-address-list': 'LAN_LIST,NOPE' }), 0, makeResolver());
    expect(rule!.extra.resolvedSource).toBe('192.168.88.0/24, 10.0.0.5, NOPE');
  });

  it('unknown-only ref passes through unchanged → no resolved key emitted', () => {
    const rule = parseFilterRule(filterRow({ 'src-address-list': 'NOPE' }), 0, makeResolver());
    expect(rule!.extra.resolvedSource).toBeUndefined();
  });

  it('no list refs → no resolved keys', () => {
    const rule = parseFilterRule(filterRow({ 'src-address': '10.0.0.1' }), 0, makeResolver());
    expect(rule!.extra.resolvedSource).toBeUndefined();
    expect(rule!.extra.resolvedDest).toBeUndefined();
  });

  it('works without a resolver (graceful degradation, no resolved keys)', () => {
    const rule = parseFilterRule(filterRow({ 'src-address-list': 'LAN_LIST' }), 0);
    expect(rule).not.toBeNull();
    expect(rule!.extra.resolvedSource).toBeUndefined();
    expect(rule!.extra.srcAddressLists).toBeUndefined();
  });
});

describe('parseNatRule + alias resolver', () => {
  it('dstnat: dst-address-list resolves into extra.resolvedDest', () => {
    const rule = parseNatRule(natRow('dstnat', { 'dst-address-list': 'LAN_LIST' }), 0, makeResolver());
    expect(rule).not.toBeNull();
    expect(rule!.ruleType).toBe('dnat');
    expect(rule!.extra.resolvedDest).toBe('192.168.88.0/24, 10.0.0.5');
    expect(rule!.extra.resolvedSource).toBeUndefined();
  });

  it('srcnat: src-address-list resolves into extra.resolvedSource', () => {
    const rule = parseNatRule(natRow('srcnat', { 'src-address-list': 'GUESTS' }), 0, makeResolver());
    expect(rule).not.toBeNull();
    expect(rule!.ruleType).toBe('snat');
    expect(rule!.extra.resolvedSource).toBe('192.168.99.0/24, 172.16.0.0/16');
    expect(rule!.extra.resolvedDest).toBeUndefined();
  });

  it('NAT rules do not emit legacy list keys', () => {
    const rule = parseNatRule(
      natRow('dstnat', { 'src-address-list': 'LAN_LIST', 'dst-address-list': 'GUESTS' }),
      0,
      makeResolver()
    );
    expect(rule!.extra.srcAddressLists).toBeUndefined();
    expect(rule!.extra.dstAddressLists).toBeUndefined();
  });
});
