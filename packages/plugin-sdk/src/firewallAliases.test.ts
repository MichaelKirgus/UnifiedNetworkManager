/**
 * Unit tests for the vendor-neutral firewall alias resolver (firewallAliases.ts).
 * Pure logic — no network, no filesystem. These semantics are shared by the
 * firewall plugins (OPNsense, RouterOS, …) that translate vendor alias/address-
 * list definitions into expanded rule-field values.
 */

import { createAliasResolver, DEFAULT_MAX_DEPTH, DEFAULT_MAX_TOKENS } from './firewallAliases';
import type { AliasDef, AliasResolver } from './firewallAliases';

describe('createAliasResolver', () => {
  it('exports the pinned default limits', () => {
    expect(DEFAULT_MAX_DEPTH).toBe(5);
    expect(DEFAULT_MAX_TOKENS).toBe(500);
  });

  it('expands a simple alias with newline-joined members', () => {
    const resolver = createAliasResolver([{ name: 'A', members: ['10.0.0.1\n10.0.0.2'] }]);
    expect(resolver.resolveRef('A')).toBe('10.0.0.1, 10.0.0.2');
  });

  it('expands nested aliases (group referencing a member alias plus a literal)', () => {
    const resolver = createAliasResolver([
      { name: 'servers', members: ['critical_servers', '10.0.0.9'] },
      { name: 'critical_servers', members: ['10.0.0.1', '10.0.0.2'] },
    ]);
    expect(resolver.resolveRef('servers')).toBe('10.0.0.1, 10.0.0.2, 10.0.0.9');
  });

  it('expands a comma-list ref and dedupes shared members', () => {
    const resolver = createAliasResolver([
      { name: 'A', members: ['10.0.0.1', '10.0.0.2'] },
      { name: 'B', members: ['10.0.0.2', '10.0.0.3'] },
    ]);
    expect(resolver.resolveRef('A,B')).toBe('10.0.0.1, 10.0.0.2, 10.0.0.3');
  });

  it('looks up names case-insensitively', () => {
    const resolver = createAliasResolver([{ name: 'MyAlias', members: ['10.0.0.1'] }]);
    expect(resolver.resolveRef('myalias')).toBe('10.0.0.1');
    expect(resolver.resolveRef('MYALIAS')).toBe('10.0.0.1');
  });

  it('passes unknown refs through unchanged', () => {
    const resolver = createAliasResolver([{ name: 'A', members: ['10.0.0.1'] }]);
    expect(resolver.resolveRef('bogons')).toBe('bogons');
  });

  it('strips angle-bracket wrappers when matching known aliases', () => {
    const resolver = createAliasResolver([{ name: '__cp_zone', members: ['10.0.0.1'] }]);
    expect(resolver.resolveRef('<__cp_zone>')).toBe('10.0.0.1');
  });

  it('returns unknown angle-bracket refs unchanged, wrapper preserved', () => {
    const resolver = createAliasResolver([]);
    expect(resolver.resolveRef('<__x>')).toBe('<__x>');
  });

  it('terminates on a mutual A<->B cycle without hanging', () => {
    const resolver = createAliasResolver([
      { name: 'A', members: ['B'] },
      { name: 'B', members: ['A'] },
    ]);
    // The cycle token is emitted as-is and propagates outward: 'A' stays 'A'.
    expect(resolver.resolveRef('A')).toBe('A');
  });

  it('terminates on a self A->A cycle without hanging', () => {
    const resolver = createAliasResolver([{ name: 'A', members: ['A'] }]);
    expect(resolver.resolveRef('A')).toBe('A');
  });

  it('caps expansion at maxDepth: a 7-alias chain passes through unchanged', () => {
    const chain: AliasDef[] = [];
    for (let i = 1; i <= 6; i++) chain.push({ name: `C${i}`, members: [`C${i + 1}`] });
    chain.push({ name: 'C7', members: ['10.9.9.9'] });
    const resolver = createAliasResolver(chain);
    expect(resolver.resolveRef('C1')).toBe('C1');
  });

  it('resolves a short alias even when another ref in the same list is depth-capped', () => {
    const chain: AliasDef[] = [];
    for (let i = 1; i <= 6; i++) chain.push({ name: `C${i}`, members: [`C${i + 1}`] });
    chain.push({ name: 'C7', members: ['10.9.9.9'] });
    chain.push({ name: 'SHORT', members: ['10.1.1.1'] });
    const resolver = createAliasResolver(chain);
    expect(resolver.resolveRef('C1,SHORT')).toBe('C1, 10.1.1.1');
  });

  it('falls back to the literal for an alias with empty content', () => {
    const resolver = createAliasResolver([{ name: 'E', members: [] }]);
    expect(resolver.resolveRef('E')).toBe('E');
  });

  it('caps output tokens at DEFAULT_MAX_TOKENS (500)', () => {
    const members: string[] = [];
    for (let i = 0; i < 600; i++) members.push(`10.${Math.floor(i / 250)}.${i % 250}.1`);
    const resolver = createAliasResolver([{ name: 'BIG', members }]);
    const tokens = resolver.resolveRef('BIG').split(', ');
    expect(tokens).toHaveLength(DEFAULT_MAX_TOKENS);
    expect(tokens[0]).toBe('10.0.0.1');
    expect(tokens[DEFAULT_MAX_TOKENS - 1]).toBe('10.1.249.1');
  });

  it('honours a custom maxTokens', () => {
    const members: string[] = [];
    for (let i = 0; i < 20; i++) members.push(`192.168.${i}.1`);
    const resolver = createAliasResolver([{ name: 'X', members }], { maxTokens: 5 });
    expect(resolver.resolveRef('X').split(', ')).toHaveLength(5);
  });

  it('tokenizes member text that contains commas and newlines', () => {
    const resolver = createAliasResolver([{ name: 'NET', members: ['10.0.0.0/24,10.0.1.0/24'] }]);
    expect(resolver.resolveRef('NET')).toBe('10.0.0.0/24, 10.0.1.0/24');
  });

  it('uses the first definition when names collide', () => {
    const resolver = createAliasResolver([
      { name: 'DUP', members: ['10.0.0.1'] },
      { name: 'dup', members: ['10.0.0.2'] },
    ]);
    expect(resolver.resolveRef('DUP')).toBe('10.0.0.1');
  });

  it('exposes the documented AliasResolver shape', () => {
    const resolver: AliasResolver = createAliasResolver([]);
    expect(typeof resolver.resolveRef).toBe('function');
  });
});
