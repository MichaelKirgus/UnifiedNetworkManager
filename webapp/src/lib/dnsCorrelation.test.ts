/**
 * Split-horizon correlation tests (DNS page Zones tab, decision 3).
 * Pure unit tests — node env (no jsdom docblock needed).
 */
import { describe, it, expect } from 'vitest';
import {
  correlateDns,
  internalFqdns,
  normalizeFqdn,
  publicFqdn,
  type InternalDnsEntry,
  type PublicDnsRecord,
} from './dnsCorrelation';

describe('normalizeFqdn', () => {
  it('lowercases, trims and strips the trailing dot', () => {
    expect(normalizeFqdn('  WWW.Kirgus-IT.DE. ')).toBe('www.kirgus-it.de');
    expect(normalizeFqdn('')).toBe('');
    expect(normalizeFqdn('   ')).toBe('');
  });
});

describe('internalFqdns', () => {
  it('row without domain suffix is already a full name', () => {
    expect(internalFqdns({ name: 'NAS.HQ.Example.DE' })).toEqual(['nas.hq.example.de']);
  });

  it('row with suffixes produces one FQDN per suffix; @ is the apex', () => {
    expect(internalFqdns({ name: 'www', domains: ['example.org'] })).toEqual(['www.example.org']);
    expect(internalFqdns({ name: '@', domains: ['example.org'] })).toEqual(['example.org']);
    expect(internalFqdns({ name: 'www', domains: ['example.org', 'Example.ORG.'] })).toEqual([
      'www.example.org',
    ]);
  });

  it('empty name yields nothing', () => {
    expect(internalFqdns({ name: '  ', domains: ['x.de'] })).toEqual([]);
  });
});

describe('publicFqdn', () => {
  it('joins hostname and zone; @ / empty hostname is the apex', () => {
    expect(publicFqdn('kirgus-it.de', 'www')).toBe('www.kirgus-it.de');
    expect(publicFqdn('kirgus-it.de', '@')).toBe('kirgus-it.de');
    expect(publicFqdn('kirgus-it.de', '')).toBe('kirgus-it.de');
    expect(publicFqdn('Kirgus-IT.DE.', 'Mail')).toBe('mail.kirgus-it.de');
  });
});

describe('correlateDns', () => {
  const rec = (fqdn: string, ip: string): PublicDnsRecord => ({ fqdn, ip });
  const ent = (fqdn: string, ips: string[]): InternalDnsEntry => ({ fqdn, ips });

  it('match when the IP sets intersect (dual-stack partial overlap counts)', () => {
    const rows = correlateDns(
      [ent('www.example.de', ['203.0.113.10', '2001:db8::1'])],
      [rec('www.example.de', '203.0.113.10'), rec('www.example.de', '2001:db8::99')],
    );
    expect(rows).toHaveLength(1);
    expect(rows[0]).toMatchObject({ fqdn: 'www.example.de', state: 'match' });
    expect(rows[0].internalIps).toEqual(['203.0.113.10', '2001:db8::1']);
    expect(rows[0].publicIps.sort()).toEqual(['2001:db8::99', '203.0.113.10']);
  });

  it('mismatch when both sides hold the name but share no address (split-horizon, informational)', () => {
    const rows = correlateDns(
      [ent('nas.example.de', ['192.168.1.50'])],
      [rec('nas.example.de', '203.0.113.50')],
    );
    expect(rows[0].state).toBe('mismatch');
  });

  it('internal-only / public-only when the other side has no record', () => {
    const rows = correlateDns(
      [ent('only-internal.de', ['10.0.0.1']), ent('both.de', ['10.0.0.2'])],
      [rec('only-public.de', '203.0.113.99'), rec('both.de', '10.0.0.2')],
    );
    expect(rows.map((r) => [r.fqdn, r.state])).toEqual([
      ['both.de', 'match'],
      ['only-internal.de', 'internal-only'],
      ['only-public.de', 'public-only'],
    ]);
  });

  it('is case- and trailing-dot-insensitive on both sides', () => {
    const rows = correlateDns(
      [ent('WWW.Example.DE.', ['203.0.113.10'])],
      [rec('www.example.de', '203.0.113.10')],
    );
    expect(rows).toHaveLength(1);
    expect(rows[0].fqdn).toBe('www.example.de');
    expect(rows[0].state).toBe('match');
  });

  it('sorts by FQDN and skips degenerate empty rows', () => {
    const rows = correlateDns(
      [ent('z.de', ['10.0.0.1']), ent('a.de', ['10.0.0.2']), ent('', ['10.0.0.3'])],
      [rec('m.de', '203.0.113.1')],
    );
    expect(rows.map((r) => r.fqdn)).toEqual(['a.de', 'm.de', 'z.de']);
  });

  it('internal ips are lowercased/trimmed for comparison', () => {
    const rows = correlateDns(
      [ent('www.example.de', [' 203.0.113.10 '])],
      [rec('www.example.de', '203.0.113.10')],
    );
    expect(rows[0].state).toBe('match');
    expect(rows[0].internalIps).toEqual(['203.0.113.10']);
  });
});
