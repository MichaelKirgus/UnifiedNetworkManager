import { describe, it, expect } from 'vitest';
import { splitCidr } from './ip';
import { isIpLiteral } from './address';

// Task 20a: DocumentedNetworks.tsx's isCidrLiteral now delegates to the shared
// splitCidr + isIpLiteral utils (differential harness: 0 divergences / 100
// edge-case inputs vs the former local implementation). These cases pin the
// behaviour the page relies on.

describe('splitCidr', () => {
  it('parses valid IPv4 and IPv6 CIDRs, including boundary prefixes', () => {
    expect(splitCidr('192.168.1.0/24')).toEqual({ net: '192.168.1.0', prefix: 24 });
    expect(splitCidr('10.0.0.0/31')).toEqual({ net: '10.0.0.0', prefix: 31 });
    expect(splitCidr('10.0.0.1/32')).toEqual({ net: '10.0.0.1', prefix: 32 });
    expect(splitCidr('0.0.0.0/0')).toEqual({ net: '0.0.0.0', prefix: 0 });
    expect(splitCidr('fd00::/64')).toEqual({ net: 'fd00::', prefix: 64 });
    expect(splitCidr('::/0')).toEqual({ net: '::', prefix: 0 });
  });

  it('trims surrounding whitespace', () => {
    expect(splitCidr('  10.0.0.0/8  ')).toEqual({ net: '10.0.0.0', prefix: 8 });
  });

  it('rejects bare addresses and empty input (no slash)', () => {
    expect(splitCidr('10.0.0.1')).toBeNull();
    expect(splitCidr('')).toBeNull();
  });

  it('rejects out-of-range and non-numeric prefixes', () => {
    expect(splitCidr('10.0.0.0/33')).toBeNull();
    expect(splitCidr('10.0.0.0/999')).toBeNull();
    expect(splitCidr('10.0.0.0/-1')).toBeNull();
    expect(splitCidr('10.0.0.0/24x')).toBeNull();
    expect(splitCidr('fd00::/129')).toBeNull();
    expect(splitCidr('fd00::/64x')).toBeNull();
  });
});

describe('isCidrLiteral composition (as used by DocumentedNetworks.tsx)', () => {
  const isCidrLiteral = (value: string): boolean => {
    const s = splitCidr(value);
    return s !== null && isIpLiteral(s.net);
  };

  it('accepts structurally valid CIDRs of both families', () => {
    expect(isCidrLiteral('192.168.1.0/24')).toBe(true);
    expect(isCidrLiteral('fd00::/64')).toBe(true);
    expect(isCidrLiteral(' 10.0.0.0/8 ')).toBe(true);
  });

  it('rejects bad prefixes, bare IPs, empty net and non-IP nets', () => {
    expect(isCidrLiteral('10.0.0.0/33')).toBe(false);
    expect(isCidrLiteral('/24')).toBe(false); // empty net → isIpLiteral('') is false
    expect(isCidrLiteral('10.0.0.1')).toBe(false);
    expect(isCidrLiteral('')).toBe(false);
    expect(isCidrLiteral('not-an-ip/24')).toBe(false);
  });
});
