/**
 * ipCidr — pure containment/validation helpers for suppression rules.
 * Plan Task 1: every decision pin from the plan's Review Focus #5 lands here.
 */

import { ipInCidr, isValidCidr, isValidIp } from './ipCidr';

describe('ipInCidr — IPv4', () => {
  it('matches inside a network', () => {
    expect(ipInCidr('10.1.2.3', '10.1.0.0/16')).toBe(true);
  });

  it('does not match outside the network', () => {
    expect(ipInCidr('10.3.2.3', '10.1.0.0/16')).toBe(false);
  });

  it('matches the broadcast boundary of a network', () => {
    expect(ipInCidr('10.1.255.255', '10.1.0.0/16')).toBe(true);
  });

  it('treats /32 as exact', () => {
    expect(ipInCidr('10.1.2.3', '10.1.2.3/32')).toBe(true);
    expect(ipInCidr('10.1.2.4', '10.1.2.3/32')).toBe(false);
  });

  it('masks off host bits in the CIDR (containment is network-based)', () => {
    expect(ipInCidr('10.1.2.3', '10.1.2.3/24')).toBe(true);
  });

  it('matches /0 for any v4 address', () => {
    expect(ipInCidr('203.0.113.9', '0.0.0.0/0')).toBe(true);
  });

  it('rejects leading-zero octets (octal ambiguity)', () => {
    expect(ipInCidr('010.1.1.1', '10.0.0.0/8')).toBe(false);
  });

  it('rejects octets above 255', () => {
    expect(ipInCidr('256.1.1.1', '0.0.0.0/0')).toBe(false);
  });

  it('rejects wrong octet counts', () => {
    expect(ipInCidr('10.1.2', '10.0.0.0/8')).toBe(false);
    expect(ipInCidr('10.1.2.3.4', '10.0.0.0/8')).toBe(false);
  });
});

describe('ipInCidr — IPv6', () => {
  it('matches inside a network', () => {
    expect(ipInCidr('2001:db8::1', '2001:db8::/32')).toBe(true);
  });

  it('is case-insensitive and accepts non-canonical compression', () => {
    expect(ipInCidr('2001:0DB8::1', '2001:db8::/32')).toBe(true);
  });

  it('does not match outside the network', () => {
    expect(ipInCidr('fe80::1', '2001:db8::/32')).toBe(false);
  });

  it('handles :: and ::/128 exact', () => {
    expect(ipInCidr('::', '::/0')).toBe(true);
    expect(ipInCidr('::', '::/128')).toBe(true);
    expect(ipInCidr('::1', '::/128')).toBe(false); // ::/128 is the all-zeros address only
    expect(ipInCidr('::1', '::/0')).toBe(true);
  });

  it('matches IPv4-mapped addresses inside a v6 CIDR', () => {
    expect(ipInCidr('::ffff:192.168.1.1', '::ffff:192.168.0.0/112')).toBe(true);
  });

  it('never mixes families', () => {
    expect(ipInCidr('192.168.1.1', '::ffff:0:0/96')).toBe(false);
    expect(ipInCidr('::ffff:192.168.1.1', '192.168.0.0/112')).toBe(false);
  });
});

describe('ipInCidr — invalid inputs degrade to false', () => {
  it('rejects empty / garbage / malformed CIDRs', () => {
    expect(ipInCidr('', '10.0.0.0/8')).toBe(false);
    expect(ipInCidr('not-an-ip', '10.0.0.0/8')).toBe(false);
    expect(ipInCidr('10.1.2.3', '10.1.2.0/33')).toBe(false);
    expect(ipInCidr('10.1.2.3', '2001:db8::/129')).toBe(false);
    expect(ipInCidr('10.1.2.3', '10.1.2')).toBe(false); // no prefix
    expect(ipInCidr('10.1.2.3', '10.1.2.0/24/24')).toBe(false);
    expect(ipInCidr('10.1.2.3', '')).toBe(false);
    expect(ipInCidr('2001:db8:::1', '2001:db8::/32')).toBe(false); // ':::' is not valid
    expect(ipInCidr('1::2::3', '::/0')).toBe(false); // two '::'
    expect(ipInCidr('1:2:3:4:5:6:7:8:9', '::/0')).toBe(false); // 9 groups
  });
});

describe('isValidIp', () => {
  it('accepts strict v4 and v6 literals', () => {
    expect(isValidIp('10.1.2.3')).toBe(true);
    expect(isValidIp('::1')).toBe(true);
    expect(isValidIp('2001:db8::1')).toBe(true);
    expect(isValidIp('::ffff:192.168.1.1')).toBe(true);
  });

  it('rejects everything else', () => {
    expect(isValidIp('')).toBe(false);
    expect(isValidIp('10.1.2.3/32')).toBe(false);
    expect(isValidIp('010.1.1.1')).toBe(false);
    expect(isValidIp('256.1.1.1')).toBe(false);
    expect(isValidIp('not-an-ip')).toBe(false);
    expect(isValidIp('10.1.2')).toBe(false);
  });
});

describe('isValidCidr', () => {
  it('accepts family-consistent CIDRs', () => {
    expect(isValidCidr('10.0.0.0/8')).toBe(true);
    expect(isValidCidr('0.0.0.0/0')).toBe(true);
    expect(isValidCidr('::/0')).toBe(true);
    expect(isValidCidr('2001:db8::/128')).toBe(true);
  });

  it('rejects malformed or out-of-range CIDRs', () => {
    expect(isValidCidr('')).toBe(false);
    expect(isValidCidr('10.0.0.0')).toBe(false); // no prefix
    expect(isValidCidr('10.0.0.0/33')).toBe(false);
    expect(isValidCidr('2001:db8::/129')).toBe(false);
    expect(isValidCidr('10.0.0.0/-1')).toBe(false);
    expect(isValidCidr('10.0.0.0/8/8')).toBe(false);
    expect(isValidCidr('nope/8')).toBe(false);
  });
});