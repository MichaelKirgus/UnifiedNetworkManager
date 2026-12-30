jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));

import { NOTIFICATION_KINDS, coerceKind } from './notifications';

describe('NOTIFICATION_KINDS', () => {
  it('pins the twelve catalog values in order', () => {
    expect([...NOTIFICATION_KINDS]).toEqual([
      'new-destination', 'port-scan', 'egress-baseline', 'beacon',
      'ioc-hit', 'dns-ioc-hit', 'dga', 'dns-tunnel', 'log-rule',
      'cve', 'seccheck', 'radius-auth-fail',
    ]);
  });
});

describe('coerceKind', () => {
  it('passes catalog values through', () => {
    expect(coerceKind('log-rule')).toBe('log-rule');
    expect(coerceKind('radius-auth-fail')).toBe('radius-auth-fail');
  });
  it('degrades everything else to null (case-sensitive, like severities)', () => {
    expect(coerceKind('LOG-RULE')).toBeNull();
    expect(coerceKind('nope')).toBeNull();
    expect(coerceKind('')).toBeNull();
    expect(coerceKind(undefined)).toBeNull();
    expect(coerceKind(null)).toBeNull();
    expect(coerceKind(42)).toBeNull();
  });
});