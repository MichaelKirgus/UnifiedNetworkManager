/**
 * rejectBurst.test.ts — the pure helpers behind the RADIUS reject-burst alert
 * (api/src/radius/rejectBurst.ts).
 *
 * The worker job itself lives in workers/radiusMonitor.ts and is pinned by the
 * structural contract in workers/radiusMonitor.rejectBurst.test.ts; everything
 * that can be decided WITHOUT a database (settings parsing with clamping,
 * client-key derivation mirroring the SQL CASE, stale-key diffing) is decided
 * here as pure functions.
 */

import {
  REJECT_BURST_DEFAULTS,
  REJECT_BURST_LIMITS,
  parseRejectBurstSettings,
  burstClientKey,
  staleBurstKeys,
} from './rejectBurst';

describe('REJECT_BURST_DEFAULTS / LIMITS', () => {
  it('defaults: enabled, 5 rejects, 60 minutes', () => {
    expect(REJECT_BURST_DEFAULTS).toEqual({ enabled: true, threshold: 5, windowMinutes: 60 });
  });

  it('limits: threshold 2..1000, window 5..1440 minutes', () => {
    expect(REJECT_BURST_LIMITS.threshold).toEqual({ min: 2, max: 1000 });
    expect(REJECT_BURST_LIMITS.windowMinutes).toEqual({ min: 5, max: 1440 });
  });
});

describe('parseRejectBurstSettings', () => {
  it('missing/undefined values fall back to the defaults', () => {
    expect(parseRejectBurstSettings({})).toEqual({ enabled: true, threshold: 5, windowMinutes: 60 });
    expect(parseRejectBurstSettings({ enabled: undefined, threshold: undefined, windowMinutes: undefined }))
      .toEqual({ enabled: true, threshold: 5, windowMinutes: 60 });
  });

  it('enabled: only the literal false (string or boolean) disables — same read pattern as radiusEnabled', () => {
    expect(parseRejectBurstSettings({ enabled: 'false' }).enabled).toBe(false);
    expect(parseRejectBurstSettings({ enabled: false }).enabled).toBe(false);
    expect(parseRejectBurstSettings({ enabled: 'true' }).enabled).toBe(true);
    expect(parseRejectBurstSettings({ enabled: true }).enabled).toBe(true);
    expect(parseRejectBurstSettings({ enabled: 'whatever' }).enabled).toBe(true);
  });

  it('threshold: numeric strings parse, fractions floor, garbage falls back, out-of-range clamps', () => {
    expect(parseRejectBurstSettings({ threshold: '3' }).threshold).toBe(3);
    expect(parseRejectBurstSettings({ threshold: 7 }).threshold).toBe(7);
    expect(parseRejectBurstSettings({ threshold: '4.7' }).threshold).toBe(4);
    expect(parseRejectBurstSettings({ threshold: 'abc' }).threshold).toBe(5);
    expect(parseRejectBurstSettings({ threshold: '1' }).threshold).toBe(2); // clamped to min
    expect(parseRejectBurstSettings({ threshold: '99999' }).threshold).toBe(1000); // clamped to max
  });

  it('windowMinutes: numeric strings parse, garbage falls back, out-of-range clamps', () => {
    expect(parseRejectBurstSettings({ windowMinutes: '90' }).windowMinutes).toBe(90);
    expect(parseRejectBurstSettings({ windowMinutes: '1' }).windowMinutes).toBe(5); // clamped to min
    expect(parseRejectBurstSettings({ windowMinutes: '10000' }).windowMinutes).toBe(1440); // clamped to max
    expect(parseRejectBurstSettings({ windowMinutes: 'abc' }).windowMinutes).toBe(60);
  });

  it('never returns NaN or a non-finite number', () => {
    for (const raw of ['0', '-5', 'NaN', 'Infinity', '{}', 'null', undefined]) {
      const s = parseRejectBurstSettings({ threshold: raw, windowMinutes: raw });
      expect(Number.isFinite(s.threshold)).toBe(true);
      expect(Number.isFinite(s.windowMinutes)).toBe(true);
    }
  });
});

describe('burstClientKey', () => {
  // Mirrors the SQL CASE in the worker's aggregation query EXACTLY:
  // non-empty callingstationid wins; else non-empty username; else no key.
  it('a client MAC wins over the username', () => {
    expect(burstClientKey('AA:BB:CC:DD:EE:FF', 'kiris-laptop')).toBe('mac:aa:bb:cc:dd:ee:ff');
  });

  it('the MAC is lower-cased and trimmed (grouping-stable, display-independent)', () => {
    expect(burstClientKey('  aa:bb:cc:dd:ee:ff  ', null)).toBe('mac:aa:bb:cc:dd:ee:ff');
  });

  it('falls back to the lower-cased username when there is no MAC', () => {
    expect(burstClientKey('', 'Kiris-Laptop')).toBe('user:kiris-laptop');
    expect(burstClientKey(null, 'balthasar')).toBe('user:balthasar');
  });

  it('returns null when neither identifier is present (row is not attributable)', () => {
    expect(burstClientKey('', '')).toBeNull();
    expect(burstClientKey(null, null)).toBeNull();
    expect(burstClientKey('   ', '  ')).toBeNull();
  });
});

describe('staleBurstKeys', () => {
  it('open keys that are no longer bursting are stale (resolve them)', () => {
    expect(staleBurstKeys(new Set(['mac:aa', 'mac:bb']), ['mac:aa', 'mac:cc'])).toEqual(['mac:cc']);
  });

  it('an empty current set resolves everything open (disable / worker-restart safety)', () => {
    expect(staleBurstKeys(new Set(), ['mac:aa', 'mac:bb'])).toEqual(['mac:aa', 'mac:bb']);
  });

  it('nothing open → nothing stale', () => {
    expect(staleBurstKeys(new Set(['mac:aa']), [])).toEqual([]);
  });

  it('does not mutate or reorder the input', () => {
    const open = ['mac:b', 'mac:a'];
    expect(staleBurstKeys(new Set(['mac:a']), open)).toEqual(['mac:b']);
    expect(open).toEqual(['mac:b', 'mac:a']);
  });
});