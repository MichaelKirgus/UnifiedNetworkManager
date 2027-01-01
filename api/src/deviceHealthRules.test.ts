/**
 * Contract tests for api/src/deviceHealthRules.ts — the pure device-health
 * rule module (design §4: parsers, validation, glob matcher, override
 * transform). Plain jest, no mocks: the module under test is pure.
 */
import {
  applyOverrides,
  globToRegExp,
  matchOverride,
  parseHealthCheckDescriptors,
  parseHealthCheckResults,
  validateOverrideInput,
} from './deviceHealthRules';
import type { HealthOutcome, OverrideRule } from './deviceHealthRules';

function rule(overrides: Partial<OverrideRule> & { id: string }): OverrideRule {
  return {
    deviceId: 'dev-1',
    pluginId: 'plugin-1',
    checkId: null,
    matchPattern: null,
    action: 'ignore',
    severityOverride: null,
    enabled: true,
    note: '',
    createdAt: '2026-12-31T00:00:00.000Z',
    updatedAt: '2026-12-31T00:00:00.000Z',
    ...overrides,
  };
}

const VALID_DESCRIPTOR = { id: 'pool-degraded', label: 'Pool degraded', defaultSeverity: 'warning' };

describe('parseHealthCheckDescriptors', () => {
  it('drops malformed entries, never throws', () => {
    const out = parseHealthCheckDescriptors([
      { id: 'a', label: 'A', defaultSeverity: 'fatal' }, // defaultSeverity not in the union
      { nope: 1 }, // missing id/label
      VALID_DESCRIPTOR,
      null,
      'not-an-object',
      { id: '', label: 'x', defaultSeverity: 'critical' }, // empty id
      { id: 'b', label: 'B' }, // missing defaultSeverity
      { id: 'c', label: 'C', defaultSeverity: 'critical', description: 42, group: 'Storage' },
    ]);
    // malformed entries dropped; optional non-string fields ignored (entry survives)
    expect(out).toEqual([
      VALID_DESCRIPTOR,
      { id: 'c', label: 'C', defaultSeverity: 'critical', group: 'Storage' },
    ]);
  });

  it('accepts the JSON-column string form and rejects everything else', () => {
    expect(parseHealthCheckDescriptors(JSON.stringify([VALID_DESCRIPTOR]))).toEqual([VALID_DESCRIPTOR]);
    expect(parseHealthCheckDescriptors('not json')).toEqual([]);
    expect(parseHealthCheckDescriptors({ id: 'x' })).toEqual([]); // non-array, non-string
    expect(parseHealthCheckDescriptors(undefined)).toEqual([]);
  });

  it('dedupes by id, first wins', () => {
    const out = parseHealthCheckDescriptors([
      { id: 'a', label: 'First', defaultSeverity: 'warning' },
      { id: 'a', label: 'Second', defaultSeverity: 'critical' },
      { id: 'b', label: 'B', defaultSeverity: 'warning' },
    ]);
    expect(out).toEqual([
      { id: 'a', label: 'First', defaultSeverity: 'warning' },
      { id: 'b', label: 'B', defaultSeverity: 'warning' },
    ]);
  });

  it('caps at 40', () => {
    const many = Array.from({ length: 45 }, (_, i) => ({ id: `c${i}`, label: `C${i}`, defaultSeverity: 'warning' }));
    const out = parseHealthCheckDescriptors(many);
    expect(out).toHaveLength(40);
    expect(out[0].id).toBe('c0');
    expect(out[39].id).toBe('c39');
  });
});

describe('parseHealthCheckResults', () => {
  it('drops malformed entries', () => {
    const out = parseHealthCheckResults([
      { status: 'ok' }, // missing id
      { id: 'x', status: 'fatal' }, // status not in ok|warning|critical|unknown
      { id: '', status: 'ok' }, // empty id
      { id: 7, status: 'ok' }, // non-string id
      null,
      { id: 'z', status: 'warning', message: 'tank low', detail: 42 }, // unknown fields dropped
    ]);
    expect(out).toEqual([{ id: 'z', status: 'warning', message: 'tank low' }]);
  });

  it('tolerates ids unknown to any catalog', () => {
    // Review Focus 1: a stale/unknown catalog id must SURVIVE — a stale
    // plugin catalog must never blind a real condition.
    const out = parseHealthCheckResults([{ id: 'retired-check-xyz', status: 'critical', message: 'still real' }]);
    expect(out).toEqual([{ id: 'retired-check-xyz', status: 'critical', message: 'still real' }]);
  });

  it('caps at 40', () => {
    const many = Array.from({ length: 45 }, (_, i) => ({ id: `c${i}`, status: 'ok' }));
    expect(parseHealthCheckResults(many)).toHaveLength(40);
  });
});

describe('validateOverrideInput', () => {
  it('accepts a valid ignore rule', () => {
    expect(validateOverrideInput({ pluginId: 'p', checkId: 'c', action: 'ignore' })).toEqual({
      ok: true,
      value: {
        pluginId: 'p',
        checkId: 'c',
        matchPattern: null,
        action: 'ignore',
        severityOverride: null,
        enabled: true,
        note: '',
      },
    });
  });

  it('accepts a valid severity rule', () => {
    const res = validateOverrideInput({ pluginId: 'p', action: 'severity', severityOverride: 'critical' });
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.value).toMatchObject({ action: 'severity', severityOverride: 'critical', checkId: null, matchPattern: null });
    }
  });

  it('accepts a plugin-wide rule with defaults filled (enabled true, note empty)', () => {
    const res = validateOverrideInput({ pluginId: 'p', action: 'ignore', enabled: false, note: ' maintenance ' });
    expect(res.ok).toBe(true);
    if (res.ok) {
      expect(res.value).toMatchObject({ checkId: null, matchPattern: null, enabled: false, note: 'maintenance' });
    }
  });

  it('rejects severity without severityOverride', () => {
    const res = validateOverrideInput({ pluginId: 'p', action: 'severity' });
    expect(res.ok).toBe(false);
    if (!res.ok) expect(res.error).toMatch(/severityOverride/);
  });

  it('rejects ignore WITH severityOverride', () => {
    expect(validateOverrideInput({ pluginId: 'p', action: 'ignore', severityOverride: 'critical' }).ok).toBe(false);
  });

  it('rejects checkId AND matchPattern together', () => {
    const res = validateOverrideInput({ pluginId: 'p', checkId: 'c', matchPattern: 'pool *', action: 'ignore' });
    expect(res.ok).toBe(false);
  });

  it('rejects empty pluginId / unknown action', () => {
    expect(validateOverrideInput({ pluginId: '', action: 'ignore' }).ok).toBe(false);
    expect(validateOverrideInput({ pluginId: '   ', action: 'ignore' }).ok).toBe(false);
    expect(validateOverrideInput({ action: 'ignore' }).ok).toBe(false);
    expect(validateOverrideInput({ pluginId: 'p', action: 'mute' }).ok).toBe(false);
    expect(validateOverrideInput({ pluginId: 'p' }).ok).toBe(false);
    expect(validateOverrideInput(null).ok).toBe(false);
    expect(validateOverrideInput('nope').ok).toBe(false);
    expect(validateOverrideInput([]).ok).toBe(false);
  });

  it('rejects empty checkId / matchPattern when present', () => {
    expect(validateOverrideInput({ pluginId: 'p', checkId: '', action: 'ignore' }).ok).toBe(false);
    expect(validateOverrideInput({ pluginId: 'p', matchPattern: '  ', action: 'ignore' }).ok).toBe(false);
    expect(validateOverrideInput({ pluginId: 'p', checkId: 42, action: 'ignore' }).ok).toBe(false);
  });
});

describe('globToRegExp', () => {
  it('* matches any sequence, case-insensitively', () => {
    const re = globToRegExp('pool *degraded');
    expect(re.test('Pool DATA01 is DEGRADED')).toBe(true); // Review Focus 3
    expect(re.test('pool xdegraded')).toBe(true);
    expect(re.test('pool  degraded')).toBe(true);
    expect(re.test('volume degraded')).toBe(false);
  });

  it('escapes regex metacharacters', () => {
    const re = globToRegExp('Pool DATA01 (mirror)');
    expect(re.test('Pool DATA01 (mirror)')).toBe(true);
    expect(re.test('Pool DATA01 Xmirror')).toBe(false); // would match if ( ) leaked as a group
    expect(re.test('Pool DATA01 mirror')).toBe(false); // literal parens required
    const dot = globToRegExp('a.b');
    expect(dot.test('a.b')).toBe(true);
    expect(dot.test('axb')).toBe(false); // . must not leak as any-char
  });

  it('100% loss literal is safe', () => {
    const re = globToRegExp('100% loss');
    expect(re.test('100% loss')).toBe(true);
    expect(re.test('100% lossy')).toBe(false); // anchored
    expect(re.test('100X loss')).toBe(false);
  });

  it('is anchored', () => {
    const re = globToRegExp('degraded');
    expect(re.test('degraded')).toBe(true);
    expect(re.test('pool degraded now')).toBe(false);
    expect(re.test('degraded now')).toBe(false);
  });
});

describe('matchOverride', () => {
  const pluginWide = rule({ id: 'r-wide', checkId: null, matchPattern: null, action: 'ignore' });
  const patternRule = rule({ id: 'r-pattern', checkId: null, matchPattern: 'pool *', action: 'ignore' });
  const checkRule = rule({ id: 'r-check', checkId: 'pool-degraded', action: 'ignore' });

  it('check-bound beats pattern beats plugin-wide', () => {
    // array order deliberately contradicts tier order — tiers win.
    const target = { pluginId: 'plugin-1', checkId: 'pool-degraded', message: 'Pool DATA01 is DEGRADED' };
    expect(matchOverride(target, [pluginWide, patternRule, checkRule])?.id).toBe('r-check');
    // no checkId on the target → pattern tier wins over plugin-wide
    expect(matchOverride({ pluginId: 'plugin-1', message: 'Pool DATA01 is DEGRADED' }, [pluginWide, patternRule, checkRule])?.id).toBe('r-pattern');
    // message matches no pattern → plugin-wide
    expect(matchOverride({ pluginId: 'plugin-1', message: 'something else' }, [pluginWide, patternRule, checkRule])?.id).toBe('r-wide');
    // no rules at all → null
    expect(matchOverride({ pluginId: 'plugin-1' }, [])).toBeNull();
  });

  it('disabled rules never match', () => {
    const off = rule({ id: 'r-off', checkId: 'pool-degraded', action: 'ignore', enabled: false });
    expect(matchOverride({ pluginId: 'plugin-1', checkId: 'pool-degraded' }, [off])).toBeNull();
    // a disabled check-bound rule falls through to the enabled plugin-wide rule
    expect(matchOverride({ pluginId: 'plugin-1', checkId: 'pool-degraded' }, [off, pluginWide])?.id).toBe('r-wide');
  });

  it('pattern rules match first in array order', () => {
    const first = rule({ id: 'r-first', matchPattern: 'pool *', createdAt: '2026-01-01T00:00:00.000Z' });
    const second = rule({ id: 'r-second', matchPattern: '*DEGRADED*', createdAt: '2026-06-01T00:00:00.000Z' });
    const target = { pluginId: 'plugin-1', message: 'Pool DATA01 is DEGRADED' };
    expect(matchOverride(target, [first, second])?.id).toBe('r-first');
    expect(matchOverride(target, [second, first])?.id).toBe('r-second');
  });

  it('rules from other plugins never match', () => {
    const other = rule({ id: 'r-other', pluginId: 'plugin-2', checkId: 'pool-degraded', action: 'ignore' });
    expect(matchOverride({ pluginId: 'plugin-1', checkId: 'pool-degraded' }, [other])).toBeNull();
  });
});

describe('applyOverrides', () => {
  it('muted critical → health ok + muted entry stamped with overrideId', () => {
    const outcome: HealthOutcome = {
      reachable: true,
      health: 'critical',
      healthReasons: [{ severity: 'critical', message: 'Pool DATA01 is DEGRADED', checkId: 'pool-degraded' }],
    };
    const res = applyOverrides(outcome, 'plugin-1', [rule({ id: 'ov-1', checkId: 'pool-degraded', action: 'ignore' })]);
    expect(res.health).toBe('ok');
    expect(res.reasons).toEqual([]);
    expect(res.muted).toEqual([
      { severity: 'critical', message: 'Pool DATA01 is DEGRADED', checkId: 'pool-degraded', overrideId: 'ov-1' },
    ]);
  });

  it('severity override re-grades warning → critical', () => {
    const outcome: HealthOutcome = {
      reachable: true,
      health: 'warning',
      healthReasons: [{ severity: 'warning', message: 'Disk SMART pending', checkId: 'smart' }],
    };
    const res = applyOverrides(outcome, 'plugin-1', [
      rule({ id: 'ov-2', checkId: 'smart', action: 'severity', severityOverride: 'critical' }),
    ]);
    expect(res.health).toBe('critical');
    expect(res.reasons).toEqual([{ severity: 'critical', message: 'Disk SMART pending', checkId: 'smart' }]);
    expect(res.muted).toEqual([]);
  });

  it('unreachable outcomes are never muted', () => {
    const outcome: HealthOutcome = {
      reachable: false,
      health: 'critical',
      healthReasons: [{ severity: 'critical', message: 'Reports a critical problem' }],
    };
    const res = applyOverrides(outcome, 'plugin-1', [
      rule({ id: 'ov-3', checkId: null, matchPattern: null, action: 'ignore' }),
    ]);
    // plugin-wide mute mutes health conditions only — reachability is untouchable
    expect(res.health).toBe('critical');
    expect(res.reasons).toEqual(outcome.healthReasons);
    expect(res.muted).toEqual([]);
  });

  it('unknown health stays unknown', () => {
    const outcome: HealthOutcome = {
      reachable: true,
      health: 'unknown',
      healthReasons: [{ severity: 'warning', message: 'check skipped: no ip', checkId: 'ping' }],
    };
    const res = applyOverrides(outcome, 'plugin-1', [rule({ id: 'ov-4', checkId: 'ping', action: 'ignore' })]);
    expect(res.health).toBe('unknown');
    expect(res.reasons).toEqual([]);
    expect(res.muted).toEqual([
      { severity: 'warning', message: 'check skipped: no ip', checkId: 'ping', overrideId: 'ov-4' },
    ]);
  });

  it('surviving reasons keep their checkId', () => {
    const outcome: HealthOutcome = {
      reachable: true,
      health: 'warning',
      healthReasons: [
        { severity: 'warning', message: 'Pool DATA01 is DEGRADED', checkId: 'pool-degraded' },
        { severity: 'critical', message: 'Replication failed', checkId: 'repl' },
      ],
    };
    const res = applyOverrides(outcome, 'plugin-1', [rule({ id: 'ov-5', checkId: 'pool-degraded', action: 'ignore' })]);
    expect(res.reasons).toEqual([{ severity: 'critical', message: 'Replication failed', checkId: 'repl' }]);
    expect(res.health).toBe('critical'); // worst surviving severity
    expect(res.muted).toHaveLength(1);
  });

  it('ok health passes through untouched', () => {
    const outcome: HealthOutcome = { reachable: true, health: 'ok', healthReasons: [] };
    const res = applyOverrides(outcome, 'plugin-1', [rule({ id: 'ov-6', action: 'ignore' })]);
    expect(res).toEqual({ health: 'ok', reasons: [], muted: [] });
  });

  it('unmatched reasons are kept as-is and health recomputed worst-surviving', () => {
    const outcome: HealthOutcome = {
      reachable: true,
      health: 'warning',
      healthReasons: [
        { severity: 'warning', message: 'uncategorized thing' },
        { severity: 'critical', message: 'another thing', checkId: 'x' },
      ],
    };
    const res = applyOverrides(outcome, 'plugin-1', []);
    expect(res.health).toBe('critical');
    expect(res.reasons).toEqual(outcome.healthReasons);
    expect(res.muted).toEqual([]);
  });

  it('preserves a bare critical verdict when the outcome carries zero reasons (fleet bare-verdict pass-through)', () => {
    // Legacy plugins without a catalog report a bare non-ok verdict with
    // ZERO healthReasons — the norm for the existing fleet. With ANY
    // enabled override rule on the device (even scoped to a different
    // assignment), the bare verdict must survive untouched: there is
    // nothing to match, mute, or recompute from.
    const outcome: HealthOutcome = { reachable: true, health: 'critical', healthReasons: [] };
    const res = applyOverrides(outcome, 'plugin-1', [rule({ id: 'ov-fleet', action: 'ignore' })]);
    expect(res).toEqual({ health: 'critical', reasons: [], muted: [] });
  });
});