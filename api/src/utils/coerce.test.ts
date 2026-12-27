/**
 * Unit tests for trimStr / intInRange (utils/coerce.ts).
 *
 * Both helpers were extracted verbatim from the local `str`/`intOrNull`
 * arrow consts in routes/internal.ts ingest handlers. These tests pin the
 * exact copied semantics, including the quirks the ingest routes relied on:
 * trimStr SLICES over-length values (never rejects), and intInRange keeps
 * Number()'s coercions (null → 0, true → 1, '' → 0) when in bounds.
 */

import { trimStr, intInRange } from './coerce';

describe('trimStr', () => {
  it('returns null for non-strings', () => {
    expect(trimStr(null)).toBeNull();
    expect(trimStr(undefined)).toBeNull();
    expect(trimStr(42)).toBeNull();
    expect(trimStr(3.14)).toBeNull();
    expect(trimStr(true)).toBeNull();
    expect(trimStr({})).toBeNull();
    expect(trimStr([])).toBeNull();
    expect(trimStr(() => 'x')).toBeNull();
  });

  it('returns null for empty and whitespace-only strings', () => {
    expect(trimStr('')).toBeNull();
    expect(trimStr('   ')).toBeNull();
    expect(trimStr('\t\n ')).toBeNull();
  });

  it('trims surrounding whitespace', () => {
    expect(trimStr('  abc  ')).toBe('abc');
    expect(trimStr('\tvalue\n')).toBe('value');
  });

  it('slices over-length values to maxLen (truncate, never reject)', () => {
    expect(trimStr('abcdef', 3)).toBe('abc');
    expect(trimStr('a'.repeat(600), 512)).toBe('a'.repeat(512));
    expect(trimStr('x'.repeat(300), 253)).toBe('x'.repeat(253));
  });

  it('returns the whole trimmed string when it fits maxLen exactly or is shorter', () => {
    expect(trimStr('abc', 3)).toBe('abc');
    expect(trimStr('ab', 5)).toBe('ab');
  });

  it('without maxLen returns the entire trimmed string', () => {
    const long = 'a'.repeat(1000);
    expect(trimStr(long)).toBe(long);
    expect(trimStr('  hi  ')).toBe('hi');
  });
});

describe('intInRange', () => {
  it('accepts numbers and numeric strings within bounds (inclusive)', () => {
    expect(intInRange(5, 0, 10)).toBe(5);
    expect(intInRange('42', 0, 100)).toBe(42);
    expect(intInRange(0, 0, 65_535)).toBe(0);
    expect(intInRange(65_535, 0, 65_535)).toBe(65_535);
    expect(intInRange(10, 0, 10)).toBe(10);
  });

  it('rejects out-of-range values', () => {
    expect(intInRange(-1, 0, 10)).toBeNull();
    expect(intInRange(11, 0, 10)).toBeNull();
    expect(intInRange(65_536, 0, 65_535)).toBeNull();
  });

  it('rejects non-finite and non-numeric values', () => {
    expect(intInRange(Infinity, 0, 10)).toBeNull();
    expect(intInRange(-Infinity, 0, 10)).toBeNull();
    expect(intInRange(NaN, 0, 10)).toBeNull();
    expect(intInRange('abc', 0, 10)).toBeNull();
    expect(intInRange({}, 0, 10)).toBeNull();
    expect(intInRange(undefined, 0, 10)).toBeNull();
  });

  it('preserves Number() coercion quirks of the original intOrNull', () => {
    // Number(null) === 0, Number('') === 0, Number(true) === 1, Number([]) === 0
    expect(intInRange(null, 0, 65_535)).toBe(0);
    expect(intInRange('', 0, 65_535)).toBe(0);
    expect(intInRange(true, 0, 65_535)).toBe(1);
    expect(intInRange([], 0, 65_535)).toBe(0);
    // …but out of those bounds they still reject (null → 0 is in bounds here;
    // with a min of 1 they would not be).
    expect(intInRange(null, 1, 65_535)).toBeNull();
  });

  it('truncates fractional values toward zero', () => {
    expect(intInRange(3.9, 0, 10)).toBe(3);
    expect(intInRange('-2.7', -5, 0)).toBe(-2);
    expect(intInRange(0.5, 0, 1)).toBe(0);
  });

  it('honors custom bounds (dns-queries ingest uses these)', () => {
    expect(intInRange(4_102_444_800, 0, 4_102_444_800)).toBe(4_102_444_800);
    expect(intInRange(4_102_444_801, 0, 4_102_444_800)).toBeNull();
    expect(intInRange(600_000, 0, 600_000)).toBe(600_000);
    expect(intInRange(600_001, 0, 600_000)).toBeNull();
  });
});
