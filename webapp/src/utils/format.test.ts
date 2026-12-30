import { describe, it, expect } from 'vitest';
import { orDash } from './format';

describe('orDash', () => {
  it('returns the value verbatim for a non-empty string', () => {
    expect(orDash('abc')).toBe('abc');
  });

  it('returns an em dash for an empty string', () => {
    expect(orDash('')).toBe('—');
  });

  it('returns an em dash for a whitespace-only string', () => {
    expect(orDash('   ')).toBe('—');
    expect(orDash('\t\n')).toBe('—');
  });

  it('returns an em dash for null and undefined', () => {
    expect(orDash(null)).toBe('—');
    expect(orDash(undefined)).toBe('—');
    expect(orDash()).toBe('—');
  });

  it('does NOT trim the returned value (surrounding whitespace is preserved when non-blank)', () => {
    expect(orDash(' a ')).toBe(' a ');
    expect(orDash('  x  ')).toBe('  x  ');
  });
});
