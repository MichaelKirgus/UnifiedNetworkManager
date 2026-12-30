/**
 * Unit tests for the shared parseJson helper (utils/json.ts).
 *
 * The helper was extracted from five byte-identical local copies
 * (routes/plans.ts, workers/planScheduler.ts, workers/planExecutor.ts,
 * utils/createPlanCore.ts, routes/notificationRules.ts). These tests pin the
 * exact semantics every copy had: falsy/blank input and parse failures fall
 * back, and a parsed null/undefined also falls back.
 */

import { parseJson } from './json';

describe('parseJson', () => {
  it('returns the fallback for null, undefined-ish and empty strings', () => {
    expect(parseJson(null, { a: 1 })).toEqual({ a: 1 });
    expect(parseJson('', { a: 1 })).toEqual({ a: 1 });
  });

  it('parses valid JSON', () => {
    expect(parseJson('{"a":1}', {})).toEqual({ a: 1 });
    expect(parseJson('[1,2,3]', [])).toEqual([1, 2, 3]);
    expect(parseJson('42', 0)).toBe(42);
    expect(parseJson('"str"', '')).toBe('str');
  });

  it('returns the fallback for malformed JSON (never throws)', () => {
    expect(parseJson('{not json', { a: 1 })).toEqual({ a: 1 });
    expect(parseJson('[1,', [])).toEqual([]);
  });

  it('returns the fallback when the parsed value is null or undefined', () => {
    expect(parseJson('null', { a: 1 })).toEqual({ a: 1 });
    expect(parseJson('undefined', 'fb')).toBe('fb'); // bare word → JSON.parse throws
  });

  it('preserves falsy-but-valid parsed values (0, false, empty string/array)', () => {
    // `parsed ?? fallback` only replaces null/undefined — 0/false/"" survive.
    expect(parseJson('0', 99)).toBe(0);
    expect(parseJson('false', true)).toBe(false);
    expect(parseJson('""', 'fb')).toBe('');
    expect(parseJson('[]', [1])).toEqual([]);
  });
});
