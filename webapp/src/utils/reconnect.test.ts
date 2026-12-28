/**
 * reconnect util tests (plan 2026-12-28-console-robustness, Task 2).
 * Pure unit tests — node environment, no DOM needed.
 */
import { describe, it, expect } from 'vitest';
import { nextBackoffMs, isUnexpectedWsClose } from './reconnect';

describe('nextBackoffMs', () => {
  it('grows exponentially to the cap with jitter off', () => {
    const ladder = [1, 2, 3, 4, 5, 6, 7].map((n) => nextBackoffMs(n, { jitter: 0 }));
    expect(ladder).toEqual([1000, 2000, 4000, 8000, 15_000, 15_000, 15_000]);
  });

  it('clamps attempts below 1 to the base delay', () => {
    expect(nextBackoffMs(0, { jitter: 0 })).toBe(1000);
    expect(nextBackoffMs(-3, { jitter: 0 })).toBe(1000);
  });

  it('keeps jittered values within ±jitter of the raw ladder', () => {
    const raw = [1, 2, 3, 4, 5, 6, 7].map((n) => nextBackoffMs(n, { jitter: 0 }));
    for (let n = 1; n <= 7; n++) {
      for (let i = 0; i < 200; i++) {
        const v = nextBackoffMs(n); // defaults: base 1000, cap 15000, jitter 0.25
        expect(v).toBeGreaterThanOrEqual(Math.round(raw[n - 1] * 0.75));
        expect(v).toBeLessThanOrEqual(Math.round(raw[n - 1] * 1.25));
      }
    }
  });
});

describe('isUnexpectedWsClose', () => {
  it('classifies close codes', () => {
    expect(isUnexpectedWsClose(1000)).toBe(false);
    expect(isUnexpectedWsClose(1001)).toBe(true);
    expect(isUnexpectedWsClose(1006)).toBe(true);
    expect(isUnexpectedWsClose(1011)).toBe(true);
    expect(isUnexpectedWsClose(1012)).toBe(true);
  });
});