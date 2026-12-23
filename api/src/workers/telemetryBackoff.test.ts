/**
 * Unit tests for the telemetry failure-backoff helpers (pure functions in
 * telemetryBackoff.ts) plus a descriptor sanity check so the new setting can't
 * drift from the built-in fallback constants.
 */
import {
  computeFailureBackoffDelay,
  normalizeFailureBackoffCap,
  DEFAULT_FAILURE_BACKOFF_CAP_MS,
  MAX_FAILURE_BACKOFF_CAP_MS,
} from './telemetryBackoff';

jest.mock('../db', () => ({ db: {}, pool: { connect: jest.fn() } }));

import { SETTING_DESCRIPTORS } from '../systemSettings';

describe('computeFailureBackoffDelay', () => {
  const WINDOW = 30_000; // default metrics window
  const CAP = 600_000; // default cap (10 min)

  it('returns the plain window when nothing has failed yet (streak 0)', () => {
    expect(computeFailureBackoffDelay(WINDOW, 0, CAP)).toBe(WINDOW);
  });

  it('doubles the delay per consecutive failure', () => {
    expect(computeFailureBackoffDelay(WINDOW, 1, CAP)).toBe(60_000); // 30 s → 1 min
    expect(computeFailureBackoffDelay(WINDOW, 2, CAP)).toBe(120_000); // → 2 min
    expect(computeFailureBackoffDelay(WINDOW, 3, CAP)).toBe(240_000); // → 4 min
    expect(computeFailureBackoffDelay(WINDOW, 4, CAP)).toBe(480_000); // → 8 min
  });

  it('saturates at the configured cap', () => {
    expect(computeFailureBackoffDelay(WINDOW, 5, CAP)).toBe(CAP); // 16 min would exceed → capped
    expect(computeFailureBackoffDelay(WINDOW, 100, CAP)).toBe(CAP);
    // Huge streaks must stay finite (exponent saturates) and at the cap.
    expect(computeFailureBackoffDelay(WINDOW, 1_000_000, CAP)).toBe(CAP);
  });

  it('never returns below the normal window (floor), even with a low cap', () => {
    expect(computeFailureBackoffDelay(WINDOW, 3, 20_000)).toBe(WINDOW);
  });

  it('honours a custom cap above the window', () => {
    expect(computeFailureBackoffDelay(WINDOW, 3, 90_000)).toBe(90_000); // 4 min would exceed → capped at 1.5 min
  });

  it('treats a zero/negative window as no backoff', () => {
    expect(computeFailureBackoffDelay(0, 3, CAP)).toBe(0);
    expect(computeFailureBackoffDelay(-5, 3, CAP)).toBe(0);
  });
});

describe('normalizeFailureBackoffCap', () => {
  it('passes valid values through (floored)', () => {
    expect(normalizeFailureBackoffCap(600_000)).toBe(600_000);
    expect(normalizeFailureBackoffCap(45_000.7)).toBe(45_000);
  });

  it('preserves a valid 0 (explicit "backoff disabled")', () => {
    expect(normalizeFailureBackoffCap(0)).toBe(0);
  });

  it('falls back to the built-in default for invalid values', () => {
    expect(normalizeFailureBackoffCap(-1)).toBe(DEFAULT_FAILURE_BACKOFF_CAP_MS);
    expect(normalizeFailureBackoffCap(NaN)).toBe(DEFAULT_FAILURE_BACKOFF_CAP_MS);
    expect(normalizeFailureBackoffCap(undefined)).toBe(DEFAULT_FAILURE_BACKOFF_CAP_MS);
    expect(normalizeFailureBackoffCap('garbage')).toBe(DEFAULT_FAILURE_BACKOFF_CAP_MS);
  });

  it('clamps values above the ceiling', () => {
    expect(normalizeFailureBackoffCap(99_999_999)).toBe(MAX_FAILURE_BACKOFF_CAP_MS);
  });
});

describe('telemetryFailureBackoffCapMs descriptor', () => {
  it('is registered in the Telemetry category with matching bounds and default', () => {
    const d = SETTING_DESCRIPTORS.find((x) => x.key === 'telemetryFailureBackoffCapMs');
    expect(d).toBeDefined();
    expect(d!.category).toBe('Telemetry');
    expect(d!.type).toBe('integer');
    expect(d!.min).toBe(0); // 0 = disabled must be legal
    expect(d!.max).toBe(MAX_FAILURE_BACKOFF_CAP_MS);
    expect(d!.default).toBe(DEFAULT_FAILURE_BACKOFF_CAP_MS);
    expect(d!.envVar).toBe('TELEMETRY_FAILURE_BACKOFF_CAP_MS');
  });
});
