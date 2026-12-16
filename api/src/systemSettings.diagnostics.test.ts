/**
 * Structural pin for the three diagnostics settings (Plan 2, Task 2). Tasks
 * 3–5 (broker, capture, history) read these keys through
 * getEffectiveSettingValue, so key names, defaults and bounds are contractual
 * — a drift here silently changes runtime behavior (run timeouts, per-device
 * concurrency, retention window) instead of failing loudly.
 *
 * Same import pattern as systemSettings.trustedCaPem.test.ts: the './db'
 * mock keeps the settings registry importable without a database.
 */
jest.mock('./db', () => ({
  db: {},
  pool: { query: jest.fn() },
  DEFAULT_CONNECTION_TIMEOUT_MS: 5000,
}));

import { SETTING_DESCRIPTORS, type SettingDescriptor } from './systemSettings';

function descriptor(key: string): SettingDescriptor {
  const d = SETTING_DESCRIPTORS.find((x) => x.key === key);
  if (!d) throw new Error(`${key} descriptor missing`);
  return d;
}

describe('diagnostics settings descriptors', () => {
  it('diagnosticTimeoutMs: integer ms cap, 0 = per-type built-in caps', () => {
    const d = descriptor('diagnosticTimeoutMs');
    expect(d.type).toBe('integer');
    expect(d.category).toBe('Diagnostics');
    expect(d.unit).toBe('ms');
    expect(d.min).toBe(0);
    expect(d.max).toBe(600_000);
    expect(d.default).toBe(0);
    expect(d.envVar).toBe('DIAGNOSTIC_TIMEOUT_MS');
  });

  it('diagnosticMaxConcurrentPerDevice: per-device run concurrency, default 2', () => {
    const d = descriptor('diagnosticMaxConcurrentPerDevice');
    expect(d.type).toBe('integer');
    expect(d.category).toBe('Diagnostics');
    expect(d.min).toBe(1);
    expect(d.max).toBe(16);
    expect(d.default).toBe(2);
    expect(d.envVar).toBe('DIAGNOSTIC_MAX_CONCURRENT_PER_DEVICE');
  });

  it('diagnosticRetentionDays: Retention-category sweep window, default 14', () => {
    const d = descriptor('diagnosticRetentionDays');
    expect(d.type).toBe('integer');
    expect(d.category).toBe('Retention');
    expect(d.unit).toBe('days');
    expect(d.min).toBe(1);
    expect(d.max).toBe(365);
    expect(d.default).toBe(14);
    expect(d.envVar).toBe('DIAGNOSTIC_RETENTION_DAYS');
  });

  it('keys are unique across the registry (no duplicate diagnostic keys)', () => {
    const keys = SETTING_DESCRIPTORS.map((d) => d.key);
    expect(new Set(keys).size).toBe(keys.length);
  });
});