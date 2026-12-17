/**
 * systemSettings.rejectBurst.test.ts — descriptor shape for the three
 * reject-burst alert settings (RADIUS category).
 *
 * Same import pattern as systemSettings.caDn.test.ts: the './db' module is
 * mocked so importing the descriptor table does not open a pool.
 *
 * No onChange hooks on purpose: the radiusMonitor worker reads all three LIVE
 * on every beat via getEffectiveSettingValue (like radiusAuthLogRetentionDays),
 * so a change applies within one beat without re-rendering any config file.
 */
jest.mock('./db', () => ({
  db: {},
  pool: { query: jest.fn() },
  DEFAULT_CONNECTION_TIMEOUT_MS: 5000,
}));

import { SETTING_DESCRIPTORS } from './systemSettings';

const KEYS = [
  'radiusRejectBurstEnabled',
  'radiusRejectBurstThreshold',
  'radiusRejectBurstWindowMinutes',
] as const;

function descriptor(key: string) {
  const d = SETTING_DESCRIPTORS.find((x) => x.key === key);
  if (!d) throw new Error(`${key} descriptor missing`);
  return d;
}

describe('RADIUS reject-burst alert settings', () => {
  it('all three descriptors exist with unique keys', () => {
    const found = SETTING_DESCRIPTORS.filter((d) => (KEYS as readonly string[]).includes(d.key));
    expect(found.map((d) => d.key).sort()).toEqual([...KEYS].sort());
  });

  it('they live in the RADIUS category with labels and help text', () => {
    for (const key of KEYS) {
      const d = descriptor(key);
      expect(d.category).toBe('RADIUS');
      expect(d.label).toBeTruthy();
      expect(d.help).toBeTruthy();
    }
  });

  it('radiusRejectBurstEnabled: boolean, default true, env override', () => {
    const d = descriptor('radiusRejectBurstEnabled');
    expect(d.type).toBe('boolean');
    expect(d.default).toBe(true);
    expect(d.envVar).toBe('UNM_RADIUS_REJECT_BURST_ENABLED');
  });

  it('radiusRejectBurstThreshold: integer 2..1000, default 5', () => {
    const d = descriptor('radiusRejectBurstThreshold');
    expect(d.type).toBe('integer');
    expect(d.default).toBe(5);
    expect(d.min).toBe(2);
    expect(d.max).toBe(1000);
    expect(d.envVar).toBe('UNM_RADIUS_REJECT_BURST_THRESHOLD');
  });

  it('radiusRejectBurstWindowMinutes: integer 5..1440, default 60, unit minutes', () => {
    const d = descriptor('radiusRejectBurstWindowMinutes');
    expect(d.type).toBe('integer');
    expect(d.default).toBe(60);
    expect(d.min).toBe(5);
    expect(d.max).toBe(1440);
    expect(d.unit).toBe('minutes');
    expect(d.envVar).toBe('UNM_RADIUS_REJECT_BURST_WINDOW_MINUTES');
  });

  it('none of them has an onChange hook (the worker reads them live every beat)', () => {
    for (const key of KEYS) {
      expect(descriptor(key).onChange).toBeUndefined();
    }
  });
});