/**
 * systemSettings.passkeyLogin.test.ts — descriptor pin for the
 * passkeyLoginEnabled setting (passkey-primary-login plan, Task 3).
 *
 * Task 9's login flow reads this key through getEffectiveSettingValue, so the
 * key name, type, category and default are contractual — a drift here would
 * silently enable/disable passkey-primary login instead of failing loudly.
 *
 * Same import pattern as systemSettings.rejectBurst.test.ts: the './db' module
 * is mocked so importing the descriptor table does not open a pool.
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

describe('passkeyLoginEnabled setting descriptor', () => {
  it('exists exactly once in the registry', () => {
    const found = SETTING_DESCRIPTORS.filter((d) => d.key === 'passkeyLoginEnabled');
    expect(found).toHaveLength(1);
  });

  it('is a boolean in the Security category, default off', () => {
    const d = descriptor('passkeyLoginEnabled');
    expect(d.type).toBe('boolean');
    expect(d.category).toBe('Security');
    expect(d.default).toBe(false);
  });

  it('has a human-friendly label and help text explaining login page + credential policy', () => {
    const d = descriptor('passkeyLoginEnabled');
    expect(d.label).toBeTruthy();
    expect(d.help).toBeTruthy();
    expect(d.help.toLowerCase()).toContain('login page');
    expect(d.help.toLowerCase()).toContain('credential policy');
  });

  it('has no env var (UI/database-controlled only)', () => {
    expect(descriptor('passkeyLoginEnabled').envVar).toBeUndefined();
  });
});