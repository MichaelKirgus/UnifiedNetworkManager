/**
 * CA subject DN field descriptors (caOrganization, caOrganizationalUnit,
 * caCountry, caProvince, caLocality) — the write boundary for the
 * customizable CA subject (plan
 * docs/superpowers/plans/2026-12-15-ca-custom-dn.md, Task 1).
 *
 * SettingDescriptor.validate is what coerceSettingValue → updateSetting runs
 * before persisting, so a value with a stray quote/backslash/newline (which
 * would corrupt the re-bootstrap trigger file or the step --template subject)
 * 400s here instead of poisoning the CA container. Same forbidden class as
 * caName; empty = attribute omitted. These settings have NO onChange hook on
 * purpose: like caName they apply only at generation / re-bootstrap, not by
 * re-rendering live config.
 */
jest.mock('./db', () => ({
  db: {},
  pool: { query: jest.fn() },
  DEFAULT_CONNECTION_TIMEOUT_MS: 5000,
}));

import { SETTING_DESCRIPTORS } from './systemSettings';

const EXPECTED: { key: string; label: string; envVar: string; maxLength: number; sample: string }[] = [
  { key: 'caOrganization', label: 'CA organization (O)', envVar: 'UNM_CA_ORGANIZATION', maxLength: 64, sample: 'Kirgus Bande' },
  { key: 'caOrganizationalUnit', label: 'CA organizational unit (OU)', envVar: 'UNM_CA_ORGANIZATIONAL_UNIT', maxLength: 64, sample: 'IT' },
  { key: 'caCountry', label: 'CA country (C)', envVar: 'UNM_CA_COUNTRY', maxLength: 3, sample: 'DE' },
  { key: 'caProvince', label: 'CA state/province (ST)', envVar: 'UNM_CA_PROVINCE', maxLength: 64, sample: 'Bayern' },
  { key: 'caLocality', label: 'CA locality (L)', envVar: 'UNM_CA_LOCALITY', maxLength: 64, sample: 'Kaiserslautern' },
];

function descriptor(key: string) {
  const d = SETTING_DESCRIPTORS.find((x) => x.key === key);
  if (!d) throw new Error(`${key} descriptor missing`);
  return d;
}

describe('CA subject DN field descriptors', () => {
  it.each(EXPECTED)('$key: shape (category, type, default, envVar, maxLength, label)', ({ key, label, envVar, maxLength }) => {
    const d = descriptor(key);
    expect(d.category).toBe('Certificate Authority');
    expect(d.type).toBe('string');
    expect(d.default).toBe('');
    expect(d.envVar).toBe(envVar);
    expect(d.maxLength).toBe(maxLength);
    expect(d.label).toBe(label);
  });

  it.each(EXPECTED)('$key: has a validate hook and NO onChange (applies only at re-bootstrap)', ({ key }) => {
    const d = descriptor(key);
    expect(typeof d.validate).toBe('function');
    expect(d.onChange).toBeUndefined();
  });

  it.each(EXPECTED)('$key: accepts empty (unset) and a normal DN value', ({ key, sample }) => {
    const d = descriptor(key);
    expect(() => d.validate!('')).not.toThrow();
    expect(() => d.validate!(sample)).not.toThrow();
  });

  it.each(EXPECTED)('$key: rejects the caName-forbidden character class', ({ key }) => {
    const d = descriptor(key);
    // The shared validator (dnSpec.validateCaDnFieldValue) names the DN FIELD
    // key in its message, e.g. "organization: must not contain ...".
    const bad = [
      'a"b', 'a$b', 'a\\b', 'a`b',
      'a' + String.fromCharCode(1) + 'b',
      'a' + String.fromCharCode(127) + 'b',
      'a\rb', 'a\nb',
    ];
    for (const value of bad) {
      expect(() => d.validate!(value)).toThrow(/^(organization|organizationalUnit|country|province|locality):/);
    }
    void key;
  });

  it.each(EXPECTED)('$key: rejects over-length values, accepts exactly maxLength', ({ key, maxLength }) => {
    const d = descriptor(key);
    expect(() => d.validate!('x'.repeat(maxLength))).not.toThrow();
    expect(() => d.validate!('x'.repeat(maxLength + 1))).toThrow();
  });

  it('caCountry: accepts 2-3 letter codes (DE, DEU), rejects DEUT', () => {
    const d = descriptor('caCountry');
    expect(() => d.validate!('DE')).not.toThrow();
    expect(() => d.validate!('DEU')).not.toThrow();
    expect(() => d.validate!('DEUT')).toThrow();
  });

  it('does not change the existing caName descriptor', () => {
    const d = descriptor('caName');
    expect(d.label).toBe('CA name');
    expect(d.default).toBe('UNM CA');
    expect(d.envVar).toBe('UNM_CA_NAME');
    expect(d.maxLength).toBe(128);
  });

  it('keeps the CA category order: the five new fields sit right after caName', () => {
    const caKeys = SETTING_DESCRIPTORS.filter((d) => d.category === 'Certificate Authority').map((d) => d.key);
    const nameIdx = caKeys.indexOf('caName');
    expect(nameIdx).toBeGreaterThan(-1);
    expect(caKeys.slice(nameIdx + 1, nameIdx + 6)).toEqual(EXPECTED.map((e) => e.key));
  });
});