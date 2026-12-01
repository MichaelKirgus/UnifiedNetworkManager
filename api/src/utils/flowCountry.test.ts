import { resolveInternalCountry } from './flowCountry';

describe('resolveInternalCountry', () => {
  const siteCountries = new Map<string, string>([
    ['dev-1', 'DE'],
    ['dev-2', 'AT'],
  ]);

  it('prefers the device site country over the local default', () => {
    expect(resolveInternalCountry('dev-1', siteCountries, 'FR')).toBe('DE');
  });

  it('falls back to the local default for devices without a site country', () => {
    // dev-3 is not in the map (no site, or site without country)
    expect(resolveInternalCountry('dev-3', siteCountries, 'FR')).toBe('FR');
    expect(resolveInternalCountry(null, siteCountries, 'FR')).toBe('FR');
  });

  it('returns null when neither source applies', () => {
    expect(resolveInternalCountry(null, siteCountries, '')).toBeNull();
    expect(resolveInternalCountry(null, siteCountries, undefined)).toBeNull();
    expect(resolveInternalCountry(null, siteCountries, '   ')).toBeNull();
    expect(resolveInternalCountry('dev-3', siteCountries, '')).toBeNull();
  });

  it('trims whitespace in the local default', () => {
    expect(resolveInternalCountry(null, siteCountries, '  NL  ')).toBe('NL');
  });
});
