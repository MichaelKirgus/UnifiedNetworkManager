import { BUILTIN_PROFILES } from './presets';
import { matchProfile, normalizeImageRef, missingBuiltinProfiles } from './catalog';

describe('normalizeImageRef', () => {
  it('lowercases and strips tag + digest', () => {
    expect(normalizeImageRef('NextCloud:28.0@sha256:deadbeef')).toBe('nextcloud');
    expect(normalizeImageRef('jc21/nginx-proxy-manager:latest')).toBe('jc21/nginx-proxy-manager');
  });
});

describe('matchProfile', () => {
  const profiles = BUILTIN_PROFILES;
  it('matches a bare official image with a tag', () => {
    expect(matchProfile('nextcloud:28', profiles)?.id).toBe('nextcloud');
  });
  it('strips tag and digest before matching', () => {
    expect(matchProfile('postgres@sha256:abc123', profiles)?.id).toBe('postgres');
  });
  it('matches a registry-prefixed image by basename', () => {
    expect(matchProfile('jc21/nginx-proxy-manager:latest', profiles)?.id).toBe('nginxproxymanager');
  });
  it('returns null for an unmatched image', () => {
    expect(matchProfile('myrandom/image:1', profiles)).toBeNull();
  });
});

describe('BUILTIN_PROFILES', () => {
  it('has unique ids and valid anchored matchers', () => {
    const ids = BUILTIN_PROFILES.map((p) => p.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const p of BUILTIN_PROFILES) {
      expect(p.imageMatchers.length).toBeGreaterThan(0);
      for (const m of p.imageMatchers) expect(() => new RegExp(m)).not.toThrow();
      expect(['container', 'vm', 'service']).toContain(p.kind);
      expect(p.builtin).toBe(true);
    }
  });
});

describe('missingBuiltinProfiles', () => {
  it('only reports absent ids', () => {
    const missing = missingBuiltinProfiles(new Set(['nextcloud']), BUILTIN_PROFILES);
    expect(missing.some((p) => p.id === 'nextcloud')).toBe(false);
    expect(missing.length).toBe(BUILTIN_PROFILES.length - 1);
  });
});