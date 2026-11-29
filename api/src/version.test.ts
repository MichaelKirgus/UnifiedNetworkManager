import { resolveVersion } from './version';

describe('resolveVersion', () => {
  it('prefers the CI-baked UNM_BUILD_TAG and strips a leading v', () => {
    expect(resolveVersion({ UNM_BUILD_TAG: 'v0.18.2' }, () => null)).toBe('0.18.2');
  });

  it('keeps non-release build tags (dev / branch / nightly) intact', () => {
    expect(resolveVersion({ UNM_BUILD_TAG: 'dev' }, () => null)).toBe('dev');
    expect(resolveVersion({ UNM_BUILD_TAG: 'nightly-20261129' }, () => null)).toBe('nightly-20261129');
  });

  it('falls back to the legacy UNM_VERSION when no build tag is set', () => {
    expect(resolveVersion({ UNM_VERSION: 'v9.9.9' }, () => null)).toBe('9.9.9');
  });

  it('prefers UNM_BUILD_TAG over UNM_VERSION', () => {
    expect(resolveVersion({ UNM_BUILD_TAG: 'v0.18.2', UNM_VERSION: '7.7.7' }, () => null)).toBe('0.18.2');
  });

  it('falls back to the package.json version when no env is set', () => {
    expect(resolveVersion({}, () => '0.1.0')).toBe('0.1.0');
  });

  it('returns unknown when nothing is available', () => {
    expect(resolveVersion({}, () => null)).toBe('unknown');
    expect(resolveVersion({})).toBe('unknown');
  });

  it('ignores whitespace-only env values', () => {
    expect(resolveVersion({ UNM_BUILD_TAG: '   ', UNM_VERSION: '' }, () => '0.1.0')).toBe('0.1.0');
  });
});
