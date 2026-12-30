jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));

import { validateFilter } from './notificationRules';

describe('validateFilter kinds', () => {
  it('accepts catalog values and dedupes', () => {
    const r = validateFilter({ kinds: ['log-rule', 'ioc-hit', 'log-rule'] });
    expect(r.ok && r.value.kinds).toEqual(['log-rule', 'ioc-hit']);
  });
  it('rejects unknown values naming the value and the allowed set', () => {
    const r = validateFilter({ kinds: ['nope'] });
    expect(r.ok).toBe(false);
    expect(!r.ok && r.error).toContain('nope');
    expect(!r.ok && r.error).toContain('log-rule');
  });
  it('rejects non-array kinds', () => {
    const r = validateFilter({ kinds: 'log-rule' });
    expect(r.ok).toBe(false);
  });
  it('empty array stays unconstrained (stored as [])', () => {
    const r = validateFilter({ kinds: [] });
    expect(r.ok && r.value.kinds).toEqual([]);
  });
  it('absent kinds is omitted from the result', () => {
    const r = validateFilter({ severities: ['info'] });
    expect(r.ok && r.value.kinds).toBeUndefined();
  });
});