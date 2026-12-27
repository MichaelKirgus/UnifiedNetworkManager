import { parseBulkIds } from './bulkIds';

describe('parseBulkIds', () => {
  it('returns the filtered ids for a valid array', () => {
    const res = parseBulkIds({ ids: ['a', 'b'] }, 'site', 'delete');
    expect(res.error).toBeUndefined();
    expect(res.ids).toEqual(['a', 'b']);
  });

  it('drops non-string and empty-string entries, keeping request order and duplicates', () => {
    const res = parseBulkIds({ ids: ['a', 1, null, '', 'a', 'b', {}, true] }, 'site', 'delete');
    expect(res.ids).toEqual(['a', 'a', 'b']);
  });

  it('does NOT trim entries (matches the inline copies exactly)', () => {
    const res = parseBulkIds({ ids: [' a '] }, 'site', 'delete');
    expect(res.ids).toEqual([' a ']);
  });

  it('errors on a missing ids field with the per-label message', () => {
    expect(parseBulkIds({}, 'site', 'delete').error).toBe('"ids" must be a non-empty array of site ids');
    expect(parseBulkIds({ ids: 'nope' }, 'documented host', 'update').error).toBe('"ids" must be a non-empty array of documented host ids');
    expect(parseBulkIds(undefined, 'plan', 'execute').error).toBe('"ids" must be a non-empty array of plan ids');
  });

  it('errors when every entry is filtered out', () => {
    expect(parseBulkIds({ ids: [1, 2, ''] }, 'secret', 'regenerate').error).toBe('"ids" must be a non-empty array of secret ids');
    expect(parseBulkIds({ ids: [] }, 'device', 'delete').error).toBe('"ids" must be a non-empty array of device ids');
  });

  it('errors above the cap with the per-action message', () => {
    const ids = Array.from({ length: 5001 }, (_, i) => `id-${i}`);
    expect(parseBulkIds({ ids }, 'site', 'delete').error).toBe('At most 5000 ids per bulk delete');
    expect(parseBulkIds({ ids }, 'plan', 'unschedule').error).toBe('At most 5000 ids per bulk unschedule');
  });

  it('accepts exactly max ids', () => {
    const ids = Array.from({ length: 5000 }, (_, i) => `id-${i}`);
    const res = parseBulkIds({ ids }, 'site', 'delete');
    expect(res.error).toBeUndefined();
    expect(res.ids).toHaveLength(5000);
  });

  it('honours a custom max', () => {
    expect(parseBulkIds({ ids: ['a', 'b', 'c'] }, 'site', 'delete', 2).error).toBe('At most 2 ids per bulk delete');
  });

  it('treats a null/undefined body as empty (no throw)', () => {
    expect(parseBulkIds(null, 'site', 'delete').error).toBe('"ids" must be a non-empty array of site ids');
  });
});
