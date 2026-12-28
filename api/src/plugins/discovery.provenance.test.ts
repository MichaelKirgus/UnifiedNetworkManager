// api/src/plugins/discovery.provenance.test.ts — pure helpers, no DB (house pattern)
import { exclusiveSourceIds, filterOutPermissions } from '../auth/permissions';

describe('exclusiveSourceIds', () => {
  it('returns ids sourced only by the given plugin', () => {
    const rows = [
      { permissionId: 'a:write', sourcePluginId: 'p1' },
      { permissionId: 'b:write', sourcePluginId: 'p1' },
      { permissionId: 'b:write', sourcePluginId: 'p2' }, // shared — survives p1 removal
    ];
    expect(exclusiveSourceIds(rows, 'p1').sort()).toEqual(['a:write']);
  });
  it('returns [] when no rows reference the plugin', () => {
    expect(exclusiveSourceIds([{ permissionId: 'a:write', sourcePluginId: 'p2' }], 'p1')).toEqual([]);
  });
});

describe('filterOutPermissions', () => {
  it('removes the given ids from a JSON grant array', () => {
    expect(JSON.parse(filterOutPermissions('["a:write","devices:read"]', new Set(['a:write']))!)).toEqual(['devices:read']);
  });
  it('returns null when nothing matches (caller skips the write)', () => {
    expect(filterOutPermissions('["devices:read"]', new Set(['a:write']))).toBeNull();
  });
  it('survives malformed stored JSON (returns null)', () => {
    expect(filterOutPermissions('{not json', new Set(['x']))).toBeNull();
  });
});
