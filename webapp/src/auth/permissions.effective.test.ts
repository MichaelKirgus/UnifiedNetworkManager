/**
 * Unit tests for `effectivePermissionIds` — the single owner of the
 * explicit-grants ∪ role-derived-permissions union the API computes at
 * login. Pure function; the Users page and the permission-picker copy-from
 * both call it, so the union cannot drift between them.
 */
import { describe, expect, it } from 'vitest';
import { effectivePermissionIds } from './permissions';

describe('effectivePermissionIds', () => {
  it('unions explicit grants with role-derived permissions, deduped', () => {
    const user = { roles: ['viewer', 'admin'], permissions: ['devices:read', 'extra:direct'] };
    const catalogRoles = [
      { name: 'viewer', permissions: ['devices:read', 'users:read'] }, // devices:read dup
      { name: 'admin', permissions: ['users:write'] },
    ];
    expect(effectivePermissionIds(user, catalogRoles)).toEqual([
      'devices:read', 'extra:direct', 'users:read', 'users:write',
    ]);
  });
  it('ignores unknown role names and tolerates undefined catalogRoles', () => {
    const user = { roles: ['ghost'], permissions: ['devices:read'] };
    expect(effectivePermissionIds(user, undefined)).toEqual(['devices:read']);
    expect(effectivePermissionIds(user, [])).toEqual(['devices:read']);
  });
});