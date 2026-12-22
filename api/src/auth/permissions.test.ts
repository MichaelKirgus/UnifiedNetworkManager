/**
 * Permission registry tests (Plan 4c Task 6) — the nginxproxymanager plugin's
 * domain gate permission must be registered so it shows up in the permission
 * picker and is granted to the admin role (ADMIN_PERMISSIONS = ALL_PERMISSIONS).
 */
import { ALL_PERMISSIONS, ADMIN_PERMISSIONS, PERMISSION_DESCRIPTIONS } from './permissions';

describe('npm:write permission (Plan 4c Task 6)', () => {
  test('is a registered permission with a description', () => {
    expect(PERMISSION_DESCRIPTIONS['npm:write']).toBeTruthy();
    expect(typeof PERMISSION_DESCRIPTIONS['npm:write']).toBe('string');
  });

  test('appears in ALL_PERMISSIONS (stable order — appended after firewall family)', () => {
    expect(ALL_PERMISSIONS).toContain('npm:write');
  });

  test('is granted to the built-in admin role', () => {
    expect(ADMIN_PERMISSIONS).toContain('npm:write');
  });
});