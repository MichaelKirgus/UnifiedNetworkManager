/**
 * Tolerant permission-id validation (fine-grained RBAC Task 2).
 *
 * splitKnownFromUnknown is the pure core behind role/user permission
 * validation: ids already stored on the row stay acceptable even when they
 * vanished from the effective catalog (orphan lockout fix — e.g. the plugin
 * that declared them was uninstalled); only genuinely NEW unknown ids are
 * rejected. The route tests here pin the helper's contract; the roles/users
 * routes feed it the effective catalog + the row's stored ids.
 */
import { splitKnownFromUnknown } from '../auth/permissions';

describe('splitKnownFromUnknown', () => {
  it('accepts an id that is in the effective catalog', () => {
    expect(splitKnownFromUnknown(['devices:read'], ['devices:read'], [])).toEqual([]);
  });
  it('tolerates a stored id that vanished from the catalog (orphan lockout fix)', () => {
    expect(splitKnownFromUnknown(['npm:write'], ['devices:read'], ['npm:write'])).toEqual([]);
  });
  it('rejects a genuinely unknown NEW id even when orphans are stored', () => {
    expect(splitKnownFromUnknown(['npm:write', 'typo:perm'], ['devices:read'], ['npm:write'])).toEqual(['typo:perm']);
  });
});
