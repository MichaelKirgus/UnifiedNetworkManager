// NOTE: identityProvider imports ../db (lazy pg Pool — no connection until a
// query runs), and ../db imports the ESM-only `uuid` package, which ts-jest
// cannot load as CommonJS. Same inert shim as credentialPolicy.test.ts — the
// checker under test is PURE and its logic is mocked-free; the shim only
// exists to make the module graph importable under jest.
jest.mock('../db', () => ({ db: {} }));

import { checkInteractiveLoginState } from './identityProvider';

// The exact permission id login() checks (identityProvider.ts login()):
// a user WITHOUT 'auth:interactive-login' in their effective set may not
// sign into the web UI.
const INTERACTIVE_PERM = 'auth:interactive-login';

describe('checkInteractiveLoginState', () => {
  it('disabled account → user_disabled (even with the permission granted)', () => {
    expect(
      checkInteractiveLoginState({ disabled: true, effectivePermissions: [INTERACTIVE_PERM] })
    ).toEqual({ code: 'user_disabled' });
  });

  it('service-only account (permission missing) → no_interactive_login', () => {
    expect(
      checkInteractiveLoginState({ disabled: false, effectivePermissions: [] })
    ).toEqual({ code: 'no_interactive_login' });
  });

  it('unrelated permissions do NOT satisfy the interactive-login check', () => {
    expect(
      checkInteractiveLoginState({ disabled: false, effectivePermissions: ['devices:read', 'system:read'] })
    ).toEqual({ code: 'no_interactive_login' });
  });

  it('enabled account WITH the permission → null (allowed)', () => {
    expect(
      checkInteractiveLoginState({ disabled: false, effectivePermissions: [INTERACTIVE_PERM, 'devices:read'] })
    ).toBeNull();
  });

  it('disabled wins when BOTH conditions apply (matches login() ordering)', () => {
    expect(
      checkInteractiveLoginState({ disabled: true, effectivePermissions: [] })
    ).toEqual({ code: 'user_disabled' });
  });
});
