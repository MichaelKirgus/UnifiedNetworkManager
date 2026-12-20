/**
 * Regression tests for the verifyAssertion guards (counter + verified flag).
 *
 * Counter guard: @simplewebauthn/server always returns
 * authenticationInfo.newCounter equal to the response's counter — for a
 * freshly enrolled credential (and for any non-counting authenticator) that
 * value is 0. A truthiness guard (`!newCounter`) rejected that legitimate 0,
 * so EVERY first-use assertion failed with the generic 401 'Passkey
 * verification failed'. Caught by the Task 13 E2E harness; the guard must be
 * a typeof check, not truthiness.
 *
 * Verified-flag guard (R18): @simplewebauthn/server@14 RESOLVES with
 * verified:false on a bad signature instead of throwing, so the wrapper must
 * check the flag and re-throw — otherwise a forged assertion is treated as
 * verified (login bypass).
 */
import { verifyAssertion } from './webauthn';
import { verifyAuthenticationResponse } from '@simplewebauthn/server';

jest.mock('@simplewebauthn/server', () => ({
  verifyAuthenticationResponse: jest.fn(),
}));

const mockVerify = verifyAuthenticationResponse as jest.Mock;

const credential = {
  id: 'row-1',
  userId: 'user-1',
  credentialId: 'cred-1',
  publicKey: Buffer.from([1, 2, 3]).toString('base64'),
  counter: 0,
  transports: null,
};

describe('verifyAssertion counter guard', () => {
  afterEach(() => {
    jest.resetAllMocks();
  });

  it('accepts newCounter 0 (fresh credential / non-counting authenticator)', async () => {
    mockVerify.mockResolvedValue({
      verified: true,
      authenticationInfo: { newCounter: 0, userVerified: true },
    });
    const result = await verifyAssertion({
      response: {},
      expectedChallenge: 'counter-zero-nonce',
      credential,
      requireUserVerification: true,
    });
    expect(result.newCounter).toBe(0);
    expect(result.userVerified).toBe(true);
    expect(result.credentialDbId).toBe('row-1');
  });

  it('passes a positive counter through', async () => {
    mockVerify.mockResolvedValue({
      verified: true,
      authenticationInfo: { newCounter: 7, userVerified: false },
    });
    const result = await verifyAssertion({
      response: {},
      expectedChallenge: 'counter-positive-nonce',
      credential,
    });
    expect(result.newCounter).toBe(7);
    expect(result.userVerified).toBe(false);
  });

  it('still throws when the library returns no counter at all', async () => {
    mockVerify.mockResolvedValue({
      verified: true,
      authenticationInfo: {},
    });
    await expect(
      verifyAssertion({
        response: {},
        expectedChallenge: 'counter-missing-nonce',
        credential,
      }),
    ).rejects.toThrow('Assertion verification did not produce a counter');
  });

  it('still throws when authenticationInfo is missing', async () => {
    mockVerify.mockResolvedValue({ verified: true, authenticationInfo: null });
    await expect(
      verifyAssertion({
        response: {},
        expectedChallenge: 'counter-nullinfo-nonce',
        credential,
      }),
    ).rejects.toThrow('Assertion verification did not produce a counter');
  });
});

describe('verifyAssertion verified-flag guard (R18 signature fix)', () => {
  afterEach(() => {
    jest.resetAllMocks();
  });

  it('rejects when the library resolves verified:false (forged signature)', async () => {
    // @simplewebauthn/server@14 RESOLVES with verified:false on a bad
    // signature — it does NOT throw. The wrapper must re-throw and never
    // return a result, or a forged assertion mints a webauthnProven token.
    mockVerify.mockResolvedValue({
      verified: false,
      authenticationInfo: { newCounter: 5, userVerified: true },
    });
    await expect(
      verifyAssertion({
        response: {},
        expectedChallenge: 'forged-signature-nonce',
        credential,
      }),
    ).rejects.toThrow('Assertion signature verification failed');
  });

  it('returns normally when verified:true (counter passthrough)', async () => {
    mockVerify.mockResolvedValue({
      verified: true,
      authenticationInfo: { newCounter: 5, userVerified: true },
    });
    const result = await verifyAssertion({
      response: {},
      expectedChallenge: 'valid-signature-nonce',
      credential,
    });
    expect(result.newCounter).toBe(5);
    expect(result.userVerified).toBe(true);
    expect(result.credentialDbId).toBe('row-1');
  });
});
