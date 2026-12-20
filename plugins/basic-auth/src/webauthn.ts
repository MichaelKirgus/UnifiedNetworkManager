import { verifyAuthenticationResponse } from '@simplewebauthn/server';
import type { WebauthnCredentialRecord } from './apiClient';

/**
 * WebAuthn assertion verification for the basic-auth identity provider.
 *
 * The API generates the authentication options (it owns the RP identity and
 * the nonce bound to the challenge entry); this module verifies the browser's
 * response against one of the user's enrolled credentials:
 *   - expectedChallenge = the nonce stored on the challenge entry (replay protection)
 *   - expectedOrigin / expectedRPID from env (same values as the API uses for
 *     option generation — compose passes WEBAUTHN_ORIGIN/WEBAUTHN_RP_ID to both)
 *   - credential = { id, publicKey (base64→bytes), counter } from the DB row
 */

let cachedConfig: { rpId: string; origins: string[] } | null = null;

function getConfig(): { rpId: string; origins: string[] } {
  if (!cachedConfig) {
    const rpId = process.env.WEBAUTHN_RP_ID?.trim() || 'localhost';
    const origins = (process.env.WEBAUTHN_ORIGIN ?? 'http://localhost:8080')
      .split(',')
      .map((o) => o.trim())
      .filter(Boolean);
    cachedConfig = { rpId, origins };
  }
  return cachedConfig;
}

export interface VerifiedAssertion {
  /** The DB id of the credential that satisfied the assertion (for counter bump). */
  credentialDbId: string;
  /** New signature counter to persist. */
  newCounter: number;
  userVerified: boolean;
}

/**
 * Verifies a login assertion against ONE enrolled credential. Throws on any
 * verification failure. Note: @simplewebauthn/server@14 does NOT throw on a
 * bad signature — `verifyAuthenticationResponse` RESOLVES with
 * `verified: false` (empirically proven + source-cited in the R18 fix brief).
 * This wrapper checks that flag immediately after the call and re-throws, so
 * callers still see failures as thrown errors.
 */
export async function verifyAssertion(params: {
  response: unknown; // PublicKeyCredentialAuthenticationResponse from the browser
  expectedChallenge: string; // the nonce bound to the challenge entry
  credential: WebauthnCredentialRecord;
  /**
   * Hard-require the UV flag on the assertion. Default false — the 2FA
   * flows (step-2/revalidate/extend) stack the passkey on top of another
   * proven factor, so UV is discouraged there. The usernameless passkey-login
   * flow sets this true: the passkey assertion IS the credential, so its
   * user-verification result must be trustworthy on its own.
   */
  requireUserVerification?: boolean;
}): Promise<VerifiedAssertion> {
  const cfg = getConfig();

  const verified = await verifyAuthenticationResponse({
    response: params.response as never,
    expectedChallenge: params.expectedChallenge,
    expectedOrigin: cfg.origins,
    expectedRPID: cfg.rpId,
    credential: {
      id: params.credential.credentialId,
      publicKey: Buffer.from(params.credential.publicKey, 'base64'),
      counter: params.credential.counter,
    },
    // Default: UV is discouraged in the options (2FA step on top of the
    // password) — don't hard-require it; user presence is still enforced by
    // WebAuthn. The usernameless login flow opts in via the parameter.
    requireUserVerification: params.requireUserVerification ?? false,
  });

  // The verified flag is the signature verdict. @simplewebauthn/server@14
  // RESOLVES with verified:false on a bad signature (it does not throw —
  // proven empirically and source-cited in the R18 fix brief), so without
  // this check a forged assertion with a valid nonce + known credential id +
  // correct origin/RPID would sail through to a webauthnProven token.
  // Checked BEFORE any other inspection of the result.
  if (!verified.verified) {
    throw new Error('Assertion signature verification failed');
  }

  // typeof — NOT truthiness: newCounter is legitimately 0 for fresh
  // credentials and non-counting authenticators (SimpleWebAuthn always
  // returns it, equal to the response counter). A `!newCounter` guard
  // rejected that 0 and failed every first-use assertion with a generic
  // 401 — caught by the Task 13 E2E harness.
  if (!verified.authenticationInfo || typeof verified.authenticationInfo.newCounter !== 'number') {
    throw new Error('Assertion verification did not produce a counter');
  }

  return {
    credentialDbId: params.credential.id,
    newCounter: verified.authenticationInfo.newCounter,
    userVerified: Boolean(verified.authenticationInfo.userVerified),
  };
}
