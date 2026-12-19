/**
 * PURE policy decision for usernameless passkey-primary login (Task 9).
 *
 * Deliberately imports NOTHING from db/express (brief line 4): this is the
 * unit-testable core of the outcome decision — the route layer feeds it the
 * user's credential policy + TOTP enrollment and maps the returned outcome to
 * an HTTP response. Keeping it pure means the decision matrix is testable
 * without mocks (see passkeyLoginPolicy.test.ts).
 */

export type PasskeyLoginOutcome = 'session' | 'totp-step' | 'no_2fa_enrolled';

/**
 * Decides what happens after the provider has verified a usernameless
 * passkey assertion, from the account's credential policy:
 *
 * - requiredMethods empty            → 'session'          (no 2FA configured —
 *                                                          the passkey IS the
 *                                                          second factor proof)
 * - requiredMethods includes         → 'session'          (any-of policy: an
 *   'webauthn'                                  enrolled passkey satisfies it)
 * - else totpEnrolled                → 'totp-step'        (policy demands TOTP
 *                                                          and one is enrolled —
 *                                                          continue with the
 *                                                          challenge token)
 * - else                             → 'no_2fa_enrolled' (policy demands TOTP
 *                                                          but none is enrolled)
 */
export function decidePasskeyLoginOutcome(params: {
  requiredMethods: string[];
  totpEnrolled: boolean;
}): PasskeyLoginOutcome {
  const { requiredMethods, totpEnrolled } = params;
  if (requiredMethods.length === 0) return 'session';
  if (requiredMethods.includes('webauthn')) return 'session';
  if (totpEnrolled) return 'totp-step';
  return 'no_2fa_enrolled';
}

/**
 * True when completing login step 2 with a passkey satisfies the account's
 * credential policy (Task 10 — closes the pre-existing step-2 bypass where
 * /auth/webauthn/verify minted a session without any policy check):
 *
 * - requiredMethods empty             → true (no 2FA required)
 * - requiredMethods includes          → true (any-of policy: an enrolled
 *   'webauthn'                          passkey satisfies it)
 * - else                              → false (policy demands another factor,
 *                                       e.g. TOTP-only — the caller must
 *                                       complete a different second factor)
 */
export function webauthnSatisfiesPolicy(requiredMethods: string[]): boolean {
  if (requiredMethods.length === 0) return true;
  return requiredMethods.includes('webauthn');
}