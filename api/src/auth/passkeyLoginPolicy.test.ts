/**
 * Decision-matrix tests for the pure passkey-login outcome policy (Task 9).
 * No mocks — the module under test has no db/express imports by design, so
 * every branch is decidable with plain inputs.
 */
import { decidePasskeyLoginOutcome, webauthnSatisfiesPolicy } from './passkeyLoginPolicy';

describe('decidePasskeyLoginOutcome', () => {
  it('no 2FA configured → session', () => expect(decidePasskeyLoginOutcome({ requiredMethods: [], totpEnrolled: false })).toBe('session'));
  it('webauthn in requiredMethods → session', () => expect(decidePasskeyLoginOutcome({ requiredMethods: ['webauthn'], totpEnrolled: false })).toBe('session'));
  it('totp+webauthn → session', () => expect(decidePasskeyLoginOutcome({ requiredMethods: ['totp', 'webauthn'], totpEnrolled: false })).toBe('session'));
  it('totp only + totp enrolled → totp-step', () => expect(decidePasskeyLoginOutcome({ requiredMethods: ['totp'], totpEnrolled: true })).toBe('totp-step'));
  it('totp only + no totp → no_2fa_enrolled', () => expect(decidePasskeyLoginOutcome({ requiredMethods: ['totp'], totpEnrolled: false })).toBe('no_2fa_enrolled'));
});

describe('webauthnSatisfiesPolicy', () => {
  it('webauthn satisfies: empty → true', () => expect(webauthnSatisfiesPolicy([])).toBe(true));
  it('webauthn satisfies: includes webauthn → true', () => expect(webauthnSatisfiesPolicy(['totp', 'webauthn'])).toBe(true));
  it('webauthn violates: totp only → false', () => expect(webauthnSatisfiesPolicy(['totp'])).toBe(false));
});