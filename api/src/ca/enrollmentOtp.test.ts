/**
 * Unit tests for the portal OTP module (enrollmentOtp.ts): code shape,
 * hash/verify behavior and the pure send-gate / attempt-cap state machine.
 */

import {
  OTP_COOLDOWN_MS,
  OTP_MAX_ATTEMPTS,
  OTP_MAX_SENDS,
  checkOtpSendAllowed,
  generateOtpCode,
  hashOtpCode,
  isOtpAttemptLocked,
  verifyOtpCode,
} from './enrollmentOtp';

describe('generateOtpCode', () => {
  it('is exactly 6 digits (leading zeros preserved)', () => {
    for (let i = 0; i < 500; i++) {
      expect(generateOtpCode()).toMatch(/^[0-9]{6}$/);
    }
  });

  it('never repeats across 500 draws', () => {
    const seen = new Set<string>();
    for (let i = 0; i < 500; i++) seen.add(generateOtpCode());
    expect(seen.size).toBe(500);
  });
});

describe('hashOtpCode / verifyOtpCode', () => {
  it('hashes deterministically to 64 hex chars', () => {
    const h = hashOtpCode('042039');
    expect(h).toBe(hashOtpCode('042039'));
    expect(h).toMatch(/^[0-9a-f]{64}$/);
  });

  it('verifies the matching code and rejects everything else', () => {
    const code = generateOtpCode();
    const hash = hashOtpCode(code);
    expect(verifyOtpCode(code, hash)).toBe(true);
    expect(verifyOtpCode('000000', hash)).toBe(code === '000000');
    expect(verifyOtpCode('', hash)).toBe(false);
    expect(verifyOtpCode(code, 'nope')).toBe(false);
    expect(verifyOtpCode(code, '')).toBe(false);
  });
});

describe('checkOtpSendAllowed', () => {
  const base = {
    otpSends: 0,
    otpLastSentAt: null,
    status: 'pending',
    expiresAt: new Date(Date.now() + 3_600_000).toISOString(),
  };
  const now = Date.now();

  it('allows the first send on a fresh pending invite', () => {
    expect(checkOtpSendAllowed(base, now)).toEqual({ ok: true });
  });

  it('blocks non-pending statuses and expired invites', () => {
    expect(checkOtpSendAllowed({ ...base, status: 'redeemed' }, now)).toEqual({ ok: false, reason: 'not-pending' });
    expect(checkOtpSendAllowed({ ...base, status: 'revoked' }, now)).toEqual({ ok: false, reason: 'not-pending' });
    const expired = { ...base, expiresAt: new Date(now - 1000).toISOString() };
    expect(checkOtpSendAllowed(expired, now)).toEqual({ ok: false, reason: 'expired' });
  });

  it('blocks at the send cap', () => {
    expect(checkOtpSendAllowed({ ...base, otpSends: OTP_MAX_SENDS }, now)).toEqual({ ok: false, reason: 'max-sends' });
    expect(checkOtpSendAllowed({ ...base, otpSends: OTP_MAX_SENDS - 1 }, now)).toEqual({ ok: true });
  });

  it('enforces the cooldown window and releases after it', () => {
    const recent = { ...base, otpLastSentAt: new Date(now - OTP_COOLDOWN_MS + 5000).toISOString() };
    expect(checkOtpSendAllowed(recent, now)).toEqual({ ok: false, reason: 'cooldown' });
    const old = { ...base, otpLastSentAt: new Date(now - OTP_COOLDOWN_MS - 1000).toISOString() };
    expect(checkOtpSendAllowed(old, now)).toEqual({ ok: true });
  });
});

describe('isOtpAttemptLocked', () => {
  it('locks exactly at the attempt cap', () => {
    expect(isOtpAttemptLocked(OTP_MAX_ATTEMPTS - 1)).toBe(false);
    expect(isOtpAttemptLocked(OTP_MAX_ATTEMPTS)).toBe(true);
    expect(isOtpAttemptLocked(OTP_MAX_ATTEMPTS + 3)).toBe(true);
  });
});