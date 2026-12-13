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

  it('draws from the full 0..999999 space via crypto.randomInt', () => {
    // Deterministic range contract: the CSPRNG call must span the whole
    // 6-digit space (a shrunken range would silently weaken the code).
    // NOTE: the implementation's `import * as crypto` compiles (esModuleInterop)
    // to getter-only namespace bindings that jest.spyOn cannot redefine, so we
    // spy on the real cached module object — the getter reads through to it,
    // hence the implementation sees the spy.
    const realCrypto = require('crypto');
    const spy = jest.spyOn(realCrypto, 'randomInt');
    try {
      generateOtpCode();
      expect(spy).toHaveBeenCalledWith(0, 1000000);
    } finally {
      spy.mockRestore();
    }
  });

  it('produces diverse codes across 500 draws (degenerate-generator guard)', () => {
    // 500 draws from a 10^6 space: expected distinct ≈ 499.9, but a
    // collision-free run is only ~88% likely (birthday paradox), so an exact
    // `seen.size === 500` assertion flaked roughly one run in eight. The
    // statistical floor below keeps the original intent — a degenerate
    // generator (constant output, tiny space) fails instantly — without the
    // probabilistic failure: reaching <480 distinct needs ≥20 collisions,
    // whose probability is astronomically small (~1e-35 and below).
    const seen = new Set<string>();
    for (let i = 0; i < 500; i++) seen.add(generateOtpCode());
    expect(seen.size).toBeGreaterThanOrEqual(480);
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