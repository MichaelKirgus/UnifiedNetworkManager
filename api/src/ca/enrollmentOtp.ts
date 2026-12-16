/**
 * enrollmentOtp — one-time codes for the public enrollment portal (F3).
 *
 * 6-digit codes, sha256 at rest, 10-minute TTL. Per-invite caps: 3 sends and
 * 5 verify attempts — hitting either cap revokes the invite (reason
 * 'otp-abuse'); a 60s cooldown separates consecutive sends. The cap/cooldown
 * logic lives here as PURE functions so the route stays thin and the state
 * machine is unit-testable without a database.
 */

import * as crypto from 'crypto';

export const OTP_TTL_MS = 10 * 60_000;
export const OTP_MAX_SENDS = 3;
export const OTP_MAX_ATTEMPTS = 5;
export const OTP_COOLDOWN_MS = 60_000;
export const OTP_CODE_LENGTH = 6;

/** 6-digit code from a CSPRNG (leading zeros preserved). */
export function generateOtpCode(): string {
  return String(crypto.randomInt(0, 10 ** OTP_CODE_LENGTH)).padStart(OTP_CODE_LENGTH, '0');
}

/** sha256 hex — the at-rest form of a code. */
export function hashOtpCode(code: string): string {
  return crypto.createHash('sha256').update(code, 'utf8').digest('hex');
}

/** Constant-time code verification against the stored hash. */
export function verifyOtpCode(code: string, codeHash: string): boolean {
  if (!code || !codeHash) return false;
  const a = crypto.createHash('sha256').update(code, 'utf8').digest();
  let b: Buffer;
  try {
    b = Buffer.from(codeHash, 'hex');
  } catch {
    return false;
  }
  if (a.length !== b.length || b.length === 0) return false;
  return crypto.timingSafeEqual(a, b);
}

/** The invite fields the send gate needs. */
export interface OtpSendGate {
  otpSends: number;
  otpLastSentAt: string | null;
  status: string;
  expiresAt: string;
}

export type OtpSendDecision =
  | { ok: true }
  | { ok: false; reason: 'not-pending' | 'expired' | 'max-sends' | 'cooldown' };

/** Can another code be sent right now? Pure — the route maps reasons to codes. */
export function checkOtpSendAllowed(row: OtpSendGate, nowMs: number): OtpSendDecision {
  if (row.status !== 'pending') return { ok: false, reason: 'not-pending' };
  if (Date.parse(row.expiresAt) < nowMs) return { ok: false, reason: 'expired' };
  if (row.otpSends >= OTP_MAX_SENDS) return { ok: false, reason: 'max-sends' };
  if (row.otpLastSentAt && nowMs - Date.parse(row.otpLastSentAt) < OTP_COOLDOWN_MS) {
    return { ok: false, reason: 'cooldown' };
  }
  return { ok: true };
}

/** After a failed verify, has the invite hit the attempt cap (→ revoke)? */
export function isOtpAttemptLocked(attemptsAfterFailure: number): boolean {
  return attemptsAfterFailure >= OTP_MAX_ATTEMPTS;
}