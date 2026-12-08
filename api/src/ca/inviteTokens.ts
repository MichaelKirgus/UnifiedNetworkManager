/**
 * inviteTokens — minting, hashing and verification of single-use enrollment
 * link tokens (F3). 128-bit base64url tokens; the DB keeps a sha256 hash for
 * the lookup index plus a keyVault-encrypted copy so admins can re-show or
 * resend a pending link. Verification is constant-time. The plaintext token
 * only ever appears in the invite URL — never in logs.
 */

import * as crypto from 'crypto';
import { decryptKeyPem, encryptKeyPem } from './keyVault';

export interface InviteTokenBundle {
  /** The plaintext token — shown ONCE (in the invite URL). */
  token: string;
  /** sha256(token) hex — the unique lookup column. */
  tokenHash: string;
  /** AES-256-GCM encrypted copy (base64 iv‖tag‖ct) for re-show/resend. */
  tokenEncrypted: string;
}

/** 128 bits of base64url — 22 chars, no padding. */
export function generateInviteToken(): string {
  return crypto.randomBytes(16).toString('base64url');
}

/** sha256 hex digest — the DB lookup key for a token. */
export function hashInviteToken(token: string): string {
  return crypto.createHash('sha256').update(token, 'utf8').digest('hex');
}

/** Mints a fresh token with its lookup hash and encrypted copy. */
export function createInviteTokenBundle(): InviteTokenBundle {
  const token = generateInviteToken();
  return {
    token,
    tokenHash: hashInviteToken(token),
    tokenEncrypted: encryptKeyPem(token),
  };
}

/** Decrypts the stored token copy (re-show / resend paths). */
export function decryptInviteToken(tokenEncrypted: string): string {
  return decryptKeyPem(tokenEncrypted);
}

/**
 * Constant-time token verification against the stored sha256 hash.
 * Rejects wrong tokens, empty tokens and malformed hashes.
 */
export function verifyInviteToken(token: string, tokenHash: string): boolean {
  const a = crypto.createHash('sha256').update(token, 'utf8').digest();
  let b: Buffer;
  try {
    b = Buffer.from(tokenHash, 'hex');
  } catch {
    return false;
  }
  if (a.length !== b.length || b.length === 0) return false;
  return crypto.timingSafeEqual(a, b);
}