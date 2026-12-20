/**
 * Nonce store for the usernameless (passkey) login flow.
 *
 * Security invariant #3 (design spec): nonces are BURNED ON ATTEMPT —
 * consumeNonce() deletes the entry before checking expiry/validity, so a
 * replayed assertion can never succeed twice and a failed (or expired)
 * attempt still burns the nonce.
 *
 * Deliberately a separate store from index.ts's `challenges` map: that one is
 * keyed by challengeToken+userId, and neither exists when the API binds a raw
 * nonce for usernameless login (options time).
 */

/**
 * Nonce TTL — same 5-minute window as CHALLENGE_TTL_MS in index.ts, which is
 * module-private (not exported) and not importable without booting the plugin
 * server. Keep the two in sync if CHALLENGE_TTL_MS changes.
 */
const NONCE_TTL_MS = 5 * 60 * 1000;

/** nonce → expiresAt (epoch ms). One entry per nonce; re-binding overwrites. */
const nonces = new Map<string, number>();

/**
 * Sweep expired entries. bindNonce() calls this lazily on every bind; also
 * exported so callers can force a sweep.
 */
export function purgeExpiredNonces(): void {
  const now = Date.now();
  for (const [nonce, expiresAt] of nonces) {
    if (now >= expiresAt) {
      nonces.delete(nonce);
    }
  }
}

/**
 * Bind a raw nonce for NONCE_TTL_MS, lazily purging expired entries first.
 * Re-binding the same nonce replaces its entry (extending the expiry).
 */
export function bindNonce(nonce: string): void {
  purgeExpiredNonces();
  nonces.set(nonce, Date.now() + NONCE_TTL_MS);
}

/**
 * Consume a nonce: BURN ON ATTEMPT — the entry is deleted before any
 * expiry/validity check, so the nonce is gone whether the attempt succeeds,
 * fails, or the nonce was already expired.
 *
 * @returns true only when the nonce was known and unexpired at attempt time
 *          (it is burned either way). false = unknown or expired (also burned).
 */
export function consumeNonce(nonce: string): boolean {
  const expiresAt = nonces.get(nonce);
  // Delete FIRST — this order IS the security property (invariant #3): no
  // validity outcome can leave the entry behind for a replay.
  nonces.delete(nonce);
  if (expiresAt === undefined) {
    return false; // unknown nonce
  }
  return Date.now() < expiresAt; // valid strictly before expiry; now burned
}