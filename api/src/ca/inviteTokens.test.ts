/**
 * Unit tests for the enrollment-invite token vault (inviteTokens.ts).
 *
 * Pins the security contract of the single-use link tokens: 128-bit
 * base64url entropy, sha256 lookup hash, keyVault-encrypted copy for
 * re-show/resend, and constant-time verification that rejects wrong tokens,
 * malformed hashes and empty strings. The keyVault master key comes from a
 * per-file env value (read lazily at first use).
 */

import * as crypto from 'crypto';

process.env.UNM_CA_KEY_VAULT_KEY = crypto.randomBytes(32).toString('hex');

import {
  createInviteTokenBundle,
  decryptInviteToken,
  generateInviteToken,
  hashInviteToken,
  verifyInviteToken,
} from './inviteTokens';

describe('generateInviteToken', () => {
  it('is 128 bits of base64url (22 chars, no padding)', () => {
    for (let i = 0; i < 50; i++) {
      const token = generateInviteToken();
      expect(token).toMatch(/^[A-Za-z0-9_-]{22}$/);
    }
  });

  it('never repeats across 1000 draws', () => {
    const seen = new Set<string>();
    for (let i = 0; i < 1000; i++) seen.add(generateInviteToken());
    expect(seen.size).toBe(1000);
  });
});

describe('hashInviteToken', () => {
  it('is deterministic sha256 hex', () => {
    const token = generateInviteToken();
    const h1 = hashInviteToken(token);
    const h2 = hashInviteToken(token);
    expect(h1).toBe(h2);
    expect(h1).toMatch(/^[0-9a-f]{64}$/);
    expect(h1).toBe(crypto.createHash('sha256').update(token, 'utf8').digest('hex'));
  });

  it('differs for different tokens', () => {
    expect(hashInviteToken(generateInviteToken())).not.toBe(hashInviteToken(generateInviteToken()));
  });
});

describe('createInviteTokenBundle', () => {
  it('pairs the token with its hash and a decryptable encrypted copy', () => {
    const bundle = createInviteTokenBundle();
    expect(bundle.token).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(bundle.tokenHash).toBe(hashInviteToken(bundle.token));
    expect(decryptInviteToken(bundle.tokenEncrypted)).toBe(bundle.token);
    // The encrypted copy must NOT contain the plaintext token.
    expect(bundle.tokenEncrypted).not.toContain(bundle.token);
  });

  it('mints distinct bundles', () => {
    const a = createInviteTokenBundle();
    const b = createInviteTokenBundle();
    expect(a.token).not.toBe(b.token);
    expect(a.tokenHash).not.toBe(b.tokenHash);
  });
});

describe('verifyInviteToken', () => {
  it('accepts the matching token', () => {
    const bundle = createInviteTokenBundle();
    expect(verifyInviteToken(bundle.token, bundle.tokenHash)).toBe(true);
  });

  it('rejects a wrong token, an empty token and a malformed hash', () => {
    const bundle = createInviteTokenBundle();
    expect(verifyInviteToken(generateInviteToken(), bundle.tokenHash)).toBe(false);
    expect(verifyInviteToken('', bundle.tokenHash)).toBe(false);
    expect(verifyInviteToken(bundle.token, 'not-hex')).toBe(false);
    expect(verifyInviteToken(bundle.token, '')).toBe(false);
  });
});