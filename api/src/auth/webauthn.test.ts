import {
  buildAuthenticationOptions,
  buildUsernamelessAuthenticationOptions,
  generateWebauthnNonce,
} from './webauthn';

it('pins challenge === nonce (divergence = silent breakage)', async () => {
  const opts = await buildUsernamelessAuthenticationOptions('NONCE-123');
  expect(opts.challenge).toBe('NONCE-123');
});
it('requires user verification', async () => {
  const opts = await buildUsernamelessAuthenticationOptions('n');
  expect(opts.userVerification).toBe('required');
});
it('sends no allowCredentials (usernameless discovery)', async () => {
  const opts = await buildUsernamelessAuthenticationOptions('n');
  expect(opts.allowCredentials ?? []).toHaveLength(0);
});
it('nonce generator produces base64url', () => {
  expect(generateWebauthnNonce()).toMatch(/^[A-Za-z0-9_-]+$/);
});

// --- buildAuthenticationOptions (2FA passkey flow) challenge pin ---
// The basic-auth plugin stores the raw nonce (plugins/basic-auth/src/index.ts:348)
// and verifies with expectedChallenge === nonce (:430), so the wire challenge
// must equal the bound nonce exactly — @simplewebauthn/server@14.1.0 otherwise
// re-encodes string challenges as base64url(utf8(...)).

it('buildAuthenticationOptions pins challenge === nonceOverride (bound nonce)', async () => {
  const opts = await buildAuthenticationOptions({
    userId: 'user-1',
    username: 'alice',
    nonceOverride: 'BOUND-NONCE-789',
  });
  expect(opts.challenge).toBe('BOUND-NONCE-789');
});

it('buildAuthenticationOptions pins the generated nonce path (valid base64url, round-trips)', async () => {
  const opts = await buildAuthenticationOptions({
    userId: 'user-1',
    username: 'alice',
  });
  expect(opts.challenge).toMatch(/^[A-Za-z0-9_-]+$/);
  expect(Buffer.from(opts.challenge, 'base64url').toString('base64url')).toBe(opts.challenge);
});