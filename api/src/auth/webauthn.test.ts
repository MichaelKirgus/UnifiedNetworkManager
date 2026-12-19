import { buildUsernamelessAuthenticationOptions, generateWebauthnNonce } from './webauthn';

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