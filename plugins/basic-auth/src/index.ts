import {
  PluginOptionDescriptor,
  createPluginLogger,
  createPluginServer,
  readSettings,
  requirePluginKey,
  resolvePluginIdentity,
} from '@unm/plugin-sdk';
import { BASIC_AUTH_DEVICE_SUPPORT } from './deviceSupport';
import path from 'node:path';
import bcrypt from 'bcryptjs';
import { v4 as uuidv4 } from 'uuid';
import { verifyTotp } from './totp';
import {
  getUserByUsername,
  getUserById,
  getWebauthnCredentialById,
  getWebauthnCredentials,
  updateWebauthnCredentialCounter,
} from './apiClient';
import { verifyAssertion } from './webauthn';
import { bindNonce, consumeNonce } from './nonceStore';

export const PLUGIN_UUID = '00000000-0000-4000-8000-000000000001';
export const PLUGIN_NAME = 'Basic Auth (Local Users + TOTP)';

/**
 * Multi-instance support: set `PLUGIN_INSTANCE_ID` (e.g. "site-a") to run several
 * instances of the same plugin type — each advertises a distinct identity
 * (`<uuid>:<instanceId>`) so the API registers them as separate plugins.
 * `PLUGIN_DISPLAY_NAME` optionally overrides the advertised name; without it,
 * the instance id is appended. Unset = single-instance behavior.
 * (Convention implemented in @unm/plugin-sdk's resolvePluginIdentity.)
 */
const identity = resolvePluginIdentity({
  uuid: PLUGIN_UUID,
  name: PLUGIN_NAME,
  description:
    'Local user authentication for UNM itself — username/password + TOTP two-factor login for the web app.',
  version: '0.1.0',
  vendors: ['unm'],
  capabilities: ['identityProvider'],
  authType: 'token',
});

const CHALLENGE_TTL_MS = 5 * 60 * 1000;

/**
 * Configurable options. This plugin is called by the API's auth broker (not the
 * telemetry loop), but the settings header still flows through — so `logToApi`
 * works here exactly like in device-facing plugins.
 */
const PLUGIN_OPTIONS: PluginOptionDescriptor[] = [
  {
    key: 'logToApi',
    label: 'Send logs to UNM',
    type: 'boolean' as const,
    default: true,
    description:
      'Ship structured log entries (failed login/2FA attempts, API errors) to the UNM API for the Logs view. Disable to keep logging container-local only.',
  },
];

// Pre-wired app (cors + json + /healthz + /discover, mDNS on listen) comes from
// @unm/plugin-sdk — this file only registers its own routes.
const server = createPluginServer({
  identity,
  logTag: 'basic-auth-plugin',
  // Static doc/license assets served at /assets/* (proxied by the API's
  // GET /plugins/:id/asset) — referenced from discovery.deviceSupport.
  assetsDir: path.join(__dirname, '../..'),
  discovery: {
    // The `identityProvider` capability marks this plugin as an identity provider;
    // `flow` tells the webapp which UI to render.
    identityProvider: { flow: 'password' },
    options: PLUGIN_OPTIONS,
    // License/help/docs metadata for UNM's Plugins page (see ./deviceSupport.ts).
    deviceSupport: BASIC_AUTH_DEVICE_SUPPORT,
  },
});
const app = server.app;

// Structured logs shipped to the API (see docs/PLUGIN-DEVELOPMENT.md, Logging).
// Emission is gated per call by the `logToApi` option via setEnabled() — it
// flows through the settings loop, so it works globally and per-device.
const logger = createPluginLogger(identity);

// --- Challenge token store (in-memory, 5-minute TTL) -----------------------
interface ChallengeEntry {
  userId: string;
  expiresAt: number;
  // WebAuthn nonce bound to this challenge (set when assertion options are
  // requested). The verify endpoint rejects any response whose challenge does
  // not match — replay protection across the two-step flow.
  webauthnNonce?: string;
  // True when a WebAuthn assertion was proven for this challenge before it was
  // issued (usernameless passkey login). Lets /auth/2fa/verify report `webauthn`
  // in amr when the passkey factor is already established for the session.
  webauthnProven?: boolean;
}
const challenges = new Map<string, ChallengeEntry>();

function purgeExpiredChallenges(): void {
  const now = Date.now();
  for (const [token, entry] of challenges.entries()) {
    if (entry.expiresAt <= now) {
      challenges.delete(token);
    }
  }
}

/**
 * Step 1: verify credentials. On success, issues a single-use challenge token
 * (2FA pending). The API broker forwards this to the webapp.
 *
 * Credential policy enforcement: the API resolves the user's effective policy
 * and passes `policy.requiredMethods` (which enrolled 2nd factors satisfy step
 * 2; empty = no 2FA required). When non-empty but NONE of the allowed methods
 * is enrolled, login fails with the distinct `no_2fa_enrolled` error so the UI
 * can point to enrollment.
 */
app.post('/auth/login', requirePluginKey, async (req, res) => {
  const { username, password, policy } = req.body ?? {};
  logger.setEnabled(readSettings(req, PLUGIN_OPTIONS).logToApi === true);

  let user;
  try {
    user = await getUserByUsername(typeof username === 'string' ? username : '');
    if (!user || !bcrypt.compareSync(typeof password === 'string' ? password : '', user.passwordHash)) {
      // Security-relevant: failed credential check (bounded by the API's auth rate limiter).
      logger.warn(`Login attempt with invalid credentials for "${typeof username === 'string' ? username : '?'}"`, { context: { username } });
      res.status(401).json({ error: 'Invalid username or password' });
      return;
    }
  } catch (err) {
    logger.error(`User lookup failed during login for "${typeof username === 'string' ? username : '?'}": ${(err as Error).message}`, { context: { username } });
    res.status(502).json({ error: 'Identity backend unavailable' });
    return;
  }

  // Enrollment check (best-effort — a lookup failure must not lock everyone out).
  const requiredMethods = Array.isArray(policy?.requiredMethods) ? policy.requiredMethods : [];
  let hasTotp = Boolean(user.totpSecret);
  let passkeyCount = 0;
  try {
    if (!hasTotp || requiredMethods.includes('webauthn')) {
      // Fetch credentials when they could satisfy the policy OR we need to know
      // whether ANY second factor is enrolled (drives twoFactorRequired below).
      const creds = await getWebauthnCredentials(user.id);
      passkeyCount = creds.length;
    }
  } catch (err) {
    logger.error(`Second-factor lookup failed during login for "${user.username}": ${(err as Error).message}`);
    // Fail open on the enrollment check — step 2 still requires a valid TOTP
    // code or passkey assertion, so no security is lost.
  }

  const hasAnySecondFactor = hasTotp || passkeyCount > 0;

  if (requiredMethods.length > 0) {
    const satisfies =
      (requiredMethods.includes('totp') && hasTotp) ||
      (requiredMethods.includes('webauthn') && passkeyCount > 0);
    if (!satisfies) {
      logger.warn(`Login blocked for "${user.username}": no enrolled second factor satisfies the credential policy`, { context: { username: user.username, requiredMethods } });
      res.status(401).json({ error: 'no_2fa_enrolled' });
      return;
    }
  }

  purgeExpiredChallenges();
  const challengeToken = uuidv4();
  challenges.set(challengeToken, { userId: user.id, expiresAt: Date.now() + CHALLENGE_TTL_MS });

  // twoFactorRequired reflects ACTUAL enrollment (not just the policy): an
  // account with no second factor enrolled completes sign-in password-only via
  // /auth/login/complete. This is what lets the initial admin — who has no TOTP
  // secret and a requiredMethods [] override until onboarding — get in at all,
  // then enroll 2FA during the mandatory setup wizard. Once any factor exists,
  // step 2 (TOTP code or passkey) is required again.
  res.status(200).json({ challengeToken, twoFactorRequired: hasAnySecondFactor });
});

/**
 * Password-only completion for a challenge whose account has NO second factor
 * enrolled. Re-checks enrollment LIVE and refuses with `two_factor_required`
 * when one now exists — so this path can only ever mint a bare-`pwd` session
 * (today: the initial admin before onboarding). The webapp calls it when
 * /auth/login reported twoFactorRequired:false.
 */
app.post('/auth/login/complete', requirePluginKey, async (req, res) => {
  const challengeToken = typeof req.body?.challengeToken === 'string' ? req.body.challengeToken : '';

  purgeExpiredChallenges();
  const entry = challenges.get(challengeToken);
  if (!entry || entry.expiresAt <= Date.now()) {
    logger.warn('Password-only completion with an invalid or expired challenge token');
    res.status(401).json({ error: 'Invalid or expired 2FA challenge/token' });
    return;
  }

  let user;
  try {
    user = await getUserById(entry.userId);
  } catch (err) {
    logger.error(`User lookup failed during password-only completion: ${(err as Error).message}`);
    res.status(502).json({ error: 'Identity backend unavailable' });
    return;
  }
  if (!user) {
    challenges.delete(challengeToken);
    res.status(401).json({ error: 'Invalid or expired 2FA challenge/token' });
    return;
  }

  // Live re-check: a second factor enrolled AFTER the login step (e.g. during
  // onboarding) must force the normal TOTP/passkey path, not this one.
  let hasTotp = Boolean(user.totpSecret);
  if (!hasTotp) {
    try {
      const creds = await getWebauthnCredentials(user.id);
      if (creds.length > 0) hasTotp = true; // any enrolled factor blocks password-only
    } catch {
      /* lookup hiccup — fall through to the TOTP check below */
    }
  }
  if (hasTotp) {
    challenges.delete(challengeToken);
    logger.warn(`Password-only completion refused for "${user.username}": a second factor is now enrolled`);
    res.status(403).json({ error: 'two_factor_required' });
    return;
  }

  challenges.delete(challengeToken);
  const roles = JSON.parse(user.roles) as string[];
  const permissions = JSON.parse(user.permissions) as string[];

  // amr is bare `pwd` — no second factor was proven, so require2FA-gated
  // endpoints stay locked for this session.
  res.status(200).json({ identity: { userId: user.id, username: user.username, roles, permissions, amr: ['pwd'] } });
});

/**
 * Re-validation challenge: issue a 2FA challenge for an ALREADY-authenticated
 * user WITHOUT re-checking the password. The API calls this from its
 * /auth/revalidate/challenge route — it has already verified the caller's JWT,
 * so it passes the caller's own userId (the plugin trusts the shared
 * x-plugin-api-key + that id). Lets a session whose 2FA `amr` expired re-prove
 * TOTP/passkey to mint a fresh token without a full re-login.
 */
app.post('/auth/revalidate/challenge', requirePluginKey, async (req, res) => {
  const { userId } = req.body ?? {};
  logger.setEnabled(readSettings(req, PLUGIN_OPTIONS).logToApi === true);

  if (typeof userId !== 'string' || !userId) {
    res.status(400).json({ error: 'userId is required' });
    return;
  }
  let user;
  try {
    user = await getUserById(userId);
  } catch (err) {
    logger.error(`User lookup failed during revalidation challenge for "${userId}": ${(err as Error).message}`);
    res.status(502).json({ error: 'Identity backend unavailable' });
    return;
  }
  if (!user) {
    res.status(401).json({ error: 'Unknown user' });
    return;
  }

  purgeExpiredChallenges();
  const challengeToken = uuidv4();
  challenges.set(challengeToken, { userId: user.id, expiresAt: Date.now() + CHALLENGE_TTL_MS });
  res.status(200).json({ challengeToken, twoFactorRequired: true });
});

/**
 * Step 2: verify the TOTP code for the challenge and return the verified
 * identity assertion. The API broker mints the platform JWT from this.
 */
app.post('/auth/2fa/verify', requirePluginKey, async (req, res) => {
  const { challengeToken, code } = req.body ?? {};
  logger.setEnabled(readSettings(req, PLUGIN_OPTIONS).logToApi === true);

  purgeExpiredChallenges();
  const entry = typeof challengeToken === 'string' ? challenges.get(challengeToken) : undefined;
  if (!entry) {
    // Security-relevant: unknown/expired challenge (possible replay or stale UI).
    logger.warn('2FA verification with an invalid or expired challenge token');
    res.status(401).json({ error: 'Invalid or expired 2FA challenge/token' });
    return;
  }

  let user;
  try {
    user = await getUserById(entry.userId);
  } catch (err) {
    logger.error(`User lookup failed during 2FA verification: ${(err as Error).message}`);
    res.status(502).json({ error: 'Identity backend unavailable' });
    return;
  }
  if (!user) {
    res.status(401).json({ error: 'Invalid or expired 2FA challenge/token' });
    return;
  }

  if (!user.totpSecret) {
    // No TOTP secret enrolled: the password-only path (/auth/login/complete) is
    // the correct completion for such accounts, so a code here can never be
    // valid. (The old "any 6-digit value works in dev mode" bypass is removed —
    // it let any caller finish a TOTP step with an arbitrary code.)
    challenges.delete(challengeToken);
    res.status(401).json({ error: 'Invalid or expired 2FA challenge/token' });
    return;
  }

  const valid = verifyTotp(user.totpSecret, typeof code === 'string' ? code : '');
  if (!valid) {
    challenges.delete(challengeToken);
    res.status(401).json({ error: 'Invalid or expired 2FA challenge/token' });
    return;
  }

  challenges.delete(challengeToken);

  const roles = JSON.parse(user.roles) as string[];
  const permissions = JSON.parse(user.permissions) as string[];

  res.status(200).json({
    identity: {
      userId: user.id,
      username: user.username,
      roles,
      permissions,
      // A valid TOTP code was just verified above — always claim `totp`. When
      // the challenge already carried a proven WebAuthn assertion, the session
      // is multi-factor: claim `webauthn` alongside it.
      amr: entry.webauthnProven ? ['webauthn', 'totp'] : ['totp'],
    },
  });
});

/**
 * Step 2 (passkey variant, part a): bind the WebAuthn nonce to a pending
 * challenge. Called by the API broker AFTER it generated the assertion options
 * (the nonce doubles as the WebAuthn challenge). Returns the user's enrolled
 * credential ids so the browser prompt is restricted to this account.
 */
app.post('/auth/webauthn/assertion-options', requirePluginKey, async (req, res) => {
  const { challengeToken, nonce } = req.body ?? {};
  logger.setEnabled(readSettings(req, PLUGIN_OPTIONS).logToApi === true);

  purgeExpiredChallenges();
  const entry = typeof challengeToken === 'string' ? challenges.get(challengeToken) : undefined;
  if (!entry || typeof nonce !== 'string' || !nonce) {
    res.status(401).json({ error: 'Invalid or expired 2FA challenge/token' });
    return;
  }

  // webauthnProven challenges are consumable ONLY by /auth/passkey/login/complete
  // and /auth/2fa/verify — never by this step-2 WebAuthn path. Without this
  // guard, a policy change within the challenge TTL (requiredMethods narrowed
  // so step 2 no longer 403s) would let the holder complete step-2 here and
  // mint amr ['pwd','webauthn'] though no password was ever presented — a
  // violation of Invariant 6 (passkey-minted sessions never claim amr:'pwd').
  // The token is NOT deleted: its legitimate completions stay available.
  // Generic 401, same shape as the invalid-token case (Invariant 4 — no
  // user enumeration).
  if (entry.webauthnProven) {
    logger.warn('Step-2 WebAuthn assertion-options requested for a webauthn-proven challenge token');
    res.status(401).json({ error: 'Invalid or expired 2FA challenge/token' });
    return;
  }

  entry.webauthnNonce = nonce;

  let credentialIds: string[] = [];
  try {
    const creds = await getWebauthnCredentials(entry.userId);
    credentialIds = creds.map((c) => c.credentialId);
  } catch (err) {
    logger.error(`Passkey lookup failed during assertion-options for challenge: ${(err as Error).message}`);
    res.status(502).json({ error: 'Identity backend unavailable' });
    return;
  }

  let user;
  try {
    user = await getUserById(entry.userId);
  } catch (err) {
    logger.error(`User lookup failed during assertion-options: ${(err as Error).message}`);
    res.status(502).json({ error: 'Identity backend unavailable' });
    return;
  }
  if (!user) {
    challenges.delete(challengeToken);
    res.status(401).json({ error: 'Invalid or expired 2FA challenge/token' });
    return;
  }

  res.status(200).json({ userId: user.id, username: user.username, credentialIds });
});

/**
 * Step 2 (passkey variant, part b): verify the WebAuthn assertion for a
 * pending challenge and return the verified identity. The nonce must match the
 * one bound in part a; the response is checked against every enrolled
 * credential of the user (first valid one wins). On success the signature
 * counter is bumped and the challenge consumed.
 */
app.post('/auth/webauthn/verify', requirePluginKey, async (req, res) => {
  const { challengeToken, response, nonce } = req.body ?? {};
  logger.setEnabled(readSettings(req, PLUGIN_OPTIONS).logToApi === true);

  purgeExpiredChallenges();
  const entry = typeof challengeToken === 'string' ? challenges.get(challengeToken) : undefined;
  if (!entry || !entry.webauthnNonce || entry.webauthnNonce !== nonce) {
    // Unknown/expired challenge OR nonce mismatch (replay attempt).
    logger.warn('WebAuthn verification with an invalid, expired or replayed challenge/nonce');
    res.status(401).json({ error: 'Invalid or expired 2FA challenge/token' });
    return;
  }

  let user;
  try {
    user = await getUserById(entry.userId);
  } catch (err) {
    logger.error(`User lookup failed during WebAuthn verification: ${(err as Error).message}`);
    res.status(502).json({ error: 'Identity backend unavailable' });
    return;
  }
  if (!user) {
    challenges.delete(challengeToken);
    res.status(401).json({ error: 'Invalid or expired 2FA challenge/token' });
    return;
  }

  let credentials;
  try {
    credentials = await getWebauthnCredentials(user.id);
  } catch (err) {
    logger.error(`Passkey lookup failed during WebAuthn verification: ${(err as Error).message}`);
    res.status(502).json({ error: 'Identity backend unavailable' });
    return;
  }

  if (response === undefined || response === null) {
    challenges.delete(challengeToken);
    res.status(401).json({ error: 'Passkey verification failed' });
    return;
  }

  // Try each enrolled credential (multiple passkeys = multiple devices).
  let verified: { credentialDbId: string; newCounter: number } | null = null;
  for (const cred of credentials) {
    try {
      const result = await verifyAssertion({ response, expectedChallenge: entry.webauthnNonce, credential: cred });
      verified = { credentialDbId: result.credentialDbId, newCounter: result.newCounter };
      break;
    } catch {
      // Not this credential — try the next one.
    }
  }

  if (!verified) {
    logger.warn(`WebAuthn assertion rejected for "${user.username}" (no enrolled credential matched)`);
    challenges.delete(challengeToken);
    res.status(401).json({ error: 'Passkey verification failed' });
    return;
  }

  // Bump the counter (best-effort — a failure here must not block login).
  try {
    await updateWebauthnCredentialCounter(verified.credentialDbId, verified.newCounter);
  } catch (err) {
    logger.error(`Failed to bump passkey counter after successful assertion: ${(err as Error).message}`);
  }

  challenges.delete(challengeToken);

  const roles = JSON.parse(user.roles) as string[];
  const permissions = JSON.parse(user.permissions) as string[];

  res.status(200).json({
    identity: {
      userId: user.id,
      username: user.username,
      roles,
      permissions,
      amr: ['pwd', 'webauthn'],
    },
  });
});

// --- Usernameless passkey login (called by the API broker; public rate
// limiting lives on the API's /auth router, these routes are plugin-key only).
//
// Flow: the API generates usernameless assertion options with a raw nonce,
// calls bind-nonce to arm it, the browser presents the assertion, verify burns
// the nonce + proves the assertion + issues a challenge token, and complete
// exchanges that token for the identity (amr ['webauthn'] — never 'pwd').

/**
 * Bind a raw nonce for the usernameless flow. Called by the API broker right
 * after it generated the assertion options (the nonce doubles as the WebAuthn
 * challenge). Non-empty string required; rebinding replaces the entry.
 */
app.post('/auth/passkey/login/bind-nonce', requirePluginKey, async (req, res) => {
  const { nonce } = req.body ?? {};
  logger.setEnabled(readSettings(req, PLUGIN_OPTIONS).logToApi === true);

  if (typeof nonce !== 'string' || !nonce) {
    res.status(400).json({ error: 'nonce is required' });
    return;
  }
  bindNonce(nonce);
  res.status(200).json({});
});

/**
 * Verify a usernameless passkey assertion. The 8-step order below is
 * LOAD-BEARING (security invariants) — do not reorder:
 *
 * 1. Burn-on-attempt (invariant #3): consumeNonce() runs BEFORE any other
 *    validation or signature checking, so a captured assertion+nonce is dead
 *    after one presentation regardless of outcome.
 * 2. Stale-payload guard (Review Focus #1): response.id missing/non-string →
 *    generic 401, never a crash/500.
 * 3-5. Unknown credential, bad signature and wrong user all return the SAME
 *    generic 401 (invariant #4 — no user enumeration).
 * 6. Counter bump is best-effort. 7-8. A verified assertion mints a
 *    challenge token flagged webauthnProven.
 */
app.post('/auth/passkey/login/verify', requirePluginKey, async (req, res) => {
  const { response, nonce } = req.body ?? {};
  logger.setEnabled(readSettings(req, PLUGIN_OPTIONS).logToApi === true);

  // 1. Burn the nonce FIRST — this order IS the security property. A
  //    missing/unknown/expired nonce lands here too and is consumed anyway.
  if (!consumeNonce(nonce)) {
    logger.warn('Passkey login verify with an unknown, expired or already-burned nonce');
    res.status(401).json({ error: 'Passkey login challenge expired — please retry' });
    return;
  }

  // 2. The assertion must carry a credential id; stale F1 bundles without one
  //    are rejected here cleanly (generic 401, never a 500).
  const credentialId = (response as { id?: unknown } | null | undefined)?.id;
  if (typeof credentialId !== 'string' || !credentialId) {
    logger.warn('Passkey login verify with a malformed assertion (missing credential id)');
    res.status(401).json({ error: 'Passkey verification failed' });
    return;
  }

  // 3. Resolve the credential (usernameless: the assertion carries only the id).
  let cred;
  try {
    cred = await getWebauthnCredentialById(credentialId);
  } catch (err) {
    logger.error(`Credential lookup failed during passkey login: ${(err as Error).message}`);
    res.status(502).json({ error: 'Identity backend unavailable' });
    return;
  }
  if (!cred) {
    logger.warn('Passkey login verify with an unknown credential id');
    res.status(401).json({ error: 'Passkey verification failed' });
    return;
  }

  // 4. Resolve the owning user.
  let user;
  try {
    user = await getUserById(cred.userId);
  } catch (err) {
    logger.error(`User lookup failed during passkey login: ${(err as Error).message}`);
    res.status(502).json({ error: 'Identity backend unavailable' });
    return;
  }
  if (!user) {
    logger.warn('Passkey login verify: credential owner no longer exists');
    res.status(401).json({ error: 'Passkey verification failed' });
    return;
  }

  // 5. Verify the signature — UV is REQUIRED here (the passkey IS the
  //    credential, unlike the 2FA step where it stacks on a password).
  //    expectedChallenge is the nonce: the API bound it into options.challenge.
  let verified;
  try {
    verified = await verifyAssertion({
      response,
      expectedChallenge: nonce,
      credential: cred,
      requireUserVerification: true,
    });
  } catch (err) {
    logger.warn(`Passkey login assertion rejected: ${(err as Error).message}`);
    res.status(401).json({ error: 'Passkey verification failed' });
    return;
  }

  // 6. Bump the counter (best-effort — a failure here must not block login).
  try {
    await updateWebauthnCredentialCounter(verified.credentialDbId, verified.newCounter);
  } catch (err) {
    logger.error(`Failed to bump passkey counter after successful passkey login: ${(err as Error).message}`);
  }

  // 7-8. Mint the completion challenge, flagged webauthnProven so a later TOTP
  // step on this challenge reports amr ['webauthn','totp'].
  const challengeToken = uuidv4();
  challenges.set(challengeToken, { userId: user.id, expiresAt: Date.now() + CHALLENGE_TTL_MS, webauthnProven: true });
  res.status(200).json({ challengeToken, userId: user.id, username: user.username });
});

/**
 * Complete a usernameless passkey login. Mirrors /auth/login/complete MINUS
 * the second-factor re-check: the WebAuthn assertion was already proven by
 * /auth/passkey/login/verify, which is what minted this challenge token.
 * Flow binding: the challengeToken MUST have been minted by
 * /auth/passkey/login/verify (challenge entry carries webauthnProven: true).
 * Tokens minted by other flows (/auth/login password-only, /auth/revalidate)
 * are rejected with the same 401 as missing/expired tokens — this route must
 * never issue an amr: ['webauthn'] identity without a proven assertion.
 * The response amr is ['webauthn'] — never 'pwd' (Review Focus #7): no
 * password was presented on this path.
 */
app.post('/auth/passkey/login/complete', requirePluginKey, async (req, res) => {
  const challengeToken = typeof req.body?.challengeToken === 'string' ? req.body.challengeToken : '';
  logger.setEnabled(readSettings(req, PLUGIN_OPTIONS).logToApi === true);

  purgeExpiredChallenges();
  const entry = challenges.get(challengeToken);
  // Reject entries NOT minted by /auth/passkey/login/verify: same 401 shape
  // as missing/expired, so foreign tokens (password-only, revalidate) leak
  // nothing and cannot forge an amr: ['webauthn'] identity.
  if (!entry || entry.expiresAt <= Date.now() || !entry.webauthnProven) {
    logger.warn('Passkey login completion with an invalid or expired challenge token');
    res.status(401).json({ error: 'Invalid or expired 2FA challenge/token' });
    return;
  }

  let user;
  try {
    user = await getUserById(entry.userId);
  } catch (err) {
    logger.error(`User lookup failed during passkey login completion: ${(err as Error).message}`);
    res.status(502).json({ error: 'Identity backend unavailable' });
    return;
  }
  if (!user) {
    challenges.delete(challengeToken);
    res.status(401).json({ error: 'Invalid or expired 2FA challenge/token' });
    return;
  }

  challenges.delete(challengeToken);
  const roles = JSON.parse(user.roles) as string[];
  const permissions = JSON.parse(user.permissions) as string[];

  res.status(200).json({ identity: { userId: user.id, username: user.username, roles, permissions, amr: ['webauthn'] } });
});

// listen() binds the conventional plugin port (4080 by default) and starts
// mDNS advertising — both handled by @unm/plugin-sdk.
server.listen().catch((err) => {
  console.error('[basic-auth-plugin] fatal startup error:', err);
  process.exit(1);
});
