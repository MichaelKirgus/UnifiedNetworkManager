# Basic Auth Plugin — Documentation

Plugin for the Unified Network Manager (UNM). Acts as UNM's **identity provider**:
it stores local user accounts and issues the JWTs that protect the API, with optional
TOTP two-factor authentication on top. It is not a device plugin in the usual sense —
it manages no network devices and needs no device credentials of its own.

## Capabilities

| Capability | Requirement | Notes |
| --- | --- | --- |
| Identity provider | — | Local user store (bcrypt-hashed passwords), login, JWT minting, TOTP 2FA enrollment/verification, passkey support hooks. |

## Credential slots

None — this plugin *is* the credential authority for UNM itself.

## Passkey-primary login (usernameless)

The passkey-as-**primary**-factor flow (no password presented). Three internal
endpoints, gated by `requirePluginKey` like every route here — public rate
limiting lives on the API's `/auth` router, not in the plugin. File references
are relative to `src/`.

| Endpoint | What it does |
| --- | --- |
| `POST /auth/passkey/login/bind-nonce` | Arms the raw nonce (`{ nonce }` — non-empty string required) in the nonce store before the browser ever sees the assertion options. |
| `POST /auth/passkey/login/verify` | `{ response, nonce }` → burns the nonce, resolves the credential from the assertion's id, verifies the signature, bumps the counter (best-effort), and mints a single-use challenge token flagged `webauthnProven` (5-min TTL). Returns `{ challengeToken, userId, username }`. |
| `POST /auth/passkey/login/complete` | `{ challengeToken }` → exchanges the token for the identity assertion with `amr: ['webauthn']` — never `pwd`; no password was presented on this path. |

Flow: the API generates a fresh nonce and usernameless assertion options (no
`allowCredentials`, `userVerification: 'required'`), arms the store via
`bind-nonce`, the browser presents the assertion, `verify` proves it, `complete`
finalizes. Every `verify` failure answers with the same generic 401 — unknown
credential, bad signature and wrong owner are indistinguishable (no user
enumeration); only a dead/expired nonce says `Passkey login challenge expired —
please retry`.

**Nonce semantics** (`src/nonceStore.ts`): 5-minute TTL (`NONCE_TTL_MS`, kept in
sync with the module-private `CHALLENGE_TTL_MS` in `index.ts`). **Burn-on-attempt**:
`consumeNonce()` deletes the entry *before* any expiry/validity check — unknown,
expired, replayed and failed attempts all consume the nonce, so a captured
assertion+nonce pair is dead after one presentation and a failed attempt requires
a fresh login. And `challenge === options.challenge`: the API pins the wire
challenge back to the exact bound nonce because `@simplewebauthn/server`
re-encodes string challenges as base64url(utf8), which would diverge; the plugin
verifies with `expectedChallenge === nonce`. Any divergence is silent total
breakage.

**`webauthnProven`** (challenge-entry flag in `index.ts`): set only by
`/auth/passkey/login/verify`. `complete` rejects entries lacking it — tokens
minted by other flows (password-only `/auth/login`, `/auth/revalidate/challenge`)
get the same generic 401, so no foreign token can forge an `amr: ['webauthn']`
identity. The TOTP step (`POST /auth/2fa/verify`) reports `amr: ['webauthn',
'totp']` when the challenge carries the flag (the passkey factor is already
proven for the session), otherwise `['totp']`.

**`requireUserVerification`** (`src/webauthn.ts`): optional parameter of
`verifyAssertion()`, **default `false`** — the 2FA passkey steps (step-2,
revalidate, extend) stack the passkey on top of another proven factor, so UV is
discouraged there. Only the passkey-login verify path passes `true`: the passkey
assertion IS the credential, so its user-verification result must be trustworthy
on its own.

## License

EUPL-1.2 — see [LICENSE.md](../LICENSE.md).
