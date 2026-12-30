// @vitest-environment jsdom
/**
 * Login passkey-primary flow (plan Task 11).
 *
 * When the `passkeyLoginEnabled` setting is on, /auth/flow reports
 * `passkeyLogin: true` and Login must lead with a passkey-first card:
 * usernameless assertion → POST /auth/passkey/login/verify → session, or
 * the TOTP step (with the step-2 passkey button hidden — Review Focus #7).
 * "Use password instead" falls back to today's password form, and with the
 * flag off/false the rendering must be IDENTICAL to today (regression pin).
 *
 * Harness notes:
 * - `../api/client` is mocked per the house partial-mock pattern (spread
 *   importActual so the REAL ApiError class is used for coded-error tests).
 * - Login uses useNavigate + useQueryClient → MemoryRouter + a real
 *   QueryClientProvider; navigation is asserted through a /devices probe
 *   route (no repo test mocks react-router).
 * - The permission store is mocked inert (finishSignIn writes to it).
 * - jsdom has no WebAuthn — navigator.credentials.get is stubbed with a
 *   fake assertion whose binary fields are REAL ArrayBuffers (the F1 shape).
 */
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  const apiMock = {
    authFlow: vi.fn(),
    login: vi.fn(),
    completeLogin: vi.fn(),
    verify2fa: vi.fn(),
    webauthnAssertionOptions: vi.fn(),
    verifyWebauthn: vi.fn(),
    passkeyLoginOptions: vi.fn(),
    passkeyLoginVerify: vi.fn(),
    me: vi.fn(),
  };
  return { ...actual, api: apiMock, ApiError: actual.ApiError };
});

// Login imports the permission store for finishSignIn — keep it inert.
vi.mock('../auth/permissions', () => ({
  setPermissions: vi.fn(),
  setUsername: vi.fn(),
}));

import { api, ApiError } from '../api/client';
import Login from './Login';

const apiMock = api as unknown as {
  authFlow: ReturnType<typeof vi.fn>;
  login: ReturnType<typeof vi.fn>;
  completeLogin: ReturnType<typeof vi.fn>;
  verify2fa: ReturnType<typeof vi.fn>;
  webauthnAssertionOptions: ReturnType<typeof vi.fn>;
  verifyWebauthn: ReturnType<typeof vi.fn>;
  passkeyLoginOptions: ReturnType<typeof vi.fn>;
  passkeyLoginVerify: ReturnType<typeof vi.fn>;
  me: ReturnType<typeof vi.fn>;
};

/**
 * Native assertion credential whose binary fields are REAL ArrayBuffers —
 * exactly what JSON.stringify mangles to {} (bug F1). toAuthenticationResponseJSON
 * must convert them to base64url strings before the POST.
 */
const fakeAssertion = {
  id: 'cred-1',
  rawId: new Uint8Array([1, 2, 3]).buffer,
  type: 'public-key',
  getClientExtensionResults: () => ({}),
  response: {
    clientDataJSON: new Uint8Array([4, 5]).buffer,
    authenticatorData: new Uint8Array([6, 7]).buffer,
    signature: new Uint8Array([8, 9, 10]).buffer,
    userHandle: new Uint8Array([11]).buffer,
  },
} as unknown as PublicKeyCredential;

/** Minimal-but-real /auth/passkey/login/options payload (base64url challenge,
 *  `{ id }` credential descriptors) so toRequestOptions succeeds. */
const loginOptionsPayload = {
  options: {
    challenge: 'SGVsbG8', // base64url("Hello")
    allowCredentials: [{ id: 'credLTFA', type: 'public-key' }],
    timeout: 60000,
    rpId: 'localhost',
  },
  nonce: 'nonce-1',
};

/** The session shape (what verify2fa/completeLogin/verifyWebauthn return). */
const sessionResponse = {
  accessToken: 'tok-passkey',
  expiresIn: 3600,
  username: 'alice',
  roles: ['admin'],
  permissions: ['*'],
};

const credentialsGet = vi.fn();

function renderLogin() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={['/login']}>
        <Routes>
          <Route path="/login" element={<Login />} />
          {/* Navigation probe — finishSignIn navigates here on success. */}
          <Route path="/devices" element={<div data-testid="app">app</div>} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  localStorage.removeItem('accessToken');
  window.history.pushState({}, '', '/login');
  // jsdom has no WebAuthn — stub the platform prompt.
  Object.defineProperty(navigator, 'credentials', {
    value: { get: credentialsGet },
    configurable: true,
    writable: true,
  });
  credentialsGet.mockResolvedValue(fakeAssertion);
  // Default: passkey-primary mode ON.
  apiMock.authFlow.mockResolvedValue({ flow: 'password', supportsPasskey: true, passkeyLogin: true });
  apiMock.passkeyLoginOptions.mockResolvedValue(loginOptionsPayload);
});

afterEach(() => {
  cleanup();
});

describe('Login — passkey-primary flow (passkeyLoginEnabled)', () => {
  it('case 1: passkeyLogin:true shows the passkey-first card and NO username/password inputs', async () => {
    renderLogin();

    // First data-dependent query: the card button only exists once the flow resolves.
    const passkeyButton = await screen.findByRole('button', { name: /sign in with passkey/i });
    expect(passkeyButton).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: /sign in with a passkey/i })).toBeInTheDocument();
    expect(screen.queryByLabelText(/username/i)).toBeNull();
    expect(screen.queryByLabelText(/password/i)).toBeNull();
  });

  it('case 2 (regression pin): passkeyLogin absent/false renders today\'s password form unchanged', async () => {
    // passkeyLogin ABSENT (the default today): password form, no passkey card.
    apiMock.authFlow.mockResolvedValue({ flow: 'password', supportsPasskey: true });
    renderLogin();
    await screen.findByLabelText(/username/i);
    expect(screen.queryByRole('button', { name: /sign in with passkey/i })).toBeNull();
    expect(screen.getByRole('button', { name: /continue/i })).toBeInTheDocument();
    cleanup();

    // passkeyLogin EXPLICITLY false: identical rendering.
    apiMock.authFlow.mockResolvedValue({ flow: 'password', supportsPasskey: true, passkeyLogin: false });
    renderLogin();
    await screen.findByLabelText(/username/i);
    expect(screen.queryByRole('button', { name: /sign in with passkey/i })).toBeNull();
    expect(screen.getByLabelText(/username/i)).toBeInTheDocument();
    expect(screen.getByLabelText(/password/i)).toBeInTheDocument();
  });

  it('case 3: happy path — converted assertion is POSTed and the session signs in', async () => {
    apiMock.passkeyLoginVerify.mockResolvedValue(sessionResponse);
    const user = userEvent.setup();
    renderLogin();

    await user.click(await screen.findByRole('button', { name: /sign in with passkey/i }));

    await waitFor(() => expect(apiMock.passkeyLoginVerify).toHaveBeenCalledTimes(1));
    expect(apiMock.passkeyLoginOptions).toHaveBeenCalledTimes(1);

    // The prompt ran on CONVERTED options (base64url challenge → binary),
    // never on the raw JSON strings.
    const credRequest = credentialsGet.mock.calls[0][0];
    expect(credRequest.publicKey.challenge).toBeInstanceOf(Uint8Array);
    expect(credRequest.publicKey.allowCredentials[0].id).toBeInstanceOf(Uint8Array);

    // The POSTed response is the CONVERTED credential — rawId is a base64url
    // STRING, never an ArrayBuffer (which serializes to {}; bug F1).
    const [body] = apiMock.passkeyLoginVerify.mock.calls[0];
    expect(body.nonce).toBe('nonce-1');
    expect(body.response.id).toBe('cred-1');
    expect(typeof body.response.rawId).toBe('string');
    expect(body.response.rawId).toBe('AQID'); // base64url([1, 2, 3])
    expect(typeof body.response.response.signature).toBe('string');

    // finishSignIn: session stored + navigated into the app.
    expect(localStorage.getItem('accessToken')).toBe('tok-passkey');
    await screen.findByTestId('app');
  });

  it('case 4: 2FA arm shows the TOTP form with the step-2 passkey button HIDDEN', async () => {
    apiMock.passkeyLoginVerify.mockResolvedValue({ challengeToken: 'ct-1', twoFactorRequired: true });
    const user = userEvent.setup();
    renderLogin();

    await user.click(await screen.findByRole('button', { name: /sign in with passkey/i }));

    await screen.findByLabelText(/two-factor authentication code/i);
    expect(screen.getByRole('button', { name: /verify & sign in/i })).toBeInTheDocument();
    // Review Focus #7: the user already proved a passkey for THIS sign-in —
    // the step-2 button (which supportsPasskey would otherwise show) must be
    // gone; re-running the primary verify would mint an amr claiming `pwd`.
    expect(screen.queryByRole('button', { name: /sign in with passkey/i })).toBeNull();
  });

  it('case 5: "Use password instead" falls back to the password form', async () => {
    const user = userEvent.setup();
    renderLogin();

    await user.click(await screen.findByRole('button', { name: /use password instead/i }));

    await screen.findByLabelText(/username/i);
    expect(screen.getByLabelText(/password/i)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /sign in with passkey/i })).toBeNull();
  });

  it('case 6: coded no_2fa_enrolled rejection shows the friendly message and does NOT navigate', async () => {
    apiMock.passkeyLoginVerify.mockRejectedValue(
      new ApiError('No enrolled second factor satisfies the credential policy', 403, undefined, 'no_2fa_enrolled'),
    );
    const user = userEvent.setup();
    renderLogin();

    await user.click(await screen.findByRole('button', { name: /sign in with passkey/i }));

    // The friendly message is byte-identical to the password path's mapping.
    await screen.findByText(
      /Your account requires a second factor that is not enrolled yet\. Enroll TOTP or a passkey in My Account, or ask an administrator to adjust your credential policy\./,
    );
    // No navigation, no session.
    expect(screen.queryByTestId('app')).toBeNull();
    expect(localStorage.getItem('accessToken')).toBeNull();
    // Still on the passkey card (error banner above, form below).
    expect(screen.getByRole('button', { name: /sign in with passkey/i })).toBeInTheDocument();
  });

  it('case 7: InvalidStateError from the prompt falls back to the password form with a hint', async () => {
    credentialsGet.mockRejectedValueOnce(new DOMException('not allowed', 'InvalidStateError'));
    const user = userEvent.setup();
    renderLogin();

    await user.click(await screen.findByRole('button', { name: /sign in with passkey/i }));

    await screen.findByText(/No passkey is available on this device/i);
    // Device-fallback pin: the password form appears so the user is never stuck.
    await screen.findByLabelText(/username/i);
    expect(apiMock.passkeyLoginVerify).not.toHaveBeenCalled();
  });

  it('house rule: ?reason=disabled / ?reason=expired banners render in BOTH modes', async () => {
    for (const mode of ['passkey', 'password'] as const) {
      for (const [reason, expected] of [
        ['disabled', /account has been disabled/i],
        ['expired', /session expired/i],
      ] as const) {
        window.history.pushState({}, '', `/login?reason=${reason}`);
        apiMock.authFlow.mockResolvedValue(
          mode === 'passkey'
            ? { flow: 'password', supportsPasskey: true, passkeyLogin: true }
            : { flow: 'password', supportsPasskey: true },
        );
        renderLogin();
        // First data-dependent query: the flow-resolved UI (chrome renders on
        // first paint; the banner + form only appear once the flow resolves).
        if (mode === 'passkey') {
          await screen.findByRole('button', { name: /sign in with passkey/i });
        } else {
          await screen.findByLabelText(/username/i);
        }
        expect(screen.getByText(expected)).toBeInTheDocument();
        cleanup();
      }
    }
    window.history.pushState({}, '', '/login');
  });
});