// @vitest-environment jsdom
/**
 * PasskeyManager wire-shape test (F1 regression, plan Task 2).
 *
 * The enrollment flow must hand api.completePasskeyEnrollment a
 * JSON-serializable WebAuthn response: a native credential's binary fields
 * are ArrayBuffers, which JSON.stringify mangles to {} — the server then
 * rejects the payload (bug F1). This test drives the real component through
 * the two-step enrollment with a stubbed navigator.credentials and asserts
 * the POSTed payload carries base64url STRINGS.
 *
 * Harness notes:
 * - `../api/client` is mocked per the DeviceDiagnosticsSection.test.tsx
 *   convention. startPasskeyEnrollment resolves a minimal-but-real
 *   POST /users/:id/passkeys payload (base64url challenge/user.id,
 *   `{ id }` credential descriptors) so the component's toCreationOptions()
 *   conversion succeeds before the stubbed prompt.
 * - useTimeFormat() degrades to defaults outside <TimeProvider> (explicit
 *   fallback in utils/time.tsx), so a bare QueryClientProvider suffices.
 */
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  const apiMock = {
    passkeys: vi.fn().mockResolvedValue([]),
    startPasskeyEnrollment: vi.fn().mockResolvedValue({
      options: {
        challenge: 'SGVsbG8gd29ybGQ', // base64url("Hello world")
        rp: { name: 'UnifiedNetworkManager', id: 'localhost' },
        user: { id: 'dXNlci0xMjM', name: 'alice', displayName: 'alice' },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
        excludeCredentials: [{ id: 'ZXhpc3RpbmctY3JlZA', type: 'public-key' }],
        timeout: 60000,
        attestation: 'none',
      },
      nonce: 'n1',
    }),
    completePasskeyEnrollment: vi.fn().mockResolvedValue({
      credential: {
        id: 'pk1',
        credentialId: 'c1',
        label: null,
        transports: [],
        createdAt: '2026-12-19T00:00:00Z',
      },
    }),
    deletePasskey: vi.fn(),
  };
  return { ...actual, api: apiMock, ApiError: actual.ApiError };
});

import { api } from '../api/client';
import { PasskeyManager } from './PasskeyManager';

const apiMock = api as unknown as {
  passkeys: ReturnType<typeof vi.fn>;
  startPasskeyEnrollment: ReturnType<typeof vi.fn>;
  completePasskeyEnrollment: ReturnType<typeof vi.fn>;
  deletePasskey: ReturnType<typeof vi.fn>;
};

/**
 * Native attestation credential whose binary fields are REAL ArrayBuffers —
 * exactly what JSON.stringify mangles to {} today (F1).
 */
const fakeCredential = {
  id: 'cred-1',
  rawId: new Uint8Array([1, 2, 3]).buffer,
  type: 'public-key',
  getClientExtensionResults: () => ({}),
  response: {
    attestationObject: new Uint8Array([4, 5]).buffer,
    clientDataJSON: new Uint8Array([6, 7]).buffer,
    getTransports: () => ['internal'],
  },
} as unknown as PublicKeyCredential;

const credentialsCreate = vi.fn().mockResolvedValue(fakeCredential);

function renderManager() {
  const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={queryClient}>
      <PasskeyManager userId="u1" username="alice" />
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  // jsdom has no WebAuthn — stub the platform prompt.
  Object.defineProperty(navigator, 'credentials', {
    value: { create: credentialsCreate },
    configurable: true,
    writable: true,
  });
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe('PasskeyManager enrollment wire shape (F1)', () => {
  it('sends a converted registration response — base64url strings, never {}', async () => {
    const user = userEvent.setup();
    renderManager();

    await user.click(screen.getByRole('button', { name: /add passkey/i }));
    await user.click(screen.getByRole('button', { name: /continue enrollment/i }));

    await waitFor(() => expect(apiMock.completePasskeyEnrollment).toHaveBeenCalledTimes(1));
    expect(apiMock.startPasskeyEnrollment).toHaveBeenCalledWith('u1');
    expect(credentialsCreate).toHaveBeenCalledTimes(1);

    const [userId, body] = apiMock.completePasskeyEnrollment.mock.calls[0];
    expect(userId).toBe('u1');
    expect(body.nonce).toBe('n1');

    const response = body.response;
    // Every binary field must be a base64url STRING — never an ArrayBuffer,
    // which would serialize to {} on the wire and be rejected server-side.
    expect(response.id).toBe('cred-1');
    expect(response.type).toBe('public-key');
    expect(typeof response.rawId).toBe('string');
    expect(response.rawId).toBe('AQID'); // base64url([1, 2, 3])
    expect(typeof response.response.attestationObject).toBe('string');
    expect(response.response.attestationObject).toBe('BAU'); // base64url([4, 5])
    expect(typeof response.response.clientDataJSON).toBe('string');
    expect(response.response.clientDataJSON).toBe('Bgc'); // base64url([6, 7])
    expect(response.response.transports).toEqual(['internal']);

    // Wire-level guarantee: whatever the browser sends must survive the
    // JSON round-trip with the strings intact.
    const wire = JSON.parse(JSON.stringify(response));
    expect(wire.rawId).toBe('AQID');
    expect(wire.response.attestationObject).toBe('BAU');
    expect(wire.response.clientDataJSON).toBe('Bgc');
    // No mangled binary anywhere in the attestation payload. (The only
    // legal {} is clientExtensionResults, which SimpleWebAuthn sends as {}.)
    expect(JSON.stringify(response.response)).not.toContain('{}');
    expect(JSON.stringify(response)).not.toContain('[object');
  });
});