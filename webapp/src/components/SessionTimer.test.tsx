// @vitest-environment jsdom
/**
 * Behaviour tests for useSessionState (SessionTimer.tsx).
 *
 * The session expiry must be fetched ONCE and served from cache for
 * AUTH_QUERY_STALETIME_MS: the app shell remounts Layout on every
 * navigation, and the old raw-fetch implementation re-requested
 * /auth/session per navigation — feeding the auth rate-limit bucket
 * (the "Too many login attempts" 429s on the login page). The 401 ->
 * sign-out bounce and the post-extension refresh must keep working.
 */
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, cleanup, renderHook, waitFor } from '@testing-library/react';
import type { ReactNode } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api, ApiError } from '../api/client';
import { AUTH_QUERY_STALETIME_MS } from '../api/queryPolicy';
import { clearPermissions, clearUsername } from '../auth/permissions';
import { useSessionState } from './SessionTimer';

vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  return {
    ...actual,
    api: { ...actual.api, sessionInfo: vi.fn() },
  };
});

// jsdom's window.location (and its .assign) is non-configurable, so the
// redirect itself can't be spied — assert the sign-out side effects instead
// (they run BEFORE the location.assign in signOutExpired).
vi.mock('../auth/permissions', async () => {
  const actual = await vi.importActual<typeof import('../auth/permissions')>('../auth/permissions');
  return { ...actual, clearPermissions: vi.fn(), clearUsername: vi.fn() };
});

const sessionInfoMock = vi.mocked(api.sessionInfo);
const clearPermissionsMock = vi.mocked(clearPermissions);
const clearUsernameMock = vi.mocked(clearUsername);

function makeWrapper() {
  const queryClient = new QueryClient();
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
  );
  return { queryClient, wrapper };
}

function sessionPayload(expiresInMs: number) {
  return {
    expiresAt: Date.now() + expiresInMs,
    ttlSeconds: Math.round(expiresInMs / 1000),
    warnSeconds: 300,
    extensionAllowed: true,
  };
}

beforeEach(() => {
  sessionInfoMock.mockReset();
  clearPermissionsMock.mockReset();
  clearUsernameMock.mockReset();
  window.localStorage.clear();
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe('useSessionState', () => {
  it('fetches the server-computed expiry once on mount', async () => {
    const payload = sessionPayload(3_600_000);
    sessionInfoMock.mockResolvedValue(payload);
    const { wrapper } = makeWrapper();
    const { result } = renderHook(() => useSessionState(), { wrapper });
    await waitFor(() => expect(result.current.expiresAt).toBe(payload.expiresAt));
    expect(sessionInfoMock).toHaveBeenCalledTimes(1);
    expect(result.current.extensionAllowed).toBe(true);
    expect(result.current.warning).toBe(false);
  });

  it('does NOT refetch on remount within the staleTime window (navigation remounts)', async () => {
    sessionInfoMock.mockResolvedValue(sessionPayload(3_600_000));
    const { wrapper } = makeWrapper();
    const first = renderHook(() => useSessionState(), { wrapper });
    await waitFor(() => expect(first.result.current.expiresAt).not.toBeNull());
    first.unmount();
    // Simulate a navigation remount: same QueryClient (shared cache),
    // fresh observer. The old implementation re-fetched here — every
    // page transition spent one request from the auth bucket.
    const second = renderHook(() => useSessionState(), { wrapper });
    await waitFor(() => expect(second.result.current.expiresAt).not.toBeNull());
    expect(sessionInfoMock).toHaveBeenCalledTimes(1);
    second.unmount();
  });

  it('refetches on remount once the cached data is stale', async () => {
    vi.useFakeTimers();
    try {
      sessionInfoMock.mockResolvedValue(sessionPayload(3_600_000));
      const { wrapper } = makeWrapper();
      const first = renderHook(() => useSessionState(), { wrapper });
      // Flush the mount fetch without tripping the 1s tick interval.
      await act(async () => {
        await vi.advanceTimersByTimeAsync(0);
      });
      expect(first.result.current.expiresAt).not.toBeNull();
      expect(sessionInfoMock).toHaveBeenCalledTimes(1);
      first.unmount();
      // Age the cache past staleTime. (The hook is unmounted, so its tick
      // interval is cleared — the advance only moves the clock.)
      await act(async () => {
        await vi.advanceTimersByTimeAsync(AUTH_QUERY_STALETIME_MS + 1_000);
      });
      const second = renderHook(() => useSessionState(), { wrapper });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(0);
      });
      expect(sessionInfoMock).toHaveBeenCalledTimes(2);
      second.unmount();
    } finally {
      vi.useRealTimers();
    }
  });

  it('signs out locally on a 401: clears the token + permissions (then bounces to /login)', async () => {
    sessionInfoMock.mockRejectedValue(new ApiError('Session expired', 401));
    const { wrapper } = makeWrapper();
    window.localStorage.setItem('accessToken', 'tok');
    renderHook(() => useSessionState(), { wrapper });
    // signOutExpired() clears the token, then permissions/username, then
    // assigns /login?reason=expired (last — jsdom can't observe the nav).
    await waitFor(() => expect(window.localStorage.getItem('accessToken')).toBe(null));
    expect(clearPermissionsMock).toHaveBeenCalled();
    expect(clearUsernameMock).toHaveBeenCalled();
  });

  it('refresh() refetches even within the staleTime window (post-extension)', async () => {
    sessionInfoMock.mockResolvedValue(sessionPayload(3_600_000));
    const { wrapper } = makeWrapper();
    const { result } = renderHook(() => useSessionState(), { wrapper });
    await waitFor(() => expect(result.current.expiresAt).not.toBeNull());
    expect(sessionInfoMock).toHaveBeenCalledTimes(1);
    await act(async () => {
      await result.current.refresh();
    });
    expect(sessionInfoMock).toHaveBeenCalledTimes(2);
  });
});