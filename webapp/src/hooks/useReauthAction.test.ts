// @vitest-environment jsdom
/**
 * Unit tests for the shared useReauthAction hook — the inline
 * `err instanceof ApiError && err.status === 401` checks and the repeated
 * `{reauth && <ReauthDialog …>}` render blocks the plan-running pages used to
 * carry. Pins the behaviour the extraction must preserve exactly:
 *
 *  - a 401 from the attempt opens the dialog carrying the page's label and the
 *    attempt itself as the retry (same function reference — the retry re-runs
 *    the ORIGINAL attempt, post-success handling included);
 *  - the dialog state is cleared BEFORE the retry runs, and a rejecting retry
 *    propagates to ReauthDialog's own error handling — it is not swallowed;
 *  - every non-401 error goes to the caller's onError (and is swallowed when
 *    no onError is supplied); the dialog never opens;
 *  - onClose clears the dialog without retrying;
 *  - the check is the shared isReauthError from api/client (spied on below) —
 *    a duck-typed {status: 401} object must NOT trigger reauth.
 *
 * The api client is mocked with the REAL isReauthError wrapped in a spy (house
 * pattern from usePlanTracking.test.tsx, extended so the shared check itself
 * is assertable); ReauthDialog is stubbed so the hook's element props can be
 * inspected without rendering DialogShell.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { renderHook, act, cleanup } from '@testing-library/react';
import type { ReactElement } from 'react';

vi.mock('../api/client', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../api/client')>();
  return { ...actual, isReauthError: vi.fn(actual.isReauthError) };
});

vi.mock('../components/ReauthDialog', () => ({
  ReauthDialog: () => null,
}));

import { ApiError, isReauthError } from '../api/client';
import { ReauthDialog } from '../components/ReauthDialog';
import { useReauthAction } from './useReauthAction';

const reauthCheck = isReauthError as unknown as ReturnType<typeof vi.fn>;

interface DialogProps {
  contextLabel?: string;
  onClose: () => void;
  onSuccess: () => void | Promise<void>;
}

/** The props of the hook's dialog element (fails the test when there is none). */
function propsOf(dialog: ReactElement | null): DialogProps {
  expect(dialog).not.toBeNull();
  return (dialog as ReactElement).props as DialogProps;
}

beforeEach(() => {
  reauthCheck.mockClear();
});

afterEach(cleanup);

describe('useReauthAction', () => {
  it('starts with no request and no dialog', () => {
    const { result } = renderHook(() => useReauthAction());
    expect(result.current.reauth).toBeNull();
    expect(result.current.dialog).toBeNull();
  });

  it('opens the dialog with the label when the attempt fails with a 401', async () => {
    const { result } = renderHook(() => useReauthAction());
    const err = new ApiError('two-factor required', 401);
    const attempt = vi.fn(async () => {
      throw err;
    });
    const onError = vi.fn();

    await act(async () => {
      await result.current.runWithReauth('Restart nginx', attempt, onError);
    });

    // The shared check from api/client is what decided — not a local copy.
    expect(reauthCheck).toHaveBeenCalledWith(err);
    // 401 never reaches the caller's onError.
    expect(onError).not.toHaveBeenCalled();
    expect(result.current.reauth).toEqual({ label: 'Restart nginx', retry: attempt });
    // The retry IS the original attempt — same function reference.
    expect(result.current.reauth?.retry).toBe(attempt);
    const props = propsOf(result.current.dialog);
    expect(result.current.dialog?.type).toBe(ReauthDialog);
    expect(props.contextLabel).toBe('Restart nginx');
  });

  it('does not open the dialog when the attempt succeeds', async () => {
    const { result } = renderHook(() => useReauthAction());
    const attempt = vi.fn(async () => {});
    const onError = vi.fn();

    await act(async () => {
      await result.current.runWithReauth('label', attempt, onError);
    });

    expect(attempt).toHaveBeenCalledTimes(1);
    expect(onError).not.toHaveBeenCalled();
    expect(result.current.reauth).toBeNull();
    expect(result.current.dialog).toBeNull();
  });

  it('routes non-401 errors to onError and never opens the dialog', async () => {
    const { result } = renderHook(() => useReauthAction());
    const onError = vi.fn();
    const errors = [new ApiError('boom', 500), new ApiError('forbidden', 403), new Error('plain')];

    for (const err of errors) {
      await act(async () => {
        await result.current.runWithReauth(
          'label',
          async () => {
            throw err;
          },
          onError,
        );
      });
    }

    expect(onError).toHaveBeenCalledTimes(errors.length);
    for (const err of errors) expect(onError).toHaveBeenCalledWith(err);
    expect(result.current.reauth).toBeNull();
    expect(result.current.dialog).toBeNull();
  });

  it('swallows non-401 errors when no onError is supplied', async () => {
    const { result } = renderHook(() => useReauthAction());

    await act(async () => {
      await result.current.runWithReauth('label', async () => {
        throw new ApiError('boom', 500);
      });
    });

    expect(result.current.reauth).toBeNull();
    expect(result.current.dialog).toBeNull();
  });

  it('does not duck-type: a {status: 401} object is not a reauth error', async () => {
    const { result } = renderHook(() => useReauthAction());
    const fake = { status: 401 };
    const onError = vi.fn();

    await act(async () => {
      await result.current.runWithReauth('label', async () => {
        throw fake;
      }, onError);
    });

    expect(onError).toHaveBeenCalledWith(fake);
    expect(result.current.dialog).toBeNull();
  });

  it('onSuccess re-runs the original attempt — post-success handling included — after clearing the dialog', async () => {
    const { result } = renderHook(() => useReauthAction());
    const calls: string[] = [];
    let failFirst = true;
    const attempt = vi.fn(async () => {
      calls.push('attempt');
      if (failFirst) {
        failFirst = false;
        throw new ApiError('two-factor required', 401);
      }
      calls.push('post-success'); // the handling that must survive the retry
    });

    await act(async () => {
      await result.current.runWithReauth('Execute plan', attempt);
    });
    expect(calls).toEqual(['attempt']);

    await act(async () => {
      await propsOf(result.current.dialog).onSuccess();
    });

    expect(attempt).toHaveBeenCalledTimes(2);
    expect(calls).toEqual(['attempt', 'attempt', 'post-success']);
    expect(result.current.reauth).toBeNull();
    expect(result.current.dialog).toBeNull();
  });

  it('onSuccess propagates a rejecting retry and the dialog is already cleared (clear-before-retry order)', async () => {
    const { result } = renderHook(() => useReauthAction());
    let failFirst = true;
    const attempt = vi.fn(async () => {
      if (failFirst) {
        failFirst = false;
        throw new ApiError('two-factor required', 401);
      }
      throw new Error('retry failed');
    });

    await act(async () => {
      await result.current.runWithReauth('label', attempt);
    });
    const props = propsOf(result.current.dialog);

    let caught: unknown = null;
    await act(async () => {
      try {
        await props.onSuccess();
      } catch (err) {
        caught = err;
      }
    });

    // The retry's error propagates (ReauthDialog surfaces it) — not swallowed.
    expect(caught).toBeInstanceOf(Error);
    expect((caught as Error).message).toBe('retry failed');
    // Cleared before the retry ran: if the hook cleared only after a success,
    // the dialog would still be open here.
    expect(result.current.dialog).toBeNull();
  });

  it('onClose clears the dialog without retrying', async () => {
    const { result } = renderHook(() => useReauthAction());
    const attempt = vi.fn(async () => {
      throw new ApiError('two-factor required', 401);
    });

    await act(async () => {
      await result.current.runWithReauth('label', attempt);
    });
    const props = propsOf(result.current.dialog);

    act(() => {
      props.onClose();
    });

    expect(result.current.reauth).toBeNull();
    expect(result.current.dialog).toBeNull();
    expect(attempt).toHaveBeenCalledTimes(1); // only the original failed run
  });
});
