// @vitest-environment jsdom
/**
 * useAsyncData — unit tests for the manual-async-effect replacement hook
 * extracted in Task 21b. Pins the state machine the migrated ContainerLogs
 * effect implemented, one pin per behavior the extraction must preserve:
 *
 *  - initial state: data null, loading true (the useState(true) scaffold),
 *    error null;
 *  - success: data set, loading cleared, error null;
 *  - failure: error captured with the call-site normalization
 *    (`err instanceof Error ? err.message : String(err)`), loading cleared,
 *    and — critically — data left at its previous value (the original effect
 *    never touched `sections` in its catch);
 *  - cancellation: a run superseded by a deps change cannot land its result.
 *    The same `cancelled` flag guards the unmount path; React 18 makes
 *    post-unmount setState silent, so the superseded-run race is the
 *    observable pin for the shared flag;
 *  - refetch: re-runs fn with the latest closure values (the refreshTick
 *    replacement);
 *  - run-start reset: every run clears the previous error and re-enters
 *    loading before settling (the migrated effect's setLoading(true)/
 *    setError(null) preamble);
 *  - StrictMode: main.tsx mounts <React.StrictMode>, so effects double-run;
 *    the first run's result is dropped by the same cancelled flag.
 */
import { StrictMode } from 'react';
import { describe, it, expect, afterEach } from 'vitest';
import { renderHook, act, waitFor, cleanup } from '@testing-library/react';

import { useAsyncData } from './useAsyncData';

afterEach(cleanup);

/** A promise plus its resolver, for controlling exactly when a run settles. */
function deferred<T>() {
  let resolve!: (v: T) => void;
  const promise = new Promise<T>((res) => {
    resolve = res;
  });
  return { promise, resolve };
}

describe('useAsyncData', () => {
  it('starts with data null / loading true, then resolves', async () => {
    const d = deferred<string>();
    const { result } = renderHook(() => useAsyncData(() => d.promise, []));
    expect(result.current.data).toBeNull();
    expect(result.current.loading).toBe(true);
    expect(result.current.error).toBeNull();

    await act(async () => {
      d.resolve('payload');
    });
    expect(result.current.data).toBe('payload');
    expect(result.current.loading).toBe(false);
    expect(result.current.error).toBeNull();
  });

  it('captures Error messages without clearing data, normalizing like the call site', async () => {
    const { result, rerender } = renderHook(
      ({ shouldFail }: { shouldFail: boolean }) =>
        useAsyncData<string>(
          () => (shouldFail ? Promise.reject(new Error('boom')) : Promise.resolve('ok')),
          [shouldFail],
        ),
      { initialProps: { shouldFail: false } },
    );
    await waitFor(() => expect(result.current.data).toBe('ok'));

    await act(async () => {
      rerender({ shouldFail: true });
    });
    await waitFor(() => expect(result.current.error).toBe('boom'));
    // The previous value survives a failed run (original: sections untouched
    // in the catch).
    expect(result.current.data).toBe('ok');
    expect(result.current.loading).toBe(false);
  });

  it('stringifies non-Error rejections', async () => {
    const { result } = renderHook(() => useAsyncData<string>(() => Promise.reject('oops'), []));
    await waitFor(() => expect(result.current.error).toBe('oops'));
    expect(result.current.loading).toBe(false);
    expect(result.current.data).toBeNull();
  });

  it('drops a run superseded by a deps change (the cancelled-flag contract)', async () => {
    const first = deferred<string>();
    const { result, rerender } = renderHook(
      ({ which }: { which: number }) =>
        useAsyncData<string>(() => (which === 0 ? first.promise : Promise.resolve('second')), [which]),
      { initialProps: { which: 0 } },
    );

    // Supersede run 0 with run 1, which settles first.
    await act(async () => {
      rerender({ which: 1 });
    });
    await waitFor(() => expect(result.current.data).toBe('second'));

    // The stale run settles late — its result must NOT land.
    await act(async () => {
      first.resolve('stale-first');
    });
    expect(result.current.data).toBe('second');
    expect(result.current.loading).toBe(false);
  });

  it('survives unmount with a run in flight (no throw, no leaked update)', async () => {
    const d = deferred<string>();
    const { result, unmount } = renderHook(() => useAsyncData<string>(() => d.promise, []));
    unmount();
    await act(async () => {
      d.resolve('late');
    });
    // React 18 no-ops setState on unmounted components; the pin here is that
    // the cancellation path (the same flag as the race test above) executes
    // cleanly — nothing throws and no unhandled rejection escapes.
    expect(result.current.data).toBeNull();
  });

  it('refetch re-runs fn with the latest closure values', async () => {
    let version = 1;
    const { result } = renderHook(() => useAsyncData<string>(() => Promise.resolve(`v${version}`), []));
    await waitFor(() => expect(result.current.data).toBe('v1'));

    version = 2;
    await act(async () => {
      result.current.refetch();
    });
    await waitFor(() => expect(result.current.data).toBe('v2'));
    expect(result.current.loading).toBe(false);
    expect(result.current.error).toBeNull();
  });

  it('resets error and re-enters loading at the start of every run', async () => {
    const second = deferred<string>();
    const { result, rerender } = renderHook(
      ({ which }: { which: number }) =>
        useAsyncData<string>(
          () => (which === 0 ? Promise.reject(new Error('boom')) : second.promise),
          [which],
        ),
      { initialProps: { which: 0 } },
    );
    await waitFor(() => expect(result.current.error).toBe('boom'));

    // Deps change → the new run starts by clearing the old error and going
    // back to loading (the migrated effect's setError(null)/setLoading(true)
    // preamble), while `second` is still pending.
    await act(async () => {
      rerender({ which: 1 });
    });
    expect(result.current.error).toBeNull();
    expect(result.current.loading).toBe(true);

    await act(async () => {
      second.resolve('ok');
    });
    expect(result.current.data).toBe('ok');
    expect(result.current.loading).toBe(false);
    expect(result.current.error).toBeNull();
  });

  it('is safe under StrictMode double-effect (run 1 superseded, run 2 lands)', async () => {
    // main.tsx renders <React.StrictMode>: effects mount → unmount → mount, so
    // fn runs twice and the first run's result must be dropped by the same
    // cancelled flag that guards deps-change races and unmount.
    let calls = 0;
    const { result } = renderHook(
      () =>
        useAsyncData<string>(() => {
          calls += 1;
          return Promise.resolve(`run-${calls}`);
        }, []),
      { wrapper: StrictMode },
    );
    await waitFor(() => expect(result.current.data).toBe('run-2'));
    expect(result.current.loading).toBe(false);
    expect(result.current.error).toBeNull();
  });

  it('re-runs fn when deps change, with the new values', async () => {
    const { result, rerender } = renderHook(
      ({ tail }: { tail: number }) =>
        useAsyncData<string>(() => Promise.resolve(`tail-${tail}`), [tail]),
      { initialProps: { tail: 300 } },
    );
    await waitFor(() => expect(result.current.data).toBe('tail-300'));

    await act(async () => {
      rerender({ tail: 500 });
    });
    await waitFor(() => expect(result.current.data).toBe('tail-500'));
    expect(result.current.loading).toBe(false);
  });
});
