import { useCallback, useEffect, useRef, useState } from 'react';

/** Result of {@link useAsyncData}: the latest successful payload plus the
 * loading/error state of the most recent run. */
export interface UseAsyncDataResult<T> {
  /** Latest value resolved by `fn`; `null` until the first success. A failed
   * run leaves the previous value untouched. */
  data: T | null;
  /** True from the first render and from the start of every run (deps change
   * or `refetch`) until that run settles. */
  loading: boolean;
  /** `err.message` for Error rejections (else `String(err)`), reset to null
   * at the start of every run. */
  error: string | null;
  /** Re-run `fn` with the latest closure values — the replacement for a tick
   * counter sitting in the deps array. */
  refetch: () => void;
}

/**
 * Minimal async-data effect hook with internal cancellation (Task 21b).
 *
 * Replaces the hand-rolled `let cancelled = false` effect pattern with the
 * exact state machine those effects implemented:
 *
 *  - every run starts by setting `loading = true` and clearing `error`
 *    (synchronously in the effect, like the original effect bodies);
 *  - a resolved run sets `data` and clears loading; a rejected run sets
 *    `error` (normalized `err instanceof Error ? err.message : String(err)`,
 *    matching the migrated call sites) and clears loading, leaving `data` at
 *    its previous value;
 *  - results of a run superseded by a deps change / `refetch` — or by
 *    unmount — are dropped, so no state update lands after cancellation;
 *  - `fn` is read through a ref refreshed before every run (the update
 *    effect is declared first, so effects run in declaration order within a
 *    commit), meaning a re-run always sees the closure from the render that
 *    changed the deps.
 *
 * DEPS STABILITY: `deps` is spread into the effect dependency array (alongside
 * the internal `tick`), so pass stable values only — primitives, refs, or
 * memoized arrays. A fresh object/array literal per render (e.g. `[options]`
 * built inline) is a new reference every commit and re-runs the fetch in an
 * infinite loop; the exhaustive-deps lint is deliberately disabled here, so
 * nothing else catches it.
 *
 * Migrate only call sites whose manual effect matches this state machine one
 * to one (single data slot, same loading/error handling, same error
 * normalization). Sites with multi-setter fan-out, error-as-data writes,
 * imperative awaited reloads, or debounce timers stay local — see the Task 21
 * report's classification table for the per-site verdicts.
 */
export function useAsyncData<T>(fn: () => Promise<T>, deps: readonly unknown[]): UseAsyncDataResult<T> {
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [tick, setTick] = useState(0);
  const fnRef = useRef(fn);

  // Refresh the latest closure before the run effect below reads it: effects
  // run in declaration order within a commit.
  useEffect(() => {
    fnRef.current = fn;
  });

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    setError(null);
    (async () => {
      try {
        const result = await fnRef.current();
        if (!cancelled) {
          setData(result);
          setLoading(false);
        }
      } catch (err) {
        if (!cancelled) {
          setError(err instanceof Error ? err.message : String(err));
          setLoading(false);
        }
      }
    })();
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [...deps, tick]);

  const refetch = useCallback(() => setTick((t) => t + 1), []);

  return { data, loading, error, refetch };
}
