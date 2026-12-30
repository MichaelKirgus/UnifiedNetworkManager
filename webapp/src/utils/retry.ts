import { ApiError } from '../api/client';

/**
 * Transient-error classifier for filesystem broker calls (plan
 * 2026-12-28-file-browser-robustness, Task 1).
 *
 * Plain `fetch` surfaces network failures as `TypeError`; the broker maps
 * upstream hiccups to 5xx `ApiError`s. Everything else — 4xx (including the
 * 409 `credential_selection_required` flow) and non-Error values — is
 * considered permanent and must not be retried.
 */
export function isTransientApiError(err: unknown): boolean {
  if (err instanceof TypeError) return true; // fetch/network failure
  return err instanceof ApiError && err.status >= 500;
}

/**
 * Runs `fn`, retrying exactly once when it fails with a transient error,
 * after `delayMs`. Non-transient failures propagate immediately, unwrapped;
 * a second transient failure propagates the last error.
 */
export async function withRetry<T>(fn: () => Promise<T>, opts?: { delayMs?: number }): Promise<T> {
  const { delayMs = 750 } = opts ?? {};
  try {
    return await fn();
  } catch (err) {
    if (!isTransientApiError(err)) throw err;
    await new Promise((resolve) => setTimeout(resolve, delayMs));
    return await fn();
  }
}