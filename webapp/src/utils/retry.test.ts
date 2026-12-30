/**
 * Retry-util tests (plan 2026-12-28-file-browser-robustness, Task 1).
 * Node env; imports the REAL ApiError — client.ts is load-safe (only
 * module-level statement touching env is `import.meta.env`, provided by
 * vitest in any environment).
 */
import { describe, it, expect, vi } from 'vitest';
import { ApiError } from '../api/client';
import { isTransientApiError, withRetry } from './retry';

describe('isTransientApiError', () => {
  it('classifies transient errors', () => {
    expect(isTransientApiError(new TypeError('Failed to fetch'))).toBe(true);
    expect(isTransientApiError(new ApiError('bad gateway', 502))).toBe(true);
    expect(isTransientApiError(new ApiError('gateway timeout', 504))).toBe(true);
  });

  it('never retries 4xx or other errors', () => {
    expect(isTransientApiError(new ApiError('not found', 404))).toBe(false);
    expect(isTransientApiError(new ApiError('pick one', 409, undefined, 'credential_selection_required'))).toBe(false);
    expect(isTransientApiError(new Error('boom'))).toBe(false);
    expect(isTransientApiError(null)).toBe(false);
    expect(isTransientApiError('string')).toBe(false);
  });
});

describe('withRetry', () => {
  it('retries a transient failure once and succeeds', async () => {
    const op = vi.fn()
      .mockRejectedValueOnce(new TypeError('Failed to fetch'))
      .mockResolvedValueOnce('ok');
    await expect(withRetry(op, { delayMs: 1 })).resolves.toBe('ok');
    expect(op).toHaveBeenCalledTimes(2);
  });

  it('does not retry 4xx', async () => {
    const err = new ApiError('not found', 404);
    const op = vi.fn().mockRejectedValue(err);
    await expect(withRetry(op, { delayMs: 1 })).rejects.toBe(err);
    expect(op).toHaveBeenCalledTimes(1);
  });

  it('does not retry the 409 credential flow', async () => {
    const err = new ApiError('pick one', 409, undefined, 'credential_selection_required');
    const op = vi.fn().mockRejectedValue(err);
    await expect(withRetry(op, { delayMs: 1 })).rejects.toBe(err);
    expect(op).toHaveBeenCalledTimes(1);
  });

  it('gives up after one retry and throws the last error', async () => {
    const err = new ApiError('unavailable', 503);
    const op = vi.fn().mockRejectedValue(err);
    await expect(withRetry(op, { delayMs: 1 })).rejects.toBe(err);
    expect(op).toHaveBeenCalledTimes(2);
  });
});