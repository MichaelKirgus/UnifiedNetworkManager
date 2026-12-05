// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest';
import { renderHook, waitFor } from '@testing-library/react';
import { useWebappBuildTag } from './useWebappBuildTag';

afterEach(() => {
  vi.unstubAllGlobals();
});

const tick = () => new Promise((r) => setTimeout(r, 10));

describe('useWebappBuildTag', () => {
  it('fetches the manifest with cache: no-store so pinned immutable copies cannot go stale', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValue({ ok: true, json: async () => ({ buildTag: 'v0.22.0' }) });
    vi.stubGlobal('fetch', fetchMock);

    const { result } = renderHook(() => useWebappBuildTag());
    await waitFor(() => expect(result.current).toBe('v0.22.0'));

    expect(fetchMock).toHaveBeenCalledWith('/manifest.json', { cache: 'no-store' });
  });

  it('returns null when the manifest is missing (dev server 404)', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 404 }));

    const { result } = renderHook(() => useWebappBuildTag());
    await tick();
    expect(result.current).toBe(null);
  });

  it('returns null when the fetch rejects', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new Error('network down')));

    const { result } = renderHook(() => useWebappBuildTag());
    await tick();
    expect(result.current).toBe(null);
  });

  it('ignores an empty buildTag (pre-baking images)', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({ ok: true, json: async () => ({ buildTag: '' }) }),
    );

    const { result } = renderHook(() => useWebappBuildTag());
    await tick();
    expect(result.current).toBe(null);
  });
});
