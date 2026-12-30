// @vitest-environment jsdom
// The parse tests below are pure and environment-agnostic; the hook tests
// at the bottom need jsdom (renderHook).
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, cleanup, renderHook, waitFor } from '@testing-library/react';
import type { ReactNode } from 'react';
import { afterEach, beforeEach, describe, it, expect, vi } from 'vitest';
import { api } from '../api/client';
import { AUTH_QUERY_STALETIME_MS } from '../api/queryPolicy';
import { DEFAULT_TABLE_PAGE_SIZES, parseTablePageSizeOptions, useTablePageSizeOptions } from './useTablePageSizes';

vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  return {
    ...actual,
    api: { ...actual.api, me: vi.fn() },
  };
});

const meMock = vi.mocked(api.me);

function makeWrapper() {
  const queryClient = new QueryClient();
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
  );
  return { queryClient, wrapper };
}

describe('parseTablePageSizeOptions', () => {
  it('parses a clean list preserving order (first entry = initial default)', () => {
    expect(parseTablePageSizeOptions('25,50,100')).toEqual([25, 50, 100]);
  });

  it('tolerates whitespace and trailing commas', () => {
    expect(parseTablePageSizeOptions(' 10 , 20 ,30, ')).toEqual([10, 20, 30]);
  });

  it('drops duplicates while keeping first-occurrence order', () => {
    expect(parseTablePageSizeOptions('50,25,50')).toEqual([50, 25]);
  });

  it('drops invalid entries and keeps the valid ones', () => {
    expect(parseTablePageSizeOptions('25,abc,100,-3,2.5')).toEqual([25, 100]);
  });

  it('falls back to defaults for empty/garbage/non-string values', () => {
    expect(parseTablePageSizeOptions('')).toEqual(DEFAULT_TABLE_PAGE_SIZES);
    expect(parseTablePageSizeOptions(' , ')).toEqual(DEFAULT_TABLE_PAGE_SIZES);
    expect(parseTablePageSizeOptions(undefined)).toEqual(DEFAULT_TABLE_PAGE_SIZES);
    expect(parseTablePageSizeOptions(42)).toEqual(DEFAULT_TABLE_PAGE_SIZES);
  });

  it('drops out-of-range values (1..1000)', () => {
    expect(parseTablePageSizeOptions('0,1001,50')).toEqual([50]);
  });
});

describe('useTablePageSizeOptions', () => {
  beforeEach(() => {
    meMock.mockReset();
  });

  afterEach(() => {
    cleanup();
  });

  it('parses the server-provided page-size options', async () => {
    meMock.mockResolvedValue({ tablePageSizeOptions: '10,25,50' } as unknown as Awaited<ReturnType<typeof api.me>>);
    const { wrapper } = makeWrapper();
    const { result } = renderHook(() => useTablePageSizeOptions(), { wrapper });
    await waitFor(() => expect(result.current).toEqual([10, 25, 50]));
    expect(meMock).toHaveBeenCalledTimes(1);
  });

  it("does NOT refetch ['me'] on remount within the staleTime window", async () => {
    meMock.mockResolvedValue({ tablePageSizeOptions: '25,50,100' } as unknown as Awaited<ReturnType<typeof api.me>>);
    const { wrapper } = makeWrapper();
    const first = renderHook(() => useTablePageSizeOptions(), { wrapper });
    await waitFor(() => expect(first.result.current).toEqual([25, 50, 100]));
    first.unmount();
    // Navigation remount: same QueryClient (shared cache), fresh observer.
    // Without a staleTime, every page transition re-requested /auth/me —
    // feeding the auth rate-limit bucket ("Too many login attempts" 429s).
    const second = renderHook(() => useTablePageSizeOptions(), { wrapper });
    await waitFor(() => expect(second.result.current).toEqual([25, 50, 100]));
    expect(meMock).toHaveBeenCalledTimes(1);
    second.unmount();
  });

  it('refetches once the cached data is stale', async () => {
    vi.useFakeTimers();
    try {
      meMock.mockResolvedValue({ tablePageSizeOptions: '25,50,100' } as unknown as Awaited<ReturnType<typeof api.me>>);
      const { wrapper } = makeWrapper();
      const first = renderHook(() => useTablePageSizeOptions(), { wrapper });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(0);
      });
      expect(meMock).toHaveBeenCalledTimes(1);
      first.unmount();
      await act(async () => {
        await vi.advanceTimersByTimeAsync(AUTH_QUERY_STALETIME_MS + 1_000);
      });
      const second = renderHook(() => useTablePageSizeOptions(), { wrapper });
      await act(async () => {
        await vi.advanceTimersByTimeAsync(0);
      });
      expect(meMock).toHaveBeenCalledTimes(2);
      second.unmount();
    } finally {
      vi.useRealTimers();
    }
  });
});
