// @vitest-environment jsdom
/**
 * usePluginActionCatalogs — unit tests for the per-plugin action-catalog hook
 * extracted from ten pages (Task 21a). Pins the behaviour the extraction must
 * preserve exactly:
 *
 *  - per-plugin map building: one api.pluginActions(pluginId) call per id,
 *    results keyed by pluginId into a Record;
 *  - hasAction lookup: true only when the actionId is present in that plugin's
 *    catalog; false for unknown plugins / actions;
 *  - actionsOf: returns the raw action list, undefined for unknown plugins;
 *  - namespace option: the query key gains the namespace segment exactly as the
 *    eight namespaced pages built it (Containers/Vms pass none → two-element
 *    key), so react-query cache identity is preserved;
 *  - enabled gate: an empty id list issues no request.
 *
 * The api client is fully mocked (house pattern); a real QueryClientProvider
 * backs the hook's query so the react-query lifecycle is exercised for real.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { renderHook, waitFor, act, cleanup } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import type { ReactNode } from 'react';

vi.mock('../api/client', () => ({
  api: {
    pluginActions: vi.fn(),
  },
}));

import { api } from '../api/client';
import { usePluginActionCatalogs } from './usePluginActionCatalogs';
import type { CatalogEntry } from '../api/client';

const apiMock = api as unknown as { pluginActions: ReturnType<typeof vi.fn> };

const ACTION_A: CatalogEntry = { id: 'action-a', label: 'Action A' };
const ACTION_B: CatalogEntry = { id: 'action-b', label: 'Action B' };

function makeWrapper() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const wrapper = ({ children }: { children: ReactNode }) => (
    <QueryClientProvider client={qc}>{children}</QueryClientProvider>
  );
  return { qc, wrapper };
}

beforeEach(() => {
  apiMock.pluginActions.mockImplementation(async (pluginId: string) => ({
    pluginId,
    actions: pluginId === 'p1' ? [ACTION_A] : [ACTION_B],
  }));
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe('usePluginActionCatalogs — per-plugin map building', () => {
  it('calls api.pluginActions once per id and keys the results by pluginId', async () => {
    const { qc, wrapper } = makeWrapper();
    const { result } = renderHook(() => usePluginActionCatalogs(['p1', 'p2']), { wrapper });
    await waitFor(() => expect(result.current.catalogsQuery.data).toBeDefined());
    expect(apiMock.pluginActions).toHaveBeenCalledTimes(2);
    expect(apiMock.pluginActions).toHaveBeenCalledWith('p1');
    expect(apiMock.pluginActions).toHaveBeenCalledWith('p2');
    expect(result.current.catalogsQuery.data).toEqual({ p1: [ACTION_A], p2: [ACTION_B] });
    // Bare two-element key, exactly as Containers/Vms built it.
    expect(qc.getQueryData(['pluginActionCatalogs', 'p1|p2'])).toEqual({ p1: [ACTION_A], p2: [ACTION_B] });
  });

  it('issues no request and stays empty for an empty id list', async () => {
    const { wrapper } = makeWrapper();
    const { result } = renderHook(() => usePluginActionCatalogs([]), { wrapper });
    // Flush effects/microtasks; a disabled query must never fetch.
    await act(async () => {
      await Promise.resolve();
    });
    expect(apiMock.pluginActions).not.toHaveBeenCalled();
    expect(result.current.catalogsQuery.data).toBeUndefined();
    expect(result.current.hasAction('p1', 'action-a')).toBe(false);
  });
});

describe('usePluginActionCatalogs — hasAction lookup', () => {
  it('is true only for an actionId present in that plugin\'s catalog', async () => {
    const { wrapper } = makeWrapper();
    const { result } = renderHook(() => usePluginActionCatalogs(['p1', 'p2']), { wrapper });
    await waitFor(() => expect(result.current.catalogsQuery.data).toBeDefined());
    expect(result.current.hasAction('p1', 'action-a')).toBe(true);
    expect(result.current.hasAction('p1', 'action-b')).toBe(false);
    expect(result.current.hasAction('p2', 'action-b')).toBe(true);
    expect(result.current.hasAction('p2', 'action-a')).toBe(false);
    expect(result.current.hasAction('unknown', 'action-a')).toBe(false);
  });
});

describe('usePluginActionCatalogs — actionsOf', () => {
  it('returns the raw action list per plugin and undefined for unknown plugins', async () => {
    const { wrapper } = makeWrapper();
    const { result } = renderHook(() => usePluginActionCatalogs(['p1', 'p2']), { wrapper });
    await waitFor(() => expect(result.current.catalogsQuery.data).toBeDefined());
    expect(result.current.actionsOf('p1')).toEqual([ACTION_A]);
    expect(result.current.actionsOf('p2')).toEqual([ACTION_B]);
    expect(result.current.actionsOf('unknown')).toBeUndefined();
  });
});

describe('usePluginActionCatalogs — namespace option', () => {
  it('prefixes the query key with the namespace when one is given', async () => {
    const { qc, wrapper } = makeWrapper();
    const { result } = renderHook(() => usePluginActionCatalogs(['p1', 'p2'], 'storage'), { wrapper });
    await waitFor(() => expect(result.current.catalogsQuery.data).toBeDefined());
    // Three-element key, exactly as the eight namespaced pages built it.
    expect(qc.getQueryData(['pluginActionCatalogs', 'storage', 'p1|p2'])).toEqual({
      p1: [ACTION_A],
      p2: [ACTION_B],
    });
    // The bare two-element key must NOT be populated.
    expect(qc.getQueryData(['pluginActionCatalogs', 'p1|p2'])).toBeUndefined();
  });

  it('uses the bare two-element key when no namespace is given', async () => {
    const { qc, wrapper } = makeWrapper();
    const { result } = renderHook(() => usePluginActionCatalogs(['p1', 'p2']), { wrapper });
    await waitFor(() => expect(result.current.catalogsQuery.data).toBeDefined());
    expect(qc.getQueryData(['pluginActionCatalogs', 'p1|p2'])).toEqual({ p1: [ACTION_A], p2: [ACTION_B] });
    expect(qc.getQueryData(['pluginActionCatalogs', 'storage', 'p1|p2'])).toBeUndefined();
  });
});
