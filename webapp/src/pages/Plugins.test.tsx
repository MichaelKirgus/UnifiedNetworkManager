// @vitest-environment jsdom
/**
 * Page-level test for the Plugins page. Layout is mocked to a bare div (the app
 * chrome needs router/auth context a page test doesn't), and the api client is
 * mocked the way Applications.test.tsx does — importActual spread so the
 * page's type-only imports keep resolving. DataTable reads the global
 * page-size options via useQuery(['me']), so `me` is mocked too.
 *
 * Scaffolding (plan 2026-12-22-plugins-page-metrics-columns Task 1): pins the
 * catalog table as it renders today. Behavioral tests (strip removal, metric
 * columns) extend this file in later tasks.
 */
import { type ReactNode } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import Plugins from './Plugins';
import type { Plugin } from '../api/client';

vi.mock('../components/Layout', () => ({
  Layout: ({ children }: { children: ReactNode }) => <div>{children}</div>,
}));

vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  return {
    ...actual,
    api: {
      plugins: vi.fn(),
      pluginSelfMetrics: vi.fn(),
      // Task 5: registry removal (DELETE /plugins/:id).
      deletePlugin: vi.fn(),
      // DataTable reads the global page-size options via useQuery(['me']).
      me: vi.fn().mockResolvedValue({}),
    },
    ApiError: actual.ApiError,
  };
});

import { api } from '../api/client';

const pluginsMock = api.plugins as unknown as ReturnType<typeof vi.fn>;
const selfMetricsMock = api.pluginSelfMetrics as unknown as ReturnType<typeof vi.fn>;
const deletePluginMock = api.deletePlugin as unknown as ReturnType<typeof vi.fn>;

/** Online plugin — seen within the 5-minute window, declares metrics. */
const onlinePlugin: Plugin = {
  id: 'npm-plugin',
  name: 'NPM Plugin',
  version: '1.0.0',
  buildTag: null,
  vendors: ['nginxproxymanager'],
  capabilities: ['monitoring', 'configuration'],
  endpoint: 'https://npm-plugin.internal:4080',
  authType: 'mtls',
  declaredMetricCount: 5,
  lastSeenAt: new Date().toISOString(),
  tlsLive: false,
};

/** Offline plugin — last seen long ago, no declared metrics. */
const offlinePlugin: Plugin = {
  id: 'old-plugin',
  name: 'Old Plugin',
  version: '0.9.0',
  buildTag: 'release-0.9',
  vendors: ['example'],
  capabilities: ['inventory'],
  endpoint: 'https://old-plugin.internal:4080',
  authType: 'mtls',
  declaredMetricCount: null,
  lastSeenAt: '2020-01-01T00:00:00.000Z',
  tlsLive: false,
};

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const utils = render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <Plugins />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return { ...utils, qc };
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

/** A full self-metrics sample (every field non-null) for strip/column rendering. */
const fullSample = {
  id: 'sample-1',
  pluginId: 'npm-plugin',
  uptimeSeconds: 7325,
  heapUsedBytes: 45 * 1024 * 1024,
  heapTotalBytes: 128 * 1024 * 1024,
  rssBytes: 96 * 1024 * 1024,
  cpuPercent: 42,
  eventLoopLagMs: 3,
  inFlight: 2,
  lastPollMs: 120,
  errorRatePercent: 1.5,
  emittedMetricsCount: 4,
  logQueueDepth: 0,
  sampledAt: '2026-12-22T20:00:00.000Z',
};

/** Second online plugin — different CPU value so sorting is observable. */
const secondPlugin: Plugin = {
  id: 'second-plugin',
  name: 'Second Plugin',
  version: '2.0.0',
  buildTag: null,
  vendors: ['example'],
  capabilities: ['monitoring'],
  endpoint: 'https://second-plugin.internal:4080',
  authType: 'mtls',
  declaredMetricCount: 3,
  lastSeenAt: new Date().toISOString(),
  tlsLive: false,
};

/** Per-plugin sample (same shape as fullSample, distinct CPU + pluginId). */
const sampleFor = (pluginId: string, cpu: number) => ({
  pluginId,
  latest: { ...fullSample, id: `sample-${pluginId}`, pluginId, cpuPercent: cpu },
  history: [] as unknown[],
});

describe('Plugins page — metric columns (Task 3)', () => {
  it('renders every metric as a sortable column with per-row values', async () => {
    pluginsMock.mockResolvedValue([secondPlugin, onlinePlugin, offlinePlugin]);
    selfMetricsMock.mockImplementation((id: string) =>
      Promise.resolve(sampleFor(id, id === 'npm-plugin' ? 42 : 90)),
    );
    const { qc } = renderPage();
    await screen.findByText('NPM Plugin');
    await waitFor(() => expect(qc.isFetching()).toBe(0));

    // All ten metric columns present; the old declared-count column folded away.
    for (const h of ['CPU', 'Heap', 'RSS', 'Lag', 'In-flight', 'Last poll', 'Errors (20)', 'Metrics emitted', 'Log queue', 'Uptime']) {
      expect(screen.getByRole('columnheader', { name: h })).toBeInTheDocument();
    }
    expect(screen.queryByRole('columnheader', { name: 'Metrics' })).not.toBeInTheDocument();

    // Online values, scoped to the NPM row (column-scoped via closest('tr')).
    const npmRow = screen.getByText('NPM Plugin').closest('tr') as HTMLElement;
    expect(within(npmRow).getByText('42%')).toBeInTheDocument();
    expect(within(npmRow).getByText('45.0 MB')).toBeInTheDocument(); // heap
    expect(within(npmRow).getByText('96.0 MB')).toBeInTheDocument(); // rss
    expect(within(npmRow).getByText('3 ms')).toBeInTheDocument(); // lag
    expect(within(npmRow).getByText('120 ms')).toBeInTheDocument(); // last poll
    expect(within(npmRow).getByText('1.5%')).toBeInTheDocument(); // errors
    expect(within(npmRow).getByText('2h 2m')).toBeInTheDocument(); // uptime (formatUptime: h m)
    expect(within(npmRow).getByText('4/5')).toBeInTheDocument(); // emitted x/y

    // Offline row: every metric cell is a dash (10 columns), and the metrics
    // endpoint is never called for it.
    const oldRow = screen.getByText('Old Plugin').closest('tr') as HTMLElement;
    expect(within(oldRow).getAllByText('—').length).toBeGreaterThanOrEqual(10);
    expect(selfMetricsMock).toHaveBeenCalledTimes(2); // only the two online plugins
    expect(selfMetricsMock).toHaveBeenCalledWith('npm-plugin');
    expect(selfMetricsMock).toHaveBeenCalledWith('second-plugin');
    expect(selfMetricsMock).not.toHaveBeenCalledWith('old-plugin');
  });

  it('sorts by CPU: ascending puts 42% before 90%, descending flips it back', async () => {
    pluginsMock.mockResolvedValue([secondPlugin, onlinePlugin, offlinePlugin]);
    selfMetricsMock.mockImplementation((id: string) =>
      Promise.resolve(sampleFor(id, id === 'npm-plugin' ? 42 : 90)),
    );
    const { qc } = renderPage();
    await screen.findByText('NPM Plugin');
    await waitFor(() => expect(qc.isFetching()).toBe(0));

    const firstDataRow = () => (screen.getAllByRole('row')[1]?.textContent ?? '');
    // Default (unsorted) order: Second (cpu 90) first.
    expect(firstDataRow()).toContain('Second Plugin');

    fireEvent.click(screen.getByRole('button', { name: 'CPU' }));
    await waitFor(() => expect(firstDataRow()).toContain('NPM Plugin')); // 42 before 90

    fireEvent.click(screen.getByRole('button', { name: 'CPU' }));
    await waitFor(() => expect(firstDataRow()).toContain('Second Plugin')); // flipped back
  });
});

describe('Plugins page — polish & edge states (Task 4)', () => {
  it('Refresh button reloads the registry and self-metrics', async () => {
    pluginsMock.mockResolvedValue([onlinePlugin, offlinePlugin]);
    selfMetricsMock.mockResolvedValue({ pluginId: 'npm-plugin', latest: fullSample, history: [fullSample] });
    const { qc } = renderPage();
    await screen.findByText('NPM Plugin');
    await waitFor(() => expect(qc.isFetching()).toBe(0));
    expect(pluginsMock).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByRole('button', { name: 'Refresh' }));
    await waitFor(() => expect(pluginsMock).toHaveBeenCalledTimes(2));
    // The online plugin's metrics query was invalidated and refetched too.
    await waitFor(() => expect(selfMetricsMock.mock.calls.length).toBeGreaterThanOrEqual(2));
  });

  it('all-offline fleet: table renders, zero metrics fetches', async () => {
    pluginsMock.mockResolvedValue([offlinePlugin, { ...offlinePlugin, id: 'old-2', name: 'Older Plugin' }]);
    const { qc } = renderPage();
    await screen.findByText('Old Plugin');
    await waitFor(() => expect(qc.isFetching()).toBe(0));

    expect(screen.getByText('Older Plugin')).toBeInTheDocument();
    expect(selfMetricsMock).not.toHaveBeenCalled();
    const row = screen.getByText('Old Plugin').closest('tr') as HTMLElement;
    expect(within(row).getAllByText('—').length).toBeGreaterThanOrEqual(10);
  });

  it('a failing metrics query dashes only its own row', async () => {
    pluginsMock.mockResolvedValue([secondPlugin, onlinePlugin]);
    selfMetricsMock.mockImplementation((id: string) =>
      id === 'npm-plugin' ? Promise.reject(new Error('metrics boom')) : Promise.resolve(sampleFor(id, 90)),
    );
    const { qc } = renderPage();
    await screen.findByText('NPM Plugin');
    await waitFor(() => expect(qc.isFetching()).toBe(0));

    const npmRow = screen.getByText('NPM Plugin').closest('tr') as HTMLElement;
    expect(within(npmRow).getAllByText('—').length).toBeGreaterThanOrEqual(10);
    // Every dash in the failing row carries the error message as its title.
    expect(screen.getAllByTitle('metrics boom').length).toBeGreaterThanOrEqual(10);
    // Sibling row unaffected.
    const secondRow = screen.getByText('Second Plugin').closest('tr') as HTMLElement;
    expect(within(secondRow).getByText('90%')).toBeInTheDocument();
  });

  it('null fields in a sample render as dashes', async () => {
    pluginsMock.mockResolvedValue([onlinePlugin]);
    selfMetricsMock.mockResolvedValue({
      pluginId: 'npm-plugin',
      latest: { ...fullSample, cpuPercent: null, logQueueDepth: null },
      history: [],
    });
    const { qc } = renderPage();
    await screen.findByText('NPM Plugin');
    await waitFor(() => expect(qc.isFetching()).toBe(0));

    const row = screen.getByText('NPM Plugin').closest('tr') as HTMLElement;
    // Null CPU + Log queue dash; the populated Heap cell still renders.
    expect(within(row).getByText('45.0 MB')).toBeInTheDocument();
    expect(within(row).getAllByText('—').length).toBeGreaterThanOrEqual(2);
  });

  it('empty registry shows the empty message', async () => {
    pluginsMock.mockResolvedValue([]);
    renderPage();
    await screen.findByText('No plugins discovered yet.');
  });
});

describe('Plugins page — self-metrics strip removed (Task 2)', () => {
  it('renders no per-row metrics strip (no strip labels, no empty-state sub-row)', async () => {
    pluginsMock.mockResolvedValue([onlinePlugin, offlinePlugin]);
    selfMetricsMock.mockResolvedValue({ pluginId: 'npm-plugin', latest: fullSample, history: [fullSample] });

    const { qc } = renderPage();

    // Data-dependent first wait (rule 4).
    await screen.findByText('NPM Plugin');
    // Wait until EVERY query has settled (plugins list + per-row metrics).
    // Asserting absence before the metrics query resolves would pass vacuously
    // while the strip still shows its loading state — the race this waits out.
    await waitFor(() => expect(qc.isFetching()).toBe(0));
    expect(screen.getByText('Old Plugin')).toBeInTheDocument();

    // The strip's signature label must not render anywhere (it lived in the
    // full-width detail row under each plugin row; it is NOT a column name).
    expect(screen.queryByText('Metrics/poll')).not.toBeInTheDocument();
    // The strip's empty state must not render either.
    expect(screen.queryByText(/No self-metrics yet/)).not.toBeInTheDocument();
    // Structurally: exactly header + 2 data rows — the strip used to add a
    // full-width detail row under every plugin row.
    expect(screen.getAllByRole('row')).toHaveLength(3);
  });
});

describe('Plugins page (scaffolding)', () => {
  it('renders both plugins and the catalog column headers', async () => {
    pluginsMock.mockResolvedValue([onlinePlugin, offlinePlugin]);
    selfMetricsMock.mockResolvedValue({ pluginId: 'npm-plugin', latest: null, history: [] });

    renderPage();

    // First wait targets data-dependent content (rule: never unconditional chrome).
    await screen.findByText('NPM Plugin');
    expect(screen.getByText('Old Plugin')).toBeInTheDocument();

    // Catalog columns as they render after the metrics-columns restructure.
    for (const header of ['Name', 'ID', 'Version', 'Build', 'Vendors', 'Capabilities', 'CPU', 'Heap', 'RSS', 'Lag', 'In-flight', 'Last poll', 'Errors (20)', 'Metrics emitted', 'Log queue', 'Uptime', 'Endpoint', 'Status', 'Actions']) {
      expect(screen.getByRole('columnheader', { name: header })).toBeInTheDocument();
    }
  });
});

describe('Plugins page — remove + stale badge (Task 5)', () => {
  const PERMISSIONS_KEY = 'unm:permissions';

  beforeEach(() => {
    localStorage.clear();
  });

  afterEach(() => {
    localStorage.clear();
  });

  it('renders the delete button DISABLED (never hidden) without plugins:delete', async () => {
    // Ruling 1 supersedes the brief's Step-4 'hidden' wording: the control is
    // rendered but disabled, so operators can see what they lack.
    localStorage.setItem(PERMISSIONS_KEY, JSON.stringify(['plugins:read']));
    pluginsMock.mockResolvedValue([onlinePlugin, offlinePlugin]);
    selfMetricsMock.mockResolvedValue({ pluginId: 'npm-plugin', latest: null, history: [] });
    renderPage();
    await screen.findByText('NPM Plugin');

    const btn = screen.getByRole('button', { name: 'Delete NPM Plugin' });
    expect(btn).toBeInTheDocument();
    expect(btn).toBeDisabled();
  });

  it('marks a plugin stale once lastSeenAt is older than 14 days', async () => {
    pluginsMock.mockResolvedValue([onlinePlugin, offlinePlugin]);
    selfMetricsMock.mockResolvedValue({ pluginId: 'npm-plugin', latest: null, history: [] });
    renderPage();
    await screen.findByText('NPM Plugin');

    // old-plugin was last seen in 2020 — far beyond the 14-day window.
    const oldRow = screen.getByText('Old Plugin').closest('tr') as HTMLElement;
    expect(within(oldRow).getByText('stale')).toBeInTheDocument();
    // The freshly-seen plugin carries no badge.
    const npmRow = screen.getByText('NPM Plugin').closest('tr') as HTMLElement;
    expect(within(npmRow).queryByText('stale')).not.toBeInTheDocument();
  });

  it('asks for confirmation (warn: stop the plugin first) before calling the API', async () => {
    localStorage.setItem(PERMISSIONS_KEY, JSON.stringify(['plugins:read', 'plugins:delete']));
    pluginsMock.mockResolvedValue([onlinePlugin]);
    selfMetricsMock.mockResolvedValue({ pluginId: 'npm-plugin', latest: null, history: [] });
    deletePluginMock.mockResolvedValue({
      ok: true,
      purgedPermissions: [],
      removedDeviceAssignments: 0,
      removedSettings: 0,
    });
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(false);

    renderPage();
    await screen.findByText('NPM Plugin');
    const btn = screen.getByRole('button', { name: 'Delete NPM Plugin' });
    expect(btn).toBeEnabled();

    // Declined confirm → no API call; the warning must mention stopping first.
    fireEvent.click(btn);
    expect(confirmSpy).toHaveBeenCalledTimes(1);
    expect(String(confirmSpy.mock.calls[0]?.[0])).toMatch(/stop/i);
    expect(deletePluginMock).not.toHaveBeenCalled();

    // Accepted confirm → the delete call fires with the plugin id.
    confirmSpy.mockReturnValue(true);
    fireEvent.click(btn);
    await waitFor(() => expect(deletePluginMock).toHaveBeenCalledWith('npm-plugin'));
    confirmSpy.mockRestore();
  });
});
