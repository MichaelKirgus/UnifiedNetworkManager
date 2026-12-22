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
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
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
      // DataTable reads the global page-size options via useQuery(['me']).
      me: vi.fn().mockResolvedValue({}),
    },
    ApiError: actual.ApiError,
  };
});

import { api } from '../api/client';

const pluginsMock = api.plugins as unknown as ReturnType<typeof vi.fn>;
const selfMetricsMock = api.pluginSelfMetrics as unknown as ReturnType<typeof vi.fn>;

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

    // The strip's signature labels must not render anywhere (they lived in the
    // full-width detail row under each plugin row).
    expect(screen.queryByText('Log queue')).not.toBeInTheDocument();
    expect(screen.queryByText('In-flight')).not.toBeInTheDocument();
    expect(screen.queryByText('Metrics/poll')).not.toBeInTheDocument();
    // The strip's empty state must not render either.
    expect(screen.queryByText(/No self-metrics yet/)).not.toBeInTheDocument();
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

    // Catalog columns as they render today.
    for (const header of ['Name', 'ID', 'Version', 'Build', 'Vendors', 'Capabilities', 'Metrics', 'Endpoint', 'Status', 'Actions']) {
      expect(screen.getByRole('columnheader', { name: header })).toBeInTheDocument();
    }
  });
});