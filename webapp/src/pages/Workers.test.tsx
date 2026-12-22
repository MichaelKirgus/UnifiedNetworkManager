// @vitest-environment jsdom
/**
 * Page-level test for the Workers page Postgres tab — the Core | Tier-2 pool
 * toggle and the "Tier-2" chip that explains the empty tier-2 mirror shells on
 * the core instance. App shell + api client mocked, same pattern as
 * Routes.test.tsx; `can()` and `useTimeFormat()` degrade safely without
 * providers/seeds, so they are left real.
 */
import type { ReactNode } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import Workers from './Workers';
import type { PostgresStats, PostgresTableStat, SystemStatus } from '../api/client';

// --- Mock the app shell (Sidebar/TopBar/...) — tested elsewhere ---
vi.mock('../components/Layout', () => ({
  Layout: ({ children }: { children: ReactNode }) => <>{children}</>,
}));

// --- Partial mock of the api client (type imports are erased at compile) ---
vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  return {
    ...actual,
    api: {
      systemStatus: vi.fn(),
      systemSettings: vi.fn(),
    },
    ApiError: actual.ApiError,
  };
});

import { api } from '../api/client';
const apiMock = api as unknown as {
  systemStatus: ReturnType<typeof vi.fn>;
  systemSettings: ReturnType<typeof vi.fn>;
};

// --- Fixtures ---------------------------------------------------------------

const tbl = (
  name: string,
  approxRows: number,
  sizePretty: string,
  extra?: Partial<PostgresTableStat>
): PostgresTableStat => ({
  name,
  approxRows,
  totalSizeBytes: 1024,
  totalSizePretty: sizePretty,
  ...extra,
});

const basePg: Omit<PostgresStats, 'version' | 'databaseName' | 'databaseSizePretty' | 'tables'> = {
  maxConnections: 20,
  connectionsTotal: 52,
  connectionsActive: 7,
  connectionsIdle: 45,
  partitions: [],
  cacheHitRatio: 0.95,
  waitEvents: [],
  longRunningTransactions: [],
  tableBloat: [],
};

/** Core pool: `telemetry` is an empty mirror shell (chip target), `users` is real config. */
const corePg: PostgresStats = {
  ...basePg,
  version: 'PostgreSQL 19.0 (core fixture)',
  databaseName: 'unm',
  databaseSizePretty: '932 MB',
  tables: [tbl('telemetry', 0, '32 kB'), tbl('users', 4, '88 kB')],
};

/** Tier-2 pool: same database name, real telemetry rows. */
const tier2Pg: PostgresStats = {
  ...basePg,
  version: 'PostgreSQL 19.0 (tier-2 fixture)',
  databaseName: 'unm',
  databaseSizePretty: '347 GB',
  tables: [tbl('telemetry', 942, '56 kB')],
};

const statusWith = (postgres: PostgresStats): SystemStatus => ({
  instance: { hostname: 'test-host', pid: 1, uptimeSeconds: 3600, nodeVersion: 'v22.0.0' },
  workers: [],
  telemetry: {
    cyclesCompleted: 142,
    cyclesSkippedOverlap: 0,
    devicesPolledLastCycle: 55,
    assignmentsPolledLastCycle: 116,
  },
  events: [],
  postgres,
});

function renderPage() {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: 60_000 } },
  });
  return render(
    <QueryClientProvider client={queryClient}>
      <Workers />
    </QueryClientProvider>,
  );
}

async function openPostgresTab() {
  fireEvent.click(await screen.findByRole('tab', { name: /postgres/i }));
}

describe('Workers page — Postgres tab pool toggle + tier-2 mirror chip', () => {
  beforeAll(() => {
    if (!('ResizeObserver' in window)) {
      (window as any).ResizeObserver = class { observe() {} unobserve() {} disconnect() {} };
    }
    if (!('MutationObserver' in window)) {
      (window as any).MutationObserver = class {
        observe() {}
        disconnect() {}
        takeRecords() { return []; }
      };
    }
  });

  beforeEach(() => {
    apiMock.systemSettings.mockResolvedValue({});
  });

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it('toggles between pools and badges empty core mirrors (split mode)', async () => {
    apiMock.systemStatus.mockResolvedValue(statusWith({ ...corePg, telemetry: tier2Pg }));
    renderPage();
    await openPostgresTab();

    // Core view renders first...
    expect(await screen.findByText('PostgreSQL 19.0 (core fixture)')).toBeInTheDocument();
    expect(screen.getByText('total 932 MB')).toBeInTheDocument();

    // ...the toggle exists because the API ships a tier-2 snapshot...
    const tier2Toggle = screen.getByRole('tab', { name: 'Tier-2' });
    expect(screen.getByRole('tab', { name: 'Core' })).toBeInTheDocument();

    // ...the empty core `telemetry` shell is badged as a tier-2 mirror...
    expect(
      screen.getByTitle('Empty on core — data lives on the Tier-2 instance')
    ).toBeInTheDocument();

    // ...switching to Tier-2 renders the tier-2 pool's numbers instead.
    fireEvent.click(tier2Toggle);
    expect(await screen.findByText('total 347 GB')).toBeInTheDocument();
    expect(screen.queryByText('total 932 MB')).not.toBeInTheDocument();
    expect(screen.getByText('942')).toBeInTheDocument(); // tier-2 telemetry row count (<1000: locale-safe, no grouping)
    expect(screen.queryByText('PostgreSQL 19.0 (core fixture)')).not.toBeInTheDocument();
  });

  it('hides the toggle and renders core-only without a tier-2 snapshot (single-instance mode)', async () => {
    apiMock.systemStatus.mockResolvedValue(statusWith(corePg));
    renderPage();
    await openPostgresTab();

    expect(await screen.findByText('PostgreSQL 19.0 (core fixture)')).toBeInTheDocument();
    expect(screen.queryByRole('tab', { name: 'Tier-2' })).not.toBeInTheDocument();
    expect(screen.queryByRole('tab', { name: 'Core' })).not.toBeInTheDocument();
    expect(
      screen.queryByTitle('Empty on core — data lives on the Tier-2 instance')
    ).not.toBeInTheDocument();
    // Core tables still render — including the 0-row shell, unbadged.
    expect(screen.getByText('telemetry')).toBeInTheDocument();
  });
});
