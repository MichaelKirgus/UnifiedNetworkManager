// @vitest-environment jsdom
/**
 * Page-level test for the Routes page — the routes table plus the Gateway
 * Groups section (membership tiers with per-member health, appliance-joined
 * at collection time) and its empty state. App shell mocked away, same as
 * Firewall.test.tsx.
 */
import type { ReactNode } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import Routes from './Routes';
import type { GatewayGroupRow } from '../api/client';

// --- Mock the app shell (Sidebar/TopBar/...) — those are tested elsewhere ---
vi.mock('../components/Layout', () => ({
  Layout: ({ children }: { children: ReactNode }) => <>{children}</>,
}));

// --- Partial mock of the api client (type imports are erased at compile) ---
vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  const apiMock = {
    routes: vi.fn(),
    getGatewayGroups: vi.fn(),
  };
  return {
    ...actual,
    api: apiMock,
    ApiError: actual.ApiError,
  };
});

import { api } from '../api/client';
const apiMock = api as unknown as {
  routes: ReturnType<typeof vi.fn>;
  getGatewayGroups: ReturnType<typeof vi.fn>;
};

// --- Test data --------------------------------------------------------------

const groupRow: GatewayGroupRow = {
  deviceId: 'dev-1',
  pluginId: 'opnsense',
  name: 'V6_GROUP',
  trigger: 'down',
  poolopts: '',
  descr: 'IPv6 failover',
  tiers: [
    [{ name: 'GW_A', tier: 0, status: 'online', loss: 0, delay: 9.2, statusTranslated: 'Online', label: 'success' }],
    [{ name: 'GW_B', tier: 1, status: '', loss: null, delay: null, statusTranslated: 'Disabled or inactive', label: 'danger' }],
  ],
  collectedAt: '2026-12-16T00:00:00Z',
  deviceName: 'fw-1',
  managementAddress: '10.0.0.1',
  siteName: null,
  pluginName: 'OPNsense',
};

function renderPage() {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: 60_000 } },
  });
  return render(
    <QueryClientProvider client={queryClient}>
      <Routes />
    </QueryClientProvider>,
  );
}

describe('Routes page — Gateway Groups section', () => {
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
    apiMock.routes.mockResolvedValue([]);
    apiMock.getGatewayGroups.mockResolvedValue([groupRow]);
  });

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it('renders the Gateway Groups section with member health', async () => {
    renderPage();

    // Wait for the groups query to resolve — the section header renders
    // unconditionally, the rows arrive with the query data.
    expect(await screen.findByText('V6_GROUP')).toBeInTheDocument();

    // Section header...
    expect(screen.getByText('Gateway Groups')).toBeInTheDocument();
    // ...group identity + trigger...
    expect(screen.getByText('down')).toBeInTheDocument();
    // ...both tier members with their names and health verdicts visible.
    expect(screen.getByText('GW_A')).toBeInTheDocument();
    expect(screen.getByText('Online')).toBeInTheDocument();
    expect(screen.getByText('GW_B')).toBeInTheDocument();
    expect(screen.getByText('Disabled or inactive')).toBeInTheDocument();
  });

  it('renders an empty state when no gateway groups are collected', async () => {
    apiMock.getGatewayGroups.mockResolvedValue([]);
    renderPage();

    expect(await screen.findByText(/No gateway groups collected yet/i)).toBeInTheDocument();
  });
});