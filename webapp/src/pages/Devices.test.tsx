// @vitest-environment jsdom
/**
 * Devices page tab-bar test — covers the Devices / Device-groups merge:
 * default tab, tab switching, the ?tab=groups deep link (the old /groups
 * redirect target), permission gating of each tab (users with groups:read but
 * no devices:read are pinned to the groups tab), and the per-tab actions
 * (Register Device / New group → DeviceGroupsPanel handle).
 *
 * Permission gating uses the real `can()` — localStorage is set the same way
 * the login flow does — not a mocked permission store.
 */
import { type ReactNode } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import Devices from './Devices';
import type { DeviceGroup } from '../api/client';

const PERMISSIONS_KEY = 'unm:permissions';

vi.mock('../components/Layout', () => ({
  Layout: ({ children, actions }: { children: ReactNode; actions?: ReactNode }) => (
    <div>
      {actions}
      {children}
    </div>
  ),
}));

vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  const fn = () => vi.fn();
  const apiMock: Record<string, ReturnType<typeof vi.fn>> = {
    devices: fn(),
    groups: fn(),
    sites: fn(),
    plugins: fn(),
    layers: fn(),
    createGroup: fn(),
    updateGroup: fn(),
    setGroupMembers: fn(),
    deleteGroup: fn(),
  };
  // Bracket form: the literal "secrets: <value>" pattern gets mangled by tooling.
  apiMock['secrets'] = fn();
  return {
    ...actual,
    api: apiMock,
    ApiError: actual.ApiError,
  };
});

import { api } from '../api/client';
const apiMock = api as unknown as {
  [K in 'devices' | 'groups' | 'sites' | 'plugins' | 'secrets' | 'layers' | 'createGroup' | 'updateGroup' | 'setGroupMembers' | 'deleteGroup']: ReturnType<typeof vi.fn>
};

// --- Test data -------------------------------------------------------------

const group: DeviceGroup = {
  id: 'grp-1',
  name: 'test-grp',
  description: 'HA-critical pair',
  siteId: 'site-1',
  siteName: 'HQ',
  sourceDeviceId: 'dev-a',
  sourceDeviceName: 'device-a',
  memberCount: 2,
  createdAt: '2026-12-04T00:00:00Z',
  members: [
    { id: 'dev-a', name: 'device-a', vendor: 'generic', status: 'ok', managementAddress: '10.0.0.1' },
    { id: 'dev-b', name: 'device-b', vendor: 'generic', status: 'ok', managementAddress: '10.0.0.2' },
  ],
};

function defaultApiMocks() {
  apiMock.devices.mockResolvedValue([]);
  apiMock.groups.mockResolvedValue([group]);
  apiMock.sites.mockResolvedValue([]);
  apiMock.plugins.mockResolvedValue([]);
  apiMock.secrets.mockResolvedValue([]);
  apiMock.layers.mockResolvedValue([]);
  apiMock.createGroup.mockResolvedValue(group);
  apiMock.updateGroup.mockResolvedValue(group);
  apiMock.setGroupMembers.mockResolvedValue(group);
  apiMock.deleteGroup.mockResolvedValue(undefined);
}

function renderPage(initialEntries: string[] = ['/devices']) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: 60_000 }, mutations: { retry: false } },
  });
  return render(
    <MemoryRouter initialEntries={initialEntries}>
      <QueryClientProvider client={queryClient}>
        <Devices />
      </QueryClientProvider>
    </MemoryRouter>,
  );
}

describe('Devices page — Devices / Device-groups tabs', () => {
  beforeAll(() => {
    if (!('ResizeObserver' in window)) {
      (window as any).ResizeObserver = class { observe() {} unobserve() {} disconnect() {} };
    }
  });

  beforeEach(() => {
    localStorage.clear();
    localStorage.setItem(PERMISSIONS_KEY, JSON.stringify(['devices:read', 'groups:read']));
    defaultApiMocks();
  });

  afterEach(() => {
    cleanup();
    localStorage.clear();
    vi.clearAllMocks();
  });

  it('defaults to the Devices tab and switches to the Device groups tab', async () => {
    const user = userEvent.setup();
    renderPage();

    // Devices tab active by default; its content rendered.
    expect(screen.getByRole('tab', { name: /^Devices/ })).toHaveAttribute('aria-selected', 'true');
    expect(await screen.findByText('No devices registered yet.')).toBeInTheDocument();

    await user.click(screen.getByRole('tab', { name: /Device groups/ }));

    // Groups panel mounted with the fixture group.
    expect(await screen.findByText('test-grp')).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: /Device groups/ })).toHaveAttribute('aria-selected', 'true');
  });

  it('opens the Device groups tab from the ?tab=groups deep link (old /groups redirect)', async () => {
    renderPage(['/devices?tab=groups']);

    expect(await screen.findByText('test-grp')).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: /Device groups/ })).toHaveAttribute('aria-selected', 'true');
    // Devices content not rendered.
    expect(screen.queryByText('No devices registered yet.')).not.toBeInTheDocument();
  });

  it('pins groups-only users (groups:read without devices:read) to the Device groups tab', async () => {
    localStorage.setItem(PERMISSIONS_KEY, JSON.stringify(['groups:read']));
    renderPage();

    expect(await screen.findByText('test-grp')).toBeInTheDocument();
    expect(screen.getByRole('tab', { name: /Device groups/ })).toHaveAttribute('aria-selected', 'true');
    // No Devices tab, no devices content, no Register Device action.
    expect(screen.queryByRole('tab', { name: /^Devices/ })).not.toBeInTheDocument();
    expect(screen.queryByText('No devices registered yet.')).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Register Device/ })).not.toBeInTheDocument();
  });

  it('hides the Device groups tab without groups:read', async () => {
    localStorage.setItem(PERMISSIONS_KEY, JSON.stringify(['devices:read']));
    renderPage();

    expect(await screen.findByText('No devices registered yet.')).toBeInTheDocument();
    expect(screen.queryByRole('tab', { name: /Device groups/ })).not.toBeInTheDocument();
    expect(screen.getByRole('tab', { name: /^Devices/ })).toHaveAttribute('aria-selected', 'true');
  });

  it('shows the New group action on the groups tab and opens the create form via the panel handle', async () => {
    const user = userEvent.setup();
    localStorage.setItem(PERMISSIONS_KEY, JSON.stringify(['devices:read', 'groups:read', 'groups:write']));
    renderPage();

    await screen.findByText('No devices registered yet.');
    await user.click(screen.getByRole('tab', { name: /Device groups/ }));
    await screen.findByText('test-grp');

    // Groups tab: New group present, Register Device gone.
    expect(screen.queryByRole('button', { name: /Register Device/ })).not.toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'New group' }));

    // The panel's inline create-form opened (wired through the imperative handle).
    expect(await screen.findByRole('button', { name: 'Create group' })).toBeInTheDocument();
  });

  it('shows the Register Device action with devices:write on the devices tab', async () => {
    localStorage.setItem(PERMISSIONS_KEY, JSON.stringify(['devices:read', 'devices:write', 'groups:read']));
    renderPage();

    expect(await screen.findByRole('button', { name: /Register Device/ })).toBeInTheDocument();
  });
});