// @vitest-environment jsdom
import type { ReactNode } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, cleanup } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import Storage from './Storage';
import { ExecutionModeProvider } from '../executionMode';

vi.mock('../components/Layout', () => ({
  Layout: ({ children }: { children: ReactNode }) => <>{children}</>,
}));

// --- Partial mock of the api client (type imports are erased at compile) ---
vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  const apiMock = {
    storage: vi.fn(),
    pluginActions: vi.fn(),
    plugins: vi.fn(),
    getPlan: vi.fn(),
    refreshDevices: vi.fn(),
    createPlan: vi.fn(),
    addPlanStepsBulk: vi.fn(),
    executePlan: vi.fn(),
  };
  return {
    ...actual,
    api: apiMock,
    ApiError: actual.ApiError,
  };
});

import { api, type StorageDiskRow, type StorageFilesystemRow } from '../api/client';
const apiMock = api as unknown as {
  [K in 'storage' | 'pluginActions' | 'plugins' | 'getPlan' | 'refreshDevices' | 'createPlan' | 'addPlanStepsBulk' | 'executePlan']: ReturnType<typeof vi.fn>
};

// --- Fixtures (values under 1000 — no locale grouping separators) ---
const poolRow: StorageFilesystemRow = {
  deviceId: 'dev-ts', pluginId: 'truenas', name: 'tank', type: 'zfs-pool',
  mountpoint: '/tank', sizeBytes: 900, usedBytes: 300, freeBytes: 600,
  status: 'ONLINE', parent: null, collectedAt: '2026-12-28T00:00:00Z',
  deviceName: 'nas01', managementAddress: '10.0.0.5', pluginName: 'TrueNAS',
};
const diskRow: StorageDiskRow = {
  deviceId: 'dev-ts', pluginId: 'truenas', name: 'sda', model: 'TESTDISK',
  serial: 'SN000001', capacityBytes: 900, rotationRate: 'ssd', health: 'healthy',
  poolName: null, collectedAt: '2026-12-28T00:00:00Z',
  deviceName: 'nas01', managementAddress: '10.0.0.5', pluginName: 'TrueNAS',
};

beforeEach(() => {
  apiMock.storage.mockResolvedValue({ filesystems: [poolRow], disks: [diskRow] });
  apiMock.pluginActions.mockResolvedValue({ actions: [] });
  apiMock.plugins.mockResolvedValue([]);
  apiMock.getPlan.mockResolvedValue({ id: 1, steps: [], status: 'ready' });
  apiMock.refreshDevices.mockResolvedValue(undefined);
});

function renderPage() {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: 60_000 }, mutations: { retry: false } },
  });
  return render(
    <ExecutionModeProvider>
      <QueryClientProvider client={queryClient}>
        <Storage />
      </QueryClientProvider>
    </ExecutionModeProvider>,
  );
}

describe('Storage page — Logical / Physical tabs', () => {
  afterEach(cleanup);

  it('defaults to the Logical tab: filesystem rows visible, disk table absent', async () => {
    renderPage();
    await screen.findByText('tank'); // data-dependent first (house rule)
    expect(screen.getByRole('tab', { name: /Logical/ })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByRole('tab', { name: /Physical/ })).toHaveAttribute('aria-selected', 'false');
    expect(screen.queryByPlaceholderText('Search disks…')).not.toBeInTheDocument();
  });

  it('switches to Physical: disk rows appear, filesystem table unmounts, page chrome survives', async () => {
    renderPage();
    await screen.findByText('tank');
    await userEvent.click(screen.getByRole('tab', { name: /Physical/ }));
    await screen.findByPlaceholderText('Search disks…');
    expect(screen.getByText('sda')).toBeInTheDocument();
    expect(screen.queryByPlaceholderText('Search filesystems…')).not.toBeInTheDocument();
    // Summary strip lives above the tabs — it survives the switch:
    expect(screen.getByText(/used of/)).toBeInTheDocument();
  });

  it('switching back to Logical restores the filesystem table', async () => {
    renderPage();
    await screen.findByText('tank');
    await userEvent.click(screen.getByRole('tab', { name: /Physical/ }));
    await screen.findByPlaceholderText('Search disks…');
    await userEvent.click(screen.getByRole('tab', { name: /Logical/ }));
    await screen.findByPlaceholderText('Search filesystems…');
    expect(screen.getByText('tank')).toBeInTheDocument();
  });
});
