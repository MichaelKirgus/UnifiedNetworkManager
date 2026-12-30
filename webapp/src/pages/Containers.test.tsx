// @vitest-environment jsdom
import type { ReactNode } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render, screen, cleanup } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import Containers from './Containers';
import { ExecutionModeProvider } from '../executionMode';

vi.mock('../components/Layout', () => ({
  Layout: ({ children }: { children: ReactNode }) => <>{children}</>,
}));

// --- Partial mock of the api client (type imports are erased at compile) ---
// Method list enumerated from the page's `api.*` call sites + the hooks it
// uses (usePlanTracking → getPlan/refreshDevices, executionMode →
// createPlan/addPlanStepsBulk/executePlan/getPlan).
vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  const apiMock = {
    containers: vi.fn(),
    devices: vi.fn(),
    plugins: vi.fn(),
    pluginActions: vi.fn(),
    deviceProbe: vi.fn(),
    executePluginAction: vi.fn(),
    refreshDevices: vi.fn(),
    getPlan: vi.fn(),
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

import { api, type ContainerRow, type DockerImageRow } from '../api/client';
const apiMock = api as unknown as {
  [K in 'containers' | 'devices' | 'plugins' | 'pluginActions' | 'deviceProbe' | 'executePluginAction' | 'refreshDevices' | 'getPlan' | 'createPlan' | 'addPlanStepsBulk' | 'executePlan']: ReturnType<typeof vi.fn>
};

// --- Fixtures (values under 1000 — no locale grouping separators) ---
const appRow: ContainerRow = {
  deviceId: 'dev-ts', pluginId: 'truenas', name: 'myapp', state: 'RUNNING',
  image: 'nginx:1.27', collectedAt: '2026-12-30T00:00:00Z',
  deviceName: 'nas01', managementAddress: '10.0.0.5', pluginName: 'TrueNAS',
};
const imageRow: DockerImageRow = {
  deviceId: 'dev-ts', pluginId: 'truenas', name: 'ghcr.io/test/app-image:2.1',
  sizeBytes: 900, dangling: false, collectedAt: '2026-12-30T00:00:00Z',
  deviceName: 'nas01', managementAddress: '10.0.0.5', pluginName: 'TrueNAS',
};

beforeEach(() => {
  apiMock.containers.mockResolvedValue({ containers: [appRow], images: [imageRow] });
  apiMock.devices.mockResolvedValue([]);
  apiMock.plugins.mockResolvedValue([]);
  apiMock.pluginActions.mockResolvedValue({ actions: [] });
  apiMock.deviceProbe.mockResolvedValue({ metrics: {}, collectedAt: '2026-12-30T00:00:00Z' });
  apiMock.executePluginAction.mockResolvedValue({ details: {} });
  apiMock.getPlan.mockResolvedValue({ id: 1, steps: [], status: 'ready' });
  apiMock.refreshDevices.mockResolvedValue(undefined);
});

function renderPage() {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: 60_000 }, mutations: { retry: false } },
  });
  return render(
    // MemoryRouter — the page calls useNavigate() unconditionally (Create app).
    <MemoryRouter>
      <ExecutionModeProvider>
        <QueryClientProvider client={queryClient}>
          <Containers />
        </QueryClientProvider>
      </ExecutionModeProvider>
    </MemoryRouter>,
  );
}

describe('Containers page — Containers / Images tabs', () => {
  afterEach(cleanup);

  it('defaults to the Containers tab: app rows visible, images table absent', async () => {
    renderPage();
    await screen.findByText('myapp'); // data-dependent first (house rule)
    expect(screen.getByRole('tab', { name: /Containers/ })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByRole('tab', { name: /Images/ })).toHaveAttribute('aria-selected', 'false');
    expect(screen.queryByPlaceholderText('Search images…')).not.toBeInTheDocument();
  });

  it('switches to Images: image rows appear, container table unmounts, page chrome survives', async () => {
    renderPage();
    await screen.findByText('myapp');
    await userEvent.click(screen.getByRole('tab', { name: /Images/ }));
    await screen.findByPlaceholderText('Search images…');
    expect(screen.getByText('ghcr.io/test/app-image')).toBeInTheDocument();
    expect(screen.queryByPlaceholderText('Search containers…')).not.toBeInTheDocument();
    // Summary strip lives above the tabs — it survives the switch:
    expect(screen.getByText(/1 image/)).toBeInTheDocument();
  });

  it('switching back to Containers restores the app table', async () => {
    renderPage();
    await screen.findByText('myapp');
    await userEvent.click(screen.getByRole('tab', { name: /Images/ }));
    await screen.findByPlaceholderText('Search images…');
    await userEvent.click(screen.getByRole('tab', { name: /Containers/ }));
    await screen.findByPlaceholderText('Search containers…');
    expect(screen.getByText('myapp')).toBeInTheDocument();
  });

  it('offers the Pull image action on the Images tab only', async () => {
    apiMock.devices.mockResolvedValue([
      { id: 'dev-ts', name: 'nas01', plugins: [{ pluginId: 'truenas', pluginName: 'TrueNAS' }] },
    ]);
    apiMock.pluginActions.mockResolvedValue({ actions: [{ id: 'images.pull', label: 'Pull image' }] });
    renderPage();
    await screen.findByText('myapp');
    expect(screen.queryByRole('button', { name: /Pull image/ })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('tab', { name: /Images/ }));
    await screen.findByPlaceholderText('Search images…');
    expect(screen.getByRole('button', { name: /Pull image/ })).toBeInTheDocument();
  });
});