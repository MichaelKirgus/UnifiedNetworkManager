// @vitest-environment jsdom
/**
 * RED tests for the device-detail tab restructure — plan 2026-12-30-device-detail-tabs,
 * Task 1 of 4. These tests pin the contract for the five tabs (overview / metrics /
 * diagnostics / logs / config) that Task 2 will introduce to DeviceDetail.
 *
 * They FAIL against the current single-scroll page on purpose: DeviceDetail renders
 * no role="tablist" today, so every getByRole('tab', …) throws. That is the intended
 * RED state — do not "fix" these tests until Task 2 lands the tab bar.
 *
 * Deliberate deviations from the literal brief test list, all made to preserve the
 * RED contract (every test must fail because the tabs do not exist):
 * - Tests 4 & 7 additionally assert the Overview tab is present and selected first.
 *   As pure absence assertions they would PASS against the current tab-less page.
 * - Tests 3 & 6 assert the Config tab before awaiting 'ether1': the page does not
 *   call api.deviceState today, so an ether1-first order would fail RED with a
 *   text-timeout instead of the "no tabs" reason.
 * - Test 9 switches to the Logs tab before asserting the search placeholder: the
 *   current page renders the logs table inline once logs:read is seeded, so a bare
 *   placeholder assertion would pass in RED.
 * - Test 6 waits on the data-gated header line (vendor · types · model) instead of
 *   '10.99.0.1', which the Config tab hides once tab exclusivity lands.
 */
import type { ReactNode } from 'react';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import DeviceDetail from './DeviceDetail';
import { api } from '../api/client';
import type {
  Device,
  DeviceMonitoring,
  DevicePluginAssignment,
  DeviceState,
  LogPagedResponse,
  Plugin,
} from '../api/client';

// ---------------------------------------------------------------------------
// Module mocks (house pattern: Devices.test.tsx / Storage.test.tsx)
// ---------------------------------------------------------------------------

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
  const apiMock = {
    // The 16 methods DeviceDetail.tsx calls today (grep-verified).
    addDeviceIp: vi.fn(),
    addDevicePlugin: vi.fn(),
    cloneDevice: vi.fn(),
    deleteDevice: vi.fn(),
    deviceTelemetry: vi.fn(),
    devices: vi.fn(),
    logs: vi.fn(),
    monitoring: vi.fn(),
    pluginMetrics: vi.fn(),
    plugins: vi.fn(),
    refreshDevices: vi.fn(),
    removeDeviceIp: vi.fn(),
    removeDevicePlugin: vi.fn(),
    secrets: vi.fn(),
    setPrimaryPlugin: vi.fn(),
    updateDevice: vi.fn(),
    // Task 2 will add these to the page; declared early so the mock surface is
    // stable (declaring extra methods is harmless).
    deviceState: vi.fn(),
    pluginActions: vi.fn(),
    // Transitive: DataTable -> useTablePageSizes -> useQuery(['me'], api.me).
    me: vi.fn(),
  };
  return { ...actual, api: apiMock, ApiError: actual.ApiError };
});

type ApiMockKey =
  | 'addDeviceIp'
  | 'addDevicePlugin'
  | 'cloneDevice'
  | 'deleteDevice'
  | 'deviceState'
  | 'deviceTelemetry'
  | 'devices'
  | 'logs'
  | 'me'
  | 'monitoring'
  | 'pluginActions'
  | 'pluginMetrics'
  | 'plugins'
  | 'refreshDevices'
  | 'removeDeviceIp'
  | 'removeDevicePlugin'
  | 'secrets'
  | 'setPrimaryPlugin'
  | 'updateDevice';

const apiMock = api as unknown as { [K in ApiMockKey]: ReturnType<typeof vi.fn> };

// ---------------------------------------------------------------------------
// Fixtures — values verbatim from the brief; field names completed against the
// api/client interfaces. Every asserted marker is unique across all regions the
// page can render; asserted numbers stay under 1000 (locale grouping).
// ---------------------------------------------------------------------------

const routerosAsg: DevicePluginAssignment = {
  id: 'asg-1',
  deviceId: 'dev-1',
  pluginId: 'routeros',
  pluginName: 'RouterOS',
  isPrimary: true,
  pluginOnline: true,
  pluginCapabilities: ['deviceState'],
  createdAt: '2026-12-30T00:00:00Z',
  secretLabel: null,
  credentialSlots: [],
  effectiveCapabilities: [{ name: 'deviceState', effective: true, reasons: [] }],
};

const snmpAsg: DevicePluginAssignment = {
  id: 'asg-2',
  deviceId: 'dev-1',
  pluginId: 'snmp',
  pluginName: 'SNMP',
  isPrimary: false,
  pluginOnline: false,
  pluginCapabilities: ['diagnostics'],
  createdAt: '2026-12-30T00:00:00Z',
  secretLabel: null,
  credentialSlots: [],
  effectiveCapabilities: [],
};

const deviceRow: Device = {
  id: 'dev-1',
  name: 'core-sw-01',
  vendor: 'Mikrotik',
  deviceTypes: ['switch'],
  tags: [],
  // Only rendered inside the Console/Filesystem dialog subtitles (gated off by
  // the base fixture), so it can never collide with the asserted IP markers.
  managementAddress: '10.36.3.1',
  status: 'up',
  model: 'CCR2004',
  enabled: true,
  ips: [
    { id: 'ip-1', address: '10.36.3.1', isPrimary: true },
    { id: 'ip-2', address: '10.99.0.1', isPrimary: false },
  ],
  plugins: [routerosAsg, snmpAsg],
};

// Variant with no config capability anywhere: every field that could carry
// 'deviceState' is overridden on the assignments (a spread variant would
// otherwise inherit the base capabilities). The catalog fallback is overridden
// in the tests that use this fixture.
const noConfigDevice: Device = {
  ...deviceRow,
  plugins: [
    { ...routerosAsg, pluginCapabilities: [], effectiveCapabilities: [] },
    { ...snmpAsg },
  ],
};

const pluginsCatalog: Plugin[] = [
  {
    id: 'routeros',
    name: 'RouterOS',
    version: '7.15',
    vendors: ['Mikrotik'],
    capabilities: ['deviceState'],
    endpoint: '/plugins/routeros',
    authType: 'password',
  },
  {
    id: 'snmp',
    name: 'SNMP',
    version: '1.0',
    vendors: [],
    capabilities: ['diagnostics'],
    endpoint: '/plugins/snmp',
    authType: 'community',
  },
];

const pluginsCatalogNoDeviceState: Plugin[] = [
  {
    id: 'routeros',
    name: 'RouterOS',
    version: '7.15',
    vendors: ['Mikrotik'],
    capabilities: ['telemetry'],
    endpoint: '/plugins/routeros',
    authType: 'password',
  },
  {
    id: 'snmp',
    name: 'SNMP',
    version: '1.0',
    vendors: [],
    capabilities: ['diagnostics'],
    endpoint: '/plugins/snmp',
    authType: 'community',
  },
];

const monitoringResp: DeviceMonitoring = {
  deviceId: 'dev-1',
  health: 'ok',
  healthReasons: [],
  snapshots: [
    {
      pluginId: 'routeros',
      health: 'ok',
      collectedAt: '2026-12-30T10:00:00Z',
      metrics: { 'system.cpuLoad': 0.42 },
      metricDescriptors: [
        {
          key: 'system.cpuLoad',
          group: 'System',
          label: 'CPU load',
          visualization: 'gauge',
          type: 'number',
        },
      ],
    },
  ],
};

const telemetryResp = { deviceId: 'dev-1', history: [] };

const logsResp: LogPagedResponse = { rows: [], total: 0, page: 1, pageSize: 25 };

const stateResp: DeviceState = {
  deviceId: 'dev-1',
  pluginId: 'routeros',
  state: {
    collectedAt: '2026-12-30T10:00:00Z',
    sections: [
      {
        id: 'ports',
        label: 'Ports',
        kind: 'table',
        items: [
          { key: 'ether1', title: 'ether1', fields: { speed: '1G' }, status: 'up', actions: [] },
        ],
      },
    ],
  },
};

const actionsResp = { pluginId: 'routeros', actions: [] };

// tablePageSizeOptions is parsed as a comma-separated string at runtime
// (parseTablePageSizeOptions); the TS intersection says number[] but vitest
// does not typecheck mock resolved values, and the logs DataTable passes an
// explicit serverPagination, so this branch is inert in these tests.
const meResp = { effectivePermissions: [], tablePageSizeOptions: '25,50,100' };

function defaultApiMocks() {
  apiMock.devices.mockResolvedValue([deviceRow]);
  apiMock.monitoring.mockResolvedValue(monitoringResp);
  apiMock.deviceTelemetry.mockResolvedValue(telemetryResp);
  apiMock.plugins.mockResolvedValue(pluginsCatalog);
  apiMock.secrets.mockResolvedValue([]);
  apiMock.logs.mockResolvedValue(logsResp);
  apiMock.me.mockResolvedValue(meResp);
  apiMock.pluginMetrics.mockResolvedValue({ pluginId: 'routeros', metrics: [] });
  apiMock.deviceState.mockResolvedValue(stateResp);
  apiMock.pluginActions.mockResolvedValue(actionsResp);
}

// ---------------------------------------------------------------------------
// Harness (verbatim from the brief)
// ---------------------------------------------------------------------------

function renderPage(initialEntries: string[] = ['/devices/dev-1']) {
  return render(
    <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
      <MemoryRouter initialEntries={initialEntries}>
        <Routes>
          <Route path="/devices/:deviceId" element={<DeviceDetail />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------

beforeAll(() => {
  // Insurance only — nothing in the base fixture's render graph uses it
  // (ConsoleDialog/DialogShell are gated off), but Devices.test.tsx stubs it.
  if (!('ResizeObserver' in window)) {
    (window as any).ResizeObserver = class {
      observe() {}
      unobserve() {}
      disconnect() {}
    };
  }
});

beforeEach(() => {
  localStorage.removeItem('unm:permissions');
  defaultApiMocks();
});

afterEach(() => {
  cleanup();
  localStorage.removeItem('unm:permissions');
});

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('DeviceDetail tabs', () => {
  it('renders Overview by default with identity, plugins and IPs', async () => {
    renderPage();
    // Data-dependent wait first (house rule): the IP row only renders after
    // api.devices resolves.
    await screen.findByText('10.99.0.1');
    expect(screen.getByRole('tab', { name: 'Overview' })).toHaveAttribute('aria-selected', 'true');
    // Reviewer Minor #1: the base fixture's snmp assignment carries the
    // 'diagnostics' capability, so the Diagnostics tab must resolve here too.
    expect(screen.getByRole('tab', { name: 'Diagnostics' })).toBeInTheDocument();
    expect(screen.getByText('Firmware version')).toBeInTheDocument();
    expect(screen.getByText('IP addresses')).toBeInTheDocument();
    expect(screen.queryByText('CPU load')).not.toBeInTheDocument();
    expect(screen.queryByRole('tab', { name: /Logs/ })).not.toBeInTheDocument();
  });

  it('switches to Metrics and shows the metric grid, hiding Overview content', async () => {
    renderPage();
    await screen.findByText('10.99.0.1');
    await userEvent.click(screen.getByRole('tab', { name: 'Metrics' }));
    expect(await screen.findByText('CPU load')).toBeInTheDocument();
    expect(screen.queryByText('Firmware version')).not.toBeInTheDocument();
    expect(screen.queryByText('10.99.0.1')).not.toBeInTheDocument();
  });

  it('shows the Config tab for a config-capable device and renders device-state sections', async () => {
    renderPage();
    await screen.findByText('10.99.0.1');
    // Tab click asserted BEFORE the ether1 await: the page never calls
    // api.deviceState today, so ether1-first would fail with a timeout.
    await userEvent.click(screen.getByRole('tab', { name: 'Config' }));
    expect(await screen.findByText('ether1')).toBeInTheDocument();
    expect(screen.queryByText('Firmware version')).not.toBeInTheDocument();
  });

  it('hides the Config tab when no assigned plugin has deviceState', async () => {
    apiMock.devices.mockResolvedValue([noConfigDevice]);
    apiMock.plugins.mockResolvedValue(pluginsCatalogNoDeviceState);
    renderPage();
    await screen.findByText('10.99.0.1');
    // RED contract: the tab bar must be asserted to exist first — as a pure
    // absence assertion this test would pass against the current tab-less page.
    expect(screen.getByRole('tab', { name: 'Overview' })).toHaveAttribute('aria-selected', 'true');
    expect(screen.queryByRole('tab', { name: /Config/ })).not.toBeInTheDocument();
  });

  it('shows the Logs tab when logs:read is present and hides it without', async () => {
    localStorage.setItem('unm:permissions', JSON.stringify(['logs:read']));
    const first = renderPage();
    await screen.findByText('10.99.0.1');
    expect(screen.getByRole('tab', { name: /Logs/ })).toBeInTheDocument();
    first.unmount();

    localStorage.removeItem('unm:permissions');
    renderPage();
    await screen.findByText('10.99.0.1');
    expect(screen.queryByRole('tab', { name: /Logs/ })).not.toBeInTheDocument();
  });

  it('deep link ?tab=config opens the Config tab', async () => {
    renderPage(['/devices/dev-1?tab=config']);
    // Data wait on the header line (vendor · types · model), which renders
    // once the device resolves and stays visible when the Config tab is
    // active — unlike '10.99.0.1', which the Config tab hides.
    await screen.findByText(/Mikrotik/);
    expect(screen.getByRole('tab', { name: 'Config' })).toHaveAttribute('aria-selected', 'true');
    expect(await screen.findByText('ether1')).toBeInTheDocument();
  });

  it('falls back to Overview for ?tab=config when the device has no config capability', async () => {
    apiMock.devices.mockResolvedValue([noConfigDevice]);
    apiMock.plugins.mockResolvedValue(pluginsCatalogNoDeviceState);
    renderPage(['/devices/dev-1?tab=config']);
    await screen.findByText('10.99.0.1');
    // RED contract: tab-bar assertion first (see test 4).
    expect(screen.getByRole('tab', { name: 'Overview' })).toHaveAttribute('aria-selected', 'true');
    expect(screen.getByText('Firmware version')).toBeInTheDocument();
    expect(screen.queryByRole('tab', { name: /Config/ })).not.toBeInTheDocument();
  });

  it('chrome survives tab switches', async () => {
    renderPage();
    await screen.findByText('10.99.0.1');
    expect(screen.getByRole('link', { name: /Back to devices/ })).toBeInTheDocument();
    await userEvent.click(screen.getByRole('tab', { name: 'Metrics' }));
    expect(screen.getByRole('link', { name: /Back to devices/ })).toBeInTheDocument();
    await userEvent.click(screen.getByRole('tab', { name: 'Overview' }));
    expect(await screen.findByText('Firmware version')).toBeInTheDocument();
  });

  it('keeps the logs storageKey byte-identical', async () => {
    localStorage.setItem('unm:permissions', JSON.stringify(['logs:read']));
    renderPage();
    await screen.findByText('10.99.0.1');
    // Must be written as a tab switch: the current page renders the logs table
    // inline once logs:read is seeded, so a bare placeholder assertion would
    // pass in RED. The storageKey ('device-detail-logs') is structural — this
    // test pins that the logs table still mounts inside the tab.
    await userEvent.click(screen.getByRole('tab', { name: /Logs/ }));
    // Step-3 marker guidance (source-first, applied after verifying no source
    // change can render the original marker): with the fixture's empty logs
    // page the DataTable renders its compact empty card — no toolbar — so the
    // 'Search logs…' placeholder never mounts. Pin the same "logs table mounted
    // inside the tab" intent with a string the component actually renders
    // (unique across the page).
    expect(await screen.findByText(/No log entries for this device in the selected range/)).toBeInTheDocument();
  });
});
