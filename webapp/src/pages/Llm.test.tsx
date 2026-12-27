// @vitest-environment jsdom
import { describe, it, expect, vi, beforeAll, beforeEach, afterEach } from 'vitest';
import { render, screen, cleanup, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import type { ReactNode } from 'react';

import Llm from './Llm';
import { api, ApiError, type Device, type DeviceMonitoring } from '../api/client';
import { createAndExecutePlan, READONLY_MESSAGE } from '../executionMode';

// ---------------------------------------------------------------------------
// Module mocks
// ---------------------------------------------------------------------------

// Layout pulls in the whole app shell (sidebar, session state, execution-mode
// context); the page under test only needs its children passthrough.
vi.mock('../components/Layout', () => ({
  Layout: ({ children }: { children: ReactNode }) => <div>{children}</div>,
}));

// Keep the REAL ApiError class (the page branches on `instanceof ApiError`) but
// swap the api singleton for per-test vi.fn() stubs — same technique the Wifi /
// Radius page tests use.
vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  const apiMock = {
    devices: vi.fn(),
    pluginActions: vi.fn(),
    monitoring: vi.fn(),
    refreshDevices: vi.fn(),
    getPlan: vi.fn(),
  };
  return { ...actual, api: apiMock, ApiError: actual.ApiError };
});

// The shared createAndExecutePlan helper is mocked so dispatch assertions
// observe the exact (pluginId, actionId, steps, mode) tuple. The real
// READONLY_MESSAGE is preserved via importActual so the page and the test agree
// on the literal.
const modeState = vi.hoisted(() => ({ mode: 'execute' as 'execute' | 'plan' | 'readonly' }));
vi.mock('../executionMode', async () => {
  const actual = await vi.importActual<typeof import('../executionMode')>('../executionMode');
  return {
    ...actual,
    useExecutionMode: () => ({ mode: modeState.mode }),
    createAndExecutePlan: vi.fn(),
  };
});

const dispatchMock = vi.mocked(createAndExecutePlan);
const apiMock = api as unknown as {
  devices: ReturnType<typeof vi.fn>;
  pluginActions: ReturnType<typeof vi.fn>;
  monitoring: ReturnType<typeof vi.fn>;
  refreshDevices: ReturnType<typeof vi.fn>;
  getPlan: ReturnType<typeof vi.fn>;
};

// ---------------------------------------------------------------------------
// Fixtures — mirror the REAL shapes (Device.plugins: DevicePluginAssignment[],
// DeviceMonitoring.snapshots: PluginTelemetrySnapshot[]) and the Task-4
// descriptor columns. vendorRuleId (the deployment's model_info.id) is carried
// DISTINCTLY from the display id (litellmModelId), per the toggle contract.
// ---------------------------------------------------------------------------

const LITELLM_ACTIONS = [
  { id: 'llm.test_connection', label: 'Test connection', riskLevel: 'write' },
  { id: 'llm.deployment.toggle', label: 'Toggle deployment', riskLevel: 'write' },
];

const llmDevice: Device = {
  id: 'dev-1',
  name: 'llm-proxy-01',
  vendor: 'litellm',
  deviceTypes: ['llm-gateway'],
  tags: [],
  managementAddress: '10.0.0.50',
  status: 'ok',
  plugins: [
    {
      id: 'asg-1',
      deviceId: 'dev-1',
      pluginId: 'litellm',
      isPrimary: true,
      createdAt: '2026-12-01T00:00:00Z',
      pluginName: 'LiteLLM',
    },
  ],
};

// A device whose plugin advertises NO llm actions — must not render a section.
const nonLlmDevice: Device = {
  id: 'dev-2',
  name: 'opnsense-fw-01',
  vendor: 'opnsense',
  deviceTypes: ['firewall'],
  tags: [],
  managementAddress: '10.0.0.2',
  status: 'ok',
  plugins: [
    {
      id: 'asg-2',
      deviceId: 'dev-2',
      pluginId: 'opnsense',
      isPrimary: true,
      createdAt: '2026-12-01T00:00:00Z',
      pluginName: 'OPNsense',
    },
  ],
};

const llmMonitoring: DeviceMonitoring = {
  deviceId: 'dev-1',
  health: 'ok',
  snapshots: [
    {
      pluginId: 'litellm',
      collectedAt: '2026-12-20T00:00:00Z',
      health: 'ok',
      metrics: {
        'llm.proxyHealth': 'healthy — db postgres (readiness)',
        'llm.deployments': [
          {
            modelGroup: 'default',
            litellmModelId: 'demo-model',
            apiBase: 'http://backend-1.local:4000/v1',
            provider: 'openai',
            state: 'active',
            healthy: true,
            responseTimeMs: 120,
            vendorRuleId: 'dep-1',
          },
          {
            modelGroup: 'default',
            litellmModelId: 'backup-model',
            apiBase: 'http://backend-2.local:4000/v1',
 provider: 'openai',
            state: 'blocked',
            healthy: false,
            responseTimeMs: null,
            vendorRuleId: 'dep-2',
          },
        ],
        'llm.keys': [
          { keyAlias: 'prod-key', status: 'active', spendUsd: 1.25, modelCount: 3, expiresAt: null },
        ],
        'llm.modelGroups': [
          { modelGroup: 'default', deploymentCount: 2, healthyCount: 1 },
        ],
        'llm.requests24h': 1234,
        'llm.tokensToday': 56789,
        'llm.errorsToday': 2,
        'llm.spendToday': 0.42,
        'llm.activeKeys': 1,
        'llm.usage': [
          {
            modelGroup: 'default',
            requests: 10,
            promptTokens: 1000,
            completionTokens: 500,
            totalTokens: 1500,
            spendUsd: 0.25,
            lastUsedAt: '2026-12-20T00:00:00Z',
          },
        ],
        'llm.recentRequests': [
          {
            time: '2026-12-20T00:00:01Z',
            model: 'demo-model',
            status: 'success',
            totalTokens: 150,
            spendUsd: 0.01,
            durationMs: 120,
            keyAlias: 'prod-key',
            error: '',
          },
          {
            time: '2026-12-20T00:00:02Z',
            model: 'demo-model',
            status: 'failure',
            totalTokens: 0,
            spendUsd: 0,
            durationMs: 999,
            keyAlias: 'prod-key',
            error: 'upstream 500',
          },
        ],
      },
    },
  ],
};

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

beforeAll(() => {
  vi.stubGlobal('ResizeObserver', class { observe() {} unobserve() {} disconnect() {} });
  vi.stubGlobal('MutationObserver', class { observe() {} unobserve() {} disconnect() {} });
});

beforeEach(() => {
  modeState.mode = 'execute';
  vi.spyOn(window, 'confirm').mockReturnValue(true);
  dispatchMock.mockReset();
  dispatchMock.mockResolvedValue('plan-1');
  apiMock.devices.mockResolvedValue([llmDevice]);
  apiMock.pluginActions.mockImplementation(async (pluginId: string) =>
    pluginId === 'litellm' ? { pluginId, actions: LITELLM_ACTIONS } : { pluginId, actions: [] },
  );
  apiMock.monitoring.mockResolvedValue(llmMonitoring);
  apiMock.refreshDevices.mockResolvedValue([]);
  apiMock.getPlan.mockResolvedValue({ id: 'plan-1', status: 'running' });
});

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

function renderPage() {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: 60_000 } },
  });
  return render(
    <QueryClientProvider client={queryClient}>
      <Llm />
    </QueryClientProvider>,
  );
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

describe('Llm page', () => {
  it('renders a section per LLM device with proxy health + deployments table', async () => {
    renderPage();
    // Device section renders (DeviceChip shows the device name).
    expect(await screen.findByText('llm-proxy-01')).toBeInTheDocument();
    // Proxy health line from the llm.proxyHealth metric.
    expect(await screen.findByText(/db postgres/)).toBeInTheDocument();
    // Deployment rows + the read-only keys table. 'demo-model' / 'prod-key'
    // also appear in the recent-requests table (same fixture data) — count
    // them there instead of a single match.
    expect(screen.getAllByText('demo-model').length).toBeGreaterThan(0);
    expect(screen.getByText('backup-model')).toBeInTheDocument();
    expect(screen.getAllByText('prod-key').length).toBeGreaterThan(0);
  });

  it('excludes devices whose plugin catalog lacks the llm action ids', async () => {
    apiMock.devices.mockResolvedValue([llmDevice, nonLlmDevice]);
    renderPage();
    expect(await screen.findByText('llm-proxy-01')).toBeInTheDocument();
    // The opnsense device's catalog is empty → no section for it.
    expect(screen.queryByText('opnsense-fw-01')).not.toBeInTheDocument();
  });

  it('Test button dispatches llm.test_connection with {model} from the row', async () => {
    const user = userEvent.setup();
    renderPage();
    await user.click(await screen.findByRole('button', { name: 'Test demo-model' }));
    await waitFor(() =>
      expect(dispatchMock).toHaveBeenCalledWith(
        'litellm',
        'llm.test_connection',
        [{ deviceId: 'dev-1', input: { model: 'demo-model' } }],
        'execute',
      ),
    );
  });

  it('Block dispatches llm.deployment.toggle {vendorRuleId, enabled: false}; Unblock uses enabled: true', async () => {
    const user = userEvent.setup();
    renderPage();
    // Active row (demo-model, vendorRuleId dep-1) → Block → enabled: false.
    await user.click(await screen.findByRole('button', { name: 'Block demo-model' }));
    await waitFor(() =>
      expect(dispatchMock).toHaveBeenCalledWith(
        'litellm',
        'llm.deployment.toggle',
        [{ deviceId: 'dev-1', input: { vendorRuleId: 'dep-1', enabled: false } }],
        'execute',
      ),
    );
    dispatchMock.mockClear();
    // Blocked row (backup-model, vendorRuleId dep-2) → Unblock → enabled: true.
    await user.click(screen.getByRole('button', { name: 'Unblock backup-model' }));
    await waitFor(() =>
      expect(dispatchMock).toHaveBeenCalledWith(
        'litellm',
        'llm.deployment.toggle',
        [{ deviceId: 'dev-1', input: { vendorRuleId: 'dep-2', enabled: true } }],
        'execute',
      ),
    );
  });

  it('readonly mode disables the buttons and shows READONLY_MESSAGE', async () => {
    modeState.mode = 'readonly';
    renderPage();
    expect(await screen.findByText(READONLY_MESSAGE)).toBeInTheDocument();
    // Wait for the device sections (async queries) before asserting the buttons.
    expect(await screen.findByRole('button', { name: 'Test demo-model' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'Block demo-model' })).toBeDisabled();
  });

  it('plan mode saves the plan without executing; execute mode executes', async () => {
    const user = userEvent.setup();
    // Plan mode: createAndExecutePlan is called with mode 'plan' and the page
    // surfaces a "saved as a plan" notice carrying the plan id (no execution).
    modeState.mode = 'plan';
    renderPage();
    await user.click(await screen.findByRole('button', { name: 'Test demo-model' }));
    await waitFor(() =>
      expect(dispatchMock).toHaveBeenCalledWith(
        'litellm',
        'llm.test_connection',
        [{ deviceId: 'dev-1', input: { model: 'demo-model' } }],
        'plan',
      ),
    );
    const notice = await screen.findByText(/saved as a plan/i);
    expect(notice.textContent).toContain('plan-1');
    cleanup();

    // Execute mode: createAndExecutePlan is called with mode 'execute'.
    dispatchMock.mockClear();
    modeState.mode = 'execute';
    renderPage();
    await user.click(await screen.findByRole('button', { name: 'Test demo-model' }));
    await waitFor(() =>
      expect(dispatchMock).toHaveBeenCalledWith(
        'litellm',
        'llm.test_connection',
        [{ deviceId: 'dev-1', input: { model: 'demo-model' } }],
        'execute',
      ),
    );
  });

  it('403 from the API surfaces the server error message (llm:write missing)', async () => {
    const user = userEvent.setup();
    dispatchMock.mockRejectedValueOnce(new ApiError('Forbidden: requires llm:write permission', 403));
    renderPage();
    await user.click(await screen.findByRole('button', { name: 'Test demo-model' }));
    expect(await screen.findByText(/llm:write permission/)).toBeInTheDocument();
  });

  it('renders the token-usage table + recent-requests log with headline chips', async () => {
    renderPage();
    expect(await screen.findByText('llm-proxy-01')).toBeInTheDocument();
    // Headline chips — the same numbers the device overview's Metrics column shows.
    expect(screen.getByText('1,234')).toBeInTheDocument(); // requests24h
    expect(screen.getByText('56,789')).toBeInTheDocument(); // tokensToday
    // Usage table row: per-model token flow.
    expect(screen.getByText('1,500')).toBeInTheDocument(); // totalTokens
    // Recent requests: the failure row's error snippet is visible.
    expect(screen.getByText('upstream 500')).toBeInTheDocument();
  });

  it('empty state when no device advertises the llm actions', async () => {
    // A device exists, but its plugin catalog advertises no llm actions.
    apiMock.pluginActions.mockImplementation(async (pluginId: string) => ({ pluginId, actions: [] }));
    renderPage();
    expect(await screen.findByText(/No LLM gateway devices/)).toBeInTheDocument();
  });
});
