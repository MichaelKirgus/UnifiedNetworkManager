// @vitest-environment jsdom
/**
 * DeviceHealthTab — the Device Detail Health tab (device-health-catalog Task 8).
 *
 * Mocking style follows DeviceGroupsPanel.test.tsx: the ../api/client module is
 * mocked with vi.fn() methods (spread-actual keeps the real types available).
 * The component takes `canWrite` as a prop (DeviceDetail passes its
 * devices:write flag), so the read-only test drives it directly instead of
 * the permissions store.
 */
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  const apiMock = {
    deviceHealth: vi.fn(),
    setHealthOverride: vi.fn(),
    deleteHealthOverride: vi.fn(),
  };
  return { ...actual, api: apiMock, ApiError: actual.ApiError };
});

import { api } from '../api/client';
import type { Device, DeviceHealthAssignmentView, DeviceHealthResponse } from '../api/client';
import DeviceHealthTab from './DeviceHealthTab';

const apiMock = api as unknown as {
  deviceHealth: ReturnType<typeof vi.fn>;
  setHealthOverride: ReturnType<typeof vi.fn>;
  deleteHealthOverride: ReturnType<typeof vi.fn>;
};

// Timestamps are computed once at module load; the stale threshold (2 × the
// 60 s poll window) has minutes of margin, so real timers are fine.
const NOW = Date.now();
const FRESH = new Date(NOW - 30_000).toISOString(); // within the 2×60 s window
const STALE = new Date(NOW - 5 * 60_000).toISOString(); // beyond it

const device: Device = {
  id: 'dev-1',
  name: 'nas-01',
  vendor: 'truenas',
  deviceTypes: ['nas'],
  tags: [],
  managementAddress: '10.0.0.10',
  status: 'ok',
  pollIntervalMs: 60_000,
};

const baseAssignment: DeviceHealthAssignmentView = {
  pluginId: 'plug-1',
  pluginName: 'TrueNAS',
  catalog: [
    { id: 'pool-state', label: 'Pool state', description: 'ZFS pool health', defaultSeverity: 'critical' },
    { id: 'scrub-age', label: 'Scrub age', defaultSeverity: 'warning' },
    // 'alerts' intentionally has no observation row → Current renders "—".
    { id: 'alerts', label: 'Appliance alerts', defaultSeverity: 'warning' },
  ],
  checks: [
    { checkId: 'pool-state', status: 'critical', message: 'Pool DATA is FAULTED', observedAt: FRESH },
    { checkId: 'scrub-age', status: 'warning', message: 'Scrub is 95 days old', observedAt: FRESH },
  ],
  latestSnapshot: null,
  effective: {
    health: 'critical',
    reasons: [{ severity: 'critical', message: 'Pool DATA is FAULTED', checkId: 'pool-state' }],
  },
  overrides: [],
  uncategorized: [],
};

function makeResponse(patch: Partial<DeviceHealthAssignmentView> = {}): DeviceHealthResponse {
  return { deviceId: 'dev-1', assignments: [{ ...baseAssignment, ...patch }] };
}

function renderTab(opts: { canWrite?: boolean; response?: DeviceHealthResponse; device?: Device } = {}) {
  apiMock.deviceHealth.mockResolvedValue(opts.response ?? makeResponse());
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: 60_000 }, mutations: { retry: false } },
  });
  return render(
    <QueryClientProvider client={queryClient}>
      <DeviceHealthTab device={opts.device ?? device} canWrite={opts.canWrite ?? true} />
    </QueryClientProvider>,
  );
}

beforeAll(() => {
  // jsdom lacks ResizeObserver; the house test setup doesn't polyfill it.
  if (!(globalThis as Record<string, unknown>).ResizeObserver) {
    (globalThis as Record<string, unknown>).ResizeObserver = class {
      observe() {}
      unobserve() {}
      disconnect() {}
    };
  }
});

beforeEach(() => {
  vi.clearAllMocks();
});

afterEach(() => {
  cleanup();
});

describe('DeviceHealthTab', () => {
  it('renders catalog rows with default severity chips', async () => {
    renderTab();
    expect(await screen.findByText('Pool state')).toBeInTheDocument();
    const poolRow = screen.getByText('Pool state').closest('tr')!;
    expect(within(poolRow).getByText('critical')).toBeInTheDocument();
    const scrubRow = screen.getByText('Scrub age').closest('tr')!;
    expect(within(scrubRow).getByText('warning')).toBeInTheDocument();
    // A check with no observation renders "—" in the Current column.
    const alertsRow = screen.getByText('Appliance alerts').closest('tr')!;
    expect(within(alertsRow).getByText('—')).toBeInTheDocument();
    // The check id renders alongside the label.
    expect(poolRow).toHaveTextContent('pool-state');
  });

  it('override select PUTs { pluginId, checkId, action: "ignore" } on change', async () => {
    const user = userEvent.setup();
    renderTab();
    const select = await screen.findByLabelText('Override for Pool state');
    await user.selectOptions(select, 'ignore');
    await waitFor(() =>
      expect(apiMock.setHealthOverride).toHaveBeenCalledWith('dev-1', {
        pluginId: 'plug-1',
        checkId: 'pool-state',
        action: 'ignore',
      }),
    );
  });

  it('severity option PUTs action "severity" with the chosen severityOverride', async () => {
    const user = userEvent.setup();
    renderTab();
    const select = await screen.findByLabelText('Override for Scrub age');
    await user.selectOptions(select, 'severity:critical');
    // A severity choice opens the note + Save step (ignore is save-on-change).
    const note = await screen.findByLabelText('Note for Scrub age');
    await user.type(note, 'Escalated during the incident review');
    await user.click(screen.getByRole('button', { name: 'Save' }));
    await waitFor(() =>
      expect(apiMock.setHealthOverride).toHaveBeenCalledWith('dev-1', {
        pluginId: 'plug-1',
        checkId: 'scrub-age',
        action: 'severity',
        severityOverride: 'critical',
        note: 'Escalated during the incident review',
      }),
    );
  });

  it('remove chip DELETEs the override', async () => {
    const user = userEvent.setup();
    renderTab({
      response: makeResponse({
        overrides: [
          {
            id: 'ovr-1',
            deviceId: 'dev-1',
            pluginId: 'plug-1',
            checkId: 'pool-state',
            matchPattern: null,
            action: 'ignore',
            severityOverride: null,
            enabled: true,
            note: 'False alarm during the failover drill',
            createdAt: FRESH,
            updatedAt: FRESH,
          },
        ],
      }),
    });
    // The active ignore override renders as a chip with a remove ✕.
    expect(await screen.findByText('Ignored')).toBeInTheDocument();
    const row = screen.getByText('Ignored').closest('tr')!;
    await user.click(within(row).getByRole('button', { name: 'Remove override for Pool state' }));
    await waitFor(() => expect(apiMock.deleteHealthOverride).toHaveBeenCalledWith('dev-1', 'ovr-1'));
  });

  it('Mute… bridge pre-fills the pattern from the reason message', async () => {
    const user = userEvent.setup();
    const message = 'SMB share not responding';
    renderTab({
      response: makeResponse({
        catalog: [],
        checks: [],
        effective: { health: 'warning', reasons: [{ severity: 'warning', message }] },
        uncategorized: [{ severity: 'warning', message }],
      }),
    });
    await user.click(await screen.findByRole('button', { name: 'Mute…' }));
    const pattern = await screen.findByLabelText(/Pattern for/);
    expect(pattern).toHaveValue(message);
    // The operator edits the pattern (adds the wildcard) and confirms.
    await user.clear(pattern);
    await user.type(pattern, `${message}*`);
    await user.click(screen.getByRole('button', { name: 'Mute' }));
    await waitFor(() =>
      expect(apiMock.setHealthOverride).toHaveBeenCalledWith('dev-1', {
        pluginId: 'plug-1',
        checkId: null,
        matchPattern: `${message}*`,
        action: 'ignore',
      }),
    );
  });

  it('plugin-wide mute PUTs a checkId-null, matchPattern-null rule', async () => {
    const user = userEvent.setup();
    renderTab({
      response: makeResponse({
        uncategorized: [{ severity: 'critical', message: 'Controller A firmware mismatch' }],
        effective: {
          health: 'critical',
          reasons: [{ severity: 'critical', message: 'Controller A firmware mismatch' }],
        },
      }),
    });
    await user.click(await screen.findByRole('button', { name: 'Mute all conditions from this plugin' }));
    await waitFor(() =>
      expect(apiMock.setHealthOverride).toHaveBeenCalledWith('dev-1', {
        pluginId: 'plug-1',
        checkId: null,
        matchPattern: null,
        action: 'ignore',
      }),
    );
  });

  it('read-only: no controls rendered without devices:write', async () => {
    renderTab({
      canWrite: false,
      response: makeResponse({
        overrides: [
          {
            id: 'ovr-2',
            deviceId: 'dev-1',
            pluginId: 'plug-1',
            checkId: null,
            matchPattern: 'SMB share not responding*',
            action: 'ignore',
            severityOverride: null,
            enabled: true,
            note: '',
            createdAt: FRESH,
            updatedAt: FRESH,
          },
        ],
        uncategorized: [{ severity: 'warning', message: 'SMB share not responding' }],
        effective: {
          health: 'warning',
          reasons: [{ severity: 'warning', message: 'SMB share not responding', muted: true, overrideId: 'ovr-2' }],
        },
      }),
    });
    // The catalog still renders (read-only)…
    expect(await screen.findByText('Pool state')).toBeInTheDocument();
    expect(screen.getByText('Appliance alerts')).toBeInTheDocument();
    // …with zero controls: no selects, buttons, or text inputs.
    expect(screen.queryAllByRole('combobox').length).toBe(0);
    expect(screen.queryAllByRole('button').length).toBe(0);
    expect(screen.queryAllByRole('textbox').length).toBe(0);
    // The muted condition still shows its post-override state.
    expect(screen.getByText('Muted')).toBeInTheDocument();
  });

  it('observedAt older than 2x poll window renders "stale"', async () => {
    renderTab({
      response: makeResponse({
        checks: [
          { checkId: 'pool-state', status: 'critical', message: 'Pool DATA is FAULTED', observedAt: STALE },
          { checkId: 'scrub-age', status: 'warning', message: 'Scrub is 95 days old', observedAt: FRESH },
        ],
      }),
    });
    expect(await screen.findByText('stale')).toBeInTheDocument();
    const poolRow = screen.getByText('Pool state').closest('tr')!;
    const scrubRow = screen.getByText('Scrub age').closest('tr')!;
    expect(within(poolRow).getByText('stale')).toBeInTheDocument();
    // The fresh observation shows its timestamp instead.
    expect(within(scrubRow).queryByText('stale')).not.toBeInTheDocument();
  });

  it('catalog-less plugin renders the honest empty state', async () => {
    renderTab({ response: makeResponse({ catalog: [], checks: [] }) });
    expect(
      await screen.findByText(
        'This plugin declares no health-check catalog yet — conditions below are uncategorized; you can still mute them individually or plugin-wide.',
      ),
    ).toBeInTheDocument();
  });
});
