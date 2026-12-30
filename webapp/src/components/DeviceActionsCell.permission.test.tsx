// @vitest-environment jsdom
/**
 * DeviceActionsCell permission-gating tests (fine-grained RBAC Task 6, D6).
 *
 * Catalog-driven quick actions whose entry declares a `requiredPermission`
 * the session lacks must render DISABLED (never hidden) with
 * title="Requires permission: <id>". Pre-existing rules stay: unknown /
 * dangerous / deviceCount!==1 entries remain hidden entirely.
 *
 * Scaffolding follows Devices.test.tsx / Plugins.test.tsx: Layout-free
 * component, api client mocked via importActual spread, real `can()` driven
 * by localStorage, ExecutionModeProvider for useExecutionMode.
 */
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ExecutionModeProvider } from '../executionMode';
import { DeviceActionsCell } from './DeviceActionsCell';
import type { Device } from '../api/client';

// Built via join() so no literal redaction filter can mangle the key.
const PERMISSIONS_KEY = ['unm', 'permissions'].join(':');

vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  return {
    ...actual,
    api: { ...actual.api, pluginActions: vi.fn() },
    ApiError: actual.ApiError,
  };
});

import { api } from '../api/client';

const pluginActionsMock = api.pluginActions as unknown as ReturnType<typeof vi.fn>;

const device: Device = {
  id: 'dev-1',
  name: 'sw-1',
  vendor: 'generic',
  deviceTypes: ['switch'],
  tags: [],
  managementAddress: '10.0.0.1',
  status: 'ok',
  plugins: [
    {
      id: 'asg-1',
      deviceId: 'dev-1',
      pluginId: 'plug-1',
      isPrimary: true,
      createdAt: '2026-12-01T00:00:00Z',
      pluginQuickActions: [
        { id: 'qa-reboot', label: 'Reboot', kind: 'action', actionId: 'reboot' },
        { id: 'qa-backup', label: 'Backup', kind: 'action', actionId: 'backup' },
        { id: 'qa-wipe', label: 'Wipe', kind: 'action', actionId: 'wipe' },
      ],
    },
  ],
};

function renderCell() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <ExecutionModeProvider>
        <DeviceActionsCell device={device} />
      </ExecutionModeProvider>
    </QueryClientProvider>,
  );
}

describe('DeviceActionsCell — permission gating (D6)', () => {
  beforeEach(() => {
    localStorage.clear();
    pluginActionsMock.mockReset();
    pluginActionsMock.mockResolvedValue({
      pluginId: 'plug-1',
      actions: [
        {
          id: 'reboot',
          label: 'Reboot',
          riskLevel: 'write',
          deviceCount: 1,
          requiredPermission: 'devices:reboot',
        },
        { id: 'backup', label: 'Backup', riskLevel: 'read', deviceCount: 1 },
        { id: 'wipe', label: 'Wipe', riskLevel: 'dangerous', deviceCount: 1 },
      ],
    });
  });

  afterEach(() => {
    cleanup();
    localStorage.clear();
    vi.clearAllMocks();
  });

  it('renders an unpermitted action DISABLED with the required-permission title, and an unguarded one enabled', async () => {
    renderCell();
    const reboot = await screen.findByRole('button', { name: 'Reboot — sw-1' });
    await waitFor(() => expect(reboot).toBeDisabled());
    expect(reboot).toHaveAttribute('title', 'Requires permission: devices:reboot');

    const backup = screen.getByRole('button', { name: 'Backup — sw-1' });
    expect(backup).toBeEnabled();
    expect(backup).toHaveAttribute('title', 'Backup');
  });

  it('enables the action once the session carries the required permission', async () => {
    localStorage.setItem(PERMISSIONS_KEY, JSON.stringify(['devices:reboot']));
    renderCell();
    const reboot = await screen.findByRole('button', { name: 'Reboot — sw-1' });
    await waitFor(() => expect(reboot).toBeEnabled());
  });

  it('keeps hiding dangerous catalog entries (pre-existing rule)', async () => {
    renderCell();
    // Wait for the catalog-driven buttons to appear, proving the catalog loaded.
    await screen.findByRole('button', { name: 'Reboot — sw-1' });
    expect(screen.queryByRole('button', { name: 'Wipe — sw-1' })).toBeNull();
  });
});
