// @vitest-environment jsdom
/**
 * DeviceGroupsPanel test — converted from the standalone Groups page test when
 * the page was merged into the Devices page as the "Device groups" tab. The
 * panel is rendered directly (no Layout / router needed); the host page's
 * "New group" action is exercised through the imperative handle (openCreate).
 *
 * Permission gating uses the real `can()` — localStorage is set the same way
 * the login flow does — not a mocked permission store.
 */
import { createRef, type Ref } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { DeviceGroupsPanel, type DeviceGroupsPanelHandle } from './DeviceGroupsPanel';
import type { DeviceGroup } from '../api/client';

const PERMISSIONS_KEY = 'unm:permissions';

vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  const apiMock = {
    groups: vi.fn(),
    sites: vi.fn(),
    devices: vi.fn(),
    createGroup: vi.fn(),
    updateGroup: vi.fn(),
    setGroupMembers: vi.fn(),
    deleteGroup: vi.fn(),
  };
  return {
    ...actual,
    api: apiMock,
    ApiError: actual.ApiError,
  };
});

import { api } from '../api/client';
const apiMock = api as unknown as {
  [K in 'groups' | 'sites' | 'devices' | 'createGroup' | 'updateGroup' | 'setGroupMembers' | 'deleteGroup']: ReturnType<typeof vi.fn>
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

const devices = [
  { id: 'dev-a', name: 'device-a', vendor: 'generic', deviceTypes: ['router'], tags: [], managementAddress: '10.0.0.1', status: 'ok', enabled: true, plugins: [] },
  { id: 'dev-b', name: 'device-b', vendor: 'generic', deviceTypes: ['router'], tags: [], managementAddress: '10.0.0.2', status: 'ok', enabled: true, plugins: [] },
  { id: 'dev-c', name: 'device-c', vendor: 'generic', deviceTypes: ['switch'], tags: [], managementAddress: '10.0.0.3', status: 'ok', enabled: true, plugins: [], groupId: null },
];

const sites = [{ id: 'site-1', name: 'HQ', createdAt: '2026-12-04T00:00:00Z' }];

function defaultApiMocks() {
  apiMock.groups.mockResolvedValue([group]);
  apiMock.sites.mockResolvedValue(sites);
  apiMock.devices.mockResolvedValue(devices);
  apiMock.createGroup.mockResolvedValue(group);
  apiMock.updateGroup.mockResolvedValue(group);
  apiMock.setGroupMembers.mockResolvedValue(group);
  apiMock.deleteGroup.mockResolvedValue(undefined);
}

function renderPanel(ref?: Ref<DeviceGroupsPanelHandle>) {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: 60_000 }, mutations: { retry: false } },
  });
  return render(
    <QueryClientProvider client={queryClient}>
      <DeviceGroupsPanel ref={ref} />
    </QueryClientProvider>,
  );
}

describe('DeviceGroupsPanel', () => {
  beforeAll(() => {
    if (!('ResizeObserver' in window)) {
      (window as any).ResizeObserver = class { observe() {} unobserve() {} disconnect() {} };
    }
  });

  beforeEach(() => {
    localStorage.clear();
    localStorage.setItem(PERMISSIONS_KEY, JSON.stringify(['groups:write']));
    defaultApiMocks();
  });

  afterEach(() => {
    cleanup();
    localStorage.clear();
    vi.clearAllMocks();
  });

  it('renders the group row with members, elected source and write affordances', async () => {
    renderPanel();

    expect(await screen.findByText('test-grp')).toBeInTheDocument();
    expect(screen.getByText('HA-critical pair')).toBeInTheDocument();
    expect(screen.getByText('HQ')).toBeInTheDocument();
    expect(screen.getByText('device-a')).toBeInTheDocument(); // HA source (star)
    expect(screen.getByText('2')).toBeInTheDocument(); // member count
    expect(screen.getByLabelText('Manage test-grp')).toBeInTheDocument();
    expect(screen.getByLabelText('Edit test-grp')).toBeInTheDocument();
    expect(screen.getByLabelText('Delete test-grp')).toBeInTheDocument();
  });

  it('openCreate() via the imperative handle opens the create form', async () => {
    const ref = createRef<DeviceGroupsPanelHandle>();
    renderPanel(ref);

    await screen.findByText('test-grp');
    act(() => {
      ref.current?.openCreate();
    });

    expect(screen.getByRole('heading', { name: 'New group' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Create group' })).toBeInTheDocument();
  });

  it('hides write affordances without groups:write', async () => {
    localStorage.setItem(PERMISSIONS_KEY, JSON.stringify(['groups:read']));
    renderPanel();

    expect(await screen.findByText('test-grp')).toBeInTheDocument();
    expect(screen.queryByLabelText('Manage test-grp')).not.toBeInTheDocument();
  });

  it('shows the empty state when no groups exist', async () => {
    apiMock.groups.mockResolvedValue([]);
    renderPanel();

    expect(await screen.findByText('No groups yet.')).toBeInTheDocument();
  });

  it('deletes a group after confirmation', async () => {
    const user = userEvent.setup();
    const confirmSpy = vi.spyOn(window, 'confirm').mockReturnValue(true);
    renderPanel();

    const button = await screen.findByLabelText('Delete test-grp');
    await user.click(button);

    await waitFor(() => expect(apiMock.deleteGroup).toHaveBeenCalledWith('grp-1'));
    confirmSpy.mockRestore();
  });

  it('opens the manage panel, toggles membership and the HA source election', async () => {
    const user = userEvent.setup();
    renderPanel();

    const manage = await screen.findByLabelText('Manage test-grp');
    await user.click(manage);

    // Device list visible in the picker.
    const deviceC = await screen.findByLabelText(/device-c/);
    // Toggle device-c ON (not previously a member).
    await user.click(deviceC);
    // Save: membership includes device-c, source stays device-a (member).
    const save = screen.getByText('Save membership');
    await user.click(save);

    await waitFor(() =>
      expect(apiMock.setGroupMembers).toHaveBeenCalledWith('grp-1', ['dev-a', 'dev-b', 'dev-c']),
    );
    expect(apiMock.updateGroup).not.toHaveBeenCalled(); // source unchanged
  });

  it('clears the elected source when the starred device is removed', async () => {
    const user = userEvent.setup();
    renderPanel();

    const manage = await screen.findByLabelText('Manage test-grp');
    await user.click(manage);

    // Uncheck the elected source (device-a).
    const deviceA = await screen.findByLabelText(/device-a/);
    await user.click(deviceA);

    const save = screen.getByText('Save membership');
    await user.click(save);

    await waitFor(() => expect(apiMock.updateGroup).toHaveBeenCalledWith('grp-1', { sourceDeviceId: null }));
  });
});