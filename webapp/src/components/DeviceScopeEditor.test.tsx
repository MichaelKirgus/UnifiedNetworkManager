// @vitest-environment jsdom
/**
 * DeviceScopeEditor group-picker test — Phase 3.5: the editor gained a
 * "Groups" dimension (scope.groupIds). Verifies the picker renders once a
 * rule exists, toggles membership, and round-trips through onChange.
 */
import { useState } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { cleanup, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { DeviceScopeEditor } from './DeviceScopeEditor';
import type { DeviceScope } from '../api/client';

vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client');
  const apiMock = {
    sites: vi.fn(),
    devices: vi.fn(),
    groups: vi.fn(),
  };
  return { ...actual, api: apiMock };
});

import { api } from '../api/client';
const apiMock = api as unknown as { sites: ReturnType<typeof vi.fn>; devices: ReturnType<typeof vi.fn>; groups: ReturnType<typeof vi.fn> };

const groups = [
  { id: 'grp-1', name: 'HA-pair', description: 'Critical pair', siteId: 'site-1', siteName: 'HQ', sourceDeviceId: null, sourceDeviceName: null, memberCount: 2, createdAt: '2026-12-04T00:00:00Z' },
  { id: 'grp-2', name: 'edge-switches', description: null, siteId: null, siteName: null, sourceDeviceId: null, sourceDeviceName: null, memberCount: 5, createdAt: '2026-12-04T00:00:00Z' },
];

function StatefulEditor({ initial }: { initial: DeviceScope }) {
  const [scope, setScope] = useState<DeviceScope>(initial);
  return <DeviceScopeEditor value={scope} onChange={setScope} />;
}

function renderEditor(initial: DeviceScope) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <StatefulEditor initial={initial} />
    </QueryClientProvider>,
  );
}

/** ScopePicker for a dimension: select whose options include "+ Add <label>…". */
function pickerSelect(label: string): HTMLSelectElement {
  const selects = screen.getAllByRole('combobox') as HTMLSelectElement[];
  const sel = selects.find((s) => Array.from(s.options).some((o) => o.textContent?.toLowerCase().includes(`add ${label.toLowerCase()}`)));
  if (!sel) throw new Error(`no select with "+ Add ${label}…"`);
  return sel;
}

describe('DeviceScopeEditor — groups dimension', () => {
  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it('renders the Groups picker once a rule is selected', async () => {
    apiMock.sites.mockResolvedValue([]);
    apiMock.devices.mockResolvedValue([]);
    apiMock.groups.mockResolvedValue(groups);
    renderEditor({ groupIds: ['grp-1'] });
    await waitFor(() => expect(screen.getByText('HA-pair')).toBeInTheDocument());
    // the unselected group appears in the add-dropdown
    const sel = pickerSelect('Groups');
    expect(Array.from(sel.options).some((o) => o.textContent === 'edge-switches')).toBe(true);
  });

  it('toggles a group on via the add-dropdown and off via the chip', async () => {
    apiMock.sites.mockResolvedValue([]);
    apiMock.devices.mockResolvedValue([]);
    apiMock.groups.mockResolvedValue(groups);
    renderEditor({ tags: ['edge'] });
    await waitFor(() => expect(pickerSelect('Groups')).toBeDefined());

    await userEvent.selectOptions(pickerSelect('Groups'), 'grp-1');

    // the chip now renders with a Remove button
    const removeBtn = await screen.findByLabelText('Remove HA-pair');
    expect(removeBtn).toBeInTheDocument();

    // clicking it removes the group
    await userEvent.click(removeBtn);
    await waitFor(() => expect(screen.queryByLabelText('Remove HA-pair')).not.toBeInTheDocument());
  });

  it('pre-selects groups already in the scope', async () => {
    apiMock.sites.mockResolvedValue([]);
    apiMock.devices.mockResolvedValue([]);
    apiMock.groups.mockResolvedValue(groups);
    renderEditor({ groupIds: ['grp-2'] });
    await waitFor(() => expect(screen.getByText('edge-switches')).toBeInTheDocument());
    // the selected group shows as a removable chip
    expect(screen.getByLabelText('Remove edge-switches')).toBeInTheDocument();
  });
});