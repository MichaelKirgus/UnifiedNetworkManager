// @vitest-environment jsdom
/**
 * ScopePicker — render tests for the "Target scope" chrome extracted from the
 * two fleet rollout wizards (Task 19). The component is presentational (all
 * state arrives via the useDeviceScope result), so these tests wire the REAL
 * hook over a mocked api client (house pattern) and pin the rendered output
 * byte-for-byte against the pre-extraction pages:
 *
 *  - headings/labels: 'Target scope', 'Site', 'Group', 'Topology layer',
 *    'Tags (comma-separated, OR)', placeholder 'router, site-hq';
 *  - the manual-pick toggle: 'Pick devices manually' ↔ 'Picking X/Y manually';
 *  - the checkbox list rows (device name + resolved-layer + tags annotation);
 *  - the summary line incl. the intent-specific skip clause;
 *  - BOTH grid variants (GC8): 'nested' (DNS — 3 columns, group select inside
 *    the Topology-layer label, 'Any device group') vs 'dedicated' (network —
 *    4 columns, own 'Group' label, 'All groups').
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, waitFor, cleanup, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

vi.mock('../api/client', () => ({
  api: {
    devices: vi.fn(),
    sites: vi.fn(),
    layers: vi.fn(),
    groups: vi.fn(),
    topology: vi.fn(),
    pluginActions: vi.fn(),
  },
}));

import { api } from '../api/client';
import { useDeviceScope } from '../hooks/useDeviceScope';
import { ScopePicker } from './ScopePicker';
import type { CatalogEntry, Device, DevicePluginAssignment, DeviceGroup, NetworkLayer, Site, TopologyResponse } from '../api/client';

const apiMock = api as unknown as {
  devices: ReturnType<typeof vi.fn>;
  sites: ReturnType<typeof vi.fn>;
  layers: ReturnType<typeof vi.fn>;
  groups: ReturnType<typeof vi.fn>;
  topology: ReturnType<typeof vi.fn>;
  pluginActions: ReturnType<typeof vi.fn>;
};

// --- fixtures (same shape as useDeviceScope.test.tsx) -------------------------

function device(over: Partial<Device> & { id: string; name: string }): Device {
  return {
    vendor: 'Mikrotik',
    deviceTypes: ['router'],
    tags: [],
    managementAddress: '10.0.0.1',
    status: 'online',
    ...over,
  };
}

function plugin(deviceId: string, pluginId: string): DevicePluginAssignment {
  return { id: `${deviceId}-${pluginId}`, deviceId, pluginId, isPrimary: true, createdAt: '2026-01-01T00:00:00Z' };
}

const DEVICES: Device[] = [
  device({ id: 'd1', name: 'router-a', siteId: 'site-1', groupId: 'grp-1', tags: ['router', 'site-hq'], plugins: [plugin('d1', 'dns-plugin')] }),
  device({ id: 'd2', name: 'router-b', siteId: 'site-1', groupId: 'grp-2', tags: ['switch'], plugins: [plugin('d2', 'other-plugin')] }),
  device({ id: 'd3', name: 'sw-c', siteId: 'site-2', groupId: 'grp-1' }),
];

const SITES: Site[] = [
  { id: 'site-1', name: 'HQ' },
  { id: 'site-2', name: 'Branch' },
];

const GROUPS: DeviceGroup[] = [
  { id: 'grp-1', name: 'HA-pair', memberCount: 2 },
  { id: 'grp-2', name: 'edge', memberCount: 5 },
];

const LAYERS: NetworkLayer[] = [
  { id: 'core', name: 'Core', sort: 2, color: '#e11d48', isBuiltin: true },
  { id: 'access', name: 'Access', sort: 1, color: '#0ea5e9', isBuiltin: true },
];

const TOPOLOGY: TopologyResponse = {
  nodes: [
    { id: 'device:d1', kind: 'device', name: 'router-a', status: 'online', siteId: 'site-1', managementAddress: '10.0.0.1', layer: 'core', ports: [], vlans: [] },
    { id: 'device:d2', kind: 'device', name: 'router-b', status: 'online', siteId: 'site-1', managementAddress: '10.0.0.2', layer: 'access', ports: [], vlans: [] },
    { id: 'device:d3', kind: 'device', name: 'sw-c', status: 'online', siteId: 'site-2', managementAddress: '10.0.0.3', layer: 'core', ports: [], vlans: [] },
  ],
  edges: [],
};

const DNS_ACTION: CatalogEntry = { id: 'dns.set', label: 'Set DNS entry' };
const OTHER_ACTION: CatalogEntry = { id: 'other.action', label: 'Other' };

function Harness({ grid, intentId }: { grid: 'nested' | 'dedicated'; intentId: string }) {
  const scope = useDeviceScope(intentId);
  return <ScopePicker scope={scope} intentId={intentId} grid={grid} />;
}

async function renderPicker(grid: 'nested' | 'dedicated', intentId = 'dns.set') {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const utils = render(
    <QueryClientProvider client={qc}>
      <Harness grid={grid} intentId={intentId} />
    </QueryClientProvider>,
  );
  // Reference data + manual-pick toggle are up once the devices query landed.
  await waitFor(() => expect(screen.getByText('Pick devices manually')).toBeInTheDocument());
  return utils;
}

/** The summary <p> — exact textContent, whitespace included. */
function summaryText(): string {
  const p = document.querySelector('p.mt-2.text-xs.text-faint');
  if (!p) throw new Error('summary paragraph not rendered');
  return p.textContent ?? '';
}

beforeEach(() => {
  apiMock.devices.mockResolvedValue(DEVICES);
  apiMock.sites.mockResolvedValue(SITES);
  apiMock.layers.mockResolvedValue(LAYERS);
  apiMock.groups.mockResolvedValue(GROUPS);
  apiMock.topology.mockResolvedValue(TOPOLOGY);
  apiMock.pluginActions.mockImplementation(async (pluginId: string) => ({
    pluginId,
    actions: pluginId === 'dns-plugin' ? [DNS_ACTION] : [OTHER_ACTION],
  }));
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe('ScopePicker — shared chrome (both grid variants)', () => {
  it('renders the heading, scope labels and the tags placeholder', async () => {
    await renderPicker('nested');
    expect(screen.getByText('Target scope')).toBeInTheDocument();
    expect(screen.getByText('Site')).toBeInTheDocument();
    expect(screen.getByText('Topology layer')).toBeInTheDocument();
    expect(screen.getByText('Tags (comma-separated, OR)')).toBeInTheDocument();
    expect(screen.getByPlaceholderText('router, site-hq')).toBeInTheDocument();
    // Site options + group options come from the reference queries.
    const siteSelect = screen.getAllByRole('combobox')[0] as HTMLSelectElement;
    await waitFor(() => expect(Array.from(siteSelect.options).map((o) => o.textContent)).toEqual(['All sites', 'HQ', 'Branch']));
  });

  it('toggles manual picking: label, checkbox rows and Set semantics', async () => {
    const user = userEvent.setup();
    await renderPicker('nested');

    // Full scope until the catalog lookup lands: 3 devices, 1 target (dns-plugin),
    // d2/d3 skipped — the exact pre-extraction summary line.
    await waitFor(() => expect(summaryText()).toBe(
      '3 devices in scope — 1 target on supporting plugin(s), 2 skipped (no dns.set support: router-b, sw-c).',
    ));

    await user.click(screen.getByRole('button', { name: 'Pick devices manually' }));
    expect(screen.getByRole('button', { name: 'Picking 0/3 manually' })).toBeInTheDocument();

    // Checkbox rows: device name + resolved layer + tags annotation.
    const rows = screen.getAllByRole('checkbox').map((cb) => cb.closest('label') as HTMLElement);
    expect(rows).toHaveLength(3);
    expect(within(rows[0]).getByText('router-a')).toBeInTheDocument();
    expect(rows[0].textContent).toContain('· Core · router, site-hq');
    expect(rows[1].textContent).toContain('· Access · switch');
    expect(rows[2].textContent).toContain('· Core');

    // Check d1 → 'Picking 1/3' and the summary narrows to the checked device.
    await user.click(rows[0].querySelector('input') as HTMLElement);
    expect(screen.getByRole('button', { name: 'Picking 1/3 manually' })).toBeInTheDocument();
    await waitFor(() => expect(summaryText()).toBe('1 device in scope — 1 target on supporting plugin(s).'));

    // Uncheck → back to zero targets; the Set copy never mutates the old one.
    await user.click(rows[0].querySelector('input') as HTMLElement);
    expect(screen.getByRole('button', { name: 'Picking 0/3 manually' })).toBeInTheDocument();
    await waitFor(() => expect(summaryText()).toBe('0 devices in scope — 0 targets on supporting plugin(s).'));
  });

  it('hides the toggle and shows an empty summary when nothing is in scope', async () => {
    apiMock.devices.mockResolvedValue([]);
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={qc}>
        <Harness grid='nested' intentId='dns.set' />
      </QueryClientProvider>,
    );
    // Wait for the reference queries to land (site option rendered) so the
    // "no toggle" assertion is about settled state, not the initial render.
    await waitFor(() => expect(screen.getByText('HQ')).toBeInTheDocument());
    expect(screen.queryByText('Pick devices manually')).not.toBeInTheDocument();
    expect(screen.queryAllByRole('checkbox')).toHaveLength(0);
    expect(summaryText()).toBe('0 devices in scope — 0 targets on supporting plugin(s).');
  });
});

describe('ScopePicker — grid variants (GC8)', () => {
  it('nested (DNS): 3-column grid, group select inside the Topology-layer label', async () => {
    await renderPicker('nested');
    expect(document.querySelector('.sm\\:grid-cols-3')).toBeInTheDocument();
    expect(document.querySelector('.sm\\:grid-cols-4')).toBeNull();

    // The group select lives INSIDE the "Topology layer" label (verbatim DNS markup).
    const layerLabel = screen.getByText('Topology layer').closest('label') as HTMLElement;
    const selects = layerLabel.querySelectorAll('select');
    expect(selects).toHaveLength(2);
    await waitFor(() => {
      const groupOptions = Array.from((selects[0] as HTMLSelectElement).options).map((o) => o.textContent);
      expect(groupOptions).toEqual(['Any device group', 'HA-pair (2)', 'edge (5)']);
    });
    await waitFor(() => {
      const layerOptions = Array.from((selects[1] as HTMLSelectElement).options).map((o) => o.textContent);
      expect(layerOptions).toEqual(['All layers', 'Access', 'Core']);
    });
    // No standalone 'Group' label in the nested variant.
    expect(screen.queryByText('Group')).toBeNull();
  });

  it('dedicated (network): 4-column grid with its own Group label', async () => {
    await renderPicker('dedicated', 'network.create');
    expect(document.querySelector('.sm\\:grid-cols-4')).toBeInTheDocument();
    expect(document.querySelector('.sm\\:grid-cols-3')).toBeNull();

    expect(screen.getByText('Group')).toBeInTheDocument();
    const groupLabel = screen.getByText('Group').closest('label') as HTMLElement;
    const groupSelect = groupLabel.querySelector('select') as HTMLSelectElement;
    await waitFor(() => expect(Array.from(groupSelect.options).map((o) => o.textContent)).toEqual(['All groups', 'HA-pair (2)', 'edge (5)']));

    // The Topology-layer label holds exactly the layer select in this variant.
    const layerLabel = screen.getByText('Topology layer').closest('label') as HTMLElement;
    expect(layerLabel.querySelectorAll('select')).toHaveLength(1);

    // The skip clause quotes the page's own intent id.
    await waitFor(() => expect(summaryText()).toBe(
      '3 devices in scope — 0 targets on supporting plugin(s), 3 skipped (no network.create support: router-a, router-b, sw-c).',
    ));
  });
});
