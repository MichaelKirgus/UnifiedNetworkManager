// @vitest-environment jsdom
/**
 * useDeviceScope — unit tests for the device-scope selection machinery
 * extracted from the two fleet rollout wizards (Task 19). Pins the behaviour
 * the extraction must preserve exactly:
 *
 *  - scope filtering: every non-empty dimension (site / group / layer / tags)
 *    must match; tags are comma-split, trimmed and OR-combined;
 *  - layerOfDevice strips the `device:` prefix from topology node ids;
 *  - manual mode: targetDevices === scopedDevices until the toggle is flipped,
 *    then only checked devices count; toggleDevice uses Set-copy semantics
 *    (the previous Set is never mutated);
 *  - capability filtering for one intent: candidate plugins → per-plugin
 *    catalog lookup (failures count as "not supporting") → supporting plugins
 *    → pluginGroups / skippedDevices / totalTargets;
 *  - layers come back sorted by band order (sort ascending).
 *
 * The api client is fully mocked (house pattern); a real QueryClientProvider
 * backs the hook's queries so the react-query lifecycle is exercised for real.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { renderHook, act, waitFor, cleanup } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import type { ReactNode } from 'react';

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
import { useDeviceScope } from './useDeviceScope';
import type {
  CatalogEntry,
  Device,
  DevicePluginAssignment,
  DeviceGroup,
  NetworkLayer,
  Site,
  TopologyResponse,
} from '../api/client';

const apiMock = api as unknown as {
  devices: ReturnType<typeof vi.fn>;
  sites: ReturnType<typeof vi.fn>;
  layers: ReturnType<typeof vi.fn>;
  groups: ReturnType<typeof vi.fn>;
  topology: ReturnType<typeof vi.fn>;
  pluginActions: ReturnType<typeof vi.fn>;
};

// --- fixtures ----------------------------------------------------------------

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

// Deliberately out of order — the hook must sort by `sort` ascending.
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

function wrapper({ children }: { children: ReactNode }) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return <QueryClientProvider client={qc}>{children}</QueryClientProvider>;
}

function renderScope(intentId = 'dns.set') {
  return renderHook(() => useDeviceScope(intentId), { wrapper });
}

/** Wait until the reference queries + catalog lookup have settled. */
async function settle(result: { current: ReturnType<typeof useDeviceScope> }) {
  await waitFor(() => expect(result.current.devices).toHaveLength(3));
  await waitFor(() => expect(result.current.layerOfDevice.size).toBe(3));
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

describe('useDeviceScope — scope filtering', () => {
  it('loads reference data and sorts layers by band order', async () => {
    const { result } = renderScope();
    await settle(result);
    expect(result.current.sites.map((s) => s.id)).toEqual(['site-1', 'site-2']);
    expect(result.current.groupsList.map((g) => g.id)).toEqual(['grp-1', 'grp-2']);
    expect(result.current.layers.map((l) => l.id)).toEqual(['access', 'core']);
  });

  it('layerOfDevice strips the device: prefix from topology node ids', async () => {
    const { result } = renderScope();
    await settle(result);
    expect(result.current.layerOfDevice.get('d1')).toBe('core');
    expect(result.current.layerOfDevice.get('d2')).toBe('access');
    expect(result.current.layerOfDevice.get('d3')).toBe('core');
  });

  it('filters scopedDevices by site', async () => {
    const { result } = renderScope();
    await settle(result);
    act(() => { result.current.setSiteId('site-1'); });
    expect(result.current.scopedDevices.map((d) => d.id)).toEqual(['d1', 'd2']);
    act(() => { result.current.setSiteId('site-2'); });
    expect(result.current.scopedDevices.map((d) => d.id)).toEqual(['d3']);
  });

  it('filters scopedDevices by device group', async () => {
    const { result } = renderScope();
    await settle(result);
    act(() => { result.current.setGroupId('grp-1'); });
    expect(result.current.scopedDevices.map((d) => d.id)).toEqual(['d1', 'd3']);
  });

  it('filters scopedDevices by resolved topology layer', async () => {
    const { result } = renderScope();
    await settle(result);
    act(() => { result.current.setLayerId('core'); });
    expect(result.current.scopedDevices.map((d) => d.id)).toEqual(['d1', 'd3']);
    act(() => { result.current.setLayerId('access'); });
    expect(result.current.scopedDevices.map((d) => d.id)).toEqual(['d2']);
  });

  it('filters scopedDevices by tags — comma-split, trimmed, OR-combined', async () => {
    const { result } = renderScope();
    await settle(result);
    act(() => { result.current.setTagInput(' switch '); });
    expect(result.current.tags).toEqual(['switch']);
    expect(result.current.scopedDevices.map((d) => d.id)).toEqual(['d2']);
    // OR semantics: either tag matches.
    act(() => { result.current.setTagInput('router, nosuch'); });
    expect(result.current.scopedDevices.map((d) => d.id)).toEqual(['d1']);
    // Empty input clears the dimension.
    act(() => { result.current.setTagInput(''); });
    expect(result.current.scopedDevices).toHaveLength(3);
  });

  it('combines every non-empty dimension (all must match)', async () => {
    const { result } = renderScope();
    await settle(result);
    act(() => { result.current.setSiteId('site-1'); });
    act(() => { result.current.setLayerId('core'); });
    expect(result.current.scopedDevices.map((d) => d.id)).toEqual(['d1']);
    act(() => { result.current.setGroupId('grp-2'); });
    expect(result.current.scopedDevices).toHaveLength(0);
  });
});

describe('useDeviceScope — manual selection', () => {
  it('targetDevices equals scopedDevices until manual mode is toggled', async () => {
    const { result } = renderScope();
    await settle(result);
    expect(result.current.manualMode).toBe(false);
    expect(result.current.targetDevices.map((d) => d.id)).toEqual(['d1', 'd2', 'd3']);
    act(() => { result.current.toggleManualMode(); });
    expect(result.current.manualMode).toBe(true);
    // Nothing checked yet → no targets.
    expect(result.current.targetDevices).toHaveLength(0);
  });

  it('toggleDevice adds/removes checked devices (Set-copy semantics)', async () => {
    const { result } = renderScope();
    await settle(result);
    act(() => { result.current.toggleManualMode(); });

    const before = result.current.selectedIds;
    act(() => { result.current.toggleDevice('d2', true); });
    expect(result.current.selectedIds.has('d2')).toBe(true);
    expect(result.current.selectedIds).not.toBe(before);
    // The previous Set was never mutated.
    expect(before.has('d2')).toBe(false);
    expect(result.current.targetDevices.map((d) => d.id)).toEqual(['d2']);

    act(() => { result.current.toggleDevice('d1', true); });
    // Filtering preserves scopedDevices order (d1 before d2), not check order.
    expect(result.current.targetDevices.map((d) => d.id)).toEqual(['d1', 'd2']);

    act(() => { result.current.toggleDevice('d1', false); });
    expect(result.current.targetDevices.map((d) => d.id)).toEqual(['d2']);
    act(() => { result.current.toggleDevice('d2', false); });
    expect(result.current.targetDevices).toHaveLength(0);
  });

  it('manual selection still respects the active scope filters', async () => {
    const { result } = renderScope();
    await settle(result);
    act(() => { result.current.setSiteId('site-2'); });
    act(() => { result.current.toggleManualMode(); });
    act(() => { result.current.toggleDevice('d1', true); }); // d1 is out of scope now
    expect(result.current.targetDevices).toHaveLength(0);
    act(() => { result.current.toggleDevice('d3', true); });
    expect(result.current.targetDevices.map((d) => d.id)).toEqual(['d3']);
  });
});

describe('useDeviceScope — capability filtering (dns.set)', () => {
  it('groups targets per supporting plugin and lists the skipped devices', async () => {
    const { result } = renderScope('dns.set');
    await settle(result);
    await waitFor(() => expect(result.current.supporting.size).toBe(1));

    // Every plugin assigned to a target device is a candidate.
    expect(result.current.candidatePluginIds.slice().sort()).toEqual(['dns-plugin', 'other-plugin']);
    // Only dns-plugin implements dns.set.
    expect([...result.current.supporting.keys()]).toEqual(['dns-plugin']);
    expect(result.current.supporting.get('dns-plugin')).toBe(DNS_ACTION);

    // d1 → dns-plugin; d2/d3 have no supporting plugin → skipped (in scope order).
    expect([...result.current.pluginGroups.keys()]).toEqual(['dns-plugin']);
    expect(result.current.pluginGroups.get('dns-plugin')?.map((d) => d.id)).toEqual(['d1']);
    expect(result.current.skippedDevices.map((d) => d.id)).toEqual(['d2', 'd3']);
    expect(result.current.totalTargets).toBe(1);
  });

  it('counts a failing catalog lookup as "not supporting"', async () => {
    apiMock.pluginActions.mockRejectedValue(new Error('boom'));
    const { result } = renderScope('dns.set');
    await settle(result);
    // Both candidate lookups fired and failed; errors are swallowed per plugin.
    await waitFor(() => expect(apiMock.pluginActions).toHaveBeenCalledTimes(2));
    expect(result.current.pluginGroups.size).toBe(0);
    expect(result.current.supporting.size).toBe(0);
    expect(result.current.skippedDevices.map((d) => d.id)).toEqual(['d1', 'd2', 'd3']);
    expect(result.current.totalTargets).toBe(0);
  });

  it('skips the catalog lookup entirely when no device is in scope', async () => {
    apiMock.devices.mockResolvedValue([]);
    const { result } = renderScope('dns.set');
    // Wait for a SECOND query to land so the render cycle has definitely run.
    await waitFor(() => expect(result.current.sites).toHaveLength(2));
    expect(result.current.candidatePluginIds).toEqual([]);
    expect(apiMock.pluginActions).not.toHaveBeenCalled();
    expect(result.current.totalTargets).toBe(0);
  });
});
