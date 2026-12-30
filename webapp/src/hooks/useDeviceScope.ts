import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { api, CatalogEntry, Device, DeviceGroup, NetworkLayer, Site, TopologyResponse } from '../api/client';

/**
 * useDeviceScope — the device-scope selection machinery shared by the fleet
 * rollout wizards (DNS rollout + network rollout today; future plugin-driven
 * wizards adopt the same scope chrome).
 *
 * Owns everything between "which devices am I targeting?" and "which of those
 * can actually implement the intent?":
 *
 *   - scope state: site / device group / topology layer / comma-separated tags;
 *   - the reference queries (devices, sites, layers, groups, topology) with the
 *     SAME query keys and query functions the rollout pages used before the
 *     extraction (Task 19) — no new API surface;
 *   - scopedDevices / targetDevices filtering: every non-empty scope dimension
 *     must match, and manual selection narrows the scope to the checked devices;
 *   - capability filtering for one intent: candidate plugins → per-plugin
 *     catalog lookup → supporting plugins → devices grouped per supporting
 *     plugin + the devices skipped because no plugin implements the intent.
 *
 * Extracted verbatim from DnsRolloutPage.tsx / NetworkRolloutPage.tsx —
 * filtering order, memo dependencies and selectedIds Set-copy semantics are
 * preserved exactly.
 */

export interface UseDeviceScopeResult {
  // --- scope state -----------------------------------------------------------
  siteId: string;
  setSiteId: (v: string) => void;
  groupId: string;
  setGroupId: (v: string) => void;
  tagInput: string;
  setTagInput: (v: string) => void;
  layerId: string;
  setLayerId: (v: string) => void;
  /** Parsed tag filter list — comma-split, trimmed, empties dropped. */
  tags: string[];
  // --- reference data ---------------------------------------------------------
  devices: Device[];
  sites: Site[];
  groupsList: DeviceGroup[];
  /** Layers sorted by band order (sort ascending). */
  layers: NetworkLayer[];
  /** deviceId → resolved topology layer id. */
  layerOfDevice: Map<string, string>;
  // --- filtering --------------------------------------------------------------
  /** Devices matching every non-empty scope dimension. */
  scopedDevices: Device[];
  /** Devices that count as rollout targets — manual selection narrows scopedDevices. */
  targetDevices: Device[];
  // --- manual selection ---------------------------------------------------------
  manualMode: boolean;
  /** Flip manual-picking mode (the "Pick devices manually" toggle). */
  toggleManualMode: () => void;
  selectedIds: Set<string>;
  /** Check/uncheck one device in the manual list — Set copy semantics. */
  toggleDevice: (deviceId: string, checked: boolean) => void;
  // --- capability filtering (per intentId) ----------------------------------------
  /** Every plugin assigned to a target device. */
  candidatePluginIds: string[];
  /** Plugins whose catalog implements `intentId`. */
  supporting: Map<string, CatalogEntry>;
  /** Target devices grouped by supporting plugin (insertion order per plugin). */
  pluginGroups: Map<string, Device[]>;
  /** Target devices with no supporting plugin — named in the summary line. */
  skippedDevices: Device[];
  /** Total devices across all supporting-plugin groups. */
  totalTargets: number;
}

export function useDeviceScope(intentId: string): UseDeviceScopeResult {
  // --- Step 1: scope -----------------------------------------------------------
  const [siteId, setSiteId] = useState('');
  const [groupId, setGroupId] = useState('');
  const [tagInput, setTagInput] = useState('');
  const [layerId, setLayerId] = useState('');
  const tags = useMemo(() => tagInput.split(',').map((t) => t.trim()).filter(Boolean), [tagInput]);

  // Reference queries — same keys/queryFns as the rollout pages before extraction.
  const devicesQuery = useQuery({ queryKey: ['devices'], queryFn: api.devices });
  const sitesQuery = useQuery({ queryKey: ['sites'], queryFn: api.sites });
  const layersQuery = useQuery({ queryKey: ['layers'], queryFn: api.layers });
  // Device groups — the rollout scope can target a whole group.
  const groupsQuery = useQuery({ queryKey: ['groups'], queryFn: api.groups });
  // Topology gives the RESOLVED layer per device (override > suggestion > heuristic).
  const topologyQuery = useQuery({ queryKey: ['topology'], queryFn: () => api.topology() as Promise<TopologyResponse> });

  // Topology device node ids are prefixed `device:<deviceId>` — strip it to
  // key the map by the raw device id.
  const layerOfDevice = useMemo(() => {
    const m = new Map<string, string>();
    for (const n of (topologyQuery.data?.nodes ?? [])) if (n.kind === 'device') m.set(n.id.replace(/^device:/, ''), n.layer);
    return m;
  }, [topologyQuery.data]);

  // Devices matching the scope — every non-empty dimension must match.
  const scopedDevices: Device[] = useMemo(() => {
    const all = devicesQuery.data ?? [];
    return all.filter((d) => {
      if (siteId && d.siteId !== siteId) return false;
      if (groupId && d.groupId !== groupId) return false;
      if (layerId && layerOfDevice.get(d.id) !== layerId) return false;
      if (tags.length > 0 && !tags.some((t) => d.tags.includes(t))) return false;
      return true;
    });
  }, [devicesQuery.data, siteId, groupId, layerId, tags, layerOfDevice]);

  // Manual selection: once the user touches it, only checked devices count.
  const [manualMode, setManualMode] = useState(false);
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const targetDevices = useMemo(() => {
    if (!manualMode) return scopedDevices;
    return scopedDevices.filter((d) => selectedIds.has(d.id));
  }, [scopedDevices, manualMode, selectedIds]);

  function toggleManualMode() { setManualMode((m) => !m); }
  function toggleDevice(deviceId: string, checked: boolean) {
    setSelectedIds((prev) => { const next = new Set(prev); if (checked) next.add(deviceId); else next.delete(deviceId); return next; });
  }

  // Candidate plugins: every plugin assigned to a target device.
  const candidatePluginIds = useMemo(() => {
    const s = new Set<string>();
    for (const d of targetDevices) for (const p of d.plugins ?? []) s.add(p.pluginId);
    return [...s];
  }, [targetDevices]);

  // Catalog per candidate plugin — only plugins implementing `intentId` count.
  // Own key family (stores one filtered entry per plugin, not full catalogs).
  const catalogQueries = useQuery({
    queryKey: ['pluginActionsIntent', intentId, candidatePluginIds.join('|')],
    queryFn: async () => {
      const out = new Map<string, CatalogEntry | null>();
      for (const pluginId of candidatePluginIds) {
        try {
          const res = await api.pluginActions(pluginId);
          out.set(pluginId, res.actions.find((a) => a.id === intentId) ?? null);
        } catch {
          out.set(pluginId, null);
        }
      }
      return out;
    },
    enabled: candidatePluginIds.length > 0,
  });

  const supporting = useMemo(() => {
    const m = catalogQueries.data;
    if (!m) return new Map<string, CatalogEntry>();
    const out = new Map<string, CatalogEntry>();
    for (const [pluginId, entry] of m.entries()) if (entry) out.set(pluginId, entry);
    return out;
  }, [catalogQueries.data]);

  // Target devices grouped by supporting plugin.
  const pluginGroups = useMemo(() => {
    const g = new Map<string, Device[]>();
    for (const d of targetDevices) {
      for (const p of d.plugins ?? []) {
        if (!supporting.has(p.pluginId)) continue;
        let list = g.get(p.pluginId);
        if (!list) { list = []; g.set(p.pluginId, list); }
        list.push(d);
      }
    }
    return g;
  }, [targetDevices, supporting]);

  const skippedDevices = useMemo(
    () => targetDevices.filter((d) => !d.plugins?.some((p) => supporting.has(p.pluginId))),
    [targetDevices, supporting]
  );

  const totalTargets = [...pluginGroups.values()].reduce((n, l) => n + l.length, 0);

  const devices: Device[] = devicesQuery.data ?? [];
  const sites: Site[] = sitesQuery.data ?? [];
  const groupsList: DeviceGroup[] = groupsQuery.data ?? [];
  const layers: NetworkLayer[] = (layersQuery.data ?? []).slice().sort((a, b) => a.sort - b.sort);

  return {
    siteId, setSiteId, groupId, setGroupId, tagInput, setTagInput, layerId, setLayerId, tags,
    devices, sites, groupsList, layers, layerOfDevice,
    scopedDevices, targetDevices,
    manualMode, toggleManualMode, selectedIds, toggleDevice,
    candidatePluginIds, supporting, pluginGroups, skippedDevices, totalTargets,
  };
}
