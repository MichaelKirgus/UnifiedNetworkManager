import { useEffect, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import clsx from 'clsx';
import { Activity, Radar, Radio, Wifi as WifiIcon } from 'lucide-react';
import { Layout } from '../components/Layout';
import { DataTable, DataTableColumn } from '../components/DataTable';
import { DeviceChip } from '../components/DeviceChip';
import { PageTabs } from '../components/PageTabs';
import WifiManagedWlan from '../components/WifiManagedWlan';
import { api, WifiBandView, WifiNeighborRef, WifiSsidGroup } from '../api/client';

/** Color scale for airtime utilization (green → amber → red). */
function utilColor(pct: number | null): string {
  if (pct === null) return 'text-faint';
  if (pct < 30) return 'text-success-fg';
  if (pct < 70) return 'text-warning-fg';
  return 'text-danger-fg';
}

/** Bar fill for airtime utilization (green → amber → red). */
function utilBarColor(pct: number | null): string {
  if (pct === null) return 'rgb(var(--status-neutral))'; // no data
  if (pct < 30) return 'rgb(var(--status-ok))';
  if (pct < 70) return 'rgb(var(--status-warn))';
  return 'rgb(var(--status-critical))';
}

/** Pick a tick step so the axis shows at most ~14 labels. */
function tickStep(span: number): number {
  for (const s of [1, 2, 5, 10, 20]) if (span / s <= 14) return s;
  return 50;
}

/** Stable per-SSID hues (scanner style): each network gets its own color so
 * bars are identifiable WITHOUT text labels on top of them. The index into this
 * palette comes from the SSID's position in the sorted name list, so colors are
 * deterministic across renders and bands. */
const HUES = [210, 340, 150, 25, 270, 90, 180, 300, 45, 120, 230, 355];
function ssidHue(name: string, allNames: string[]): number {
  const idx = allNames.indexOf(name);
  return HUES[(idx < 0 ? 0 : idx) % HUES.length];
}

/** Default channel axis ranges per band (used when the data is sparse). */
const BAND_DEFAULTS: Record<string, { min: number; max: number; label: string }> = {
  '2.4': { min: 1, max: 14, label: '2.4 GHz' },
  '5': { min: 36, max: 165, label: '5 GHz' },
  '6': { min: 1, max: 233, label: '6 GHz' },
};

/** inSSIDer-style band panel: ONE bar per channel (height = airtime
 * utilization), a noise-floor line at the bottom, and colored dots for own
 * SSIDs at their channel position. Hovering an SSID (legend/table/dot) dims
 * every channel that does NOT carry it. */
function BandPanel({
  view,
  allNames,
  hoveredSsid,
  onHover,
}: {
  view: WifiBandView;
  /** Sorted list of ALL SSID names — used for stable per-SSID colors. */
  allNames: string[];
  hoveredSsid: string | null;
  onHover: (ssid: string | null) => void;
}) {
  // The axis ALWAYS spans the full standard band range (like a real scanner) —
  // shrinking it to only the in-use channels would pin two SSIDs on ch 1 and
  // ch 5 to opposite edges of the panel. Only EXPAND when a channel lies
  // outside the default range (e.g. DFS edge channels, 6 GHz).
  const def = BAND_DEFAULTS[view.band] ?? { min: 1, max: 255, label: view.band };
  const min = Math.min(def.min, view.minChannel ?? def.min);
  const max = Math.max(def.max, view.maxChannel ?? def.max);
  const span = max - min;

  // Which own SSIDs sit on each channel (for hover dimming of bars).
  const ssidsOnChannel = new Map<number, Set<string>>();
  for (const m of view.markers) {
    let set = ssidsOnChannel.get(m.channel);
    if (!set) { set = new Set(); ssidsOnChannel.set(m.channel, set); }
    set.add(m.name);
  }

  const leftPct = (ch: number): string => `${((ch - min) / span) * 100}%`;
  const step = tickStep(span);
  const ticks: number[] = [];
  for (let ch = Math.ceil(min / step) * step; ch <= max; ch += step) ticks.push(ch);

  const empty = view.channels.length === 0 && view.markers.length === 0;

  return (
    <div className="rounded-lg border border-border bg-card p-3">
      <div className="mb-1 flex items-center justify-between">
        <span className="text-sm font-semibold text-secondary">{def.label}</span>
        <span className="flex items-center gap-3 text-xs text-faint">
          {view.noiseFloorDbm !== null && view.noiseFloorDbm !== undefined && (
            <span title="Noisiest radio noise floor on this band" className="font-mono">noise {Math.round(view.noiseFloorDbm)} dBm</span>
          )}
          <span>{view.markers.length > 0 ? `${view.markers.length} network${view.markers.length === 1 ? '' : 's'} · ` : ''}ch {min}–{max}</span>
        </span>
      </div>
      <div className="relative h-32 w-full">
        {empty && (
          <div className="flex h-full items-center justify-center text-xs text-faint">—</div>
        )}
        {/* Airtime gridlines — bar area = 76px above the axis (bottom-5). */}
        {[0, 50, 100].map((v) => (
          <div key={v} className="absolute left-0 right-0" style={{ bottom: 20 + (v / 100) * 76 }}>
            <div className="h-px bg-muted" />
            <span className="absolute -top-1.5 left-0 text-xs font-mono text-faint">{v}%</span>
          </div>
        ))}
        {/* One bar per channel — height ∝ airtime utilization (worst case across devices). */}
        {view.channels.map((c) => {
          const util: number | null = c.utilizationPct ?? null;
          const h = util === null ? 8 : Math.max(8, (util / 100) * 76);
          const names = ssidsOnChannel.get(c.channel);
          const dimmed = hoveredSsid !== null && !(names?.has(hoveredSsid));
          return (
            <div
              key={c.channel}
              className={clsx('absolute bottom-5 w-4 rounded-t transition-opacity duration-150', dimmed && 'opacity-25')}
              style={{ left: leftPct(c.channel), transform: 'translateX(-50%)', height: h, background: utilBarColor(util) }}
              title={`ch ${c.channel}${util !== null ? ` · airtime ${Math.round(util * 10) / 10}%` : ''}${names?.size ? `\n${[...names].join(', ')}` : ''}`}
            />
          );
        })}
        {/* Own-SSID markers — colored dots in a lane above the bars. */}
        {view.markers.map((m) => (
          <div
            key={`${m.name}-${m.channel}`}
            className={clsx('absolute h-2.5 w-2.5 -translate-x-1/2 rounded-full border border-white shadow-sm transition-opacity duration-150', hoveredSsid !== null && m.name !== hoveredSsid && 'opacity-20')}
            style={{ left: leftPct(m.channel), bottom: 20 + 76 + 4, background: `hsl(${ssidHue(m.name, allNames)}, 65%, 45%)` }}
            title={`${m.name} — ch ${m.channel}`}
            onMouseEnter={() => onHover(m.name)}
            onMouseLeave={() => onHover(null)}
          />
        ))}
        {/* Noise floor line (annotation — dBm is not on the % axis). */}
        {view.noiseFloorDbm !== null && view.noiseFloorDbm !== undefined && !empty && (
          <div className="absolute left-0 right-0 border-t border-dashed border-status-warn/70" style={{ bottom: 21 }}>
            <span className="absolute -top-3.5 right-0 text-xs font-mono text-warning-fg">noise {Math.round(view.noiseFloorDbm)} dBm</span>
          </div>
        )}
        {/* Channel axis + ticks */}
        <div className="absolute bottom-0 left-0 right-0 h-px bg-muted" />
        {ticks.map((ch) => (
          <div key={ch} className="absolute -bottom-4 -translate-x-1/2 text-xs font-mono text-faint" style={{ left: leftPct(ch) }}>
            {ch}
          </div>
        ))}
      </div>
    </div>
  );
}

/** Signal bar fill for neighbor networks (same thresholds as the old list:
 * ≥ -55 dBm green, ≥ -70 amber, weaker red, no data neutral). */
function signalBarColor(dbm: number | null): string {
  if (dbm === null) return 'bg-muted';
  return dbm >= -55 ? 'bg-status-ok' : dbm >= -70 ? 'bg-status-warn' : 'bg-status-critical';
}

/** Neighbors tab columns — a DataTable so rows are sortable (signal, channel,
 * band, SSID, device) and searchable via the quick-search box. Hidden SSIDs
 * stay findable by BSSID through the SSID column's searchText. */
const neighborColumns: DataTableColumn<WifiNeighborRef>[] = [
  {
    header: 'SSID',
    key: 'ssid',
    width: 180,
    searchText: (row) => `${row.ssid ?? ''} ${row.bssid}`,
    render: (row) =>
      row.ssid ? (
        <span className="font-medium text-foreground">{row.ssid}</span>
      ) : (
        <span className="italic text-faint" title={`Hidden network — BSSID ${row.bssid}`}>
          hidden ({row.bssid.slice(-5)})
        </span>
      ),
  },
  {
    header: 'Band',
    key: 'band',
    width: 70,
    render: (row) => (
      <span className="whitespace-nowrap rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-secondary">
        {row.band || '—'}G
      </span>
    ),
  },
  {
    header: 'Channel',
    key: 'channel',
    width: 85,
    sortAccessor: (row) => row.channel ?? -1,
    render: (row) => <span className="font-mono text-xs text-secondary">{row.channel ?? '?'}</span>,
  },
  {
    header: 'Signal',
    key: 'signalDbm',
    width: 150,
    // Nulls sort as "weakest" (-101) instead of sinking — they ARE the floor.
    sortAccessor: (row) => row.signalDbm ?? -101,
    render: (row) => {
      const dbm = row.signalDbm ?? null;
      // Map -90…-30 dBm onto a 4–100% bar width.
      const pct = dbm === null ? 0 : Math.max(4, Math.min(100, ((dbm + 90) / 60) * 100));
      return (
        <div className="flex items-center gap-2">
          <div className="h-1.5 w-16 shrink-0 overflow-hidden rounded bg-muted">
            <div className={`h-full ${signalBarColor(dbm)}`} style={{ width: `${pct}%` }} />
          </div>
          <span className="font-mono text-xs text-muted-foreground">{dbm !== null ? `${Math.round(dbm)} dBm` : '—'}</span>
        </div>
      );
    },
  },
  {
    header: 'BSSID',
    key: 'bssid',
    width: 150,
    render: (row) => <span className="font-mono text-xs text-secondary">{row.bssid}</span>,
  },
  {
    header: 'Site',
    key: 'siteName',
    width: 110,
    render: (row) =>
      row.siteName ? (
        <span className="text-xs text-secondary">{row.siteName}</span>
      ) : (
        <span className="text-faint">—</span>
      ),
  },
  {
    header: 'Seen by',
    key: 'deviceName',
    width: 200,
    searchText: (row) => `${row.deviceName ?? ''} ${row.managementAddress ?? ''}`,
    render: (row) => (
      <span className="text-xs text-secondary" title={row.siteName ? `site ${row.siteName}` : undefined}>
        {row.deviceName ?? row.managementAddress ?? 'unknown device'}
      </span>
    ),
  },
];

export default function Wifi() {
  // The API polls plugins every 30s and upserts the WiFi inventory — refresh at
  // the same cadence so client counts / airtime track live state.
  const wifiQuery = useQuery({
    queryKey: ['wifi'],
    queryFn: () => api.wifi(),
    refetchInterval: 30_000,
  });

  // --- Tabs ------------------------------------------------------------------
  // One tab per scanner surface (SSIDs / Spectrum / Neighbors) plus Managed
  // WLAN (canonical controller mirror). The managed tab is per-device: the
  // page owns the device selection so the tab badge can track the SSID count;
  // the wlan queries themselves live in WifiManagedWlan (identical cache keys
  // → deduplicated fetches).
  const [tab, setTab] = useState<'ssids' | 'spectrum' | 'neighbors' | 'managed'>('ssids');
  const devicesQuery = useQuery({ queryKey: ['devices'], queryFn: () => api.devices() });
  const [managedDeviceId, setManagedDeviceId] = useState('');
  const managedOverview = useQuery({
    queryKey: ['wlan-overview', managedDeviceId],
    queryFn: () => api.wlanOverview({ deviceId: managedDeviceId }),
    enabled: !!managedDeviceId,
  });

  // Default the managed tab to the first registered device once the list lands.
  useEffect(() => {
    const first = devicesQuery.data?.[0];
    if (!managedDeviceId && first) setManagedDeviceId(first.id);
  }, [managedDeviceId, devicesQuery.data]);

  // Shared hover state for the Spectrum tab: legend entries and marker dots
  // set it; the non-matching SSIDs dim in the band diagrams while something
  // is hovered.
  const [hoveredSsid, setHoveredSsid] = useState<string | null>(null);
  // Switching tabs unmounts the Spectrum tab mid-hover (mouseleave never
  // fires on removal), so a stale hoveredSsid would re-dim the legend on
  // return — clear it on every tab change (review hardening).
  useEffect(() => {
    setHoveredSsid(null);
  }, [tab]);

  const overview = wifiQuery.data;
  const groups: WifiSsidGroup[] = overview?.ssids ?? [];
  const bands: WifiBandView[] = overview?.bands ?? [];
  const neighbors: WifiNeighborRef[] = overview?.neighbors ?? [];

  // Sorted name list drives the stable per-SSID color palette (same order in
  // legend and all band panels).
  const allSsidNames = groups.map((g) => g.name).sort();

  const columns: DataTableColumn<WifiSsidGroup>[] = [
    {
      header: 'SSID',
      key: 'name',
      width: 200,
      render: (row) => <span className="font-medium text-foreground">{row.name}</span>,
    },
    {
      header: 'Channels',
      key: 'channels',
      width: 220,
      exportValue: (row) => row.channels.map((c) => `ch ${c.channel ?? '?'} (${c.band || '?'})`).join(', '),
      render: (row) => (
        <div className="flex flex-wrap gap-1">
          {row.channels.length === 0 && <span className="text-faint">—</span>}
          {row.channels.map((c, i) => (
            <span key={i} className="whitespace-nowrap rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-secondary">
              ch {c.channel ?? '?'} · {c.band || '—'}G
            </span>
          ))}
        </div>
      ),
    },
    {
      header: 'Security',
      key: 'security',
      width: 150,
      render: (row) =>
        row.security.length > 0 ? (
          <span className="rounded bg-accent-indigo/60 px-1.5 py-0.5 text-xs font-medium text-accent-indigo-fg">{row.security.join(' · ')}</span>
        ) : (
          <span className="text-faint">—</span>
        ),
    },
    {
      // Only set by the API when the VLAN id is unique across ALL rows of this SSID.
      header: 'VLAN',
      key: 'vlanId',
      width: 80,
      render: (row) =>
        row.vlanId !== null && row.vlanId !== undefined ? (
          <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-secondary">{row.vlanId}</span>
        ) : (
          <span className="text-faint">—</span>
        ),
    },
    {
      header: 'Clients',
      key: 'clientCount',
      width: 90,
      sortAccessor: (row) => row.clientCount,
      render: (row) => <span className="font-mono text-sm">{row.clientCount}</span>,
    },
    {
      header: 'Airtime (mean / max)',
      key: 'airtimeMaxPct',
      width: 170,
      sortAccessor: (row) => row.airtimeMaxPct ?? -1,
      render: (row) => {
        if (row.airtimeMeanPct === null || row.airtimeMeanPct === undefined) return <span className="text-faint">—</span>;
        const mean = Math.round(row.airtimeMeanPct * 10) / 10;
        const max = row.airtimeMaxPct ?? mean;
        return (
          <span className={`font-mono text-xs ${utilColor(max)}`}>
            {mean}% / {Math.round(max * 10) / 10}%
          </span>
        );
      },
    },
    {
      header: 'Devices',
      key: 'devices',
      width: 280,
      exportValue: (row) => row.devices.map((d) => `${d.deviceName ?? '?'} [${d.interfaces.join(',')}]`).join('; '),
      render: (row) => (
        <div className="flex flex-col gap-1">
          {row.devices.length === 0 && <span className="text-faint">—</span>}
          {row.devices.map((d) => (
            <DeviceChip
              key={d.deviceId}
              deviceName={d.deviceName}
              managementAddress={d.managementAddress}
              pluginName={d.pluginName}
              siteName={d.siteName}
              interfaces={d.interfaces}
            />
          ))}
        </div>
      ),
    },
  ];

  return (
    <Layout title="WiFi">
      <PageTabs
        tabs={[
          { id: 'ssids' as const, label: 'SSIDs', icon: <Radio size={14} />, count: groups.length },
          { id: 'spectrum' as const, label: 'Spectrum', icon: <Activity size={14} /> },
          { id: 'neighbors' as const, label: 'Neighbors', icon: <Radar size={14} />, count: neighbors.length },
          {
            id: 'managed' as const,
            label: 'Managed WLAN',
            icon: <WifiIcon size={14} />,
            count: managedOverview.data?.ssids.length ?? null,
            loading: managedOverview.isLoading,
          },
        ]}
        value={tab}
        onChange={setTab}
      />

      {/* Shared loading/error lines for the scanner tabs — the managed tab has
          its own queries and states. */}
      {tab !== 'managed' && (
      <div className="flex h-full min-h-0 flex-col">
        {wifiQuery.isLoading && <p className="shrink-0 text-sm text-muted-foreground">Loading WiFi networks...</p>}
        {wifiQuery.isError && (
          <p className="shrink-0 text-sm text-danger-fg">Failed to load WiFi data: {(wifiQuery.error as Error).message}</p>
        )}

        {tab === 'ssids' && (
          <div className="flex min-h-0 flex-1 flex-col">
            <DataTable<WifiSsidGroup>
              columns={columns}
              rows={groups}
              rowKey={(row) => row.name}
              storageKey="wifi"
              autoRefresh={{ intervalMs: 30_000, queries: [wifiQuery] }}
              fillHeight
              searchPlaceholder="Search SSIDs…"
              emptyMessage="No WiFi networks reported yet — devices with built-in radios (LANCOM LX APs, LCOS routers) populate this view within a poll cycle."
            />
          </div>
        )}

        {tab === 'spectrum' && (
          <div className="flex min-h-0 flex-1 flex-col rounded-lg border border-border bg-card p-4">
            {/* Legend: one swatch per SSID (same colors as the marker dots).
                Hovering a legend entry highlights that SSID in ALL bands. */}
            <div className="mb-3 flex shrink-0 flex-wrap items-center gap-x-4 gap-y-1">
              {groups.map((g) => (
                <span
                  key={g.name}
                  className="flex cursor-default items-center gap-1.5 text-xs text-secondary"
                  onMouseEnter={() => setHoveredSsid(g.name)}
                  onMouseLeave={() => setHoveredSsid(null)}
                >
                  <span
                    className={clsx('h-2.5 w-2.5 rounded-full transition-opacity duration-150', hoveredSsid !== null && hoveredSsid !== g.name && 'opacity-30')}
                    style={{ background: `hsl(${ssidHue(g.name, allSsidNames)}, 65%, 45%)` }}
                  />
                  {g.name}
                </span>
              ))}
            </div>
            {/* Band diagrams — full width now that the neighbor list has its own
                tab; scrolls internally when the tab is short. */}
            <div className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto">
              {bands.map((b) => (
                <BandPanel key={b.band} view={b} allNames={allSsidNames} hoveredSsid={hoveredSsid} onHover={setHoveredSsid} />
              ))}
            </div>
          </div>
        )}

        {tab === 'neighbors' && (
          <div className="flex min-h-0 flex-1 flex-col">
            <DataTable<WifiNeighborRef>
              columns={neighborColumns}
              rows={neighbors}
              rowKey={(row) => `${row.deviceId}-${row.bssid}`}
              storageKey="wifi-neighbors"
              fillHeight
              searchPlaceholder="Search neighbors…"
              emptyMessage="No neighbor scan data yet — LANCOM LX APs populate this within a poll cycle."
            />
          </div>
        )}
      </div>
      )}

      {tab === 'managed' && (
        <WifiManagedWlan
          deviceId={managedDeviceId}
          devices={devicesQuery.data ?? []}
          onDeviceChange={setManagedDeviceId}
        />
      )}
    </Layout>
  );
}
