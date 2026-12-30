import { useEffect, useMemo, useRef, useState } from 'react';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Activity, Globe, Network, Radio, ArrowLeftRight, Server, ShieldAlert, ShieldCheck, X, Map as MapIcon, RadioTower, History, Eye, EyeOff } from 'lucide-react';
import { Layout } from '../components/Layout';
import { PageTabs } from '../components/PageTabs';
import { DataTable, DataTableColumn } from '../components/DataTable';
import { LoadingBar } from '../components/LoadingBar';
import { WorldTrafficMap } from '../components/WorldTrafficMap';
import { TimeRangeFilter, resolveTimeRangeIso, type TimeRangeValue } from '../components/TimeRangeFilter';
import { formatBytes, formatNumber } from '../components/formatMetric';
import { can } from '../auth/permissions';
import { useTimeFormat } from '../utils/time';
import { api, FlowTalker, FlowInternetDevice, FlowInternetCountry, FlowPair, FlowIpHistoryRow, FlowPortRow, FlowNetworkRow, FlowSecurityFinding, FlowCollectorSource, FLOW_SECURITY_FINDING_KIND_LABEL, type SecuritySuppressionInput } from '../api/client';
import { btnGhostCls, btnSecondaryCls, chipNeutralCls } from '../components/styles';
import { SecuritySuppressionsDialog, suppressionPrefillFromFinding } from '../components/SecuritySuppressionsDialog';
import { SecuritySuppressionsTab } from '../components/SecuritySuppressionsTab';
import { orDash } from '../utils/format';

/** Well-known L4 port names for the port-stats tables (0 = no transport header). */
const PORT_NAMES: Record<number, string> = {
  0: '—', 53: 'DNS', 67: 'DHCP', 68: 'DHCP', 80: 'HTTP', 123: 'NTP', 443: 'HTTPS',
  445: 'SMB', 465: 'SMTPS', 587: 'Submission', 993: 'IMAPS', 995: 'POP3S', 1433: 'MSSQL',
  2049: 'NFS', 2222: 'SSH-alt', 3000: 'Web-3000', 3389: 'RDP', 5000: 'UPnP/RTSP', 5355: 'mDNS',
  6343: 'sFlow', 8080: 'HTTP-alt', 8443: 'HTTPS-alt', 12345: 'NetFlow', 1900: 'SSDP',
};

/** IANA protocol numbers → short names for the port tables. */
const PROTO_NAMES: Record<number, string> = {
  1: 'ICMP', 6: 'TCP', 17: 'UDP', 41: 'IPv6', 47: 'GRE', 50: 'ESP', 58: 'ICMPv6', 89: 'OSPF',
};

function portLabel(port: number): string {
  return PORT_NAMES[port] ? `${port} (${PORT_NAMES[port]})` : String(port);
}

/** Minimal inline SVG sparkline — no chart lib needed for a single series. */
function Sparkline({ values, width = 160, height = 32 }: { values: number[]; width?: number; height?: number }) {
  if (values.length < 2) return null;
  const min = Math.min(...values);
  const max = Math.max(...values);
  const span = max - min || 1;
  const stepX = width / (values.length - 1);
  const points = values
    .map((v, i) => `${(i * stepX).toFixed(1)},${(height - 2 - ((v - min) / span) * (height - 4)).toFixed(1)}`)
    .join(' ');
  return (
    <svg width={width} height={height} className="block" aria-hidden="true">
      <polyline points={points} fill="none" stroke="rgb(var(--accent-solid))" strokeWidth="1.5" strokeLinejoin="round" />
    </svg>
  );
}

/** Classification pill for a talker IP (internal vs internet/unknown). */
function ClassPill({ internal }: { internal: boolean }) {
  return (
    <span
      className={`inline-flex rounded px-1.5 py-0.5 text-xs font-medium uppercase ${
        internal ? 'bg-accent-teal text-accent-teal-fg' : 'bg-muted text-secondary'
      }`}
    >
      {internal ? 'internal' : 'external'}
    </span>
  );
}

/** Compact relative age for the flow-sources table ("3m ago", "2h ago").
 * Absolute fallbacks (future timestamps, >48 h old) render through the
 * user's time-format preferences — never raw UTC ISO slices. */
function fmtRelative(tsMs: number, formatTime: (v: number) => string, formatDate: (v: number) => string): string {
  if (!Number.isFinite(tsMs)) return '—';
  const diffMs = Date.now() - tsMs;
  if (diffMs < 0) return formatTime(tsMs);
  const s = Math.floor(diffMs / 1000);
  if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h}h ago`;
  return formatDate(tsMs);
}

/** Human labels for the flow security finding kinds (single source: client.ts, shared with the suppressions dialog). */
const FINDING_KIND_LABEL = FLOW_SECURITY_FINDING_KIND_LABEL;

/** Severity pill — same palette as the Notifications page. */
function SeverityPill({ severity }: { severity: FlowSecurityFinding['severity'] }) {
  const styles = severity === 'critical' ? 'bg-danger text-danger-fg'
    : severity === 'warning' ? 'bg-warning text-warning-fg'
      : 'bg-info text-info-fg';
  return <span className={`inline-flex rounded px-1.5 py-0.5 text-xs font-medium uppercase ${styles}`}>{severity}</span>;
}

/** ISO-3166 alpha-2 → flag emoji (regional indicators), e.g. "US" → 🇺🇸. */
function flagEmoji(code: string | null | undefined): string {
  if (!code || code.length !== 2) return '';
  const upper = code.toUpperCase();
  if (!/^[A-Z]{2}$/.test(upper)) return '';
  try {
    return String.fromCodePoint(...[...upper].map((c) => 0x1F1E6 + c.charCodeAt(0) - 65));
  } catch {
    return '';
  }
}

/** GeoIP location cell — "City, 🇺🇸 United States" or a faint dash. */
function LocationCell({ row }: { row: FlowTalker }) {
  const city = row.city?.trim() || null;
  const countryName = row.countryName?.trim() || null;
  if (!city && !countryName) return <span className="text-faint">—</span>;
  const flag = flagEmoji(row.countryCode);
  return (
    <span className="truncate text-xs" title={[city, `${flag} ${countryName}`.trim()].filter(Boolean).join(', ')}>
      {city && <>{city}{countryName ? ', ' : ''}</>}
      {countryName && <>
        {flag && <span className="mr-1">{flag}</span>}
        {countryName}
      </>}
    </span>
  );
}

/** Country cell for the per-country egress table — "🇺🇸 US" or a faint dash. */
function CountryCell({ row }: { row: FlowInternetCountry }) {
  const code = row.countryCode?.trim() || null;
  if (!code) return <span className="text-faint">—</span>;
  const flag = flagEmoji(code);
  return (
    <span className="flex items-center gap-1.5 text-xs" title={code}>
      {flag && <span>{flag}</span>}
      <span className="font-medium uppercase">{code}</span>
    </span>
  );
}

/**
 * Flows — sFlow/NetFlow traffic visibility. Shows who talks to the internet and
 * which devices talk to each other, aggregated from flow-collector plugin
 * samples (5-minute / hourly rollups). Gated by `flows:read`.
 */
export default function Flows() {
  const [range, setRange] = useState<TimeRangeValue>('6h');
  // Site filter — '' = all sites. Options come from /sites (gated on sites:read).
  const [siteId, setSiteId] = useState('');
  // Port drilldown — click a talker IP to scope the port tables to that host.
  const [drillIp, setDrillIp] = useState<string | null>(null);
  // Page tabs (Mail/Security pattern) — one long scroll was hard to read with
  // live traffic; each view group gets its own tab. Filters stay global above.
  const [tab, setTab] = useState<'traffic' | 'internet' | 'map' | 'networks' | 'ipHistory' | 'security' | 'suppressions' | 'collectors'>('traffic');

  // The Flows defaults come from central settings (system:read) so the page
  // opens on the configured range/site instead of hard-coded 24h / all sites.
  // Users without system:read keep the 6h / all-sites fallback.
  const settingsQ = useQuery({
    queryKey: ['settings'],
    queryFn: () => api.listSettings(),
    enabled: can('system:read'),
    staleTime: 60_000,
  });
  const flowsDefaults = useMemo(() => {
    if (!settingsQ.data) return null;
    const settings = settingsQ.data.settings;
    const rangeRaw = settings.find((s) => s.key === 'flowsDefaultTimeRange')?.value;
    const siteRaw = settings.find((s) => s.key === 'flowsDefaultSiteId')?.value;
    const PRESETS: TimeRangeValue[] = ['all', '15m', '1h', '6h', '24h', '7d', '30d'];
    return {
      range:
        typeof rangeRaw === 'string' && PRESETS.includes(rangeRaw as TimeRangeValue)
          ? (rangeRaw as TimeRangeValue)
          : '6h' as TimeRangeValue,
      siteId: typeof siteRaw === 'string' ? siteRaw : '',
    };
  }, [settingsQ.data]);
  const defaultsApplied = useRef(false);
  useEffect(() => {
    if (!flowsDefaults || defaultsApplied.current) return;
    defaultsApplied.current = true;
    setRange(flowsDefaults.range);
    setSiteId(flowsDefaults.siteId);
  }, [flowsDefaults]);

  // Memoized per range so query keys stay stable across re-renders. The Map
  // tab takes from/to as props (part of its query key) — recomputing fresh ISO
  // timestamps on every render would change that key and restart the fetch on
  // each page-level refetch (visible flicker). The window now slides at most
  // one refresh cycle behind real time, which is imperceptible; custom ranges
  // are absolute anyway. Rollups land every 5 minutes — refresh on that cadence.
  const windowIso = useMemo(() => resolveTimeRangeIso(range), [range]);
  // Every flow query shares the site filter (null = no filter).
  const siteParam = () => (siteId || undefined);
  const { formatDateTime, formatTime, formatDate } = useTimeFormat();
  const queryClient = useQueryClient();

  const sitesQuery = useQuery({ queryKey: ['sites'], queryFn: () => api.sites(), enabled: can('sites:read') });

  const talkersQuery = useQuery({
    queryKey: ['flows', 'top-talkers', range, siteId],
    queryFn: () => api.flowsTopTalkers({ ...windowIso, limit: 20, siteId: siteParam() }),
    refetchInterval: 60_000,
  });
  const internetQuery = useQuery({
    queryKey: ['flows', 'internet', range, siteId],
    queryFn: () => api.flowsInternet({ ...windowIso, siteId: siteParam() }),
    refetchInterval: 60_000,
  });
  const pairsQuery = useQuery({
    queryKey: ['flows', 'pairs', range, siteId],
    queryFn: () => api.flowsPairs({ ...windowIso, limit: 20, siteId: siteParam() }),
    refetchInterval: 60_000,
  });
  // Internet egress over time — the page's headline chart. Hourly buckets for
  // multi-day ranges keep the point count sane; 5-minute otherwise.
  const seriesQuery = useQuery({
    queryKey: ['flows', 'timeseries', range, siteId],
    queryFn: () => api.flowsTimeseries({ ...windowIso, bucket: range === '7d' || range === '30d' ? '1h' : '5m', class: 'internet', siteId: siteParam() }),
    refetchInterval: 60_000,
  });
  // Port usage — top source/destination ports (optionally scoped to one host).
  const portsQuery = useQuery({
    queryKey: ['flows', 'ports', range, siteId, drillIp],
    queryFn: () => api.flowsPorts({ ...windowIso, limit: 15, ip: drillIp ?? undefined, siteId: siteParam() }),
    refetchInterval: 60_000,
  });
  // Traffic per inventoried network (name + VLAN) — the "which networks" view.
  const networksQuery = useQuery({
    queryKey: ['flows', 'networks', range, siteId],
    queryFn: () => api.flowsNetworks({ ...windowIso, limit: 20, siteId: siteParam() }),
    refetchInterval: 60_000,
  });
  const collectorsQuery = useQuery({
    queryKey: ['flows', 'collectors'],
    queryFn: () => api.flowCollectors(),
    refetchInterval: 30_000,
  });
  // Per-exporter source stats — which IPs send flow data to which collector and
  // when they last spoke. Window-scoped like the other tabs (the server clamps
  // it to the raw tier's retention, since only flow_micro keeps collectorId).
  const sourcesQuery = useQuery({
    queryKey: ['flows', 'collector-sources', range],
    queryFn: () => api.flowCollectorSources(windowIso),
    refetchInterval: 60_000,
  });
  // Security findings — new internet destinations, port scans and egress
  // baseline breaches written by the flowSecurity worker (not time-ranged).
  // `showSuppressed` flips the visibility param: rows stamped "suppressedBy"
  // by a rule are excluded by default (design 2026-12-28).
  const [showSuppressed, setShowSuppressed] = useState(false);
  const securityQuery = useQuery({
    queryKey: ['flows', 'security', showSuppressed ? 'include' : 'exclude'],
    queryFn: () => api.flowsSecurity({ limit: 100, suppressed: showSuppressed ? 'include' : 'exclude' }),
    refetchInterval: 60_000,
  });
  // Suppression rules — toolbar badge count + "suppressed" pill resolution.
  // The dialog reads the same queryKey, so both stay in sync.
  const suppressionsQuery = useQuery({
    queryKey: ['security-suppressions'],
    queryFn: () => api.flowsSecuritySuppressions(),
    refetchInterval: 60_000,
  });
  const [suppDialog, setSuppDialog] = useState<{ open: boolean; prefill?: SecuritySuppressionInput }>({ open: false });
  // Invalidate the suppressions listing + the findings after a rule change —
  // the server reconciles open findings inside the mutation itself, so the
  // affected rows hide/appear on the next fetch of both queries.
  const invalidateSuppressions = () => {
    queryClient.invalidateQueries({ queryKey: ['security-suppressions'] });
    queryClient.invalidateQueries({ queryKey: ['flows', 'security'] });
  };
  // IP history — abuse-notice triage: every flow row for one IP across the
  // aggregate tiers. Inputs are committed by the Search button (not per
  // keystroke) and the query only runs once an IP is committed. No polling —
  // this is an investigation view, not a live one. Window + site come from
  // the global filter bar like every other tab.
  const [ipInput, setIpInput] = useState('');
  const [peerInput, setPeerInput] = useState('');
  const [dirFilter, setDirFilter] = useState<'' | 'in' | 'out'>('');
  const [ipSearch, setIpSearch] = useState<{ ip: string; peerIp: string; direction: '' | 'in' | 'out' } | null>(null);
  const ipHistoryQuery = useQuery({
    queryKey: ['flows', 'ip-history', range, siteId, ipSearch],
    queryFn: () => {
      const search = ipSearch!; // enabled: !!ipSearch gates the query
      return api.flowsIpHistory({
        ip: search.ip,
        ...windowIso,
        peerIp: search.peerIp || undefined,
        direction: search.direction || undefined,
        siteId: siteParam(),
      });
    },
    enabled: !!ipSearch,
  });

  // Per-tab loading flags — while none of a tab's queries has data yet and at
  // least one is still fetching, the tab shows a marquee LoadingBar (and its
  // tab label gets a pulsing dot) instead of an empty pane. On big flow_agg
  // tables the first fetch can take >10 s; refetches never re-trigger this.
  const [mapLoading, setMapLoading] = useState(false);
  const initialLoad = (queries: Array<{ isLoading: boolean; data?: unknown }>) =>
    !queries.some((q) => q.data != null) && queries.some((q) => q.isLoading);

  const trafficTabLoading = initialLoad([talkersQuery, seriesQuery, portsQuery, pairsQuery, internetQuery]);
  const internetTabLoading = initialLoad([internetQuery]);
  const networksTabLoading = initialLoad([networksQuery]);
  const securityTabLoading = initialLoad([securityQuery]);
  const suppressionsTabLoading = initialLoad([suppressionsQuery]);
  const collectorsTabLoading = initialLoad([collectorsQuery, sourcesQuery]);
  const ipHistoryTabLoading = initialLoad([ipHistoryQuery]);

  const talkerColumns: DataTableColumn<FlowTalker>[] = [
    {
      header: 'IP',
      key: 'ip',
      width: 170,
      exportValue: (row) => row.hostname ? `${row.ip} (${row.hostname})` : row.ip,
      render: (row) => (
        <div className="flex flex-col">
          {/* Clickable → scopes the port tables to this host (drilldown). */}
          <button
            type="button"
            onClick={() => setDrillIp(drillIp === row.ip ? null : row.ip)}
            title={`Show ports for ${row.ip}`}
            className={`text-left font-mono text-xs hover:underline ${drillIp === row.ip ? 'text-accent-solid' : ''}`}
          >
            {row.ip}
          </button>
          {row.hostname && (
            <span
              className="truncate text-xs text-faint"
              title={row.hostnameSource === 'reverse-dns' ? `${row.hostname} (reverse DNS)` : row.hostname}
            >
              {row.hostname}
              {row.hostnameSource === 'reverse-dns' && <span className="ml-1 opacity-60">(rDNS)</span>}
            </span>
          )}
        </div>
      ),
    },
    {
      header: 'Class',
      key: 'internal',
      width: 90,
      sortAccessor: (row) => (row.internal ? 1 : 0),
      render: (row) => <ClassPill internal={row.internal} />,
    },
    {
      header: 'Device',
      key: 'deviceName',
      width: 200,
      exportValue: (row) => row.deviceName ?? '',
      render: (row) => (row.deviceName ? <span className="text-sm">{row.deviceName}</span> : <span className="text-faint">—</span>),
    },
    {
      header: 'Network / VLAN',
      key: 'networkName',
      width: 150,
      exportValue: (row) => row.networkName ? `${row.networkName}${row.vlanId != null ? ` (VLAN ${row.vlanId})` : ''}` : '',
      render: (row) => (row.networkName || row.vlanId != null ? (
        <span className="text-xs">
          {row.networkName ?? '—'}
          {row.vlanId != null && <span className={`ml-1 ${chipNeutralCls}`}>{row.vlanId}</span>}
        </span>
      ) : (
        <span className="text-faint">—</span>
      )),
    },
    {
      // GeoIP location for external talkers — city + country from the active
      // database file (Settings → GeoIP). Empty while no DB is configured.
      header: 'Location',
      key: 'countryCode',
      width: 180,
      exportValue: (row) => [row.city, row.countryName].filter(Boolean).join(', '),
      sortAccessor: (row) => row.countryCode ?? '',
      render: (row) => <LocationCell row={row} />,
    },
    {
      header: 'Est. Bytes',
      key: 'estBytes',
      width: 120,
      sortAccessor: (row) => row.estBytes,
      render: (row) => <span className="font-mono text-xs">{formatBytes(row.estBytes)}</span>,
    },
    {
      // Multi-exporter dedup indicator — >1 means several devices on the path
      // exported this traffic and it was collapsed to one best observation.
      header: 'Observed by',
      key: 'observedBy',
      width: 100,
      sortAccessor: (row) => row.observedBy,
      render: (row) => (row.observedBy > 1 ? (
        <span className="rounded bg-accent-sky px-1.5 py-0.5 text-xs font-medium" title={`Seen by ${row.observedBy} exporters — deduplicated to the best observation`}>
          {row.observedBy}×
        </span>
      ) : (
        <span className="text-faint">—</span>
      )),
    },
    {
      header: 'Reported',
      key: 'reportedBytes',
      width: 120,
      hiddenByDefault: true,
      sortAccessor: (row) => row.reportedBytes,
      render: (row) => <span className="font-mono text-xs">{formatBytes(row.reportedBytes)}</span>,
    },
  ];

  const internetColumns: DataTableColumn<FlowInternetDevice>[] = [
    {
      header: 'Device',
      key: 'deviceName',
      width: 240,
      render: (row) => <span className="font-medium text-foreground">{orDash(row.deviceName)}</span>,
    },
    {
      header: 'Egress to Internet',
      key: 'estBytes',
      width: 160,
      sortAccessor: (row) => row.estBytes,
      render: (row) => <span className="font-mono text-xs">{formatBytes(row.estBytes)}</span>,
    },
    {
      header: 'Distinct Destinations',
      key: 'distinctDestinations',
      width: 160,
      sortAccessor: (row) => row.distinctDestinations,
      render: (row) => <span className="font-mono text-xs">{formatNumber(row.distinctDestinations)}</span>,
    },
  ];

  // Country aggregation over the stored GeoIP codes — only shown when a
  // database has resolved at least one destination.
  const countryColumns: DataTableColumn<FlowInternetCountry>[] = [
    {
      header: 'Country',
      key: 'countryCode',
      width: 160,
      sortAccessor: (row) => row.countryCode ?? '',
      render: (row) => <CountryCell row={row} />,
    },
    {
      header: 'Egress to Internet',
      key: 'estBytes',
      width: 160,
      sortAccessor: (row) => row.estBytes,
      render: (row) => <span className="font-mono text-xs">{formatBytes(row.estBytes)}</span>,
    },
    {
      header: 'Distinct Destinations',
      key: 'distinctDestinations',
      width: 160,
      sortAccessor: (row) => row.distinctDestinations,
      render: (row) => <span className="font-mono text-xs">{formatNumber(row.distinctDestinations)}</span>,
    },
  ];

  // Busiest host on one side of a pair — the actual container/VM behind the device.
  const topHostCell = (ip: string | null | undefined, host: string | null | undefined) => (
    ip ? (
      <span className="text-xs text-faint">
        {host && <span title={host}>{host}</span>}
        {!host && <span className="font-mono">{ip}</span>}
      </span>
    ) : null
  );

  const pairColumns: DataTableColumn<FlowPair>[] = [
    {
      header: 'Source',
      key: 'srcName',
      width: 240,
      render: (row) => (
        <div className="flex flex-col">
          <span className="font-medium text-foreground">{orDash(row.srcName)}</span>
          {topHostCell(row.srcTopIp, row.srcTopHost)}
        </div>
      ),
    },
    {
      header: 'Destination',
      key: 'dstName',
      width: 240,
      render: (row) => (
        <div className="flex flex-col">
          <span className="font-medium text-foreground">{orDash(row.dstName)}</span>
          {topHostCell(row.dstTopIp, row.dstTopHost)}
        </div>
      ),
    },
    {
      header: 'Est. Bytes',
      key: 'estBytes',
      width: 140,
      sortAccessor: (row) => row.estBytes,
      render: (row) => <span className="font-mono text-xs">{formatBytes(row.estBytes)}</span>,
    },
    {
      header: 'Distinct IP Pairs',
      key: 'distinctPairs',
      width: 140,
      sortAccessor: (row) => row.distinctPairs,
      render: (row) => <span className="font-mono text-xs">{formatNumber(row.distinctPairs)}</span>,
    },
  ];

  // Port tables share one column shape — the direction only changes the header.
  const portColumns = (direction: 'Source' | 'Destination'): DataTableColumn<FlowPortRow>[] => [
    {
      header: `${direction} Port`,
      key: 'port',
      width: 160,
      sortAccessor: (row) => row.port,
      render: (row) => <span className="font-mono text-xs">{portLabel(row.port)}</span>,
    },
    {
      header: 'Proto',
      key: 'proto',
      width: 80,
      sortAccessor: (row) => row.proto,
      render: (row) => <span className="text-xs">{PROTO_NAMES[row.proto] ?? `#${row.proto}`}</span>,
    },
    {
      header: 'Est. Bytes',
      key: 'estBytes',
      width: 120,
      sortAccessor: (row) => row.estBytes,
      render: (row) => <span className="font-mono text-xs">{formatBytes(row.estBytes)}</span>,
    },
  ];

  const networkColumns: DataTableColumn<FlowNetworkRow>[] = [
    {
      header: 'Network',
      key: 'name',
      width: 260,
      exportValue: (row) => row.subnets?.length ? `${row.name} (${row.subnets.join(', ')})` : row.name,
      render: (row) => (
        <div className="flex flex-col">
          {row.name === '(external)' ? (
            <span className={`w-fit ${chipNeutralCls}`}>External</span>
          ) : (
            <span className={row.name === '(unknown)' ? 'text-faint' : 'font-medium text-foreground'}>{row.name}</span>
          )}
          {row.subnets && row.subnets.length > 0 && (
            <span className="mt-0.5 flex flex-wrap gap-1">
              {row.subnets.slice(0, 3).map((s) => (
                <span key={s} className="rounded bg-muted px-1 py-0.5 font-mono text-xs">{s}</span>
              ))}
              {row.subnets.length > 3 && <span className="text-xs text-faint">+{row.subnets.length - 3}</span>}
            </span>
          )}
        </div>
      ),
    },
    {
      header: 'VLAN',
      key: 'vlanId',
      width: 80,
      sortAccessor: (row) => row.vlanId ?? -1,
      render: (row) => (row.vlanId != null ? <span className={chipNeutralCls}>{row.vlanId}</span> : <span className="text-faint">—</span>),
    },
    {
      header: 'Inbound',
      key: 'dstEstBytes',
      width: 120,
      sortAccessor: (row) => row.dstEstBytes,
      render: (row) => <span className="font-mono text-xs">{formatBytes(row.dstEstBytes)}</span>,
    },
    {
      header: 'Outbound',
      key: 'srcEstBytes',
      width: 120,
      sortAccessor: (row) => row.srcEstBytes,
      render: (row) => <span className="font-mono text-xs">{formatBytes(row.srcEstBytes)}</span>,
    },
    {
      header: 'Total',
      key: 'estBytes',
      width: 120,
      sortAccessor: (row) => row.estBytes,
      render: (row) => <span className="font-mono text-xs">{formatBytes(row.estBytes)}</span>,
    },
  ];

  const seriesValues = (seriesQuery.data?.points ?? []).map((p) => p.estBytes);
  const topSource = talkersQuery.data?.sources[0];
  const topPair = pairsQuery.data?.pairs[0];
  const collectors = collectorsQuery.data?.collectors ?? [];
  const ingest = collectorsQuery.data?.ingest;
  const securityWorker = securityQuery.data?.worker;
  const securityDns = securityQuery.data?.dnsHeuristics;

  // Resolve a suppression rule's note for the "suppressed" pill tooltip.
  const suppressedRules = suppressionsQuery.data?.suppressions ?? [];
  const suppressedRuleNote = (ruleId: string) =>
    suppressedRules.find((s) => s.rule.id === ruleId)?.rule.note ?? '';

  const findingColumns: DataTableColumn<FlowSecurityFinding>[] = [
    {
      header: 'Kind',
      key: 'kind',
      width: 175,
      exportValue: (row) => FINDING_KIND_LABEL[row.kind] ?? row.kind,
      render: (row) => (
        <span className="flex items-center gap-1.5 text-xs font-medium">
          {FINDING_KIND_LABEL[row.kind] ?? row.kind}
          {row.suppressedBy && (
            <span className={chipNeutralCls} title={suppressedRuleNote(row.suppressedBy)}>suppressed</span>
          )}
        </span>
      ),
    },
    {
      header: 'Severity',
      key: 'severity',
      width: 90,
      sortAccessor: (row) => ({ critical: 2, warning: 1, info: 0 }[row.severity] ?? 0),
      render: (row) => <SeverityPill severity={row.severity} />,
    },
    {
      header: 'Source',
      key: 'srcIp',
      width: 200,
      exportValue: (row) => row.deviceName ? `${row.srcIp} (${row.deviceName})` : row.srcIp,
      render: (row) => (
        <div className="flex flex-col">
          {row.deviceName && <span className="truncate text-xs font-medium" title={row.deviceName}>{row.deviceName}</span>}
          <span className="font-mono text-xs">{row.srcIp}</span>
        </div>
      ),
    },
    {
      header: 'Destination',
      key: 'dstIp',
      width: 150,
      exportValue: (row) => row.dstIp ?? '',
      render: (row) => row.dstIp ? <span className="font-mono text-xs">{row.dstIp}</span> : <span className="text-faint" title="Port scans touch many destinations — no single destination.">—</span>,
    },
    {
      header: 'Detail',
      key: 'detail',
      render: (row) => <span className="block truncate text-xs" title={row.detail}>{orDash(row.detail)}</span>,
    },
    {
      header: 'First seen',
      key: 'firstSeenAt',
      width: 170,
      sortAccessor: (row) => row.firstSeenAt,
      render: (row) => <span className="text-xs text-secondary">{formatDateTime(row.firstSeenAt)}</span>,
    },
    {
      header: 'Last seen',
      key: 'lastSeenAt',
      width: 170,
      sortAccessor: (row) => row.lastSeenAt,
      render: (row) => <span className="text-xs text-secondary">{formatDateTime(row.lastSeenAt)}</span>,
    },
    {
      header: '×',
      key: 'occurrences',
      width: 50,
      sortAccessor: (row) => row.occurrences,
      render: (row) => <span className="font-mono text-xs">{formatNumber(row.occurrences)}</span>,
    },
    {
      header: '',
      key: 'actions',
      width: 96,
      sortable: false,
      render: (row) =>
        can('flows:write') ? (
          <button
            type="button"
            className={`${btnGhostCls} px-2 py-1 text-xs`}
            onClick={() => setSuppDialog({ open: true, prefill: suppressionPrefillFromFinding(row) })}
          >
            Suppress…
          </button>
        ) : null,
    },
  ];

  // Flow sources — which exporter IPs send flow data to each collector (raw tier, window-scoped).
  const sourceColumns: DataTableColumn<FlowCollectorSource>[] = [
    {
      header: 'Exporter',
      key: 'agentIp',
      width: 240,
      sortable: false,
      exportValue: (row) => row.deviceName ? `${row.agentIp} (${row.deviceName})` : row.agentIp,
      render: (row) => (
        <div className="flex flex-col">
          <span className="font-mono text-xs">{row.agentIp}</span>
          {row.deviceName ? (
            <span className="text-xs text-secondary">{row.deviceName}</span>
          ) : (
            <span className="text-xs text-faint">unattributed</span>
          )}
        </div>
      ),
    },
    {
      header: 'Collector',
      key: 'collectorId',
      width: 200,
      sortable: false,
      exportValue: (row) => row.collectorName ?? row.collectorId,
      render: (row) => <span className="text-sm" title={row.collectorId}>{orDash(row.collectorName)}</span>,
    },
    {
      header: 'Tuples',
      key: 'tuples',
      width: 120,
      sortAccessor: (row) => row.tuples,
      exportValue: (row) => row.tuples,
      render: (row) => <span className="font-mono text-xs">{formatNumber(row.tuples)}</span>,
    },
    {
      header: 'Est. bytes',
      key: 'estBytes',
      width: 130,
      sortAccessor: (row) => row.estBytes,
      exportValue: (row) => row.estBytes,
      render: (row) => <span className="font-mono text-xs">{formatBytes(row.estBytes)}</span>,
    },
    {
      header: 'Last seen',
      key: 'lastSeenMs',
      width: 220,
      sortAccessor: (row) => row.lastSeenMs,
      exportValue: (row) => new Date(row.lastSeenMs).toISOString(),
      render: (row) => (
        <span className="font-mono text-xs">
          {formatDateTime(new Date(row.lastSeenMs).toISOString())}
          <span className="ml-2 text-faint">{fmtRelative(row.lastSeenMs, formatTime, formatDate)}</span>
        </span>
      ),
    },
  ];

  const ipHistoryColumns: DataTableColumn<FlowIpHistoryRow>[] = [
    {
      header: 'Time',
      key: 'bucket',
      width: 165,
      sortAccessor: (row) => row.bucket,
      exportValue: (row) => row.bucket,
      render: (row) => <span className="font-mono text-xs">{formatDateTime(row.bucket)}</span>,
    },
    {
      header: 'Dir',
      key: 'direction',
      width: 70,
      sortAccessor: (row) => row.direction,
      render: (row) =>
        row.direction === 'out' ? (
          <span className="font-medium text-accent-teal" title="Queried IP is the source">out ↑</span>
        ) : (
          <span className="text-secondary" title="Queried IP is the destination">in ↓</span>
        ),
    },
    {
      header: 'Source',
      key: 'srcIp',
      width: 230,
      sortAccessor: (row) => row.srcIp,
      exportValue: (row) => [row.srcIp, row.srcHostname, row.srcDeviceName].filter(Boolean).join(' '),
      render: (row) => (
        <span className="block truncate text-xs" title={[row.srcIp, row.srcHostname, row.srcDeviceName].filter(Boolean).join(' · ')}>
          <span className="font-mono">{row.srcIp}</span>
          {row.srcHostname && <span className="ml-1 text-secondary">({row.srcHostname})</span>}
          {row.srcCountryCode && <span className="ml-1 text-faint">{flagEmoji(row.srcCountryCode)}</span>}
        </span>
      ),
    },
    {
      header: 'Destination',
      key: 'dstIp',
      width: 230,
      sortAccessor: (row) => row.dstIp,
      exportValue: (row) => [row.dstIp, row.dstHostname, row.dstDeviceName].filter(Boolean).join(' '),
      render: (row) => (
        <span className="block truncate text-xs" title={[row.dstIp, row.dstHostname, row.dstDeviceName].filter(Boolean).join(' · ')}>
          <span className="font-mono">{row.dstIp}</span>
          {row.dstHostname && <span className="ml-1 text-secondary">({row.dstHostname})</span>}
          {row.dstCountryCode && <span className="ml-1 text-faint">{flagEmoji(row.dstCountryCode)}</span>}
        </span>
      ),
    },
    {
      header: 'Proto',
      key: 'proto',
      width: 80,
      sortAccessor: (row) => row.proto,
      render: (row) => <span className="text-xs">{PROTO_NAMES[row.proto] ?? row.proto}</span>,
    },
    {
      header: 'Port',
      key: 'dstPort',
      width: 120,
      sortAccessor: (row) => row.dstPort,
      render: (row) => <span className="font-mono text-xs">{row.dstPort ? portLabel(row.dstPort) : '—'}</span>,
    },
    {
      header: 'Bytes (est.)',
      key: 'estBytes',
      width: 110,
      sortAccessor: (row) => row.estBytes,
      exportValue: (row) => String(row.estBytes),
      render: (row) => <span className="font-mono text-xs">{formatBytes(row.estBytes)}</span>,
    },
    {
      header: 'Packets',
      key: 'packets',
      width: 100,
      sortAccessor: (row) => row.packets,
      exportValue: (row) => String(row.packets),
      render: (row) => <span className="font-mono text-xs">{formatNumber(row.packets)}</span>,
    },
    {
      header: 'Our side',
      key: 'ourDevice',
      width: 180,
      sortAccessor: (row) => (row.direction === 'out' ? row.srcDeviceName : row.dstDeviceName),
      exportValue: (row) => (row.direction === 'out' ? row.srcDeviceName : row.dstDeviceName),
      render: (row) => {
        const name = row.direction === 'out' ? row.srcDeviceName : row.dstDeviceName;
        return <span className="block truncate text-xs" title={orDash(name)}>{orDash(name)}</span>;
      },
    },
  ];

  return (
    <Layout title="Flows">
      {/* Filter bar — time-range preset + site filter. */}
      <div className="mb-3 flex shrink-0 items-center gap-2">
        <TimeRangeFilter value={range} onChange={setRange} />
        {can('sites:read') && (
          <select
            className="w-full max-w-xs rounded-md border border-strong px-2.5 py-1.5 text-sm"
            value={siteId}
            onChange={(e) => setSiteId(e.target.value)}
          >
            <option value="">All sites</option>
            {(sitesQuery.data ?? []).map((s) => (
              <option key={s.id} value={s.id}>
                {s.name}
              </option>
            ))}
          </select>
        )}
        {/* Port drilldown indicator — set by clicking a talker IP. */}
        {drillIp && (
          <button
            type="button"
            onClick={() => setDrillIp(null)}
            className="flex items-center gap-1 rounded-md border border-border bg-card px-2 py-1.5 text-xs hover:bg-muted"
            title="Clear port drilldown"
          >
            ports for <span className="font-mono">{drillIp}</span>
            <X size={12} />
          </button>
        )}
      </div>

      <PageTabs
        tabs={[
          { id: 'traffic', label: 'Traffic', icon: <Activity className="h-3.5 w-3.5" />, count: talkersQuery.data ? talkersQuery.data.sources.length + talkersQuery.data.destinations.length : null, loading: trafficTabLoading },
          { id: 'internet', label: 'Internet egress', icon: <Globe className="h-3.5 w-3.5" />, count: internetQuery.data?.perDevice.length ?? null, loading: internetTabLoading },
          { id: 'map', label: 'Map', icon: <MapIcon className="h-3.5 w-3.5" />, loading: mapLoading },
          { id: 'networks', label: 'Networks', icon: <Network className="h-3.5 w-3.5" />, count: networksQuery.data?.networks.length ?? null, loading: networksTabLoading },
          { id: 'ipHistory', label: 'IP history', icon: <History className="h-3.5 w-3.5" />, count: ipHistoryQuery.data?.rows.length ?? null, loading: ipHistoryTabLoading },
          { id: 'security', label: 'Security', icon: <ShieldAlert className="h-3.5 w-3.5" />, count: securityQuery.data ? securityQuery.data.findings.length : null, loading: securityTabLoading },
          { id: 'suppressions', label: 'Suppressions', icon: <ShieldCheck className="h-3.5 w-3.5" />, count: suppressionsQuery.data?.suppressions.length ?? null, loading: suppressionsTabLoading },
          { id: 'collectors', label: 'Collectors & sources', icon: <Server className="h-3.5 w-3.5" />, count: sourcesQuery.data?.sources.length ?? null, loading: collectorsTabLoading },
        ]}
        value={tab}
        onChange={setTab}
      />

      {tab === 'traffic' && (<>
      {/* Initial-load indicator — big flow tables can take >10 s on first fetch. */}
      {trafficTabLoading && <div className="mb-3 shrink-0"><LoadingBar label="Loading traffic…" /></div>}

      {/* Summary strip — internet egress total, top talker, busiest pair. */}
      {internetQuery.data && (
        <div className="mb-3 flex shrink-0 flex-wrap items-center gap-x-6 gap-y-1 rounded-lg border border-border bg-card px-4 py-2 text-xs">
          <span className="flex items-center gap-2 text-secondary">
            <Globe size={13} className="text-accent-solid" />
            {formatBytes(internetQuery.data.total.estBytes)} to internet ·{' '}
            {formatNumber(internetQuery.data.total.distinctDestinations)} destinations
          </span>
          {topSource && (
            <span className="flex items-center gap-2 text-secondary">
              <Radio size={13} className="text-muted-foreground" />
              top talker:{' '}
              <span className="font-mono">
                {topSource.ip}
                {topSource.hostname ? ` (${topSource.hostname})` : ''}
              </span>{' '}
              ({formatBytes(topSource.estBytes)})
            </span>
          )}
          {topPair && (
            <span className="flex items-center gap-2 text-secondary">
              <ArrowLeftRight size={13} className="text-muted-foreground" />
              busiest pair: {orDash(topPair.srcName)} → {orDash(topPair.dstName)} ({formatBytes(topPair.estBytes)})
            </span>
          )}
        </div>
      )}

      {/* Internet egress over time — headline chart. */}
      <div className="mb-3 shrink-0 rounded-lg border border-border bg-card px-4 py-2">
        <p className="text-xs font-medium text-secondary">Internet egress over time</p>
        {seriesQuery.isLoading && <p className="mt-1 text-sm text-muted-foreground">Loading…</p>}
        {!seriesQuery.isLoading && seriesValues.length > 0 && (
          <div className="flex items-end gap-4">
            <Sparkline values={seriesValues} width={560} height={48} />
            <span className="font-mono text-xs text-secondary">{formatBytes(Math.max(...seriesValues))} peak</span>
          </div>
        )}
        {!seriesQuery.isLoading && seriesValues.length > 0 && Math.max(...seriesValues) === 0 && (
          <p className="mt-1 text-sm text-faint">No internet egress in this window.</p>
        )}
      </div>

      {/* Top talkers — sources and destinations side by side. */}
      <div className="mt-3 grid shrink-0 grid-cols-1 gap-3 xl:grid-cols-2">
        {talkersQuery.data && (
          <DataTable
            columns={talkerColumns}
            rows={talkersQuery.data.sources}
            rowKey={(row) => `s|${row.ip}`}
            storageKey="flows-talkers-src"
            searchPlaceholder="Search source IPs…"
            emptyMessage="No traffic recorded in this window."
          />
        )}
        {talkersQuery.data && (
          <DataTable
            columns={talkerColumns}
            rows={talkersQuery.data.destinations}
            rowKey={(row) => `d|${row.ip}`}
            storageKey="flows-talkers-dst"
            searchPlaceholder="Search destination IPs…"
            emptyMessage="No traffic recorded in this window."
          />
        )}
      </div>

      {/* Port usage — most used L4 ports, source and destination. */}
      <div className="mt-3 shrink-0 rounded-lg border border-border bg-card px-4 py-2">
        <p className="flex items-center gap-2 text-xs font-medium text-secondary">
          <Activity size={13} /> Port usage{drillIp ? (
            <>
              {' '}for <span className="font-mono">{drillIp}</span>
              <button type="button" onClick={() => setDrillIp(null)} className="text-faint hover:text-foreground" title="Clear drilldown">
                <X size={12} />
              </button>
            </>
          ) : (
            ' — click a talker IP to drill down'
          )}
        </p>
        {portsQuery.isLoading && <p className="mt-1 text-sm text-muted-foreground">Loading…</p>}
        {!portsQuery.isLoading && portsQuery.data && (
          <div className="mt-2 grid grid-cols-1 gap-3 xl:grid-cols-2">
            <DataTable
              columns={portColumns('Source')}
              rows={portsQuery.data.sourcePorts}
              rowKey={(row) => `s|${row.port}|${row.proto}`}
              storageKey="flows-ports-src"
              emptyMessage="No source ports recorded in this window."
            />
            <DataTable
              columns={portColumns('Destination')}
              rows={portsQuery.data.destinationPorts}
              rowKey={(row) => `d|${row.port}|${row.proto}`}
              storageKey="flows-ports-dst"
              emptyMessage="No destination ports recorded in this window."
            />
          </div>
        )}
      </div>

      {/* Device-to-device pairs. */}
      {pairsQuery.data && (
        <DataTable
          columns={pairColumns}
          rows={pairsQuery.data.pairs}
          rowKey={(row) => `${row.srcDeviceId}|${row.dstDeviceId}`}
          storageKey="flows-pairs"
          searchPlaceholder="Search device pairs…"
          emptyMessage="No internal device-to-device traffic recorded in this window."
        />
      )}
      </>)}

      {tab === 'internet' && (<>
      {internetTabLoading && <div className="mb-3 shrink-0"><LoadingBar label="Loading internet egress…" /></div>}

      {/* Internet egress per device. */}
      {internetQuery.data && (
        <DataTable
          columns={internetColumns}
          rows={internetQuery.data.perDevice}
          rowKey={(row) => row.deviceId}
          storageKey="flows-internet"
          searchPlaceholder="Search devices…"
          emptyMessage="No internet egress recorded in this window — start the flow-collector plugin and point an sFlow or NetFlow exporter at it."
        />
      )}

      {/* Internet egress per country — from the stored GeoIP codes (Settings →
       *  GeoIP). Hidden entirely until a database has resolved ≥1 destination. */}
      {internetQuery.data?.perCountry && internetQuery.data.perCountry.length > 0 && (
        <div className="mt-3">
          <p className="mb-2 text-xs font-medium text-secondary">Internet egress by country</p>
          <DataTable
            columns={countryColumns}
            rows={internetQuery.data.perCountry}
            rowKey={(row) => `c|${row.countryCode ?? 'unknown'}`}
            storageKey="flows-internet-countries"
            searchPlaceholder="Search countries…"
            emptyMessage="No country data yet — fetch a GeoIP database (Settings → GeoIP)."
          />
        </div>
      )}
      </>)}

      {/* World map — international country→country + national site→site arcs.
       *  Inherits the global time range and site filter from above. The
       *  component reports its own initial-load state for the tab dot. */}
      {tab === 'map' && <WorldTrafficMap {...windowIso} siteId={siteParam()} onLoadingChange={setMapLoading} />}

      {tab === 'networks' && (<>
      {networksTabLoading && <div className="mb-3 shrink-0"><LoadingBar label="Loading network traffic…" /></div>}

      {/* Traffic per network — which documented networks the traffic lives on. */}
      <div className="shrink-0 rounded-lg border border-border bg-card px-4 py-2">
        <p className="flex items-center gap-2 text-xs font-medium text-secondary">
          <Globe size={13} /> Traffic per network
        </p>
        {networksQuery.isLoading && <p className="mt-1 text-sm text-muted-foreground">Loading…</p>}
        {!networksQuery.isLoading && networksQuery.data && (
          <DataTable
            columns={networkColumns}
            rows={networksQuery.data.networks}
            rowKey={(row) => `${row.name}|${row.vlanId ?? ''}`}
            storageKey="flows-networks"
            searchPlaceholder="Search networks…"
            emptyMessage="No network context recorded in this window — document your networks (Networks page) to see per-network traffic."
          />
        )}
      </div>
      </>)}

      {/* IP history — abuse-notice triage: every flow row for one IP across
          the aggregate tiers. Window + site come from the global filter bar;
          the query only runs once an IP is committed via Search/Enter. */}
      {tab === 'ipHistory' && (<>
      <div className="shrink-0 rounded-lg border border-border bg-card px-4 py-3">
        <p className="flex items-center gap-2 text-xs font-medium text-secondary">
          <History size={13} /> Connection history for one IP
        </p>
        <div className="mt-2 flex flex-wrap items-center gap-2">
          <input
            value={ipInput}
            onChange={(e) => setIpInput(e.target.value)}
            onKeyDown={(e) => { if (e.key === 'Enter' && ipInput.trim()) setIpSearch({ ip: ipInput.trim(), peerIp: peerInput.trim(), direction: dirFilter }); }}
            placeholder="IP — e.g. 116.202.82.204"
            className="w-60 rounded-md border border-border px-2.5 py-1.5 font-mono text-sm"
            aria-label="IP address"
          />
          <input
            value={peerInput}
            onChange={(e) => setPeerInput(e.target.value)}
            onKeyDown={(e) => { if (e.key === 'Enter' && ipInput.trim()) setIpSearch({ ip: ipInput.trim(), peerIp: peerInput.trim(), direction: dirFilter }); }}
            placeholder="peer IP (optional)"
            className="w-60 rounded-md border border-border px-2.5 py-1.5 font-mono text-sm"
            aria-label="Peer IP (optional)"
          />
          <select
            value={dirFilter}
            onChange={(e) => setDirFilter(e.target.value as '' | 'in' | 'out')}
            className="rounded-md border border-strong px-2 py-1.5 text-sm"
            aria-label="Direction"
          >
            <option value="">any direction</option>
            <option value="out">out — IP is source</option>
            <option value="in">in — IP is destination</option>
          </select>
          <button
            type="button"
            disabled={!ipInput.trim()}
            onClick={() => setIpSearch({ ip: ipInput.trim(), peerIp: peerInput.trim(), direction: dirFilter })}
            className="rounded-md bg-accent-teal px-3 py-1.5 text-sm font-medium text-accent-teal-fg hover:opacity-90 disabled:opacity-50"
          >
            Search
          </button>
          {ipSearch && (
            <button
              type="button"
              onClick={() => { setIpSearch(null); setIpInput(''); setPeerInput(''); setDirFilter(''); }}
              className="flex items-center gap-1 rounded-md border border-border bg-card px-2 py-1.5 text-xs hover:bg-muted"
              title="Clear IP history search"
            >
              <span className="font-mono">{ipSearch.ip}</span>
              {ipSearch.peerIp && <span className="font-mono">↔ {ipSearch.peerIp}</span>}
              <X size={12} />
            </button>
          )}
        </div>
        <p className="mt-1.5 text-xs text-faint">
          Window and site come from the filter bar above. Rows are per bucket (5-minute for windows up to 31 days, hourly beyond), endpoint pair and protocol — newest first.
        </p>
      </div>

      {ipHistoryTabLoading && <div className="mb-3 shrink-0"><LoadingBar label="Loading IP history…" /></div>}
      {ipSearch && !ipHistoryQuery.isLoading && ipHistoryQuery.data && (
        <div className="mt-3 shrink-0 rounded-lg border border-border bg-card px-4 py-2">
          <p className="text-xs font-medium text-secondary">
            {formatNumber(ipHistoryQuery.data.rows.length)} row{ipHistoryQuery.data.rows.length === 1 ? '' : 's'} for{' '}
            <span className="font-mono">{ipHistoryQuery.data.ip}</span> · tier{' '}
            <span className="font-mono">{ipHistoryQuery.data.table}</span>
            {ipHistoryQuery.data.rows.length >= 100 && (
              <span className="text-faint"> · row limit reached — narrow the window or add a peer filter</span>
            )}
          </p>
          <DataTable
            columns={ipHistoryColumns}
            rows={ipHistoryQuery.data.rows}
            rowKey={(row) => `${row.bucket}|${row.srcIp}|${row.dstIp}|${row.proto}`}
            storageKey="flows-ip-history"
            searchPlaceholder="Search history…"
            emptyMessage={`No flows recorded for ${ipSearch.ip} in this window.`}
          />
        </div>
      )}
      {ipSearch && ipHistoryQuery.isError && (
        <p className="mt-3 shrink-0 text-sm text-danger-fg">{(ipHistoryQuery.error as Error)?.message || 'Query failed'}</p>
      )}
      </>)}

      {/* Security findings — new destinations, port scans, egress baseline breaches. */}
      {tab === 'security' && (<>
      {securityTabLoading && <div className="mb-3 shrink-0"><LoadingBar label="Loading security findings…" /></div>}

      <div className="shrink-0 rounded-lg border border-border bg-card px-4 py-2">
        <p className="flex items-center gap-2 text-xs font-medium text-secondary">
          <ShieldAlert size={13} /> Security findings
        </p>
        <div className="mt-1.5 flex flex-wrap items-center gap-2">
          <button
            type="button"
            className={`${btnSecondaryCls} px-2 py-1 text-xs`}
            onClick={() => setTab('suppressions')}
          >
            Suppressions{suppressionsQuery.data ? ` (${suppressionsQuery.data.suppressions.length})` : ''}
          </button>
          <button
            type="button"
            aria-pressed={showSuppressed}
            className={`${btnGhostCls} flex items-center gap-1 px-2 py-1 text-xs`}
            onClick={() => setShowSuppressed((v) => !v)}
          >
            {showSuppressed ? <EyeOff size={12} /> : <Eye size={12} />}
            Show suppressed
          </button>
        </div>
        {securityQuery.isLoading && <p className="mt-1 text-sm text-muted-foreground">Loading…</p>}
        {!securityQuery.isLoading && securityQuery.data && (
          <>
            {securityWorker && (
              <p className="mt-1 text-xs text-faint">
                {securityWorker.enabled
                  ? `Flow worker active · last run ${formatDateTime(securityWorker.lastRunAt)} · ${formatNumber(securityWorker.seenDstCount)} known destinations`
                  : 'Flow worker disabled — enable “Flow security insights” in Settings → Flows.'}
                {securityWorker.seenBackfill?.pending && <span> · backfilling history — new-destination detection suppressed until coverage completes</span>}
                {securityWorker.lastError && <span className="text-danger-fg"> · last error: {securityWorker.lastError}</span>}
              </p>
            )}
            {securityDns && (
              <p className="mt-1 text-xs text-faint">
                {securityDns.enabled
                  ? `DNS heuristics active · last run ${formatDateTime(securityDns.lastRunAt)} · ${formatNumber(securityDns.dgaDomainCacheSize)} domains scored · ${formatNumber(securityDns.tunnelTrackedPairs)} tunnel pairs tracked`
                    + (securityDns.dgaConfirmedClients > 0 ? ` · ${formatNumber(securityDns.dgaConfirmedClients)} client(s) confirmed DGA` : '')
                  : 'DNS heuristics disabled — enable “DNS security heuristics” in Settings → Security.'}
                {securityDns.lastError && <span className="text-danger-fg"> · last error: {securityDns.lastError}</span>}
              </p>
            )}
            <DataTable
              columns={findingColumns}
              rows={securityQuery.data.findings}
              rowKey={(row) => row.id}
              rowClassName={(row) => (row.suppressedBy ? 'opacity-60' : undefined)}
              storageKey="flows-security"
              searchPlaceholder="Search findings…"
              emptyMessage="No open security findings — new internet destinations, port scans and egress baseline breaches will appear here."
            />
          </>
        )}
      </div>

      {suppDialog.open && (
        <SecuritySuppressionsDialog
          open
          prefill={suppDialog.prefill}
          onClose={() => setSuppDialog({ open: false })}
          onChanged={invalidateSuppressions}
        />
      )}
      </>)}

      {/* Suppression rules — the rule list as its own tab (DataTable with bulk
          actions); the dialog stays the create/edit surface for the
          "Suppress…" bridge on findings rows. */}
      {tab === 'suppressions' && (
        <SecuritySuppressionsTab canWrite={can('flows:write')} onChanged={invalidateSuppressions} />
      )}

      {/* Collector health — live plugin stats + API ingest queue. */}
      {tab === 'collectors' && (<>
      {collectorsTabLoading && <div className="mb-3 shrink-0"><LoadingBar label="Loading collector stats…" /></div>}

      <div className="shrink-0 rounded-lg border border-border bg-card px-4 py-2">
        <p className="flex items-center gap-2 text-xs font-medium text-secondary">
          <Server size={13} /> Collectors &amp; ingest
        </p>
        {collectorsQuery.isLoading && <p className="mt-1 text-sm text-muted-foreground">Loading…</p>}
        {!collectorsQuery.isLoading && collectors.length === 0 && (
          <p className="mt-1 text-sm text-faint">No flow-collector plugins registered — add one via the Plugins page.</p>
        )}
        {collectors.map((c) => (
          <div key={c.id} className="mt-1 flex flex-wrap items-center gap-x-4 gap-y-0.5 text-xs">
            <span className={`font-medium ${c.reachable ? 'text-success-fg' : 'text-danger-fg'}`}>
              {orDash(c.name)} ({c.reachable ? 'online' : 'offline'})
            </span>
            <span className="font-mono text-secondary">{formatNumber(c.samplesPerSec, 'samples/s')}</span>
            <span className="font-mono text-secondary">queue {formatNumber(c.queueDepth)}</span>
            <span className={`font-mono ${c.droppedTuplesTotal > 0 ? 'text-warning-fg' : 'text-secondary'}`}>
              dropped {formatNumber(c.droppedTuplesTotal)}
            </span>
          </div>
        ))}
        {ingest && (
          <p className="mt-1 text-xs text-faint">
            API ingest queue: depth {formatNumber(ingest.queueDepth)} · enqueued {formatNumber(ingest.enqueuedTotal)} · dropped{' '}
            {formatNumber(ingest.droppedTotal)} · inserted {formatNumber(ingest.insertedTotal)}
            {ingest.lastError && <span className="text-danger-fg"> · last error: {ingest.lastError}</span>}
          </p>
        )}
      </div>

      {/* Flow sources — which exporter IPs send flow data to each collector (raw tier, window-scoped). */}
      <div className="mt-3 shrink-0 rounded-lg border border-border bg-card px-4 py-2">
        <p className="flex items-center gap-2 text-xs font-medium text-secondary">
          <RadioTower size={13} /> Flow sources — who sends flow data
        </p>
        {sourcesQuery.isLoading && <p className="mt-1 text-sm text-muted-foreground">Loading…</p>}
        {sourcesQuery.isError && <p className="mt-1 text-sm text-danger-fg">Failed to load flow sources: {sourcesQuery.error?.message}</p>}
        {!sourcesQuery.isLoading && !sourcesQuery.isError && sourcesQuery.data && (
          <>
            <p className="mt-1 text-xs text-faint">
              {formatNumber(sourcesQuery.data.sources.length)} exporter(s) · {formatNumber(sourcesQuery.data.totalTuples)} tuples ·{' '}
              {formatBytes(sourcesQuery.data.totalEstBytes)} in range. Silence detection + thresholds configurable in Settings → Flows.
            </p>
            <DataTable
              columns={sourceColumns}
              rows={sourcesQuery.data.sources}
              rowKey={(row) => `${row.collectorId}|${row.agentIp}`}
              storageKey="flows-collector-sources"
              searchPlaceholder="Search exporter IPs…"
              emptyMessage="No flow data with exporter identity in this range yet — collector plugins report the sending device's IP (agentIp) per push."
            />
          </>
        )}
      </div>
      </>)}
    </Layout>
  );
}
