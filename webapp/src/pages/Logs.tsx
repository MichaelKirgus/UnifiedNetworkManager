import { useEffect, useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { FileText, RadioTower } from 'lucide-react';
import { Layout } from '../components/Layout';
import { DataTable, DataTableColumn } from '../components/DataTable';
import { DeviceChip } from '../components/DeviceChip';
import { PageTabs } from '../components/PageTabs';
import { TimeRangeFilter, resolveTimeRangeIso, type TimeRangeValue } from '../components/TimeRangeFilter';
import { ALL_PAGES, useServerTable } from '../components/useServerTable';
import { api, UnifiedLogEntry, SyslogSourceStats } from '../api/client';
import { useTimeFormat } from '../utils/time';

/** Small colored pill for the log level. */
const LEVEL_STYLES: Record<UnifiedLogEntry['level'], string> = {
  debug: 'bg-muted text-muted-foreground',
  info: 'bg-info text-info-fg',
  warn: 'bg-warning text-warning-fg',
  error: 'bg-danger text-danger-fg',
};

function LevelBadge({ level }: { level: UnifiedLogEntry['level'] }) {
  return (
    <span className={`inline-flex rounded px-1.5 py-0.5 text-xs font-medium uppercase ${LEVEL_STYLES[level] ?? 'bg-muted text-secondary'}`}>
      {level}
    </span>
  );
}

/** Compact relative age for the syslog-sources table ("3m ago", "2h ago").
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

/**
 * Unified log view — ONE time-ordered table over BOTH log sources (GET
 * /logs/unified): plugin operational logs (POST /plugin/logs, kept for
 * LOG_RETENTION_DAYS) and device log lines (security_events — syslog ingestion
 * + rotation-aware file tailing). Gated by `logs:read`; device rows are only
 * served to callers that also hold `security:read`.
 */
export default function Logs() {
  const { formatDateTime, formatTime, formatDate } = useTimeFormat();
  const [source, setSource] = useState('');
  const [level, setLevel] = useState('');
  const [pluginId, setPluginId] = useState('');
  const [deviceId, setDeviceId] = useState('');
  // Filter-bar search draft — debounced into the table's committed `q` below.
  const [searchDraft, setSearchDraft] = useState('');
  const [range, setRange] = useState<TimeRangeValue>('24h');
  // 'entries' = unified log table; 'sources' = per-IP/device syslog volume stats.
  const [view, setView] = useState<'entries' | 'sources'>('entries');

  // Options for the filter selects.
  const pluginsQuery = useQuery({ queryKey: ['plugins'], queryFn: api.plugins });
  const devicesQuery = useQuery({ queryKey: ['devices'], queryFn: api.devices });

  // Page-owned filters; any change resets the table to page 1 (hook behavior).
  const extra = useMemo(() => ({ source, level, pluginId, deviceId, range }), [source, level, pluginId, deviceId, range]);

  // Server-side pagination — rows are fetched per page by the API. The `from`
  // bound is computed at fetch time so "last hour" keeps sliding on refetch.
  const table = useServerTable<{ source: string; level: string; pluginId: string; deviceId: string; range: TimeRangeValue }, UnifiedLogEntry>({
    fetcher: async (p) => {
      // Relative presets slide with the current time; custom ranges are absolute.
      const { from, to } = resolveTimeRangeIso(p.range);
      const res = await api.unifiedLogs({
        source: (p.source || undefined) as 'plugin' | 'device' | undefined,
        level: p.level || undefined,
        pluginId: p.pluginId || undefined,
        deviceId: p.deviceId || undefined,
        search: p.q,
        from,
        to,
        page: p.pageSize === ALL_PAGES ? undefined : p.page,
        pageSize: p.pageSize === ALL_PAGES ? undefined : p.pageSize,
        all: p.pageSize === ALL_PAGES || undefined,
        sort: p.sort?.key === 'emittedAt' ? 'emittedAt' : undefined,
        dir: p.sort?.dir,
      });
      // Paged mode always returns the envelope; guard for safety.
      return Array.isArray(res) ? { rows: res, total: res.length } : { rows: res.rows, total: res.total };
    },
    extra,
    storageKey: 'logs',
  });

  // Debounce the filter-bar search into the committed server query (300 ms).
  useEffect(() => {
    const t = setTimeout(() => table.setQ(searchDraft.trim()), 300);
    return () => clearTimeout(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [searchDraft]);

  const plugins = useMemo(() => (pluginsQuery.data ?? []).slice().sort((a, b) => a.name.localeCompare(b.name)), [pluginsQuery.data]);
  const devices = useMemo(() => (devicesQuery.data ?? []).slice().sort((a, b) => a.name.localeCompare(b.name)), [devicesQuery.data]);

  const deviceNames = useMemo(() => new Map(devices.map((d) => [d.id, d.name] as const)), [devices]);

  // Per-source syslog volume (GET /logs/syslog-sources), same range as the entries view.
  const sourcesQuery = useQuery({
    queryKey: ['syslog-sources', range],
    queryFn: async () => {
      const { from, to } = resolveTimeRangeIso(range);
      return api.syslogSources({ from, to });
    },
    enabled: view === 'sources',
  });

  // Rows whose context is currently expanded (by row id).
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  function toggleContext(id: string) {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  const columns: DataTableColumn<UnifiedLogEntry>[] = [
    {
      header: 'Time',
      key: 'tsMs',
      width: 180,
      sortAccessor: (row) => row.tsMs,
      render: (row) => <span className="font-mono text-xs">{formatDateTime(new Date(row.tsMs).toISOString())}</span>,
    },
    {
      header: 'Level',
      key: 'level',
      width: 90,
      sortable: false, // server only sorts by emittedAt
      render: (row) => <LevelBadge level={row.level} />,
    },
    {
      header: 'Source',
      key: 'source',
      width: 110,
      sortable: false,
      exportValue: (row) => row.source,
      render: (row) => (
        <span className="text-xs font-medium uppercase tracking-wide text-secondary">
          {row.source === 'plugin' ? 'Plugin log' : 'Device log'}
        </span>
      ),
    },
    {
      header: 'Plugin',
      key: 'pluginName',
      width: 200,
      sortable: false,
      exportValue: (row) => row.pluginName ?? row.pluginId,
      render: (row) => (
        <span className="text-sm text-secondary" title={row.pluginId ?? undefined}>
          {row.pluginName ?? '—'}
        </span>
      ),
    },
    {
      header: 'Device',
      key: 'deviceName',
      width: 240,
      sortable: false,
      exportValue: (row) => row.deviceName ?? '',
      render: (row) =>
        row.deviceId ? (
          <DeviceChip deviceName={row.deviceName} managementAddress={null} pluginName={null} siteName={null} interfaces={[]} />
        ) : (
          <span className="text-xs text-faint">plugin-level</span>
        ),
    },
    {
      header: 'Sender',
      key: 'senderIp',
      width: 150,
      sortable: false,
      exportValue: (row) => row.senderIp ?? '',
      render: (row) =>
        row.source === 'device' && row.senderIp ? (
          <span className="font-mono text-xs" title="Network origin of the syslog packet (socket remote address)">
            {row.senderIp}
          </span>
        ) : (
          <span className="text-xs text-faint">—</span>
        ),
    },
    {
      header: 'Appname',
      key: 'appname',
      width: 180,
      sortable: false,
      exportValue: (row) => row.appname ?? '',
      render: (row) =>
        row.source === 'device' ? (
          <span className="font-mono text-xs" title={row.hostname ?? undefined}>
            {row.appname ?? row.hostname ?? '—'}
          </span>
        ) : (
          <span className="text-xs text-faint">—</span>
        ),
    },
    {
      header: 'Message',
      key: 'message',
      width: 520,
      sortable: false,
      render: (row) => (
        <div className="flex flex-col gap-1">
          <span className="break-words text-sm text-foreground">{row.message}</span>
          {row.context && Object.keys(row.context).length > 0 && (
            <>
              <button
                type="button"
                onClick={() => toggleContext(row.id)}
                className="self-start text-xs font-medium text-info-fg hover:underline"
              >
                {expanded.has(row.id) ? 'Hide details' : `Details (${Object.keys(row.context).length})`}
              </button>
              {expanded.has(row.id) && (
                <pre className="max-h-48 overflow-auto rounded bg-code-bg p-2 font-mono text-xs leading-relaxed text-code-fg">
                  {JSON.stringify(row.context, null, 2)}
                </pre>
              )}
            </>
          )}
        </div>
      ),
    },
  ];

  // Per-source syslog volume table — client-side (fleet-sized row count), sortable by Messages / Last seen.
  const sourceColumns: DataTableColumn<SyslogSourceStats>[] = [
    {
      header: 'Device',
      key: 'deviceId',
      width: 240,
      sortable: false,
      exportValue: (row) => deviceNames.get(row.deviceId ?? '') ?? row.hostname ?? '',
      render: (row) =>
        row.deviceId ? (
          <span className="text-sm">{deviceNames.get(row.deviceId) ?? row.deviceId}</span>
        ) : (
          <span className="text-xs text-faint">unattributed</span>
        ),
    },
    {
      header: 'Sender IP',
      key: 'senderIp',
      width: 160,
      sortable: false,
      exportValue: (row) => row.senderIp ?? '',
      render: (row) =>
        row.senderIp ? <span className="font-mono text-xs">{row.senderIp}</span> : <span className="text-xs text-faint">—</span>,
    },
    {
      header: 'Hostname',
      key: 'hostname',
      width: 200,
      sortable: false,
      exportValue: (row) => row.hostname ?? '',
      render: (row) =>
        row.hostname ? <span className="font-mono text-xs">{row.hostname}</span> : <span className="text-xs text-faint">—</span>,
    },
    {
      header: 'Messages',
      key: 'count',
      width: 140,
      sortAccessor: (row) => row.count,
      exportValue: (row) => row.count,
      render: (row) => <span className="font-mono text-sm font-medium">{row.count.toLocaleString()}</span>,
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

  return (
    <Layout title="Logs">

      {/* View switcher: unified entries vs per-source syslog volume — shared PageTabs design (same as Flows). */}
      <PageTabs
        tabs={[
          { id: 'entries', label: 'Log entries', icon: <FileText className="h-3.5 w-3.5" />, loading: table.isFetching },
          {
            id: 'sources',
            label: 'Syslog sources',
            icon: <RadioTower className="h-3.5 w-3.5" />,
            count: sourcesQuery.data?.sources.length ?? null,
            loading: sourcesQuery.isFetching,
          },
        ]}
        value={view}
        onChange={setView}
        actions={
          <span className="text-xs text-faint">
            Per-IP/device syslog volume; silence detection + thresholds configurable in Settings → Security.
          </span>
        }
      />

      {view === 'entries' ? (
      <>
      {/* Filter bar */}
      <div className="mb-4 grid grid-cols-1 gap-3 rounded-md border border-border bg-card p-3 shadow-sm sm:grid-cols-3 lg:grid-cols-6">
        <div>
          <label className="mb-1 block text-xs font-medium text-secondary">Source</label>
          <select className="w-full rounded-md border border-strong px-2.5 py-1.5 text-sm" value={source} onChange={(e) => setSource(e.target.value)}>
            <option value="">All sources</option>
            <option value="plugin">Plugin logs</option>
            <option value="device">Device logs</option>
          </select>
        </div>
        <div>
          <label className="mb-1 block text-xs font-medium text-secondary">Level</label>
          <select className="w-full rounded-md border border-strong px-2.5 py-1.5 text-sm" value={level} onChange={(e) => setLevel(e.target.value)}>
            <option value="">All levels</option>
            <option value="debug">Debug</option>
            <option value="info">Info</option>
            <option value="warn">Warn</option>
            <option value="error">Error</option>
          </select>
        </div>
        <div>
          <label className="mb-1 block text-xs font-medium text-secondary">Plugin</label>
          <select className="w-full rounded-md border border-strong px-2.5 py-1.5 text-sm" value={pluginId} onChange={(e) => setPluginId(e.target.value)}>
            <option value="">All plugins</option>
            {plugins.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
        </div>
        <div>
          <label className="mb-1 block text-xs font-medium text-secondary">Device</label>
          <select className="w-full rounded-md border border-strong px-2.5 py-1.5 text-sm" value={deviceId} onChange={(e) => setDeviceId(e.target.value)}>
            <option value="">All devices</option>
            {devices.map((d) => (
              <option key={d.id} value={d.id}>
                {d.name}
              </option>
            ))}
          </select>
        </div>
        <TimeRangeFilter label="Time range" value={range} onChange={setRange} />
        <div>
          <label className="mb-1 block text-xs font-medium text-secondary">Search</label>
          <input
            type="text"
            className="w-full rounded-md border border-strong px-2.5 py-1.5 text-sm"
            placeholder="Message or context…"
            value={searchDraft}
            onChange={(e) => setSearchDraft(e.target.value)}
          />
        </div>
      </div>

      {table.isError && (
        <p className="text-sm text-danger-fg">Failed to load logs: {table.error?.message}</p>
      )}
      <DataTable
        columns={columns}
        rows={table.data?.rows ?? []}
        rowKey={(row) => row.id}
        storageKey="logs"
        isFetching={table.isFetching}
        showSearch={false} // the filter bar above owns search (debounced into table.q)
        onSearch={table.setQ}
        externalSearch={table.q || null}
        serverPagination={{
          total: table.data?.total ?? 0,
          page: table.page,
          pageSize: table.pageSize,
          onPageChange: table.setPage,
          onPageSizeChange: table.setPageSize,
          // pageSizeOptions omitted → global `tablePageSizeOptions` setting + built-in "All".
          sort: table.sort,
          onSortChange: table.setSort,
        }}
        autoRefresh={{ intervalMs: 30_000, queries: [table] }}
        emptyMessage="No log entries in this range yet — plugin operational logs and device log lines (syslog, tailed files) both land here."
      />
      </>
      ) : (
      <>
      {/* Syslog sources: which IP/device sent how many messages */}
      <div className="mb-4 flex flex-wrap items-end gap-3 rounded-md border border-border bg-card p-3 shadow-sm">
        <TimeRangeFilter label="Time range" value={range} onChange={setRange} />
        {sourcesQuery.data && (
          <p className="text-sm text-secondary">
            <span className="font-medium text-foreground">{sourcesQuery.data.sources.length}</span> sources ·{' '}
            <span className="font-medium text-foreground">{sourcesQuery.data.totalMessages.toLocaleString()}</span> messages in range
          </p>
        )}
      </div>

      {sourcesQuery.isError && (
        <p className="text-sm text-danger-fg">Failed to load syslog sources: {sourcesQuery.error?.message}</p>
      )}
      <DataTable
        columns={sourceColumns}
        rows={sourcesQuery.data?.sources ?? []}
        rowKey={(row) => `${row.deviceId ?? ''}|${row.senderIp ?? ''}|${row.hostname ?? ''}`}
        storageKey="logs-sources"
        isFetching={sourcesQuery.isFetching}
        showSearch={false}
        emptyMessage="No syslog messages in this range yet — device log lines pushed via the syslog collector appear here per IP/device."
      />
      </>
      )}
    </Layout>
  );
}
