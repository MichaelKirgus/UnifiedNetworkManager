import { useEffect, useMemo, useState } from 'react';
import { useParams, useNavigate, useSearchParams, Link } from 'react-router-dom';
import clsx from 'clsx';
import { useQuery, useQueryClient, useMutation } from '@tanstack/react-query';
import { Copy, FolderOpen, Power, Plus, RefreshCw, Settings, Star, Terminal as TerminalIcon, Trash2 } from 'lucide-react';
import { DialogShell } from '../components/DialogShell';
import { Layout } from '../components/Layout';
import { DataTable, DataTableColumn } from '../components/DataTable';
import { ALL_PAGES, useServerTable } from '../components/useServerTable';
import { TimeRangeFilter, resolveTimeRangeIso, type TimeRangeValue } from '../components/TimeRangeFilter';
import { ConsoleDialog } from '../components/ConsoleDialog';
import { FileBrowserDialog } from '../components/FileBrowserDialog';
import { StatusBadge, statusReasonsTitle } from '../components/StatusBadge';
import { MetricView } from '../components/MetricView';
import { OptionForm } from '../components/OptionForm';
import { DeviceIcon } from '../components/DeviceIcon';
import { PluginAssignmentBuilder } from '../components/PluginAssignmentBuilder';
import DeviceDiagnosticsSection from '../components/DeviceDiagnosticsSection';
import DeviceConfigPanel from '../components/DeviceConfigPanel';
import DeviceHealthTab from '../components/DeviceHealthTab';
import { PageTabs, type PageTab } from '../components/PageTabs';
import { findDiagnosticsPlugin } from '../components/diagnostics/params';
import { api, DeviceAddress, LogEntry, DevicePluginAssignmentInput, MetricDescriptor, Plugin } from '../api/client';
import { can } from '../auth/permissions';
import { isValidAddress, addressError } from '../utils/address';
import { useTimeFormat } from '../utils/time';
import { bannerDangerCls, btnIconCls, btnPrimaryCls, btnSecondaryCls, chipNeutralCls } from '../components/styles';

/** The Device Detail page's tabs — Config replaces the old standalone page. */
type DetailTab = 'overview' | 'metrics' | 'health' | 'diagnostics' | 'logs' | 'config';

/** Resolves the current value for a metric descriptor from a metrics map. */
function resolveValue(descriptor: MetricDescriptor, metrics: Record<string, unknown>): unknown {
  return metrics[descriptor.key];
}

/** Small colored pill for the log level (same palette as the global Logs page). */
const LOG_LEVEL_STYLES: Record<LogEntry['level'], string> = {
  debug: 'bg-muted text-muted-foreground',
  info: 'bg-info text-info-fg',
  warn: 'bg-warning text-warning-fg',
  error: 'bg-danger text-danger-fg',
};

function LogLevelBadge({ level }: { level: LogEntry['level'] }) {
  return (
    <span className={`inline-flex rounded px-1.5 py-0.5 text-xs font-medium uppercase ${LOG_LEVEL_STYLES[level] ?? 'bg-muted text-secondary'}`}>
      {level}
    </span>
  );
}

export default function DeviceDetail() {
  const { formatDateTime } = useTimeFormat();
  const { deviceId } = useParams<{ deviceId: string }>();
  const navigate = useNavigate();
  const queryClient = useQueryClient();

  // Write gating — the page needs devices:read (route guard); mutating actions
  // additionally need their own permission. Reference data for the add-plugin
  // modal is only fetched when the user may actually write.
  const canWriteDevices = can('devices:write');
  const canManagePlugins = can('plugins:manage');

  // Which assignment's settings are being edited (null = closed).
  const [settingsPluginId, setSettingsPluginId] = useState<string | null>(null);
  const [showAddPlugin, setShowAddPlugin] = useState(false);

  // Secondary IP management.
  const [showAddIp, setShowAddIp] = useState(false);
  const [newIpInput, setNewIpInput] = useState('');
  const [ipError, setIpError] = useState<string | null>(null);

  // Device deletion (409 while plans reference the device).
  const deleteDevice = useMutation({
    mutationFn: (id: string) => api.deleteDevice(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['devices'] });
      navigate('/devices');
    },
  });

  // Telemetry polling toggle — disabled devices keep their historical data +
  // last metrics; re-enabling resumes polling.
  const [toggleError, setToggleError] = useState<string | null>(null);
  const toggleEnabled = useMutation({
    mutationFn: (enabled: boolean) => api.updateDevice(deviceId as string, { enabled }),
    onSuccess: () => {
      setToggleError(null);
      invalidateDevice();
    },
    onError: (err: Error) => setToggleError(err.message),
  });

  // Clone reuses all settings; the Devices page opens its edit form for the
  // clone (?edit=<id>) so the user can change the IP or other values.
  const [cloneError, setCloneError] = useState<string | null>(null);
  const cloneDevice = useMutation({
    mutationFn: () => api.cloneDevice(deviceId as string),
    onSuccess: (cloned) => {
      setCloneError(null);
      queryClient.invalidateQueries({ queryKey: ['devices'] });
      navigate(`/devices?edit=${encodeURIComponent(cloned.id)}`);
    },
    onError: (err: Error) => setCloneError(err.message),
  });

  // Force an immediate re-poll of THIS device — bypasses the staggered windows
  // and refreshes both live metrics and inventory now. Diagnostic path for
  // "is this device reachable right now?"; regular deadlines stay untouched.
  const [refreshError, setRefreshError] = useState<string | null>(null);
  const refreshDevice = useMutation({
    mutationFn: () => api.refreshDevices([deviceId as string]),
    onSuccess: (data) => {
      setRefreshError(null);
      invalidateDevice();
      queryClient.invalidateQueries({ queryKey: ['deviceTelemetry', deviceId] });
      // Inventory tables were re-ingested — refresh the cross-device views too.
      for (const key of ['networks', 'hosts', 'tunnels', 'services', 'routes', 'firewallRules', 'wifi', 'storage', 'containers', 'vms']) {
        queryClient.invalidateQueries({ queryKey: [key] });
      }
      const r = data.results[0];
      if (r && !r.ok) {
        const detail = r.error ?? r.results.filter((x) => !x.reachable).map((x) => x.error ?? 'unreachable').join('; ') ?? 'no plugin reachable';
        setRefreshError(`Refresh finished with problems: ${detail}`);
      }
    },
    onError: (err: Error) => setRefreshError(err.message),
  });

  const devicesQuery = useQuery({
    queryKey: ['devices'],
    queryFn: api.devices,
    enabled: Boolean(deviceId),
  });

  // pluginsQuery feeds the header icon + add-plugin modal; secretsQuery only
  // the modal. Both are gated on their read permissions (the API enforces them).
  const pluginsQuery = useQuery({ queryKey: ['plugins'], queryFn: api.plugins, enabled: Boolean(deviceId) && can('plugins:read') });
  const secretsQuery = useQuery({ queryKey: ['secrets'], queryFn: api.secrets, enabled: Boolean(deviceId) && canWriteDevices && can('secrets:read') });

  const monitoringQuery = useQuery({
    queryKey: ['monitoring', deviceId],
    queryFn: () => api.monitoring(deviceId as string),
    enabled: Boolean(deviceId),
    refetchInterval: 15_000,
  });

  const telemetryQuery = useQuery({
    queryKey: ['deviceTelemetry', deviceId],
    queryFn: () => api.deviceTelemetry(deviceId as string, 30),
    enabled: Boolean(deviceId),
    refetchInterval: 30_000,
  });

  // Per-device plugin log entries (gated by logs:read — logs can carry critical
  // details). Server-side pagination; time range defaults to the last 24 hours.
  const [logLevelFilter, setLogLevelFilter] = useState('');
  const [logRange, setLogRange] = useState<TimeRangeValue>('24h');
  const logsEnabled = Boolean(deviceId) && can('logs:read');
  const logExtra = useMemo(
    () => ({ deviceId: (deviceId as string) || '', level: logLevelFilter, range: logRange }),
    [deviceId, logLevelFilter, logRange]
  );
  const logsTable = useServerTable<{ deviceId: string; level: string; range: TimeRangeValue }, LogEntry>({
    fetcher: async (p) => {
      // Relative presets slide with the current time; custom ranges are absolute.
      const { from, to } = resolveTimeRangeIso(p.range);
      const res = await api.logs({
        deviceId: p.deviceId || undefined,
        level: (p.level || undefined) as LogEntry['level'] | undefined,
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
    extra: logExtra,
    storageKey: 'device-detail-logs',
    refetchIntervalMs: 15_000,
    enabled: logsEnabled,
  });

  // Rows whose structured context is currently expanded (by row id).
  const [logExpanded, setLogExpanded] = useState<Set<string>>(new Set());
  function toggleLogContext(id: string) {
    setLogExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  // Columns for the per-device logs table — same shape as the global Logs page,
  // minus the Device column (this is already one device's view).
  const logColumns: DataTableColumn<LogEntry>[] = [
    {
      header: 'Time',
      key: 'emittedAt',
      width: 180,
      sortAccessor: (row) => new Date(row.emittedAt).getTime(),
      render: (row) => <span className="font-mono text-xs">{formatDateTime(row.emittedAt)}</span>,
    },
    {
      header: 'Level',
      key: 'level',
      width: 90,
      sortable: false, // server only sorts by emittedAt
      render: (row) => <LogLevelBadge level={row.level} />,
    },
    {
      header: 'Plugin',
      key: 'pluginName',
      width: 200,
      sortable: false,
      exportValue: (row) => row.pluginName ?? row.pluginId,
      render: (row) => (
        <span className="text-sm text-secondary" title={row.pluginId}>
          {row.pluginName ?? '—'}
        </span>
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
                onClick={() => toggleLogContext(row.id)}
                className="self-start text-xs font-medium text-info-fg hover:underline"
              >
                {logExpanded.has(row.id) ? 'Hide details' : `Details (${Object.keys(row.context).length})`}
              </button>
              {logExpanded.has(row.id) && (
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

  const device = (devicesQuery.data ?? []).find((d) => d.id === deviceId);
  const assignments = useMemo(
    () => [...(device?.plugins ?? [])].sort((a, b) => Number(b.isPrimary) - Number(a.isPrimary)),
    [device]
  );

  // Primary plugin (first after the sort above) as a full Plugin row — needed
  // for its icon + model catalog in the header.
  // The Config page is available when ANY assigned plugin advertises the
  // 'deviceState' capability (live device state + actions via plans).
  const hasDeviceConfig = useMemo(
    () =>
      assignments.some((a) => {
        if (a.pluginCapabilities?.includes('deviceState')) return true;
        const p = (pluginsQuery.data ?? []).find((x) => x.id === a.pluginId);
        return p?.capabilities?.includes('deviceState') ?? false;
      }),
    [assignments, pluginsQuery.data]
  );

  const primaryPlugin: Plugin | null = useMemo(() => {
    if (assignments.length === 0) return null;
    return (pluginsQuery.data ?? []).find((p) => p.id === assignments[0].pluginId) ?? null;
  }, [assignments, pluginsQuery.data]);

  // --- SSH console (capability 'sshConsole') ---------------------------------
  // The Shell button only renders when an assigned plugin advertises the
  // 'sshConsole' capability — GENERIC: any future plugin serving /console gets
  // the web terminal for free. Opens a host login shell on the device.
  /** The assignment whose plugin serves the console (first match) — null = no Shell button. */
  const consoleAssignment = useMemo(
    () =>
      assignments.find((a) => {
        if (a.pluginCapabilities?.includes('sshConsole')) return true;
        const p = (pluginsQuery.data ?? []).find((x) => x.id === a.pluginId);
        return p?.capabilities?.includes('sshConsole') ?? false;
      }) ?? null,
    [assignments, pluginsQuery.data],
  );
  const hasSshConsole = consoleAssignment !== null;
  /** True while the host-shell console dialog is open. */
  const [consoleOpen, setConsoleOpen] = useState(false);

  // --- Filesystem browser (capability 'filesystem') ---------------------------
  // The Files button only renders when an assigned plugin advertises the
  // 'filesystem' capability — GENERIC: any future storage plugin serving POST
  // /filesystem gets it for free. Opens the device's full tree at '/' (the
  // Storage page offers per-filesystem browsing with scoped roots).
  const filesystemAssignment = useMemo(
    () =>
      assignments.find((a) => {
        if (a.pluginCapabilities?.includes('filesystem')) return true;
        const p = (pluginsQuery.data ?? []).find((x) => x.id === a.pluginId);
        return p?.capabilities?.includes('filesystem') ?? false;
      }) ?? null,
    [assignments, pluginsQuery.data],
  );
  const hasFilesystem = filesystemAssignment !== null;
  /** True while the root file-browser dialog is open. */
  const [filesOpen, setFilesOpen] = useState(false);

  // --- Network diagnostics (capability 'diagnostics') -------------------------
  // Same resolution as console/filesystem: the first assignment whose plugin
  // advertises 'diagnostics' (pluginCapabilities first, Plugin.capabilities
  // fallback). The pluginId rides along so every run pins the serving plugin
  // explicitly (amendment R-T2) rather than relying on the backend default.
  const diagnosticsPlugin = useMemo(
    () => findDiagnosticsPlugin(assignments, pluginsQuery.data),
    [assignments, pluginsQuery.data],
  );

  // --- Tabs (Devices.tsx pattern: URL-driven ?tab=…) ------------------------
  // Overview is the default; an unknown or gated-off tab param falls back to
  // it, so a stale ?tab=config deep link degrades gracefully (test 7).
  const [searchParams, setSearchParams] = useSearchParams();
  const tabParam = searchParams.get('tab');
  const detailTabs: PageTab<DetailTab>[] = [
    { id: 'overview', label: 'Overview' },
    { id: 'metrics', label: 'Metrics' },
    // Health is unconditional — every device gets the tab; plugins without a
    // declared catalog see the honest empty state (pinned Task 8 decision).
    { id: 'health', label: 'Health' },
    ...(diagnosticsPlugin ? [{ id: 'diagnostics' as const, label: 'Diagnostics' }] : []),
    ...(can('logs:read') ? [{ id: 'logs' as const, label: 'Logs' }] : []),
    ...(hasDeviceConfig ? [{ id: 'config' as const, label: 'Config' }] : []),
  ];
  const tab: DetailTab = detailTabs.some((t) => t.id === tabParam) ? (tabParam as DetailTab) : 'overview';
  const setTab = (next: DetailTab) => {
    const p = new URLSearchParams(searchParams);
    if (next === 'overview') p.delete('tab'); else p.set('tab', next);
    setSearchParams(p, { replace: true });
  };

  // Static descriptors (from /discover) as a fallback for plugins that have
  // not reported live descriptors yet. Needs plugins:read (API-gated).
  const [fallbackDescriptors, setFallbackDescriptors] = useState<Record<string, MetricDescriptor[]>>({});
  useEffect(() => {
    if (!can('plugins:read')) return;
    let cancelled = false;
    Promise.all(
      assignments.map(async (a) => {
        try {
          return [a.pluginId, (await api.pluginMetrics(a.pluginId)).metrics] as const;
        } catch {
          return [a.pluginId, []] as const;
        }
      })
    ).then((entries) => {
      if (!cancelled) setFallbackDescriptors(Object.fromEntries(entries));
    });
    return () => {
      cancelled = true;
    };
  }, [assignments]);

  function invalidateDevice() {
    queryClient.invalidateQueries({ queryKey: ['devices'] });
    queryClient.invalidateQueries({ queryKey: ['monitoring', deviceId] });
  }

  const removeAssignment = useMutation({
    mutationFn: (pluginId: string) => api.removeDevicePlugin(deviceId as string, pluginId),
    onSuccess: invalidateDevice,
  });

  const setPrimary = useMutation({
    mutationFn: (pluginId: string) => api.setPrimaryPlugin(deviceId as string, pluginId),
    onSuccess: invalidateDevice,
  });

  const addAssignments = useMutation({
    mutationFn: async (inputs: DevicePluginAssignmentInput[]) => {
      for (const input of inputs) {
        await api.addDevicePlugin(deviceId as string, input);
      }
    },
    onSuccess: () => {
      invalidateDevice();
      setShowAddPlugin(false);
    },
  });

  const addIp = useMutation({
    mutationFn: (address: string) => api.addDeviceIp(deviceId as string, address),
    onSuccess: () => {
      invalidateDevice();
      setShowAddIp(false);
      setNewIpInput('');
      setIpError(null);
    },
  });

  const removeIp = useMutation({
    mutationFn: (ipId: string) => api.removeDeviceIp(deviceId as string, ipId),
    onSuccess: invalidateDevice,
  });

  const history = telemetryQuery.data?.history ?? [];
  function historyFor(pluginId: string, descriptor: MetricDescriptor) {
    if (descriptor.visualization !== 'plot') return undefined;
    return history
      .filter((h) => h.pluginId === pluginId)
      .map((h) => {
        const v = resolveValue(descriptor, h.metrics);
        return typeof v === 'number' ? { collectedAt: h.collectedAt, value: v } : null;
      })
      .filter((p): p is { collectedAt: string; value: number } => p !== null);
  }

  const snapshots = monitoringQuery.data?.snapshots ?? [];
  const settingsAssignment = assignments.find((a) => a.pluginId === settingsPluginId);

  // --- Identity rows (firmware + serial) ----------------------------------
  // Canonical contract (docs/PLUGIN-DEVELOPMENT.md §5): every plugin emits the
  // running firmware/software version under system.swVersion on every poll.
  const FIRMWARE_METRIC_KEYS = ['system.swVersion'];
  const SERIAL_METRIC_KEYS = ['system.serialNumber'];

  /** First non-empty value across the snapshots; the primary plugin's snapshot wins. */
  function firstMetricValue(keys: string[]): { value: string; pluginName?: string } | null {
    const ordered = [...snapshots].sort(
      (a, b) => Number(b.pluginId === primaryPlugin?.id) - Number(a.pluginId === primaryPlugin?.id)
    );
    for (const snap of ordered) {
      for (const k of keys) {
        const v = snap.metrics[k];
        if (typeof v === 'string' && v.trim() !== '') {
          return { value: v, pluginName: assignments.find((a) => a.pluginId === snap.pluginId)?.pluginName };
        }
      }
    }
    return null;
  }

  const firmwareInfo = firstMetricValue(FIRMWARE_METRIC_KEYS);
  const serialInfo = firstMetricValue(SERIAL_METRIC_KEYS);

  function IdentityRow({ label, info }: { label: string; info: { value: string; pluginName?: string } | null }) {
    return (
      <div className="flex items-center gap-3 py-2 first:pt-0 last:pb-0">
        <dt className="w-40 shrink-0 text-sm font-medium text-muted-foreground">{label}</dt>
        <dd className="min-w-0 flex-1">
          {info ? (
            <span className="flex items-baseline gap-2">
              <span className="break-all font-mono text-xs text-foreground">{info.value}</span>
              {snapshots.length > 1 && info.pluginName && (
                <span className="shrink-0 text-xs text-faint">via {info.pluginName}</span>
              )}
            </span>
          ) : (
            <span className="text-sm text-faint">—</span>
          )}
        </dd>
      </div>
    );
  }

  return (
    <Layout
      title={device?.name ?? deviceId}
      actions={
        <>
          {/* Polling disabled → the last health is stale and misleading; show
              ONLY the disabled tag (same rule as the Devices table). */}
          {monitoringQuery.data && device?.enabled !== false && (
            <StatusBadge status={monitoringQuery.data.health} title={statusReasonsTitle(monitoringQuery.data.health, monitoringQuery.data.healthReasons)} />
          )}
          {device?.enabled === false && (
            <span
              title="Telemetry polling disabled — live status hidden, historical data and last metrics are preserved"
              className="rounded-full bg-muted px-2.5 py-1 text-xs font-semibold uppercase tracking-wide text-secondary"
            >
              disabled
            </span>
          )}
          {device && canWriteDevices && (
          <div className="flex items-center gap-2">
            {hasSshConsole && (
              <button
                onClick={() => setConsoleOpen(true)}
                title="Open an interactive SSH shell on this device (like PuTTY) — uses the bound SSH credential"
                className={btnSecondaryCls}
              >
                <TerminalIcon className="h-4 w-4" />
                Shell
              </button>
            )}
            {hasFilesystem && (
              <button
                onClick={() => setFilesOpen(true)}
                title="Browse the device's filesystem over SFTP — uses the bound SSH credential"
                className={btnSecondaryCls}
              >
                <FolderOpen className="h-4 w-4" />
                Files
              </button>
            )}
            <button
              onClick={() => refreshDevice.mutate()}
              disabled={refreshDevice.isPending}
              title="Force an immediate re-poll — metrics + inventory now (diagnostics)"
              className={btnSecondaryCls}
            >
              <RefreshCw className={`h-4 w-4 ${refreshDevice.isPending ? 'animate-spin' : ''}`} />
              Refresh now
            </button>
            {refreshError && (
              <span title={refreshError} className="max-w-xs truncate text-xs text-danger-fg">
                {refreshError}
              </span>
            )}
            <button
              onClick={() => {
                const next = device.enabled === false;
                if (window.confirm(next ? `Resume polling "${device.name}"?` : `Stop polling "${device.name}"?\nIts historical data and last metrics are preserved.`)) {
                  toggleEnabled.mutate(next);
                }
              }}
              disabled={toggleEnabled.isPending}
              className={`flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-sm font-medium disabled:opacity-50 ${
                device.enabled === false
                  ? 'border-success-border text-success-fg hover:bg-success/40'
                  : 'border-border text-secondary hover:bg-background'
              }`}
            >
              <Power className="h-4 w-4" />
              {device.enabled === false ? 'Enable polling' : 'Disable polling'}
            </button>
            <button
              onClick={() => {
                if (window.confirm(`Clone device "${device.name}"?\nAll plugin assignments, credentials, secondary IPs and per-device settings are reused. The edit form opens so you can change the IP or other settings.`)) {
                  cloneDevice.mutate();
                }
              }}
              disabled={cloneDevice.isPending}
              className={btnSecondaryCls}
            >
              <Copy className="h-4 w-4" />
              Clone
            </button>
            <button
              onClick={() => {
                if (window.confirm(`Delete device "${device.name}"?\nIts plugin assignments, secondary IPs and telemetry history are removed. Plans referencing it must be deleted first.`)) {
                  deleteDevice.mutate(device.id);
                }
              }}
              disabled={deleteDevice.isPending}
              className="flex items-center gap-1.5 rounded-md border border-danger-border px-3 py-1.5 text-sm font-medium text-danger-fg hover:bg-danger disabled:opacity-50"
            >
              <Trash2 className="h-4 w-4" />
              Delete device
            </button>
          </div>
          )}
        </>
      }
    >
      <div className="mb-4 flex items-center gap-3">
        <Link to="/devices" className="text-sm text-muted-foreground hover:underline">
          &larr; Back to devices
        </Link>
        <DeviceIcon plugin={primaryPlugin} model={device?.model} size="lg" />
        {device && (device.model || device.firmwareVersion) && (
          <p className="text-xs text-faint">
            {[device.vendor, ...(device.deviceTypes ?? []), device.model, device.firmwareVersion].filter(Boolean).join(' · ')}
          </p>
        )}
      </div>

      {(toggleError || cloneError) && (
        <div className={`mb-4 text-danger-fg ${bannerDangerCls}`}>
          {toggleError ?? cloneError}
        </div>
      )}

      {deleteDevice.error && (
        <div className={`mb-4 text-danger-fg ${bannerDangerCls}`}>
          {(deleteDevice.error as Error).message}
        </div>
      )}

      <PageTabs tabs={detailTabs} value={tab} onChange={setTab} />

      {tab === 'overview' && (
        <>
          {/* --- Identity: firmware + serial (from the plugins' monitoring data) */}
      <section className="mb-8 rounded-md border border-border bg-card p-4 shadow-sm">
        <h2 className="mb-3 text-sm font-semibold uppercase tracking-wide text-muted-foreground">Identity</h2>
        <dl className="divide-y divide-border">
          <IdentityRow label="Firmware version" info={firmwareInfo} />
          <IdentityRow label="Serial number" info={serialInfo} />
        </dl>
      </section>

      {/* --- Plugin assignments ------------------------------------------- */}
      <section className="mb-8 rounded-md border border-border bg-card p-4 shadow-sm">
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-sm font-semibold uppercase tracking-wide text-muted-foreground">Plugins</h2>
          {canWriteDevices && (
            <button
              onClick={() => setShowAddPlugin(true)}
              className={btnSecondaryCls}
            >
              <Plus className="h-4 w-4" />
              Add plugin
            </button>
          )}
        </div>

        {assignments.length === 0 ? (
          <p className="text-sm text-muted-foreground">No plugins assigned to this device yet.</p>
        ) : (
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b border-border text-xs uppercase tracking-wide text-faint">
                <th className="py-2 pr-3 font-medium">Plugin</th>
                <th className="py-2 pr-3 font-medium">Status</th>
                <th className="py-2 pr-3 font-medium">Capabilities (this device)</th>
                <th className="py-2 pr-3 font-medium">Credentials</th>
                <th className="py-2 text-right font-medium">Actions</th>
              </tr>
            </thead>
            <tbody>
              {assignments.map((a) => (
                <tr key={a.id} className="border-b border-border last:border-0">
                  <td className="py-2 pr-3">
                    <span className="font-medium text-foreground">{a.pluginName ?? a.pluginId}</span>
                    {a.isPrimary && (
                      <span className={`ml-2 ${btnPrimaryCls}`}>
                        primary
                      </span>
                    )}
                  </td>
                  <td className="py-2 pr-3">
                    {a.pluginOnline ? (
                      <span className="inline-flex items-center gap-1.5 text-success-fg">
                        <span className="h-2 w-2 rounded-full bg-status-ok" /> online
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1.5 text-faint">
                        <span className="h-2 w-2 rounded-full bg-status-neutral" /> offline
                      </span>
                    )}
                  </td>
                  <td className="py-2 pr-3">
                    {a.effectiveCapabilities && a.effectiveCapabilities.length > 0 ? (
                      <div className="flex flex-wrap gap-1">
                        {a.effectiveCapabilities.map((c) => (
                          <span
                            key={c.name}
                            title={
                              c.effective
                                ? `${c.label ?? c.name} — effective on this device`
                                : `${c.label ?? c.name} — unavailable: ${c.reasons.join('; ')}`
                            }
                            className={`inline-flex items-center rounded-full px-2 py-0.5 text-xs ${
                              c.effective ? 'bg-success/60 text-success-fg' : 'bg-muted text-faint line-through'
                            }`}
                          >
                            {c.label ?? c.name}
                          </span>
                        ))}
                      </div>
                    ) : (
                      <span className="text-xs text-faint">—</span>
                    )}
                  </td>
                  <td className="py-2 pr-3">
                    <span className="text-secondary">{a.secretLabel ?? '—'}</span>
                    {a.credentialSlots && a.credentialSlots.length > 0 && (
                      <div className="mt-1 flex flex-wrap gap-1">
                        {a.credentialSlots.map((slot) => (
                          <span
                            key={slot.name}
                            title={`${slot.description ?? `Credential slot "${slot.name}"`} (${slot.secretTypes?.length ? slot.secretTypes.join(' | ') : slot.secretType})`}
                            className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs ${
                              slot.secretId
                                ? 'bg-accent-indigo/60 text-accent-indigo-fg'
                                : 'bg-muted text-faint'
                            }`}
                          >
                            {slot.name}: {slot.secretLabel ?? (slot.secretId ? '' : 'not set')}
                          </span>
                        ))}
                      </div>
                    )}
                  </td>
                  <td className="py-2 text-right">
                    <div className="inline-flex items-center gap-1">
                      {canWriteDevices && !a.isPrimary && (
                        <button
                          aria-label={`Make ${a.pluginName ?? a.pluginId} primary`}
                          title="Make primary plugin"
                          disabled={setPrimary.isPending}
                          onClick={() => setPrimary.mutate(a.pluginId)}
                          className={btnIconCls}
                        >
                          <Star className="h-4 w-4" />
                        </button>
                      )}
                      {canManagePlugins && (
                        <button
                          aria-label={`Settings for ${a.pluginName ?? a.pluginId}`}
                          title="Device settings"
                          onClick={() => setSettingsPluginId(a.pluginId)}
                          className={btnIconCls}
                        >
                          <Settings className="h-4 w-4" />
                        </button>
                      )}
                      {canWriteDevices && (
                        <button
                          aria-label={`Remove ${a.pluginName ?? a.pluginId}`}
                          title="Remove assignment"
                          disabled={removeAssignment.isPending}
                          onClick={() => {
                            if (window.confirm(`Remove ${a.pluginName ?? 'this plugin'} from this device?`)) {
                              removeAssignment.mutate(a.pluginId);
                            }
                          }}
                          className="rounded-md p-1.5 text-faint hover:bg-danger hover:text-danger-fg disabled:opacity-50"
                        >
                          <Trash2 className="h-4 w-4" />
                        </button>
                      )}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      {/* --- IP addresses (primary + secondaries) -------------------------- */}
      <section className="mb-8 rounded-md border border-border bg-card p-4 shadow-sm">
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-sm font-semibold uppercase tracking-wide text-muted-foreground">IP addresses</h2>
          {canWriteDevices && (
            <button
              onClick={() => { setShowAddIp(true); setNewIpInput(''); setIpError(null); }}
              className={btnSecondaryCls}
            >
              <Plus className="h-4 w-4" />
              Add IP
            </button>
          )}
        </div>

        {device?.ips && device.ips.length > 0 ? (
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b border-border text-xs uppercase tracking-wide text-faint">
                <th className="py-2 pr-3 font-medium">Address</th>
                <th className="py-2 pr-3 font-medium">Role</th>
                <th className="py-2 text-right font-medium">Actions</th>
              </tr>
            </thead>
            <tbody>
              {device.ips.map((ip: DeviceAddress) => (
                <tr key={ip.id ?? ip.address} className="border-b border-border last:border-0">
                  <td className="py-2 pr-3 font-mono text-xs">{ip.address}</td>
                  <td className="py-2 pr-3">
                    {ip.isPrimary ? (
                      <span className={btnPrimaryCls}>primary</span>
                    ) : (
                      <span className="text-muted-foreground">secondary</span>
                    )}
                  </td>
                  <td className="py-2 text-right">
                    {canWriteDevices && !ip.isPrimary && ip.id && (
                      <button
                        aria-label={`Remove ${ip.address}`}
                        title="Remove this IP"
                        disabled={removeIp.isPending}
                        onClick={() => {
                          if (window.confirm(`Remove ${ip.address} from this device?`)) {
                            removeIp.mutate(ip.id as string);
                          }
                        }}
                        className="rounded-md p-1.5 text-faint hover:bg-danger hover:text-danger-fg disabled:opacity-50"
                      >
                        <Trash2 className="h-4 w-4" />
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <p className="text-sm text-muted-foreground">No IP addresses registered yet.</p>
        )}
      </section>
        </>
      )}

      {/* --- Network diagnostics (capability-gated; the section renders its own
           titled <section> and returns null without diagnostics:execute) ---- */}
      {tab === 'diagnostics' && diagnosticsPlugin && (
        <DeviceDiagnosticsSection
          deviceId={deviceId as string}
          pluginId={diagnosticsPlugin.pluginId}
          descriptor={diagnosticsPlugin.descriptor}
        />
      )}

      {tab === 'metrics' && (
        <>
          {/* --- Per-plugin metrics ------------------------------------------- */}
          {monitoringQuery.isLoading && <p className="text-sm text-muted-foreground">Loading telemetry...</p>}
          {monitoringQuery.isError && (
            <p className="text-sm text-danger-fg">Failed to load telemetry: {(monitoringQuery.error as Error).message}</p>
          )}

          {snapshots.map((snapshot) => {
        const assignment = assignments.find((a) => a.pluginId === snapshot.pluginId);
        const descriptors =
          snapshot.metricDescriptors?.length ?? 0 > 0
            ? snapshot.metricDescriptors!
            : fallbackDescriptors[snapshot.pluginId] ?? [];

        const groups: [string, MetricDescriptor[]][] = (() => {
          const map = new Map<string, MetricDescriptor[]>();
          for (const d of descriptors) {
            const g = d.group ?? 'Metrics';
            if (!map.has(g)) map.set(g, []);
            map.get(g)!.push(d);
          }
          return Array.from(map.entries());
        })();

        return (
          <section key={snapshot.pluginId} className="mb-8">
            <div className="mb-3 flex items-center gap-2">
              <h2 className="text-sm font-semibold uppercase tracking-wide text-muted-foreground">
                {assignment?.pluginName ?? snapshot.pluginId}
              </h2>
              {/* Tooltip: this plugin's own reported reasons for a non-ok health. */}
              <StatusBadge status={snapshot.health} title={statusReasonsTitle(snapshot.health, snapshot.healthReasons)} />
            </div>

            {descriptors.length === 0 ? (
              <p className="text-sm text-muted-foreground">
                This plugin has not reported metric descriptors yet. Raw metrics:{' '}
                <code className={`break-all ${chipNeutralCls}`}>{JSON.stringify(snapshot.metrics)}</code>
              </p>
            ) : (
              groups.map(([group, descs]) => (
                <div key={group} className="mb-6">
                  {groups.length > 1 && (
                    <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-secondary">{group}</h3>
                  )}
                  <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-3">
                    {descs.map((d) => (
                      <MetricView
                        key={d.key}
                        descriptor={d}
                        value={resolveValue(d, snapshot.metrics)}
                        history={historyFor(snapshot.pluginId, d)}
                      />
                    ))}
                  </div>
                </div>
              ))
            )}

            {snapshot.collectedAt && (
              <p className="text-xs text-faint">Last collected: {formatDateTime(snapshot.collectedAt)}</p>
            )}
          </section>
        );
          })}
        </>
      )}

      {/* --- Health (catalog × observations × overrides; read-only render
             without devices:write — the same gate the API enforces) -------- */}
      {tab === 'health' && device && (
        <DeviceHealthTab device={device} canWrite={canWriteDevices} />
      )}

      {/* --- Plugin logs (gated by logs:read) ------------------------------ */}
      {tab === 'logs' && can('logs:read') && (
        <section className="mb-8">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold uppercase tracking-wide text-muted-foreground">Logs</h2>
            <div className="flex flex-wrap items-center gap-2">
              <TimeRangeFilter value={logRange} onChange={setLogRange} />
              <select
                className="rounded-md border border-strong px-2 py-1.5 text-xs"
                value={logLevelFilter}
                onChange={(e) => setLogLevelFilter(e.target.value)}
              >
                <option value="">All levels</option>
                <option value="debug">Debug</option>
                <option value="info">Info</option>
                <option value="warn">Warn</option>
                <option value="error">Error</option>
              </select>
            </div>
          </div>

          {logsTable.isError && (
            <p className="text-sm text-danger-fg">Failed to load logs: {logsTable.error?.message}</p>
          )}
          <DataTable<LogEntry>
            columns={logColumns}
            rows={logsTable.data?.rows ?? []}
            rowKey={(row) => row.id}
            storageKey="device-detail-logs"
            isFetching={logsTable.isFetching}
            onSearch={logsTable.setQ}
            externalSearch={logsTable.q || null}
            serverPagination={{
              total: logsTable.data?.total ?? 0,
              page: logsTable.page,
              pageSize: logsTable.pageSize,
              onPageChange: logsTable.setPage,
              onPageSizeChange: logsTable.setPageSize,
              // pageSizeOptions omitted → global `tablePageSizeOptions` setting + built-in "All".
              sort: logsTable.sort,
              onSortChange: logsTable.setSort,
            }}
            autoRefresh={{ intervalMs: 15_000, queries: [logsTable] }}
            searchPlaceholder="Search logs…"
            emptyMessage="No log entries for this device in the selected range — plugins ship failures and state changes here."
          />
        </section>
      )}

      {/* --- Config tab: the live device-state panel extracted from the old
           standalone DeviceConfig page (capability-gated via hasDeviceConfig) */}
      {tab === 'config' && hasDeviceConfig && device && (
        <DeviceConfigPanel device={device} plugins={pluginsQuery.data ?? []} />
      )}

      {/* --- Add plugin modal --------------------------------------------- */}
      {showAddPlugin && (
        <DialogShell
          title={`Add plugin to ${device?.name ?? 'device'}`}
          onClose={() => setShowAddPlugin(false)}
          zIndex="z-40"
          maxWidth="max-w-lg"
        >
          {addAssignments.isError && (
            <div className={`mb-3 text-danger-fg ${bannerDangerCls}`}>
              {(addAssignments.error as Error).message}
            </div>
          )}
          <PluginAssignmentBuilder
            plugins={pluginsQuery.data ?? []}
            secrets={secretsQuery.data ?? []}
            excludedPluginIds={assignments.map((a) => a.pluginId)}
            onSubmit={(inputs) => addAssignments.mutate(inputs)}
            submitLabel="Add"
            busy={addAssignments.isPending}
            appendMode
          />
        </DialogShell>
      )}

      {/* --- Add IP modal -------------------------------------------------- */}
      {showAddIp && (
        <DialogShell
          tag="form"
          title={`Add IP to ${device?.name ?? 'device'}`}
          onClose={() => setShowAddIp(false)}
          zIndex="z-40"
          maxWidth="max-w-md"
          onSubmit={(e) => {
            e.preventDefault();
            const v = newIpInput.trim();
            if (!v) return;
            if (!isValidAddress(v)) { setIpError(addressError(v)); return; }
            addIp.mutate(v);
          }}
          footer={
            <div className="flex items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setShowAddIp(false)}
                className={btnSecondaryCls}
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={addIp.isPending}
                className={btnPrimaryCls}
              >
                Add IP
              </button>
            </div>
          }
        >
          <div className="space-y-3">
            {addIp.isError && (
              <div className={`text-danger-fg ${bannerDangerCls}`}>
                {(addIp.error as Error).message}
              </div>
            )}
            <div>
              <label className="mb-1 block text-sm font-medium text-secondary">IP address</label>
              <input
                autoFocus
                className={`w-full rounded-md border px-3 py-2 text-sm ${ipError ? 'border-danger-border' : 'border-border'}`}
                value={newIpInput}
                onChange={(e) => { setNewIpInput(e.target.value); setIpError(null); }}
                placeholder="10.0.0.2 or 2001:db8::1"
              />
              {ipError && <p className="mt-1 text-xs text-danger-fg">{ipError}</p>}
            </div>
          </div>
        </DialogShell>
      )}

      {/* --- Per-device settings modal ------------------------------------- */}
      {settingsAssignment && (
        <DialogShell
          title={`Settings — ${settingsAssignment.pluginName ?? settingsAssignment.pluginId} on ${device?.name ?? 'this device'}`}
          onClose={() => setSettingsPluginId(null)}
          zIndex="z-40"
          maxWidth="max-w-lg"
        >
          <OptionForm pluginId={settingsAssignment.pluginId} deviceId={deviceId as string} onSaved={invalidateDevice} />
        </DialogShell>
      )}

      {/* --- SSH console (host login shell, capability 'sshConsole') -------- */}
      {consoleOpen && device && consoleAssignment && (
        <ConsoleDialog
          deviceId={device.id}
          pluginId={consoleAssignment.pluginId}
          context={{ kind: 'host' }}
          title={`Shell — ${device.name}`}
          subtitle={`${device.managementAddress ?? ''}${consoleAssignment.pluginName ? ` · via ${consoleAssignment.pluginName}` : ''}`}
          onClose={() => setConsoleOpen(false)}
        />
      )}

      {/* --- Filesystem browser (root tree, capability 'filesystem') -------- */}
      {filesOpen && device && filesystemAssignment && (
        <FileBrowserDialog
          deviceId={device.id}
          pluginId={filesystemAssignment.pluginId}
          context={{ kind: 'root' }}
          title={`Files — ${device.name}`}
          subtitle={`${device.managementAddress ?? ''}${filesystemAssignment.pluginName ? ` · via ${filesystemAssignment.pluginName}` : ''}`}
          onClose={() => setFilesOpen(false)}
        />
      )}
    </Layout>
  );
}
