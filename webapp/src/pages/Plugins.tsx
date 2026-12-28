import { useEffect, useState, type ReactNode } from 'react';
import { useMutation, useQueries, useQuery, useQueryClient } from '@tanstack/react-query';
import { BookOpen, Check, ExternalLink, RefreshCw, Settings, Trash2 } from 'lucide-react';
import { Layout } from '../components/Layout';
import { DataTable, DataTableColumn } from '../components/DataTable';
import { OptionForm } from '../components/OptionForm';
import { Markdown } from '../components/Markdown';
import { DialogShell } from '../components/DialogShell';
import { api, DeviceSupportProfile, Plugin, PluginSelfMetricsSample, SupportCondition } from '../api/client';
import { formatMs } from '../components/formatMetric';
import { can } from '../auth/permissions';
import { btnIconCls, btnSecondaryCls } from '../components/styles';

// A plugin is considered online if it was seen within the last 5 minutes.
const ONLINE_WINDOW_MS = 5 * 60 * 1000;

function isOnline(plugin: Plugin): boolean {
  if (!plugin.lastSeenAt) return false;
  return Date.now() - new Date(plugin.lastSeenAt).getTime() < ONLINE_WINDOW_MS;
}

// A plugin is stale when its lastSeenAt is older than 14 days (D8) - registry
// data (icon, support profile, metrics history) may be out of date.
const STALE_WINDOW_MS = 14 * 24 * 60 * 60 * 1000;

function isStale(plugin: Plugin): boolean {
  if (!plugin.lastSeenAt) return false;
  return Date.now() - new Date(plugin.lastSeenAt).getTime() > STALE_WINDOW_MS;
}

/** Human-readable byte size (MB with one decimal, GB above 1024 MB). */
function formatBytes(bytes: number | null): string {
  if (bytes === null || !Number.isFinite(bytes)) return '—';
  const mb = bytes / (1024 * 1024);
  if (mb >= 1024) return `${(mb / 1024).toFixed(2)} GB`;
  return `${mb.toFixed(1)} MB`;
}

/** Human-readable uptime. */
function formatUptime(seconds: number | null): string {
  if (seconds === null || !Number.isFinite(seconds)) return '—';
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m`;
  return `${Math.floor(seconds)}s`;
}





/** Structural subset of a react-query result — what the metric cells read. */
type MetricQueryLike = { data?: { latest: PluginSelfMetricsSample | null }; isLoading: boolean; error: Error | null };

/** One metric cell: formatted value, or "—" with a title explaining why
 * (offline / loading / fetch error / no sample yet / null field). */
function metricCell(
  q: MetricQueryLike | undefined,
  plugin: Plugin,
  pick: (s: PluginSelfMetricsSample) => number | null,
  fmt: (v: number) => string,
): ReactNode {
  if (!isOnline(plugin)) return <span className="text-faint" title="Plugin offline">—</span>;
  if (!q || q.isLoading) return <span className="text-faint">…</span>;
  if (q.error) return <span className="text-faint" title={q.error.message}>—</span>;
  const v = q.data?.latest ? pick(q.data.latest) : null;
  if (v === null || v === undefined) return <span className="text-faint" title="No self-metrics sample yet">—</span>;
  return <span className="font-mono text-xs text-secondary">{fmt(v)}</span>;
}

/** Emitted-vs-declared text ("4/5", or "4" for dynamic-descriptor plugins). */
function metricEmittedText(q: MetricQueryLike | undefined, plugin: Plugin): string {
  if (!isOnline(plugin)) return '';
  const count = q?.data?.latest?.emittedMetricsCount;
  if (count === null || count === undefined) return '';
  return plugin.declaredMetricCount != null ? `${count}/${plugin.declaredMetricCount}` : String(count);
}

/** Emitted-metrics cell — same states as metricCell, plus the x/y fold of the
 * old declared-count column (dynamic-descriptor plugins get an explanatory
 * title instead of a fixed denominator). */
function metricEmittedCell(q: MetricQueryLike | undefined, plugin: Plugin): ReactNode {
  if (!isOnline(plugin)) return <span className="text-faint" title="Plugin offline">—</span>;
  if (!q || q.isLoading) return <span className="text-faint">…</span>;
  if (q.error) return <span className="text-faint" title={q.error.message}>—</span>;
  const count = q.data?.latest?.emittedMetricsCount;
  if (count === null || count === undefined) {
    return <span className="text-faint" title="No self-metrics sample yet">—</span>;
  }
  if (plugin.declaredMetricCount != null) {
    return (
      <span className="font-mono text-xs text-secondary">
        {count}/{plugin.declaredMetricCount}
      </span>
    );
  }
  return (
    <span
      className="font-mono text-xs text-secondary"
      title="Metric descriptors are built dynamically on each poll from what the plugin reports, so there is no fixed declared count."
    >
      {count}
    </span>
  );
}

/** Human-readable label for one support-matrix profile row. */
function profileLabel(p: DeviceSupportProfile): string {
  const parts: string[] = [];
  if (p.vendor) parts.push(p.vendor);
  if (p.model) parts.push(p.model);
  else if (!p.vendor) parts.push('any model');
  if (p.minFirmware || p.maxFirmware) parts.push(`firmware ${p.minFirmware ?? '*'}–${p.maxFirmware ?? '*'}`);
  return parts.join(' / ');
}

/** Short tooltip text for a grant's gating conditions. */
function conditionSummary(c?: SupportCondition): string {
  if (!c) return '';
  const bits: string[] = [];
  if (c.requiresFeatures?.length) bits.push(`requires feature(s): ${c.requiresFeatures.join(', ')}`);
  if (c.requiredSlots?.length) bits.push(`requires slot(s): ${c.requiredSlots.join(', ')}`);
  if (c.minFirmware) bits.push(`firmware >= ${c.minFirmware}`);
  if (c.maxFirmware) bits.push(`firmware <= ${c.maxFirmware}`);
  return bits.join('; ');
}

/**
 * Plugin details modal — license, help URL, built-in markdown documentation
 * (fetched through the API's asset proxy and rendered safely), and the
 * standardized supported-device matrix (profiles → capabilities + intents).
 */
function PluginDetailsModal({ pluginId, onClose }: { pluginId: string; onClose: () => void }) {
  const pluginsQuery = useQuery({ queryKey: ['plugins'], queryFn: api.plugins });
  const plugin = (pluginsQuery.data ?? []).find((p) => p.id === pluginId);
  // Which text asset is open in the viewer pane ('doc' | 'license' | null).
  const [asset, setAsset] = useState<'doc' | 'license' | null>(null);

  if (!plugin?.deviceSupport) return null;
  const support = plugin.deviceSupport;

  const assetPath =
    asset === 'doc' ? support.docPath : asset === 'license' ? (support.license?.file ?? null) : null;
  const assetQuery = useQuery({
    queryKey: ['pluginAsset', pluginId, assetPath],
    queryFn: () => api.pluginAsset(pluginId, assetPath),
    enabled: !!assetPath,
  });

  return (
    <DialogShell
      title={plugin.name}
      subtitle={plugin.buildTag ? `${plugin.version} · build ${plugin.buildTag}` : plugin.version}
      onClose={onClose}
      zIndex="z-40"
      maxWidth="max-w-2xl"
      bodyMaxHeight="70vh"
    >
          {/* License + help row */}
          <div className="mb-3 flex flex-wrap items-center gap-2 text-sm">
            {support.license && (
              <span className="inline-flex items-center rounded-full bg-muted px-2 py-0.5 text-xs font-medium" title={support.license.url ?? ''}>
                License: {support.license.name}
              </span>
            )}
            {support.helpUrl && (
              <a href={support.helpUrl} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-xs text-accent-indigo underline">
                Help <ExternalLink className="h-3 w-3" />
              </a>
            )}
            {support.docPath && (
              <button
                type="button"
                onClick={() => setAsset(asset === 'doc' ? null : 'doc')}
                className={`inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-xs font-medium ${
                  asset === 'doc' ? 'bg-accent-indigo/60 text-accent-indigo-fg' : 'bg-muted hover:bg-border'
                }`}
              >
                <BookOpen className="h-3 w-3" /> Documentation
              </button>
            )}
            {support.license?.file && (
              <button
                type="button"
                onClick={() => setAsset(asset === 'license' ? null : 'license')}
                className={`inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-xs font-medium ${
                  asset === 'license' ? 'bg-accent-indigo/60 text-accent-indigo-fg' : 'bg-muted hover:bg-border'
                }`}
              >
                License full text
              </button>
            )}
          </div>

          {/* Built-in documentation / license viewer */}
          {asset && assetPath && (
            <div className="mb-4 max-h-80 overflow-y-auto rounded-md border border-border bg-muted/30 p-3">
              {assetQuery.isLoading && <p className="text-sm text-faint">Loading…</p>}
              {assetQuery.isError && <p className="text-sm text-danger-fg">{(assetQuery.error as Error).message}</p>}
              {assetQuery.data && <Markdown text={assetQuery.data} />}
            </div>
          )}

          {/* Default capabilities (effective on every device of this plugin) */}
          {(support.defaultCapabilities?.length ?? 0) > 0 && (
            <section className="mb-4">
              <h3 className="mb-1.5 text-xs font-semibold uppercase tracking-wide text-secondary">Default capabilities</h3>
              <div className="flex flex-wrap gap-1.5">
                {support.defaultCapabilities!.map((g) => (
                  <span key={g.name} title={conditionSummary(g.conditions)} className="inline-flex items-center rounded-full bg-muted px-2 py-0.5 text-xs">
                    {g.label ?? g.name}
                  </span>
                ))}
              </div>
            </section>
          )}

          {/* Supported-device matrix */}
          {(support.profiles?.length ?? 0) > 0 && (
            <section className="mb-2">
              <h3 className="mb-1.5 text-xs font-semibold uppercase tracking-wide text-secondary">Supported devices</h3>
              <div className="space-y-2">
                {support.profiles!.map((p, i) => (
                  <div key={i} className="rounded-md border border-border p-2.5">
                    <p className="mb-1.5 text-sm font-medium">{profileLabel(p)}</p>
                    <div className="flex flex-wrap gap-1.5">
                      {p.capabilities.map((g) => (
                        <span key={g.name} title={conditionSummary(g.conditions)} className="inline-flex items-center rounded-full bg-muted px-2 py-0.5 text-xs">
                          {g.label ?? g.name}
                        </span>
                      ))}
                      {(p.intents ?? []).map((g) => (
                        <span
                          key={g.actionId}
                          title={`Intent ${g.actionId}${conditionSummary(g.conditions) ? ' — ' + conditionSummary(g.conditions) : ''}`}
                          className="inline-flex items-center rounded-full bg-accent-indigo/40 px-2 py-0.5 text-xs"
                        >
                          {g.label ?? g.actionId}
                        </span>
                      ))}
                    </div>
                  </div>
                ))}
              </div>
            </section>
          )}
    </DialogShell>
  );
}

/**
 * "Re-enroll mTLS" action for one plugin: forces a fresh CA-issued leaf (new
 * serial) under the same ACME account — rotation, not revocation. The old leaf
 * stays valid until its expiry; the registry row refreshes on the next metrics poll.
 */
function RenewTlsButton({ plugin }: { plugin: Plugin }) {
  const queryClient = useQueryClient();
  const [confirming, setConfirming] = useState(false);
  useEffect(() => {
    if (!confirming) return;
    const t = setTimeout(() => setConfirming(false), 4000);
    return () => clearTimeout(t);
  }, [confirming]);

  const mutation = useMutation({
    mutationFn: () => api.renewPluginTls(plugin.id),
    onSuccess: () => {
      setConfirming(false);
      void queryClient.invalidateQueries({ queryKey: ['plugins'] });
      void queryClient.invalidateQueries({ queryKey: ['certificates'] });
    },
  });

  if (mutation.isSuccess) {
    return (
      <span className="inline-flex items-center gap-1 text-xs font-medium text-success-fg" title={`New mTLS leaf issued for ${plugin.name}`}>
        <Check className="h-4 w-4" /> renewed
      </span>
    );
  }

  return (
    <>
      {confirming ? (
        <button
          type="button"
          aria-label={`Confirm re-enrollment for ${plugin.name}`}
          title="Click again to confirm — issues a NEW mTLS leaf (the old one stays valid until expiry)"
          onClick={() => mutation.mutate()}
          disabled={mutation.isPending}
          className="rounded-md bg-danger px-2 py-1.5 text-xs font-medium text-white hover:opacity-90 disabled:opacity-50"
        >
          {mutation.isPending ? 'Renewing…' : 'Confirm'}
        </button>
      ) : (
        <button
          type="button"
          aria-label={`Re-enroll mTLS for ${plugin.name}`}
          title={
            plugin.tlsLive
              ? 'Issue a fresh mTLS leaf for this plugin (rotation — the current one stays valid until expiry)'
              : 'This plugin is not serving mTLS yet — re-enrollment will fail until its listener is live'
          }
          onClick={() => setConfirming(true)}
          className={btnIconCls}
        >
          <RefreshCw className={`h-4 w-4 ${mutation.isPending ? 'animate-spin' : ''}`} />
        </button>
      )}
      {mutation.isError && (
        <span title={(mutation.error as Error).message} className="text-xs text-danger-fg">
          {(mutation.error as Error).message}
        </span>
      )}
    </>
  );
}

/**
 * "Remove plugin" action (Task 5): DELETE /plugins/:id removes the registry row,
 * its device assignments and settings, and purges the permission grants the
 * plugin sourced exclusively. Rendered but DISABLED without plugins:delete
 * (D6 ruling: never hidden - operators can see what they lack). The confirm
 * warns the plugin should be stopped first (D10); the server does not block
 * removal of a running plugin.
 */
function DeletePluginButton({ plugin }: { plugin: Plugin }) {
  const queryClient = useQueryClient();
  const allowed = can('plugins:delete');
  const mutation = useMutation({
    mutationFn: () => api.deletePlugin(plugin.id),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['plugins'] });
    },
  });
  return (
    <>
      <button
        type="button"
        aria-label={`Delete ${plugin.name}`}
        title={
          allowed
            ? 'Remove this plugin from the registry — purges its exclusively-sourced permission grants'
            : 'Requires the plugins:delete permission'
        }
        disabled={!allowed || mutation.isPending}
        className={btnIconCls}
        onClick={() => {
          if (
            !window.confirm(
              `Remove "${plugin.name}" from the registry?\n\n` +
                'Stop the plugin before removing it — a running plugin may keep re-registering itself.\n\n' +
                'Its device assignments, settings and exclusively-sourced permission grants are purged. ' +
                'Plans referencing it will fail with 409 until removed.',
            )
          ) {
            return;
          }
          mutation.mutate();
        }}
      >
        <Trash2 className="h-4 w-4" />
      </button>
      {mutation.isError && (
        <span title={(mutation.error as Error).message} className="text-xs text-danger-fg">
          failed
        </span>
      )}
    </>
  );
}

export default function Plugins() {
  const queryClient = useQueryClient();
  const pluginsQuery = useQuery({ queryKey: ['plugins'], queryFn: api.plugins });
  // Fleet self-metrics (plan 2026-12-22-plugins-page-metrics-columns): one
  // query per ONLINE plugin — react-query dedupes by key; offline plugins are
  // skipped entirely (their cells render "—").
  const metricsQueries = useQueries({
    queries: (pluginsQuery.data ?? []).map((p) => ({
      queryKey: ['pluginSelfMetrics', p.id],
      queryFn: () => api.pluginSelfMetrics(p.id),
      enabled: isOnline(p),
      refetchInterval: 30_000,
    })),
  });
  const metricsByPlugin = new Map(
    (pluginsQuery.data ?? []).map((p, i) => [p.id, metricsQueries[i]] as const),
  );
  /** Build one sortable metric column: raw values sort, formatted display/export. */
  const metricCol = (
    header: string,
    key: string,
    width: number,
    pick: (s: PluginSelfMetricsSample) => number | null,
    fmt: (v: number) => string,
  ): DataTableColumn<Plugin> => ({
    header,
    key,
    width,
    render: (row) => metricCell(metricsByPlugin.get(row.id), row, pick, fmt),
    sortAccessor: (row) => {
      const s = metricsByPlugin.get(row.id)?.data?.latest;
      return s ? pick(s) : null;
    },
    exportValue: (row) => {
      const s = metricsByPlugin.get(row.id)?.data?.latest;
      const v = s ? pick(s) : null;
      return v === null || v === undefined ? '' : fmt(v);
    },
  });
  // Plugin whose settings form is open in the modal (null = closed).
  const [configureId, setConfigureId] = useState<string | null>(null);
  // Plugin whose details (license/help/docs/support matrix) are open (null = closed).
  const [detailsId, setDetailsId] = useState<string | null>(null);

  const columns: DataTableColumn<Plugin>[] = [
    { header: 'Name', key: 'name' },
    { header: 'ID', key: 'id', width: 280, render: (row) => <span className="font-mono text-xs">{row.id}</span> },
    { header: 'Version', key: 'version' },
    {
      // Build tag baked into the image at CI build time (branch/release); null = local/dev.
      header: 'Build',
      key: 'buildTag',
      width: 120,
      render: (row) =>
        row.buildTag ? (
          <span className="font-mono text-xs">{row.buildTag}</span>
        ) : (
          <span className="text-faint">—</span>
        ),
    },
    { header: 'Vendors', key: 'vendors', render: (row) => row.vendors.join(', ') },
    { header: 'Capabilities', key: 'capabilities', render: (row) => row.capabilities.join(', ') },
    // Runtime self-metrics of each plugin process — sortable columns (plan
    // 2026-12-22-plugins-page-metrics-columns). Offline plugins show "—" and
    // are never fetched.
    metricCol('CPU', 'cpu', 80, (s) => s.cpuPercent, (v) => `${v}%`),
    metricCol('Heap', 'heap', 90, (s) => s.heapUsedBytes, formatBytes),
    metricCol('RSS', 'rss', 90, (s) => s.rssBytes, formatBytes),
    metricCol('Lag', 'lag', 80, (s) => s.eventLoopLagMs, (v) => `${v} ms`),
    metricCol('In-flight', 'inflight', 80, (s) => s.inFlight, (v) => String(v)),
    metricCol('Last poll', 'lastpoll', 90, (s) => s.lastPollMs, formatMs),
    metricCol('Errors (20)', 'errors', 95, (s) => s.errorRatePercent, (v) => `${v}%`),
    // Emitted metrics per poll — folds in the old declared-count column:
    // "x/y" when a declared count exists, bare "x" for dynamic-descriptor
    // plugins (the title explains why there is no fixed denominator).
    {
      header: 'Metrics emitted',
      key: 'emitted',
      width: 115,
      render: (row) => metricEmittedCell(metricsByPlugin.get(row.id), row),
      sortAccessor: (row) => metricsByPlugin.get(row.id)?.data?.latest?.emittedMetricsCount ?? null,
      exportValue: (row) => metricEmittedText(metricsByPlugin.get(row.id), row),
    },
    metricCol('Log queue', 'logqueue', 90, (s) => s.logQueueDepth, (v) => String(v)),
    metricCol('Uptime', 'uptime', 100, (s) => s.uptimeSeconds, formatUptime),
    { header: 'Endpoint', key: 'endpoint', width: 240, render: (row) => <span className="font-mono text-xs">{row.endpoint}</span> },
    {
      header: 'Status',
      key: 'status',
      // Sort by recency of last seen; offline plugins sink to the bottom.
      sortAccessor: (row) => (row.lastSeenAt ? new Date(row.lastSeenAt).getTime() : null),
      render: (row) => (
        <div className="flex flex-wrap items-center gap-1">
          {isOnline(row) ? (
            <span className="inline-flex items-center rounded-full bg-success px-2 py-0.5 text-xs font-medium text-success-fg">
              online
            </span>
          ) : (
            <span className="inline-flex items-center rounded-full bg-muted px-2 py-0.5 text-xs font-medium text-secondary">
              offline
            </span>
          )}
          {row.tlsLive && (
            <span
              title="Serving its internal API over mTLS with a UNM CA-issued leaf"
              className="inline-flex items-center rounded-full bg-accent-violet px-2 py-0.5 text-xs font-medium text-accent-violet-fg"
            >
              mTLS
            </span>
          )}
          {isStale(row) && (
            <span
              title="Last seen more than 14 days ago — registry data (icon, support profile, metrics) may be out of date"
              className="inline-flex items-center rounded-full bg-warning/15 px-2 py-0.5 text-xs font-medium text-warning-fg"
            >
              stale
            </span>
          )}
        </div>
      ),
    },
    {
      header: 'Actions',
      key: 'actions',
      excludeFromExport: true,
      width: 220,
      sortable: false,
      render: (row) => (
        <div className="inline-flex items-center gap-1">
          {row.deviceSupport && (
            <button
              type="button"
              aria-label={`Details for ${row.name}`}
              title="License, documentation & supported devices"
              className={btnIconCls}
              onClick={() => setDetailsId(row.id)}
            >
              <BookOpen className="h-4 w-4" />
            </button>
          )}
          {can('plugins:manage') && (
            <button
              type="button"
              aria-label={`Configure ${row.name}`}
              title="Configure plugin settings"
              className={btnIconCls}
              onClick={() => setConfigureId(row.id)}
            >
              <Settings className="h-4 w-4" />
            </button>
          )}
          {can('ca:manage') && (
            <RenewTlsButton plugin={row} />
          )}
          {/* Rendered but DISABLED without plugins:delete (ruling D6: never hidden). */}
          <DeletePluginButton plugin={row} />
        </div>
      ),
    },
  ];

  const configurePlugin = configureId ? (pluginsQuery.data ?? []).find((p) => p.id === configureId) : null;

  return (
    <Layout title="Plugins">

      {pluginsQuery.isLoading && <p className="text-sm text-muted-foreground">Loading plugins...</p>}
      {pluginsQuery.isError && (
        <p className="text-sm text-danger-fg">Failed to load plugins: {(pluginsQuery.error as Error).message}</p>
      )}
      {pluginsQuery.data && (
        <div className="mb-2 flex justify-end">
          <button
            type="button"
            className={btnSecondaryCls}
            title="Reload the plugin registry and self-metrics"
            onClick={() => {
              queryClient.invalidateQueries({ queryKey: ['plugins'] });
              queryClient.invalidateQueries({ queryKey: ['pluginSelfMetrics'] });
            }}
          >
            <RefreshCw className="h-4 w-4" />
            Refresh
          </button>
        </div>
      )}
      {pluginsQuery.data && (
        <DataTable
          columns={columns}
          rows={pluginsQuery.data}
          rowKey={(row) => row.id}
          storageKey="plugins"
          emptyMessage="No plugins discovered yet."
        />
      )}

      {/* Plugin settings modal — generic form rendered from the plugin's option descriptors. */}
      {configurePlugin && (
        <DialogShell
          title={`Settings — ${configurePlugin.name}`}
          subtitle={configurePlugin.buildTag ? `${configurePlugin.version} · build ${configurePlugin.buildTag}` : configurePlugin.version}
          onClose={() => setConfigureId(null)}
          zIndex="z-40"
        >
          <OptionForm pluginId={configurePlugin.id} />
        </DialogShell>
      )}

      {/* Plugin details modal — license / help / built-in docs / support matrix. */}
      {detailsId && <PluginDetailsModal pluginId={detailsId} onClose={() => setDetailsId(null)} />}
    </Layout>
  );
}
