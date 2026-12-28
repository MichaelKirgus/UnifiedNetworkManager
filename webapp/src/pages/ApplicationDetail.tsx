import { useCallback, useEffect, useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Link, useParams } from 'react-router-dom';
import { DialogShell } from '../components/DialogShell';
import { Layout } from '../components/Layout';
import { StatusBadge } from '../components/StatusBadge';
import {
  allowedSecretTypes,
  api,
  type AppLogRow,
  type AppMetricRow,
  type ApplicationPluginBindingInput,
  type SerializedApplicationPluginBinding,
} from '../api/client';
import {
  bannerDangerCls,
  btnGhostCls,
  btnPrimaryCls,
  btnSecondaryCls,
  chipNeutralCls,
  chipSuccessCls,
  fieldCls,
  labelCls,
} from '../components/styles';
import { can } from '../auth/permissions';

// Detail view for one durable application identity (Plan 2 Task 9): health
// status + reasons, last-seen/stale-since, profile and source. Read-only —
// health evaluation is the appObservability worker's job (Plan 2 Task 7);
// writes land through plans (2FA-gated) in later plans.
//
// Plan 3 Task 11 adds the Logs section: collected tier-2 app logs from
// GET /applications/:id/logs, gated on applogs:read, with a time-range
// selector and keyset (`before` cursor) load-more pagination.
//
// Plan 3b Task 6 adds the Metrics section: collected metric samples from
// GET /applications/:id/metrics, gated on appmetrics:read — newest window
// only (limit 120 ≈ 2h at the 60s collection cadence), no pagination in v1.

/** ISO timestamp → local string; tolerates null/invalid (fresh rows have none). */
function fmtSeen(iso: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? '—' : d.toLocaleString();
}

const SEVERITY_DOT: Record<string, string> = {
  critical: 'bg-danger',
  warning: 'bg-warning',
};

// --- Logs section (Plan 3 Task 11) --------------------------------------------

const LOGS_PAGE_SIZE = 100;

const LOG_RANGES: { label: string; ms: number }[] = [
  { label: '15m', ms: 15 * 60_000 },
  { label: '1h', ms: 60 * 60_000 },
  { label: '6h', ms: 6 * 60 * 60_000 },
  { label: '24h', ms: 24 * 60 * 60_000 },
];

const LEVEL_CLASS: Record<string, string> = {
  debug: 'text-muted-foreground',
  info: 'text-secondary',
  warn: 'text-warning',
  error: 'text-danger-fg',
};

interface LogViewState {
  rows: AppLogRow[];
  /** Keyset cursor for the next page (last loaded row's tsMs); null = exhausted. */
  cursor: number | null;
  hasMore: boolean;
}

const EMPTY_LOG_STATE: LogViewState = { rows: [], cursor: null, hasMore: false };

// --- Metrics section (Plan 3b Task 6) -----------------------------------------

/** Newest-window fetch: 120 samples ≈ 2h at the 60s collection cadence. */
const METRICS_PAGE_SIZE = 120;
const METRICS_RANGE_MS = 2 * 60 * 60_000;

export default function ApplicationDetail() {
  const { id = '' } = useParams();
  const query = useQuery({ queryKey: ['application', id], queryFn: () => api.application(id) });
  const app = query.data;

  // -- logs viewer state -------------------------------------------------------
  const canReadLogs = can('applogs:read');
  const [rangeMs, setRangeMs] = useState<number>(LOG_RANGES[1]!.ms); // default 1h
  const [logState, setLogState] = useState<LogViewState>(EMPTY_LOG_STATE);
  const [logsLoading, setLogsLoading] = useState(false);
  const [logsError, setLogsError] = useState(false);

  const loadFirstPage = useCallback(async () => {
    setLogsLoading(true);
    setLogsError(false);
    try {
      const page = await api.appLogs(id, { from: Date.now() - rangeMs, limit: LOGS_PAGE_SIZE });
      setLogState({ rows: page.rows, cursor: page.nextBefore, hasMore: page.hasMore });
    } catch {
      setLogState(EMPTY_LOG_STATE);
      setLogsError(true);
    } finally {
      setLogsLoading(false);
    }
  }, [id, rangeMs]);

  // Reload the first page when the app or the selected range changes.
  useEffect(() => {
    if (!canReadLogs) return;
    void loadFirstPage();
  }, [canReadLogs, loadFirstPage]);

  const loadMore = useCallback(async () => {
    if (logState.cursor === null || !logState.hasMore || logsLoading) return;
    setLogsLoading(true);
    try {
      const page = await api.appLogs(id, {
        from: Date.now() - rangeMs,
        before: logState.cursor,
        limit: LOGS_PAGE_SIZE,
      });
      setLogState((prev) => ({
        rows: [...prev.rows, ...page.rows],
        cursor: page.nextBefore,
        hasMore: page.hasMore,
      }));
    } catch {
      // Keep what's loaded; a retry is one click away.
    } finally {
      setLogsLoading(false);
    }
  }, [id, rangeMs, logState.cursor, logState.hasMore, logsLoading]);

  const rows = logState.rows;
  const latestTs = useMemo(
    () => (rows.length > 0 ? new Date(rows[0]!.tsMs).toLocaleTimeString() : null),
    [rows],
  );

  // -- metrics viewer state (Plan 3b Task 6) -----------------------------------
  // Newest-window only in v1: last 2h, 120 samples, no pagination.
  const canReadMetrics = can('appmetrics:read');
  const [metricRows, setMetricRows] = useState<AppMetricRow[]>([]);
  const [metricsLoading, setMetricsLoading] = useState(false);
  const [metricsError, setMetricsError] = useState(false);
  const [metricsReload, setMetricsReload] = useState(0);

  useEffect(() => {
    if (!canReadMetrics) return;
    let cancelled = false;
    setMetricsLoading(true);
    setMetricsError(false);
    api
      .appMetrics(id, { from: Date.now() - METRICS_RANGE_MS, limit: METRICS_PAGE_SIZE })
      .then((page) => {
        if (!cancelled) setMetricRows(page.rows);
      })
      .catch(() => {
        if (!cancelled) {
          setMetricRows([]);
          setMetricsError(true);
        }
      })
      .finally(() => {
        if (!cancelled) setMetricsLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [canReadMetrics, id, metricsReload]);

  // --- Plugin bindings (per-app-bindings Task 6) ---------------------------------
  const canReadApps = can('apps:read');
  const canWriteApps = can('apps:write');

  const [showAddBinding, setShowAddBinding] = useState(false);
  const [selectedPluginId, setSelectedPluginId] = useState('');
  const [selectedSecretId, setSelectedSecretId] = useState('');
  const [slotSecrets, setSlotSecrets] = useState<Record<string, string>>({});

  const bindingsQuery = useQuery({
    queryKey: ['applicationBindings', id],
    queryFn: () => api.applicationBindings(id),
    enabled: canReadApps,
  });
  // Catalog pickers mirror DeviceDetail's gates — the API enforces the same reads.
  const pluginsQuery = useQuery({
    queryKey: ['plugins'],
    queryFn: api.plugins,
    enabled: can('plugins:read'),
  });
  const secretsQuery = useQuery({
    queryKey: ['secrets'],
    queryFn: api.secrets,
    enabled: canWriteApps && can('secrets:read'),
  });

  const queryClient = useQueryClient();
  const addBinding = useMutation({
    mutationFn: (body: ApplicationPluginBindingInput) => api.addApplicationBinding(id, body),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['applicationBindings', id] });
      setShowAddBinding(false);
      setSelectedPluginId('');
      setSelectedSecretId('');
      setSlotSecrets({});
    },
  });
  const removeBinding = useMutation({
    mutationFn: (pluginId: string) => api.removeApplicationBinding(id, pluginId),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['applicationBindings', id] });
    },
  });

  const selectedPlugin =
    (pluginsQuery.data ?? []).find((plugin) => plugin.id === selectedPluginId) ?? null;

  const openAddBinding = () => {
    addBinding.reset();
    setSelectedPluginId('');
    setSelectedSecretId('');
    setSlotSecrets({});
    setShowAddBinding(true);
  };

  const closeAddBinding = () => setShowAddBinding(false);

  const submitAddBinding = () => {
    if (!selectedPluginId) return;
    const extraCredentials: Record<string, string> = {};
    for (const [slotName, secretId] of Object.entries(slotSecrets)) {
      if (secretId) extraCredentials[slotName] = secretId;
    }
    addBinding.mutate({
      pluginId: selectedPluginId,
      secretId: selectedSecretId || null,
      extraCredentials,
    });
  };

  const handleRemoveBinding = (binding: SerializedApplicationPluginBinding) => {
    const name = binding.pluginName ?? binding.pluginId;
    if (!window.confirm(`Remove the ${name} binding from this application?`)) return;
    removeBinding.mutate(binding.pluginId);
  };

  return (
    <Layout title="Application">
      <div className="mb-3">
        <Link to="/applications" className="text-sm text-muted-foreground hover:text-secondary">
          ← Back to applications
        </Link>
      </div>

      {query.isError ? (
        <p className="text-sm text-danger-fg">
          Failed to load application: {(query.error as Error)?.message ?? 'not found'}
        </p>
      ) : !app ? (
        <p className="text-sm text-muted-foreground">Loading application…</p>
      ) : (
        <>
          <div className="mb-4 flex flex-wrap items-center gap-x-4 gap-y-1 text-sm">
            <span className="text-lg font-medium">{app.name}</span>
            <StatusBadge status={app.status} />
            {app.profileName && (
              <span className="text-muted-foreground">
                Profile: <span className="text-secondary">{app.profileName}</span>
              </span>
            )}
            {app.deviceName && (
              <span className="text-muted-foreground">
                Device: <span className="text-secondary">{app.deviceName}</span>
              </span>
            )}
          </div>

          {/* Task 5 (A): what the health worker actually probes — folded the
              same way the worker folds it (ips[0] + ports[0] ?? exposedPorts[0]). */}
          <section className="mb-4" data-testid="app-target-section">
            <h2 className="mb-1 text-xs font-medium uppercase tracking-wide text-secondary">
              Probe target
            </h2>
            {app.ips.length === 0 ? (
              <p className="text-sm text-muted-foreground">
                No inventory match — the health worker probes this app once a
                container row appears on its source device.
              </p>
            ) : (
              <div className="space-y-1 text-sm">
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                  {app.containerState && (
                    <span className={chipNeutralCls}>{app.containerState}</span>
                  )}
                  <span className="font-mono text-xs text-secondary">
                    {app.ips[0]}
                    {app.ports[0] ?? app.exposedPorts[0]
                      ? `:${app.ports[0] ?? app.exposedPorts[0]}`
                      : ''}
                  </span>
                </div>
                <p className="text-xs text-muted-foreground">
                  IPs: <span className="font-mono">{app.ips.join(', ')}</span>
                  {' · '}published:{' '}
                  <span className="font-mono">
                    {app.ports.length > 0 ? app.ports.join(', ') : '—'}
                  </span>
                  {' · '}exposed:{' '}
                  <span className="font-mono">
                    {app.exposedPorts.length > 0 ? app.exposedPorts.join(', ') : '—'}
                  </span>
                </p>
                {app.ports.length === 0 && app.exposedPorts.length > 0 && (
                  <p className="text-xs text-muted-foreground">
                    no host publishing — probing the container port
                  </p>
                )}
              </div>
            )}
          </section>

          <section className="mb-4">
            <h2 className="mb-1 text-xs font-medium uppercase tracking-wide text-secondary">
              Health
            </h2>
            {app.healthReasons.length === 0 ? (
              <p className="text-sm text-muted-foreground">
                {app.status === 'HEALTHY'
                  ? 'No health findings.'
                  : 'No health findings recorded yet — the health worker evaluates seeded profiles on its interval.'}
              </p>
            ) : (
              <ul className="space-y-1">
                {app.healthReasons.map((r, i) => (
                  <li key={i} className="flex items-start gap-2 text-sm">
                    <span
                      className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${SEVERITY_DOT[r.severity] ?? 'bg-muted'}`}
                    />
                    <span className="text-secondary">{r.message}</span>
                  </li>
                ))}
              </ul>
            )}
          </section>

          {canReadLogs && (
            <section className="mb-4" data-testid="app-logs-section">
              <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-xs font-medium uppercase tracking-wide text-secondary">
                  Logs{latestTs ? <span className="ml-2 normal-case text-muted-foreground">latest {latestTs}</span> : null}
                </h2>
                <div className="flex gap-1" role="group" aria-label="Log time range">
                  {LOG_RANGES.map((r) => (
                    <button
                      key={r.label}
                      type="button"
                      className={`rounded px-2 py-0.5 text-xs ${
                        r.ms === rangeMs
                          ? 'bg-accent text-accent-foreground'
                          : 'text-muted-foreground hover:text-secondary'
                      }`}
                      onClick={() => setRangeMs(r.ms)}
                    >
                      {r.label}
                    </button>
                  ))}
                </div>
              </div>

              {logsLoading && rows.length === 0 ? (
                <p className="text-sm text-muted-foreground">Loading logs…</p>
              ) : logsError ? (
                <p className="text-sm text-danger-fg">Failed to load logs.</p>
              ) : rows.length === 0 ? (
                <p className="text-sm text-muted-foreground">
                  No logs collected for this application in the selected range.
                </p>
              ) : (
                <>
                  <ul className="divide-y">
                    {rows.map((row) => (
                      <li key={row.id} className="flex items-start gap-2 py-1 text-sm">
                        <span className="w-24 shrink-0 font-mono text-xs text-muted-foreground">
                          {new Date(row.tsMs).toLocaleTimeString()}
                        </span>
                        <span
                          className={`w-12 shrink-0 text-xs uppercase ${LEVEL_CLASS[row.level] ?? 'text-muted-foreground'}`}
                        >
                          {row.level}
                        </span>
                        <span className="break-all font-mono text-xs text-secondary">{row.message}</span>
                      </li>
                    ))}
                  </ul>
                  {logState.hasMore && (
                    <button
                      type="button"
                      className="mt-2 text-sm text-secondary hover:underline disabled:opacity-50"
                      onClick={() => void loadMore()}
                      disabled={logsLoading}
                    >
                      {logsLoading ? 'Loading…' : 'Load more'}
                    </button>
                  )}
                </>
              )}
            </section>
          )}

          {canReadMetrics && (
            <section className="mb-4" data-testid="app-metrics-section">
              <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-xs font-medium uppercase tracking-wide text-secondary">
                  Metrics
                  <span className="ml-2 normal-case text-muted-foreground">
                    last {METRICS_RANGE_MS / 3_600_000}h
                  </span>
                </h2>
                <button
                  type="button"
                  className="text-sm text-secondary hover:underline disabled:opacity-50"
                  onClick={() => setMetricsReload((n) => n + 1)}
                  disabled={metricsLoading}
                >
                  {metricsLoading ? 'Loading…' : 'Refresh'}
                </button>
              </div>

              {metricsLoading && metricRows.length === 0 ? (
                <p className="text-sm text-muted-foreground">Loading metrics…</p>
              ) : metricsError ? (
                <p className="text-sm text-danger-fg">Failed to load metrics.</p>
              ) : metricRows.length === 0 ? (
                <p className="text-sm text-muted-foreground">
                  No metrics collected yet — declare metric endpoints or commands on the application profile.
                </p>
              ) : (
                <ul className="divide-y">
                  {metricRows.map((row) => (
                    <li key={row.collectedAt} className="flex flex-wrap items-start gap-2 py-1 text-sm">
                      <span className="w-24 shrink-0 font-mono text-xs text-muted-foreground">
                        {new Date(row.collectedAt).toLocaleTimeString()}
                      </span>
                      {Object.entries(row.metrics).map(([name, value]) => (
                        <span key={name} className="font-mono text-xs whitespace-nowrap">
                          <span className="text-muted-foreground">{name}</span>
                          <span className="text-secondary"> {value}</span>
                        </span>
                      ))}
                    </li>
                  ))}
                </ul>
              )}
            </section>
          )}

          {canReadApps && (
            <section className="mb-4" data-testid="app-bindings-section">
              <div className="mb-1 flex flex-wrap items-center justify-between gap-2">
                <h2 className="text-xs font-medium uppercase tracking-wide text-secondary">
                  Plugin bindings
                </h2>
                {canWriteApps && (
                  <button type="button" className={btnSecondaryCls} onClick={openAddBinding}>
                    Add binding
                  </button>
                )}
              </div>

              {bindingsQuery.isError ? (
                <p className="text-sm text-danger-fg">Failed to load plugin bindings.</p>
              ) : bindingsQuery.isPending ? (
                <p className="text-sm text-muted-foreground">Loading plugin bindings…</p>
              ) : (bindingsQuery.data ?? []).length === 0 ? (
                <p className="text-sm text-muted-foreground">
                  No plugins bound to this application.
                </p>
              ) : (
                <ul className="divide-y">
                  {(bindingsQuery.data ?? []).map((binding) => (
                    <li
                      key={binding.id}
                      className="flex flex-wrap items-start justify-between gap-2 py-2"
                    >
                      <div className="min-w-0">
                        <div className="text-sm font-medium text-foreground">
                          {binding.pluginName ?? binding.pluginId}
                        </div>
                        <div className="text-sm text-muted-foreground">
                          {binding.secretId
                            ? (binding.secretLabel ?? 'Bound (credential hidden)')
                            : 'No credentials'}
                        </div>
                        {binding.slots.length > 0 && (
                          <div className="mt-1 flex flex-wrap gap-1">
                            {binding.slots.map((slot) => (
                              <span
                                key={slot.name}
                                className={slot.bound ? chipSuccessCls : chipNeutralCls}
                              >
                                {slot.name}: {slot.bound ? (slot.secretLabel ?? 'bound') : 'not set'}
                              </span>
                            ))}
                          </div>
                        )}
                      </div>
                      {canWriteApps && (
                        <button
                          type="button"
                          className={btnGhostCls}
                          onClick={() => handleRemoveBinding(binding)}
                        >
                          Remove {binding.pluginName ?? binding.pluginId}
                        </button>
                      )}
                    </li>
                  ))}
                </ul>
              )}

              {showAddBinding && (
                <DialogShell
                  tag="form"
                  title="Add plugin binding"
                  onClose={closeAddBinding}
                  onSubmit={(event) => {
                    event.preventDefault();
                    submitAddBinding();
                  }}
                  zIndex="z-40"
                  maxWidth="max-w-md"
                  footer={
                    <div className="flex items-center justify-end gap-2">
                      <button type="button" className={btnSecondaryCls} onClick={closeAddBinding}>
                        Cancel
                      </button>
                      <button
                        type="submit"
                        className={btnPrimaryCls}
                        disabled={!selectedPluginId || addBinding.isPending}
                      >
                        Bind plugin
                      </button>
                    </div>
                  }
                >
                  {addBinding.isError && (
                    <div className={`mb-3 ${bannerDangerCls}`}>
                      {(addBinding.error as Error).message}
                    </div>
                  )}
                  <div className="space-y-3">
                    <div>
                      <label className={labelCls} htmlFor="app-binding-plugin">
                        Plugin
                      </label>
                      <select
                        id="app-binding-plugin"
                        className={fieldCls}
                        value={selectedPluginId}
                        onChange={(event) => {
                          setSelectedPluginId(event.target.value);
                          setSlotSecrets({});
                        }}
                      >
                        <option value="">Select a plugin…</option>
                        {(pluginsQuery.data ?? []).map((plugin) => (
                          <option key={plugin.id} value={plugin.id}>
                            {plugin.name}
                          </option>
                        ))}
                      </select>
                    </div>
                    <div>
                      <label className={labelCls} htmlFor="app-binding-secret">
                        Credentials
                      </label>
                      <select
                        id="app-binding-secret"
                        className={fieldCls}
                        value={selectedSecretId}
                        onChange={(event) => setSelectedSecretId(event.target.value)}
                      >
                        <option value="">None</option>
                        {(secretsQuery.data ?? []).map((secret) => (
                          <option key={secret.id} value={secret.id}>
                            {secret.label}
                          </option>
                        ))}
                      </select>
                    </div>
                    {(selectedPlugin?.credentialSlots ?? []).map((slot) => {
                      const allowed = allowedSecretTypes(slot);
                      const catalog = secretsQuery.data ?? [];
                      const options =
                        allowed.length === 0
                          ? catalog
                          : catalog.filter((secret) => allowed.includes(secret.type));
                      return (
                        <div key={slot.name}>
                          <label className={labelCls} htmlFor={`app-binding-slot-${slot.name}`}>
                            {slot.description ?? slot.name}
                          </label>
                          <select
                            id={`app-binding-slot-${slot.name}`}
                            className={fieldCls}
                            value={slotSecrets[slot.name] ?? ''}
                            onChange={(event) =>
                              setSlotSecrets((prev) => ({
                                ...prev,
                                [slot.name]: event.target.value,
                              }))
                            }
                          >
                            <option value="">Not set</option>
                            {options.map((secret) => (
                              <option key={secret.id} value={secret.id}>
                                {secret.label}
                              </option>
                            ))}
                          </select>
                        </div>
                      );
                    })}
                  </div>
                </DialogShell>
              )}
            </section>
          )}

          <section>
            <h2 className="mb-1 text-xs font-medium uppercase tracking-wide text-secondary">
              Details
            </h2>
            <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
              <dt className="text-muted-foreground">Last seen</dt>
              <dd className="font-mono text-xs">{fmtSeen(app.lastSeenAt)}</dd>
              <dt className="text-muted-foreground">Stale since</dt>
              <dd className="font-mono text-xs">{fmtSeen(app.staleSince)}</dd>
              <dt className="text-muted-foreground">Image</dt>
              <dd className="font-mono text-xs">{app.image ?? '—'}</dd>
              <dt className="text-muted-foreground">Source</dt>
              <dd className="font-mono text-xs">{app.sourceKind}</dd>
            </dl>
          </section>
        </>
      )}
    </Layout>
  );
}