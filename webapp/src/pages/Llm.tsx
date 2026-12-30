import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import clsx from 'clsx';
import { Ban, Unlock, Zap } from 'lucide-react';
import { Layout } from '../components/Layout';
import { DataTable, type DataTableColumn } from '../components/DataTable';
import { DeviceChip } from '../components/DeviceChip';
import { ReauthDialog } from '../components/ReauthDialog';
import { useReauthAction } from '../hooks/useReauthAction';
import { READONLY_MESSAGE, createAndExecutePlan, useExecutionMode } from '../executionMode';
import { api, type Device } from '../api/client';
import { usePlanTracking } from '../hooks/usePlanTracking';
import { usePluginActionCatalogs } from '../hooks/usePluginActionCatalogs';
import {
  bannerDangerCls,
  bannerInfoCls,
  bannerSuccessCls,
  btnIconCls,
  chipSuccessCls,
  chipWarningCls,
} from '../components/styles';

// ---------------------------------------------------------------------------
// LLM gateway action ids. The LiteLLM plugin advertises these in its action
// catalog; a control only renders when the device's plugin advertises the id
// (capability discovery — same contract as the Mail / Services pages).
// ---------------------------------------------------------------------------
const ACTION_TEST_CONNECTION = 'llm.test_connection';
const ACTION_DEPLOYMENT_TOGGLE = 'llm.deployment.toggle';

// Row shapes for the llm.* metrics. These mirror the plugin's descriptor
// columns exactly. `vendorRuleId` is the deployment's model_info.id (the write
// identity the toggle action requires) and is carried DISTINCTLY from the
// display id (`litellmModelId`). The usage rows mirror the monitoring
// collector's UsageRow / RecentRequestRow allowlists.
interface DeploymentRow {
  modelGroup: string;
  litellmModelId: string;
  apiBase: string;
  provider: string;
  state: 'active' | 'blocked';
  healthy: boolean | null;
  responseTimeMs: number | null;
  vendorRuleId: string;
}
interface KeyRow {
  keyAlias: string;
  status: string;
  spendUsd: number | null;
  modelCount: number;
  expiresAt: string | null;
}
interface ModelGroupRow {
  modelGroup: string;
  deploymentCount: number;
  healthyCount: number;
}
interface UsageRow {
  modelGroup: string;
  requests: number;
  promptTokens: number;
  completionTokens: number;
  totalTokens: number;
  spendUsd: number;
  lastUsedAt: string;
}
interface RecentRequestRow {
  time: string;
  model: string;
  status: string;
  totalTokens: number | null;
  spendUsd: number | null;
  durationMs: number | null;
  keyAlias: string;
  error: string;
}

interface LlmEntry {
  device: Device;
  pluginId: string;
  pluginName?: string | null;
}

interface ActionOpts {
  pluginId: string;
  deviceId: string;
  actionId: string;
  input: Record<string, unknown>;
  label: string;
  confirmMsg: string;
}

type Notice = { kind: 'ok' | 'info' | 'error'; text: string };

export default function Llm() {
  const { mode } = useExecutionMode();
  const isReadOnly = mode === 'readonly';

  const [notice, setNotice] = useState<Notice | null>(null);
  const { reauth, setReauth, runWithReauth } = useReauthAction();

  // --- Discovery: which devices run an LLM gateway plugin? ------------------
  const devicesQuery = useQuery({ queryKey: ['llm', 'devices'], queryFn: () => api.devices() });
  const catalogPluginIds = useMemo(
    () => Array.from(new Set((devicesQuery.data ?? []).flatMap((d) => (d.plugins ?? []).map((p) => p.pluginId)))),
    [devicesQuery.data],
  );
  const { catalogsQuery, hasAction } = usePluginActionCatalogs(catalogPluginIds, 'llm');

  // A device is an LLM gateway when one of its assigned plugins advertises
  // llm.deployment.toggle OR llm.test_connection.
  const llmEntries = useMemo<LlmEntry[]>(() => {
    const out: LlmEntry[] = [];
    for (const device of devicesQuery.data ?? []) {
      const plugin = (device.plugins ?? []).find((p) => {
        const actions = catalogsQuery.data?.[p.pluginId];
        return (
          Array.isArray(actions) &&
          actions.some((a) => a.id === ACTION_DEPLOYMENT_TOGGLE || a.id === ACTION_TEST_CONNECTION)
        );
      });
      if (plugin) out.push({ device, pluginId: plugin.pluginId, pluginName: plugin.pluginName });
    }
    return out;
  }, [devicesQuery.data, catalogsQuery.data]);

  // --- Plan tracking: poll pending plans via the shared hook, refresh on settle.
  const { trackPlan } = usePlanTracking({
    invalidateKey: ['llm'],
    onNotice: setNotice,
    errorMessage: 'An LLM plan finished with errors — check the Plans page.',
  });

  // --- Dispatch --------------------------------------------------------------
  // Uses the SHARED createAndExecutePlan from ../executionMode (its signature is
  // identical to Mail.tsx's former local helper). Importing the shared export —
  // rather than copying a local variant — keeps a single implementation and lets
  // the page tests mock it. In Execute mode it also executes; in Plan mode it
  // saves and returns the plan id (no execution). Throws ApiError on failure.
  async function runLlmAction(opts: ActionOpts) {
    if (isReadOnly) {
      setNotice({ kind: 'info', text: READONLY_MESSAGE });
      return;
    }
    if (!window.confirm(opts.confirmMsg)) return;
    const attempt = async () => {
      const planId = await createAndExecutePlan(
        opts.pluginId,
        opts.actionId,
        [{ deviceId: opts.deviceId, input: opts.input }],
        mode,
      );
      if (mode === 'plan') {
        setNotice({
          kind: 'ok',
          text: `${opts.label} saved as a plan (${planId}) — not executed. Open the Plans page to run it.`,
        });
        return;
      }
      trackPlan(planId, [opts.deviceId]);
      setNotice({ kind: 'ok', text: `${opts.label} submitted for execution.` });
    };
    await runWithReauth(opts.label, attempt, (err) => {
      // 403 (e.g. missing llm:write) and any other failure surface the server
      // message verbatim so the operator sees why the action was rejected.
      const msg = err instanceof Error ? err.message : String(err);
      setNotice({ kind: 'error', text: `${opts.label} failed: ${msg}` });
    });
  }

  // --- Render ----------------------------------------------------------------
  const devicesSettled = devicesQuery.isSuccess || devicesQuery.isError;
  const catalogsSettled = catalogPluginIds.length === 0 || catalogsQuery.isSuccess || catalogsQuery.isError;
  const settled = devicesSettled && catalogsSettled;

  return (
    <Layout title="LLM">
      {isReadOnly && <div className={clsx('mb-3', bannerInfoCls)}>{READONLY_MESSAGE}</div>}
      {notice && (
        <div
          className={clsx(
            'mb-3',
            notice.kind === 'ok' && bannerSuccessCls,
            notice.kind === 'info' && bannerInfoCls,
            notice.kind === 'error' && bannerDangerCls,
          )}
        >
          {notice.text}
        </div>
      )}

      {!settled && <p className="text-sm text-muted-foreground">Loading LLM gateways…</p>}
      {settled && devicesQuery.isError && (
        <p className="text-sm text-danger-fg">Failed to load LLM gateway devices.</p>
      )}
      {settled && !devicesQuery.isError && llmEntries.length === 0 && (
        <p className="text-sm text-muted-foreground">No LLM gateway devices found.</p>
      )}
      {settled &&
        !devicesQuery.isError &&
        llmEntries.map((entry) => (
          <LlmDeviceSection
            key={entry.device.id}
            entry={entry}
            isReadOnly={isReadOnly}
            onAction={runLlmAction}
            hasAction={hasAction}
          />
        ))}

      {reauth && (
        <ReauthDialog
          contextLabel={reauth.label}
          onClose={() => setReauth(null)}
          onSuccess={() => void reauth.retry()}
        />
      )}
    </Layout>
  );
}

// ---------------------------------------------------------------------------
// Per-device section: its own monitoring query + the deployments / keys /
// model-groups tables. Kept as a component so each device can run its own
// useQuery (hooks cannot run inside a loop).
// ---------------------------------------------------------------------------
function LlmDeviceSection({
  entry,
  isReadOnly,
  onAction,
  hasAction,
}: {
  entry: LlmEntry;
  isReadOnly: boolean;
  onAction: (opts: ActionOpts) => void | Promise<void>;
  hasAction: (pluginId: string, actionId: string) => boolean;
}) {
  const { device, pluginId, pluginName } = entry;
  const monitoringQuery = useQuery({
    queryKey: ['llm', 'monitoring', device.id],
    queryFn: () => api.monitoring(device.id),
    refetchInterval: 30_000,
  });
  const snapshot = monitoringQuery.data?.snapshots.find((s) => s.pluginId === pluginId);
  const metrics = (snapshot?.metrics ?? {}) as Record<string, unknown>;
  const deployments = (metrics['llm.deployments'] as DeploymentRow[] | undefined) ?? [];
  const keys = (metrics['llm.keys'] as KeyRow[] | undefined) ?? [];
  const groups = (metrics['llm.modelGroups'] as ModelGroupRow[] | undefined) ?? [];
  const proxyHealth = typeof metrics['llm.proxyHealth'] === 'string' ? metrics['llm.proxyHealth'] : '';
  // Usage surface (plugin 0.2.0): per-model token flow + the recent-request
  // log. Omitted entirely when the usage reads failed — the empty states say
  // so (and the device verdict carries the warning).
  const usage = (metrics['llm.usage'] as UsageRow[] | undefined) ?? [];
  const recentRequests = (metrics['llm.recentRequests'] as RecentRequestRow[] | undefined) ?? [];
  const requests24h = typeof metrics['llm.requests24h'] === 'number' ? metrics['llm.requests24h'] : null;
  const tokensToday = typeof metrics['llm.tokensToday'] === 'number' ? metrics['llm.tokensToday'] : null;
  const errorsToday = typeof metrics['llm.errorsToday'] === 'number' ? metrics['llm.errorsToday'] : null;
  const spendToday = typeof metrics['llm.spendToday'] === 'number' ? metrics['llm.spendToday'] : null;
  const activeKeys = typeof metrics['llm.activeKeys'] === 'number' ? metrics['llm.activeKeys'] : null;

  const canTest = hasAction(pluginId, ACTION_TEST_CONNECTION);
  const canToggle = hasAction(pluginId, ACTION_DEPLOYMENT_TOGGLE);

  const deploymentColumns: DataTableColumn<DeploymentRow>[] = [
    { header: 'Model group', key: 'modelGroup', render: (r) => r.modelGroup },
    { header: 'Model', key: 'litellmModelId', render: (r) => r.litellmModelId },
    { header: 'API base', key: 'apiBase', render: (r) => r.apiBase },
    { header: 'Provider', key: 'provider', render: (r) => r.provider },
    {
      header: 'State',
      key: 'state',
      render: (r) =>
        r.state === 'blocked' ? (
          <span className={chipWarningCls}>blocked</span>
        ) : (
          <span className={chipSuccessCls}>active</span>
        ),
    },
    { header: 'Healthy', key: 'healthy', render: (r) => (r.healthy == null ? '—' : r.healthy ? 'yes' : 'no') },
    {
      header: 'Response',
      key: 'responseTimeMs',
      render: (r) => (r.responseTimeMs == null ? '—' : `${r.responseTimeMs} ms`),
    },
    {
      header: 'Actions',
      key: 'actions',
      excludeFromExport: true,
      render: (r) => (
        <div className="flex items-center gap-1">
          {canTest && (
            <button
              type="button"
              aria-label={`Test ${r.litellmModelId}`}
              title="Test connection"
              disabled={isReadOnly}
              className={btnIconCls}
              onClick={() =>
                void onAction({
                  pluginId,
                  deviceId: device.id,
                  actionId: ACTION_TEST_CONNECTION,
                  input: { model: r.litellmModelId },
                  label: `Test connection for ${r.litellmModelId}`,
                  confirmMsg: `"Test connection" for "${r.litellmModelId}" runs on this device. Continue?`,
                })
              }
            >
              <Zap size={14} />
            </button>
          )}
          {canToggle && (
            <button
              type="button"
              aria-label={`${r.state === 'blocked' ? 'Unblock' : 'Block'} ${r.litellmModelId}`}
              title={r.state === 'blocked' ? 'Unblock deployment' : 'Block deployment'}
              disabled={isReadOnly}
              className={btnIconCls}
              onClick={() =>
                void onAction({
                  pluginId,
                  deviceId: device.id,
                  actionId: ACTION_DEPLOYMENT_TOGGLE,
                  input: { vendorRuleId: r.vendorRuleId, enabled: r.state === 'blocked' },
                  label: `${r.state === 'blocked' ? 'Unblock' : 'Block'} deployment ${r.litellmModelId}`,
                  // Spec §6: document the blocked≠unreachable semantics in the copy.
                  confirmMsg:
                    r.state === 'blocked'
                      ? `Unblock deployment "${r.litellmModelId}"? It will return to router selection.`
                      : `Block deployment "${r.litellmModelId}"? Blocking removes it from router selection — it does NOT mark the backend as unreachable.`,
                })
              }
            >
              {r.state === 'blocked' ? <Unlock size={14} /> : <Ban size={14} />}
            </button>
          )}
        </div>
      ),
    },
  ];

  const keyColumns: DataTableColumn<KeyRow>[] = [
    { header: 'Key alias', key: 'keyAlias', render: (r) => r.keyAlias },
    { header: 'Status', key: 'status', render: (r) => r.status },
    { header: 'Spend (USD)', key: 'spendUsd', render: (r) => (r.spendUsd == null ? '—' : r.spendUsd.toFixed(2)) },
    { header: 'Models', key: 'modelCount', render: (r) => r.modelCount },
    { header: 'Expires', key: 'expiresAt', render: (r) => r.expiresAt ?? '—' },
  ];

  const groupColumns: DataTableColumn<ModelGroupRow>[] = [
    { header: 'Model group', key: 'modelGroup', render: (r) => r.modelGroup },
    { header: 'Deployments', key: 'deploymentCount', render: (r) => r.deploymentCount },
    { header: 'Healthy', key: 'healthyCount', render: (r) => r.healthyCount },
  ];

  const usageColumns: DataTableColumn<UsageRow>[] = [
    { header: 'Model group', key: 'modelGroup', render: (r) => r.modelGroup },
    { header: 'Requests', key: 'requests', render: (r) => r.requests.toLocaleString() },
    { header: 'Prompt tokens', key: 'promptTokens', render: (r) => r.promptTokens.toLocaleString() },
    {
      header: 'Completion tokens',
      key: 'completionTokens',
      render: (r) => r.completionTokens.toLocaleString(),
    },
    { header: 'Total tokens', key: 'totalTokens', render: (r) => r.totalTokens.toLocaleString() },
    { header: 'Spend (USD)', key: 'spendUsd', render: (r) => r.spendUsd.toFixed(4) },
    { header: 'Last used', key: 'lastUsedAt', render: (r) => r.lastUsedAt || '—' },
  ];

  const recentRequestColumns: DataTableColumn<RecentRequestRow>[] = [
    { header: 'Time', key: 'time', render: (r) => (r.time ? `${r.time.replace('T', ' ').slice(0, 19)}Z` : '—') },
    { header: 'Model', key: 'model', render: (r) => r.model || '—' },
    {
      header: 'Status',
      key: 'status',
      render: (r) =>
        r.status === 'failure' ? (
          <span className={chipWarningCls}>failure</span>
        ) : r.status === 'success' ? (
          <span className={chipSuccessCls}>success</span>
        ) : (
          r.status || '—'
        ),
    },
    {
      header: 'Tokens',
      key: 'totalTokens',
      render: (r) => (r.totalTokens == null ? '—' : r.totalTokens.toLocaleString()),
    },
    {
      header: 'Spend (USD)',
      key: 'spendUsd',
      render: (r) => (r.spendUsd == null ? '—' : r.spendUsd.toFixed(4)),
    },
    {
      header: 'Duration',
      key: 'durationMs',
      render: (r) => (r.durationMs == null ? '—' : `${r.durationMs} ms`),
    },
    { header: 'Key', key: 'keyAlias', render: (r) => r.keyAlias || '—' },
    {
      header: 'Error',
      key: 'error',
      render: (r) =>
        r.error ? (
          <span className="block max-w-[280px] truncate text-danger-fg" title={r.error}>
            {r.error}
          </span>
        ) : (
          '—'
        ),
    },
  ];

  return (
    <section className="mb-6">
      <div className="mb-2 flex flex-wrap items-center gap-2">
        <DeviceChip
          deviceName={device.name}
          managementAddress={device.managementAddress}
          pluginName={pluginName}
          siteName={device.siteName}
          interfaces={[]}
        />
        {proxyHealth && <span className="text-xs text-muted-foreground">{proxyHealth}</span>}
      </div>

      <DataTable
        columns={deploymentColumns}
        rows={deployments}
        rowKey={(r) => r.vendorRuleId}
        storageKey={`llm-deployments-${device.id}`}
        emptyMessage="No deployments reported."
        isFetching={monitoringQuery.isFetching}
        rowClassName={(r) => (r.state === 'blocked' ? 'opacity-60' : undefined)}
      />

      <h3 className="mb-1 mt-4 text-sm font-medium">API keys</h3>
      <DataTable
        columns={keyColumns}
        rows={keys}
        rowKey={(r) => r.keyAlias}
        storageKey={`llm-keys-${device.id}`}
        emptyMessage="No keys reported."
      />

      <h3 className="mb-1 mt-4 text-sm font-medium">Token usage by model — last 24 h sample</h3>
      <div className="mb-2 flex flex-wrap gap-x-6 gap-y-1 text-xs text-muted-foreground">
        <span>
          Requests (24h):{' '}
          <span className="font-semibold text-foreground">
            {requests24h == null ? '—' : requests24h.toLocaleString()}
          </span>
        </span>
        <span>
          Tokens (today):{' '}
          <span className="font-semibold text-foreground">
            {tokensToday == null ? '—' : tokensToday.toLocaleString()}
          </span>
        </span>
        <span>
          Errors (today):{' '}
          <span className="font-semibold text-foreground">
            {errorsToday == null ? '—' : errorsToday.toLocaleString()}
          </span>
        </span>
        <span>
          Spend (today):{' '}
          <span className="font-semibold text-foreground">
            {spendToday == null ? '—' : `$${spendToday.toFixed(4)}`}
          </span>
        </span>
        <span>
          Active keys:{' '}
          <span className="font-semibold text-foreground">{activeKeys == null ? '—' : activeKeys}</span>
        </span>
      </div>
      <DataTable
        columns={usageColumns}
        rows={usage}
        rowKey={(r) => r.modelGroup}
        storageKey={`llm-usage-${device.id}`}
        emptyMessage="No usage data reported — check the device verdict for spend-log read errors."
      />

      <h3 className="mb-1 mt-4 text-sm font-medium">Recent requests — last 24 h</h3>
      <DataTable
        columns={recentRequestColumns}
        rows={recentRequests}
        rowKey={(r) => `${r.time}|${r.model}|${r.status}|${r.totalTokens ?? ''}`}
        storageKey={`llm-recent-requests-${device.id}`}
        emptyMessage="No recent requests reported."
      />

      <h3 className="mb-1 mt-4 text-sm font-medium">Model groups</h3>
      <DataTable
        columns={groupColumns}
        rows={groups}
        rowKey={(r) => r.modelGroup}
        storageKey={`llm-model-groups-${device.id}`}
        emptyMessage="No model groups reported."
      />
    </section>
  );
}
