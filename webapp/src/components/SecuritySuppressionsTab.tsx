import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Plus, ShieldCheck } from 'lucide-react';
import { DataTable, type DataTableBulkAction, type DataTableColumn } from './DataTable';
import { LoadingBar } from './LoadingBar';
import { SecuritySuppressionsDialog } from './SecuritySuppressionsDialog';
import { api, ApiError, FLOW_SECURITY_FINDING_KIND_LABEL, type SecuritySuppression, type SecuritySuppressionInput } from '../api/client';
import { formatNumber } from './formatMetric';
import { useTimeFormat } from '../utils/time';
import { orDash } from '../utils/format';
import { btnPrimaryCls, btnSecondaryCls, chipNeutralCls, chipSuccessCls, chipWarningCls } from './styles';

/** Table row — the rule's own fields flattened with the listing counters. */
export type SuppressionRow = SecuritySuppression & {
  suppressedCount: number;
  lastSuppressedAt: string | null;
};

/**
 * Full PUT body from a rule — the update endpoint replaces the whole rule,
 * so bulk toggles rebuild every field and patch only `enabled`.
 */
export function suppressionInputFromRule(rule: SecuritySuppression, patch: Partial<SecuritySuppressionInput> = {}): SecuritySuppressionInput {
  return {
    name: rule.name,
    enabled: rule.enabled,
    deviceId: rule.deviceId,
    deviceTag: rule.deviceTag,
    srcIp: rule.srcIp,
    srcCidr: rule.srcCidr,
    dstIp: rule.dstIp,
    dstCidr: rule.dstCidr,
    hostname: rule.hostname,
    kinds: rule.kinds,
    includeIocHits: rule.includeIocHits,
    note: rule.note,
    ...patch,
  };
}

function errorMessage(e: unknown, fallback: string): string {
  return e instanceof ApiError ? e.message : fallback;
}

/**
 * Security-finding suppression rules as a Flows page tab — the rule list as
 * a DataTable (every rule field a column) with select-all + bulk actions
 * (enable / disable / delete selected) and per-row Edit.
 *
 * Shares the `['security-suppressions']` query key with the Flows page's
 * pill resolution, so both stay in sync; every mutation calls `onChanged()`
 * so the page invalidates the findings + listings queries — the server
 * reconciles open findings inside the mutation itself.
 *
 * `canWrite=false` renders the table read-only (no New/Edit/bulk controls).
 */
export interface SecuritySuppressionsTabProps {
  canWrite: boolean;
  /** Fired after every successful mutation — the page invalidates its queries here. */
  onChanged: () => void;
}

export function SecuritySuppressionsTab({ canWrite, onChanged }: SecuritySuppressionsTabProps) {
  const { formatDateTime } = useTimeFormat();
  const [error, setError] = useState<string | null>(null);
  const [dialog, setDialog] = useState<{ open: boolean; edit?: SecuritySuppression | null }>({ open: false });

  const listingQuery = useQuery({
    queryKey: ['security-suppressions'],
    queryFn: () => api.flowsSecuritySuppressions(),
    refetchInterval: 60_000,
  });

  const rows: SuppressionRow[] = (listingQuery.data?.suppressions ?? []).map((l) => ({
    ...l.rule,
    suppressedCount: l.suppressedCount,
    lastSuppressedAt: l.lastSuppressedAt,
  }));

  /** Enable/disable a set of rules — allSettled so one failure doesn't strand the rest. */
  async function bulkSetEnabled(selected: SuppressionRow[], enabled: boolean) {
    setError(null);
    const results = await Promise.allSettled(
      selected.map((row) => api.updateFlowSecuritySuppression(row.id, suppressionInputFromRule(row, { enabled }))),
    );
    const failed = results.filter((r) => r.status === 'rejected');
    if (failed.length > 0) {
      const first = failed[0] as PromiseRejectedResult;
      setError(`${failed.length} of ${results.length} update(s) failed — ${errorMessage(first.reason, 'request failed')}`);
    }
    if (results.some((r) => r.status === 'fulfilled')) onChanged();
  }

  async function bulkDelete(selected: SuppressionRow[]) {
    setError(null);
    const results = await Promise.allSettled(
      selected.map((row) => api.deleteFlowSecuritySuppression(row.id)),
    );
    const failed = results.filter((r) => r.status === 'rejected');
    if (failed.length > 0) {
      const first = failed[0] as PromiseRejectedResult;
      setError(`${failed.length} of ${results.length} delete(s) failed — ${errorMessage(first.reason, 'request failed')}`);
    }
    if (results.some((r) => r.status === 'fulfilled')) onChanged();
  }

  const columns: DataTableColumn<SuppressionRow>[] = [
    {
      header: 'Name', key: 'name', width: 200,
      render: (row) => (
        <span className={`block truncate text-sm font-medium ${row.enabled ? '' : 'text-muted-foreground line-through'}`} title={row.name}>
          {row.name}
        </span>
      ),
    },
    {
      header: 'Enabled', key: 'enabled', width: 90,
      sortAccessor: (row) => (row.enabled ? 1 : 0),
      exportValue: (row) => (row.enabled ? 'active' : 'disabled'),
      render: (row) => (row.enabled
        ? <span className={chipSuccessCls}>active</span>
        : <span className={chipNeutralCls}>disabled</span>),
    },
    { header: 'Device', key: 'deviceId', width: 140, render: (row) => <span className="font-mono text-xs">{orDash(row.deviceId)}</span> },
    { header: 'Tag', key: 'deviceTag', width: 100, hiddenByDefault: true, render: (row) => orDash(row.deviceTag) },
    { header: 'Src IP', key: 'srcIp', width: 120, render: (row) => <span className="font-mono text-xs">{orDash(row.srcIp)}</span> },
    { header: 'Src CIDR', key: 'srcCidr', width: 140, render: (row) => <span className="font-mono text-xs">{orDash(row.srcCidr)}</span> },
    { header: 'Dst IP', key: 'dstIp', width: 120, hiddenByDefault: true, render: (row) => <span className="font-mono text-xs">{orDash(row.dstIp)}</span> },
    { header: 'Dst CIDR', key: 'dstCidr', width: 140, hiddenByDefault: true, render: (row) => <span className="font-mono text-xs">{orDash(row.dstCidr)}</span> },
    { header: 'Hostname', key: 'hostname', width: 130, render: (row) => orDash(row.hostname) },
    {
      header: 'Kinds', key: 'kinds', width: 190,
      sortAccessor: (row) => row.kinds.join(','),
      exportValue: (row) => (row.kinds.length === 0
        ? 'all kinds'
        : row.kinds.map((k) => FLOW_SECURITY_FINDING_KIND_LABEL[k] ?? k).join(', ')),
      render: (row) => (row.kinds.length === 0
        ? <span className={chipNeutralCls}>all kinds</span>
        : (
          <span className="flex flex-wrap gap-1">
            {row.kinds.map((kind) => (
              <span key={kind} className={chipNeutralCls}>{FLOW_SECURITY_FINDING_KIND_LABEL[kind] ?? kind}</span>
            ))}
          </span>
        )),
    },
    {
      header: 'IOC', key: 'includeIocHits', width: 90,
      sortAccessor: (row) => (row.includeIocHits ? 1 : 0),
      exportValue: (row) => (row.includeIocHits ? 'opt-in' : 'exempt'),
      render: (row) => (row.includeIocHits
        ? <span className={chipWarningCls}>opt-in</span>
        : <span className="text-xs text-faint">exempt</span>),
    },
    {
      header: 'Suppressed', key: 'suppressedCount', width: 100,
      sortAccessor: (row) => row.suppressedCount,
      exportValue: (row) => row.suppressedCount,
      render: (row) => <span title="Findings hidden by this rule within the retention window">{formatNumber(row.suppressedCount)}</span>,
    },
    {
      header: 'Last suppressed', key: 'lastSuppressedAt', width: 150,
      sortAccessor: (row) => row.lastSuppressedAt,
      render: (row) => <span className="text-xs text-secondary">{row.lastSuppressedAt ? formatDateTime(row.lastSuppressedAt) : '—'}</span>,
    },
    {
      header: 'Note', key: 'note', width: 180, hiddenByDefault: true,
      render: (row) => (row.note
        ? <span className="block truncate text-xs text-secondary" title={row.note}>{row.note}</span>
        : <span className="text-faint">—</span>),
    },
    {
      header: 'Created', key: 'createdAt', width: 150, hiddenByDefault: true,
      sortAccessor: (row) => row.createdAt,
      render: (row) => <span className="text-xs text-secondary">{formatDateTime(row.createdAt)}</span>,
    },
    {
      header: 'Updated', key: 'updatedAt', width: 150, hiddenByDefault: true,
      sortAccessor: (row) => row.updatedAt,
      render: (row) => <span className="text-xs text-secondary">{formatDateTime(row.updatedAt)}</span>,
    },
  ];

  if (canWrite) {
    columns.push({
      header: 'Actions', key: 'actions', width: 80,
      sortable: false, filterable: false, excludeFromExport: true,
      render: (row) => (
        <button
          type="button"
          className={`${btnSecondaryCls} px-2 py-1 text-xs`}
          onClick={() => setDialog({ open: true, edit: row })}
        >
          Edit
        </button>
      ),
    });
  }

  const bulkActions: DataTableBulkAction<SuppressionRow>[] | undefined = canWrite
    ? [
        {
          label: 'Enable selected',
          onClick: (selected) => bulkSetEnabled(selected, true),
          enabled: (selected) => selected.some((r) => !r.enabled),
        },
        {
          label: 'Disable selected',
          onClick: (selected) => bulkSetEnabled(selected, false),
          enabled: (selected) => selected.some((r) => r.enabled),
        },
        {
          label: 'Delete selected',
          onClick: (selected) => bulkDelete(selected),
          confirm: (n) => `Delete ${n} suppression rule(s)?\n\nFindings that matched them become visible again (they stay stored). This cannot be undone.`,
        },
      ]
    : undefined;

  return (
    <>
      <div className="shrink-0 rounded-lg border border-border bg-card px-4 py-2">
        <p className="flex items-center gap-2 text-xs font-medium text-secondary">
          <ShieldCheck size={13} /> Suppression rules
        </p>
        <p className="mt-1 text-xs text-faint">
          Known-good devices (Tor relays, snowflake proxies, monitoring agents) whose findings stop alerting.
          Suppressed findings stay stored — they never notify or fire automations. Counts cover the retention window.
        </p>
        {canWrite && (
          <div className="mt-2">
            <button
              type="button"
              className={`${btnPrimaryCls} px-2 py-1 text-xs`}
              onClick={() => setDialog({ open: true })}
            >
              <Plus size={12} /> New rule
            </button>
          </div>
        )}
      </div>

      {listingQuery.isLoading && <div className="mb-3 mt-3 shrink-0"><LoadingBar label="Loading suppression rules…" /></div>}
      {listingQuery.isError && (
        <p className="mt-3 shrink-0 text-sm text-danger-fg">
          {(listingQuery.error as Error)?.message || 'Failed to load suppression rules'}
        </p>
      )}
      {error && <p className="mt-2 shrink-0 text-xs text-danger-fg" role="alert">{error}</p>}
      {!listingQuery.isLoading && !listingQuery.isError && (
        <DataTable
          columns={columns}
          rows={rows}
          rowKey={(row) => row.id}
          rowClassName={(row) => (row.enabled ? undefined : 'opacity-60')}
          storageKey="flows-security-suppressions"
          searchPlaceholder="Search rules…"
          emptyMessage="No suppression rules yet — create one to declare known-good devices fine and quiet their findings."
          selectable={canWrite}
          bulkActions={bulkActions}
        />
      )}

      {dialog.open && (
        <SecuritySuppressionsDialog
          open
          editRule={dialog.edit ?? null}
          onClose={() => setDialog({ open: false })}
          onChanged={onChanged}
        />
      )}
    </>
  );
}