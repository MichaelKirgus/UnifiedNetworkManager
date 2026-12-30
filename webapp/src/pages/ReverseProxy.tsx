import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { useQuery } from '@tanstack/react-query';
import { Loader2, Pencil, Plus, Power, PowerOff, Trash2 } from 'lucide-react';
import clsx from 'clsx';
import { Layout } from '../components/Layout';
import { DataTable, DataTableColumn } from '../components/DataTable';
import { DeviceChip } from '../components/DeviceChip';
import { api } from '../api/client';
import type { DnsCheckEntry, ResolvedUpstream, ReverseProxyHostRow } from '../api/client';
import { usePlanTracking } from '../hooks/usePlanTracking';
import { useExecutionMode, createAndExecutePlan, READONLY_MESSAGE } from '../executionMode';
import { useReauthAction } from '../hooks/useReauthAction';
import { usePluginActionCatalogs } from '../hooks/usePluginActionCatalogs';
import { btnSecondaryCls } from '../components/styles';
import { orDash } from '../utils/format';
import { ProxyHostFormDialog, INTENT_ADD, INTENT_EDIT } from './ProxyHostFormDialog';
import { PageTabs } from '../components/PageTabs';
import {
  DnsFixDialog,
  OrphanRecordsPanel,
  INTENT_DNS_ADD,
  INTENT_DNS_EDIT,
} from '../components/DnsFixDialog';

/** Canonical intent ids (plugin-sdk) for reverse-proxy host writes. These are
 * the ONLY ids the webapp may reference for this feature — never sniff a
 * pluginId to decide what a row can do (spec §1 layering rule). */
const INTENT_TOGGLE = 'reverseproxy.host.toggle';
const INTENT_DELETE = 'reverseproxy.host.delete';

/** A row is "stale" when collectedAt is older than this — roughly twice the
 * 15-minute inventory cadence, i.e. the device's last poll was missed. */
const STALE_AFTER_MIN = 30;
const STALE_AFTER_MS = STALE_AFTER_MIN * 60 * 1000;

function isStale(collectedAt: string): boolean {
  const t = Date.parse(collectedAt);
  return Number.isFinite(t) && Date.now() - t > STALE_AFTER_MS;
}

/** Compact relative age for the Collected column (ISO timestamp → "5m ago"). */
function fmtAgo(collectedAt: string): string {
  const t = Date.parse(collectedAt);
  if (!Number.isFinite(t)) return collectedAt;
  const sec = Math.max(0, Math.round((Date.now() - t) / 1000));
  if (sec < 60) return `${sec}s ago`;
  const min = Math.round(sec / 60);
  if (min < 60) return `${min}m ago`;
  const hr = Math.round(min / 60);
  if (hr < 48) return `${hr}h ago`;
  return `${Math.round(hr / 24)}d ago`;
}

/** scheme://host:port — orDash for empties (a host with no forward target is
 * common; the dash keeps the column scannable). */
function forwardText(row: ReverseProxyHostRow): string {
  if (!row.forwardHost || row.forwardHost.trim() === '') return orDash('');
  const scheme = row.forwardScheme ? `${row.forwardScheme}://` : '';
  const port = row.forwardPort ? `:${row.forwardPort}` : '';
  return `${scheme}${row.forwardHost}${port}`;
}

/** DNS-check verdict → chip colors. Review Focus 3: 'wildcard' gets NO fix
 * affordance — it is a status only, deliberately the quietest chip: a
 * wildcard record is intentional, not a defect to repair. */
const DNS_CHIP_STYLES: Record<DnsCheckEntry['status'], string> = {
  ok: 'bg-success/15 text-success-fg',
  'points-elsewhere': 'bg-warning/20 text-warning-fg',
  'no-record': 'bg-muted text-secondary',
  'not-in-zones': 'bg-info/20 text-info-fg',
  wildcard: 'bg-muted text-muted-foreground',
};

/** Upstream-kind badge colors — 'ambiguous' is the loudest (it needs the
 * operator to disambiguate before anything else makes sense). */
const UPSTREAM_BADGE_STYLES: Record<ResolvedUpstream['kind'], string> = {
  application: 'bg-accent-indigo text-accent-indigo-fg',
  device: 'bg-accent-teal text-accent-teal-fg',
  'documented-host': 'bg-muted text-secondary',
  ambiguous: 'bg-warning/20 text-warning-fg',
  unknown: 'bg-muted text-muted-foreground',
};

function dnsTooltip(c: DnsCheckEntry): string {
  const parts: string[] = [];
  if (c.hostname) parts.push(`host ${c.hostname}`);
  if (c.zoneDomain) parts.push(`zone ${c.zoneDomain}`);
  if (c.destination) parts.push(`→ ${c.destination}`);
  if (c.suggestedType) parts.push(`suggested type ${c.suggestedType}`);
  return parts.length > 0 ? parts.join(' · ') : c.status;
}

/** DNS-check chips — one per checked domain, colored by verdict. Absent/empty
 * checks render nothing (the row simply predates zone coverage). Fixable
 * entries render as BUTTONS that open the DNS-fix dialog (Task 11, ruling G);
 * every other entry — including 'wildcard', which Review Focus 3 deliberately
 * leaves without an affordance — stays a plain span with identical text/title. */
function DnsCell({
  row,
  canFix,
  onFix,
}: {
  row: ReverseProxyHostRow;
  canFix: (c: DnsCheckEntry) => boolean;
  onFix: (c: DnsCheckEntry) => void;
}) {
  const checks = row.dnsCheck ?? [];
  if (checks.length === 0) return null;
  return (
    <span className="flex flex-wrap gap-1">
      {checks.map((c, i) => {
        const chipCls = clsx('inline-flex rounded px-1.5 py-0.5 text-xs', DNS_CHIP_STYLES[c.status]);
        const label = `${c.domain} · ${c.status}`;
        return canFix(c) ? (
          <button
            key={`${c.domain}-${i}`}
            type="button"
            title={dnsTooltip(c)}
            onClick={() => onFix(c)}
            className={chipCls}
          >
            {label}
          </button>
        ) : (
          <span key={`${c.domain}-${i}`} title={dnsTooltip(c)} className={chipCls}>
            {label}
          </span>
        );
      })}
    </span>
  );
}

function UpstreamKindBadge({ kind, title }: { kind: ResolvedUpstream['kind']; title?: string }) {
  return (
    <span
      title={title}
      className={clsx('inline-flex rounded px-1.5 py-0.5 text-xs font-medium', UPSTREAM_BADGE_STYLES[kind])}
    >
      {kind}
    </span>
  );
}

/** Upstream resolution badge. 'application' links to the application's page
 * when it has a name; 'ambiguous' lists the candidate devices but NEVER links
 * them (Review Focus 2 — the operator must disambiguate first); 'device',
 * 'documented-host' and 'unknown' render the plain kind label. */
function UpstreamCell({ row }: { row: ReverseProxyHostRow }) {
  const up = row.resolvedUpstream;
  if (!up) return <UpstreamKindBadge kind="unknown" />;
  if (up.kind === 'application') {
    if (!up.appName) return <UpstreamKindBadge kind="application" />;
    return (
      <Link
        to="/applications"
        title={up.appStatus ? `Application · ${up.appStatus}` : 'Application'}
        className="inline-flex rounded bg-accent-indigo px-1.5 py-0.5 text-xs font-medium text-accent-indigo-fg hover:underline"
      >
        {up.appName}
      </Link>
    );
  }
  if (up.kind === 'ambiguous') {
    const cands = up.candidates ?? [];
    return (
      <span className="flex flex-col items-start gap-0.5">
        <UpstreamKindBadge kind="ambiguous" />
        {cands.length > 0 && (
          <span className="flex flex-wrap gap-1">
            {cands.map((c, i) => (
              <span
                key={`${c.deviceName}-${i}`}
                className="inline-flex items-baseline gap-1 rounded bg-muted px-1 py-px text-xs"
              >
                <span className="font-medium text-secondary">{c.deviceName}</span>
                {c.appName && <span className="text-muted-foreground">{c.appName}</span>}
              </span>
            ))}
          </span>
        )}
      </span>
    );
  }
  return <UpstreamKindBadge kind={up.kind} title={up.deviceName ?? undefined} />;
}

/**
 * Reverse Proxy — the cross-device list of proxied hosts (Nginx Proxy
 * Manager plugin), with the API-mirrored upstream resolution and DNS checks.
 * Toggle/delete run through the plan workflow exactly like the Firewall page;
 * per-row affordances are gated by the row's plugin action catalog
 * (hasAction), never by sniffing the pluginId.
 */
export default function ReverseProxy() {
  const { mode } = useExecutionMode();
  const isPlanMode = mode === 'plan';
  const isReadOnly = mode === 'readonly';

  const [deviceFilter, setDeviceFilter] = useState('');
  const [siteFilter, setSiteFilter] = useState('');
  const [notice, setNotice] = useState<{ kind: 'ok' | 'info' | 'error'; text: string } | null>(null);
  const { runWithReauth, dialog } = useReauthAction();
  const [busyKeys, setBusyKeys] = useState<Record<string, true>>({});
  // Task 10: create/edit host dialog state (null = closed).
  const [formDialog, setFormDialog] = useState<
    { mode: 'create' } | { mode: 'edit'; row: ReverseProxyHostRow } | null
  >(null);
  // Task 11: DNS-fix dialog state — the defective dnsCheck entry plus its
  // owning row (null = closed). The fix ALWAYS targets entry.targetDeviceId
  // (the zone-serving DNS device), never row.deviceId (the proxy device).
  const [dnsFix, setDnsFix] = useState<{ entry: DnsCheckEntry; row: ReverseProxyHostRow } | null>(null);
  // Task 11: sub-view — the hosts table (default) or the orphan-records panel.
  const [subView, setSubView] = useState<'hosts' | 'orphans'>('hosts');
  const { trackPlan } = usePlanTracking({ invalidateKey: ['reverseProxyHosts'], onNotice: setNotice });

  // The inventory is plugin-polled and upserted — refresh at the same
  // cadence as the Firewall page.
  const hostsQuery = useQuery({
    queryKey: ['reverseProxyHosts'],
    queryFn: () => api.reverseProxyHosts(),
    refetchInterval: 30_000,
  });
  const rows = hostsQuery.data ?? [];

  // All devices — feeds the create dialog's target resolution and the
  // assigned-plugin catalog below (Firewall allDevicesQuery pattern).
  const allDevicesQuery = useQuery({
    queryKey: ['devices'],
    queryFn: () => api.devices(),
  });
  const assignedPluginIds = useMemo(
    () =>
      Array.from(
        new Set(
          (allDevicesQuery.data ?? []).flatMap((d) => (d.plugins ?? []).map((p) => p.pluginId)),
        ),
      ),
    [allDevicesQuery.data],
  );

  // Action catalogs for the plugins the loaded rows belong to, UNIONED with
  // every plugin assigned to any device (row pluginIds are a subset — the
  // union additionally surfaces host.add for devices that have no rows yet,
  // which is exactly what the Plus button gates on). The second argument is
  // only a react-query cache namespace (see the hook), so the NPM plugin's
  // reverseproxy.host.* actions surface here.
  const pluginIds = useMemo(
    () => Array.from(new Set([...rows.map((r) => r.pluginId), ...assignedPluginIds])),
    [rows, assignedPluginIds],
  );
  const { catalogsQuery, hasAction } = usePluginActionCatalogs(pluginIds, 'reverseProxy');

  // Create affordance: hidden while the catalogs load, then visible iff some
  // ASSIGNED plugin advertises host.add.
  const canAddHost =
    !catalogsQuery.isLoading && assignedPluginIds.some((pid) => hasAction(pid, INTENT_ADD));

  // Client-side filters over the loaded rows (Firewall precedent).
  const hostDevices = useMemo(() => {
    const m = new Map<string, string>();
    for (const r of rows) if (!m.has(r.deviceId)) m.set(r.deviceId, r.deviceName || r.deviceId);
    return Array.from(m.entries()).sort((a, b) => a[1].localeCompare(b[1]));
  }, [rows]);
  const hostSites = useMemo(() => {
    const s = new Set<string>();
    for (const r of rows) if (r.siteName) s.add(r.siteName);
    return Array.from(s).sort();
  }, [rows]);
  const visibleRows = useMemo(
    () =>
      rows.filter(
        (r) =>
          (!deviceFilter || r.deviceId === deviceFilter) &&
          (!siteFilter || r.siteName === siteFilter),
      ),
    [rows, deviceFilter, siteFilter],
  );

  function markBusy(id: string, busy: boolean) {
    setBusyKeys((prev) => {
      const next = { ...prev };
      if (busy) next[id] = true;
      else delete next[id];
      return next;
    });
  }

  function rowKey(row: ReverseProxyHostRow): string {
    return `${row.deviceId}|${row.pluginId}|${row.vendorHostId}`;
  }

  const canToggle = (row: ReverseProxyHostRow) => hasAction(row.pluginId, INTENT_TOGGLE);
  const canDelete = (row: ReverseProxyHostRow) => hasAction(row.pluginId, INTENT_DELETE);

  /** Task 11 / ruling B: the DNS-fix affordance exists ONLY for 'no-record'
   * (→ dnszone.record.add) and 'points-elsewhere' WITH a vendorRecordId
   * (→ dnszone.record.update), and only once the entry's TARGET plugin
   * catalog advertises the intent. ok/wildcard/not-in-zones never get one
   * (Review Focus 3 — the wildcard chip stays a span, a status only). */
  const canFixDns = (c: DnsCheckEntry): boolean => {
    if (!c.targetPluginId) return false;
    if (c.status === 'no-record') return hasAction(c.targetPluginId, INTENT_DNS_ADD);
    if (c.status === 'points-elsewhere' && c.vendorRecordId) {
      return hasAction(c.targetPluginId, INTENT_DNS_EDIT);
    }
    return false;
  };

  /** One plan-running mutation for a host row — the Firewall runForRows shape
   * minus the staged-apply extras (reverse-proxy writes are not staged). */
  async function runForHost(args: {
    row: ReverseProxyHostRow;
    stepActionId: string;
    buildInput: () => Record<string, unknown>;
    label: string;
    planNote: string;
  }) {
    const { row, stepActionId, buildInput, label, planNote } = args;
    const attempt = async () => {
      if (isReadOnly) {
        setNotice({ kind: 'info', text: READONLY_MESSAGE });
        return;
      }
      const busy = rowKey(row);
      markBusy(busy, true);
      try {
        const planId = await createAndExecutePlan(
          row.pluginId,
          stepActionId,
          [{ deviceId: row.deviceId, input: buildInput() }],
          mode,
        );
        if (isPlanMode) {
          setNotice({ kind: 'ok', text: `${planNote}: saved as a plan — not executed. Open the Plans center to run it later.` });
          return;
        }
        trackPlan(planId, [row.deviceId], [label]);
      } finally {
        markBusy(busy, false);
      }
    };
    await runWithReauth(label, attempt, (err) =>
      setNotice({ kind: 'error', text: `${label} failed: ${err instanceof Error ? err.message : String(err)}` }),
    );
  }

  async function toggleRow(row: ReverseProxyHostRow) {
    const hostName = row.domains[0] || row.vendorHostId;
    const label = `${row.enabled ? 'Disable' : 'Enable'} host ${hostName}`;
    await runForHost({
      row,
      stepActionId: INTENT_TOGGLE,
      buildInput: () => ({ vendorHostId: row.vendorHostId, enabled: !row.enabled }),
      label,
      planNote: `${row.enabled ? 'Disable' : 'Enable'} of ${hostName}`,
    });
  }

  async function deleteRow(row: ReverseProxyHostRow) {
    const hostName = row.domains[0] || row.vendorHostId;
    await runForHost({
      row,
      stepActionId: INTENT_DELETE,
      buildInput: () => ({ vendorHostId: row.vendorHostId }),
      label: `Delete host ${hostName}`,
      planNote: `Delete of ${hostName}`,
    });
  }

  const columns: DataTableColumn<ReverseProxyHostRow>[] = [
    {
      header: 'Domains',
      key: 'domains',
      width: 230,
      exportValue: (row) => row.domains.join(', '),
      render: (row) => (
        <span className="flex flex-wrap gap-1">
          {row.domains.map((d) => (
            <span key={d} className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-secondary">
              {d}
            </span>
          ))}
        </span>
      ),
    },
    {
      header: 'Forward',
      key: 'forward',
      width: 190,
      exportValue: (row) => forwardText(row),
      render: (row) => <span className="font-mono text-xs text-secondary">{forwardText(row)}</span>,
    },
    {
      // Enabled state — a Power/PowerOff toggle button when the row's plugin
      // advertises the action and we're not read-only; a plain state icon
      // otherwise (no affordance, nothing to click).
      header: 'Enabled',
      key: 'enabled',
      width: 90,
      exportValue: (row) => (row.enabled ? 'yes' : 'no'),
      render: (row) => {
        const icon = row.enabled ? <Power className="h-4 w-4" /> : <PowerOff className="h-4 w-4" />;
        if (isReadOnly || !canToggle(row)) {
          return (
            <span
              title={row.enabled ? 'Enabled' : 'Disabled'}
              className={clsx('inline-flex', row.enabled ? 'text-success-fg' : 'text-muted-foreground')}
            >
              {icon}
            </span>
          );
        }
        return busyKeys[rowKey(row)] ? (
          <Loader2 className="h-4 w-4 animate-spin text-muted-foreground" />
        ) : (
          <button
            type="button"
            title={row.enabled ? 'Disable host' : 'Enable host'}
            onClick={() => {
              void toggleRow(row);
            }}
            className={btnSecondaryCls}
          >
            {icon}
          </button>
        );
      },
    },
    {
      header: 'Upstream',
      key: 'upstream',
      width: 210,
      exportValue: (row) => row.resolvedUpstream?.kind ?? 'unknown',
      render: (row) => <UpstreamCell row={row} />,
    },
    {
      header: 'DNS',
      key: 'dns',
      width: 250,
      exportValue: (row) => (row.dnsCheck ?? []).map((c) => `${c.domain}: ${c.status}`).join('; '),
      render: (row) => (
        <DnsCell row={row} canFix={canFixDns} onFix={(c) => setDnsFix({ entry: c, row })} />
      ),
    },
    {
      header: 'Certificate',
      key: 'certificateName',
      width: 150,
      exportValue: (row) => row.certificateName,
      render: (row) =>
        row.certificateName ? <span className="font-mono text-xs text-secondary">{row.certificateName}</span> : null,
    },
    {
      header: 'Device',
      key: 'deviceName',
      width: 230,
      exportValue: (row) => `${row.deviceName ?? '?'} (${row.managementAddress ?? '?'})`,
      render: (row) => (
        <DeviceChip
          deviceName={row.deviceName}
          managementAddress={row.managementAddress}
          pluginName={row.pluginName}
          siteName={row.siteName}
          interfaces={[]}
        />
      ),
    },
    {
      // Review Focus 1: a stale row still renders ALL of its entries — the
      // note below is a freshness caveat, never "no entries".
      header: 'Collected',
      key: 'collectedAt',
      width: 130,
      exportValue: (row) => row.collectedAt,
      render: (row) => {
        const stale = isStale(row.collectedAt);
        return (
          <span className="inline-flex items-center gap-1.5">
            <span
              title={Number.isFinite(Date.parse(row.collectedAt)) ? new Date(row.collectedAt).toLocaleString() : row.collectedAt}
              className={clsx('font-mono text-xs', stale ? 'text-warning-fg' : 'text-muted-foreground')}
            >
              {fmtAgo(row.collectedAt)}
            </span>
            {stale && (
              <span
                title={`Collected ${fmtAgo(row.collectedAt)} — older than ${STALE_AFTER_MIN} min (2× the 15-min inventory cadence). The entries shown are the last known state.`}
                className="rounded bg-warning/20 px-1.5 py-px text-xs font-semibold uppercase tracking-wide text-warning-fg"
              >
                stale
              </span>
            )}
          </span>
        );
      },
    },
    {
      // Toggle + delete (Task 9) and the edit affordance (Task 10 dialog),
      // each gated by the row's plugin action catalog — never by sniffing
      // the pluginId.
      header: 'Actions',
      key: 'actions',
      width: 120,
      excludeFromExport: true,
      sortable: false,
      render: (row) => {
        const canEdit = hasAction(row.pluginId, INTENT_EDIT);
        const showDelete = !isReadOnly && canDelete(row);
        if (!canEdit && !showDelete) return null;
        const hostName = row.domains[0] || row.vendorHostId;
        if (busyKeys[rowKey(row)]) {
          return <Loader2 className="h-4 w-4 animate-spin text-muted-foreground" />;
        }
        return (
          <span className="inline-flex items-center gap-1">
            {canEdit && (
              <button
                type="button"
                title="Edit host"
                onClick={() => setFormDialog({ mode: 'edit', row })}
                className={btnSecondaryCls}
              >
                <Pencil className="h-4 w-4" />
              </button>
            )}
            {showDelete && (
              <button
                type="button"
                title="Delete host"
                onClick={() => {
                  if (
                    window.confirm(
                      `Delete host "${hostName}"?\n\nThis removes the host from ${row.deviceName ?? 'this device'} (${row.pluginName ?? row.pluginId}).\nThis cannot be undone.`,
                    )
                  ) {
                    void deleteRow(row);
                  }
                }}
                className={btnSecondaryCls}
              >
                <Trash2 className="h-4 w-4" />
              </button>
            )}
          </span>
        );
      },
    },
  ];

  return (
    <Layout title="Reverse Proxy">
      {isReadOnly && (
        <div className="mb-3 rounded-md bg-muted px-3 py-2 text-sm text-secondary" role="status">
          {READONLY_MESSAGE}
        </div>
      )}

      {/* Task 11: sub-view tabs — the hosts table (default, rendered
          immediately so the page behaves exactly as before) or the orphan
          DNS-records panel. */}
      <PageTabs
        tabs={[
          { id: 'hosts', label: 'Proxy hosts' },
          { id: 'orphans', label: 'Orphan DNS records' },
        ]}
        value={subView}
        onChange={setSubView}
      />

      {subView === 'hosts' && (
        <>
      {/* Header row — device + site filters (client-side over the loaded rows). */}
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          {hostDevices.length > 0 && (
            <>
              <label htmlFor="rp-device-filter" className="text-xs font-medium text-secondary">Device</label>
              <select
                id="rp-device-filter"
                value={deviceFilter}
                onChange={(e) => setDeviceFilter(e.target.value)}
                className="w-64 rounded-md border border-strong bg-transparent px-2 py-1.5 text-sm"
              >
                <option value="">All devices ({hostDevices.length})</option>
                {hostDevices.map(([id, name]) => (
                  <option key={id} value={id}>{name}</option>
                ))}
              </select>
            </>
          )}
          {hostSites.length > 0 && (
            <>
              <label htmlFor="rp-site-filter" className="text-xs font-medium text-secondary">Site</label>
              <select
                id="rp-site-filter"
                value={siteFilter}
                onChange={(e) => setSiteFilter(e.target.value)}
                className="w-48 rounded-md border border-strong bg-transparent px-2 py-1.5 text-sm"
              >
                <option value="">All sites ({hostSites.length})</option>
                {hostSites.map((name) => (
                  <option key={name} value={name}>{name}</option>
                ))}
              </select>
            </>
          )}
        </div>
        <div className="flex items-center gap-2">
          {canAddHost && (
            <button
              type="button"
              title="Add reverse proxy host"
              onClick={() => setFormDialog({ mode: 'create' })}
              className={btnSecondaryCls}
            >
              <Plus className="h-4 w-4" />
              Add host
            </button>
          )}
          {mode !== 'readonly' && (
            <span className="rounded-full border border-border px-2 py-0.5 text-xs font-semibold uppercase tracking-wide text-secondary">
              {isPlanMode ? 'Plan mode — nothing executes' : 'Execute mode'}
            </span>
          )}
        </div>
      </div>

      {notice && (
        <div
          className={clsx(
            'mb-3 rounded-md px-3 py-2 text-sm',
            notice.kind === 'ok' && 'bg-success/10 text-success-fg',
            notice.kind === 'info' && 'bg-muted text-secondary',
            notice.kind === 'error' && 'bg-danger/10 text-danger-fg',
          )}
          role="status"
        >
          {notice.text}
        </div>
      )}

      {hostsQuery.isLoading && <p className="text-sm text-muted-foreground">Loading reverse proxy hosts...</p>}
      {hostsQuery.isError && (
        <p className="text-sm text-danger-fg">Failed to load reverse proxy hosts: {(hostsQuery.error as Error).message}</p>
      )}
      {hostsQuery.data && (
        <DataTable
          columns={columns}
          rows={visibleRows}
          rowKey={rowKey}
          // Stale rows are dimmed, never hidden — the entries are still real.
          rowClassName={(row) => (isStale(row.collectedAt) ? 'opacity-60' : undefined)}
          storageKey="reverse-proxy-hosts"
          autoRefresh={{ intervalMs: 30_000, queries: [hostsQuery] }}
          searchPlaceholder="Search reverse proxy hosts…"
          emptyMessage="No reverse proxy hosts collected yet — assign an Nginx Proxy Manager plugin to a device and wait for the next poll."
        />
      )}
        </>
      )}

      {/* Task 11: informational panel — zone records whose FQDN matches no
          proxied domain on this page. Mounted solely while its tab is active,
          so its zone/record queries fetch lazily. rows = the FULL (unfiltered)
          array: device/site filters are a table concern (ruling F). */}
      {subView === 'orphans' && <OrphanRecordsPanel rows={rows} />}

      {formDialog && (
        <ProxyHostFormDialog
          open
          mode={formDialog.mode}
          row={formDialog.mode === 'edit' ? formDialog.row : undefined}
          devices={allDevicesQuery.data ?? []}
          onClose={() => setFormDialog(null)}
        />
      )}

      {dnsFix && (
        <DnsFixDialog
          entry={dnsFix.entry}
          row={dnsFix.row}
          devices={allDevicesQuery.data ?? []}
          onClose={() => setDnsFix(null)}
        />
      )}

      {dialog}
    </Layout>
  );
}