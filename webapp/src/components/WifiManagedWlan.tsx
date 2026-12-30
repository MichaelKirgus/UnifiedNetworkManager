import { useState, type ReactNode } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ChevronDown, ChevronUp, Download } from 'lucide-react';
import clsx from 'clsx';
import {
  api,
  type Device,
  type WlanSsidRecord,
} from '../api/client';
import { can } from '../auth/permissions';
import { useTimeFormat } from '../utils/time';
import { DataTable, type DataTableColumn } from './DataTable';
import { DialogShell } from './DialogShell';
import {
  bannerDangerCls,
  bannerSuccessCls,
  btnPrimaryCls,
  chipDangerCls,
  chipInfoCls,
  chipNeutralCls,
  chipSuccessCls,
  chipWarningCls,
  fieldCompactCls,
} from './styles';

/**
 * Managed WLAN tab content — the canonical `wlan_*` mirror of one device's
 * controller config (phase 0: read-only against the device; changes go through
 * the plan/config workflow). The page owns the device selection (the Scanner /
 * Managed tab badge tracks the selected device's SSID count), this component
 * owns the three wlan queries + the import mutation.
 *
 * The API surfaces each import row's drift as its TOTAL (the stored
 * added[]/removed[]/changed[] diff array is reduced by the route); the import
 * mutation's summary carries the full array shape, read as-is.
 */

/** '—' for null/undefined/empty values (same dash idiom as the Scanner tab). */
function orDash(v: string | number | null | undefined): string {
  return v === null || v === undefined || v === '' ? '—' : String(v);
}

/** 'yes' / 'no' / '—' for tri-state booleans. */
function yesNo(v: boolean | null | undefined): string {
  return v === null || v === undefined ? '—' : v ? 'yes' : 'no';
}

/** One label/value line of the SSID detail dialog. */
function DetailRow({ label, value }: { label: string; value: ReactNode }) {
  return (
    <div className="flex items-baseline justify-between gap-3 border-b border-border py-1.5 last:border-b-0">
      <span className="shrink-0 text-xs font-medium text-secondary">{label}</span>
      <span className="min-w-0 break-words text-right font-mono text-xs text-foreground">{value}</span>
    </div>
  );
}

/** Collapsible section — same header/chevron idiom as the Scanner tab's spectrum view. */
function Section({
  title,
  open,
  onToggle,
  children,
}: {
  title: string;
  open: boolean;
  onToggle: () => void;
  children: ReactNode;
}) {
  return (
    <div className="rounded-lg border border-border bg-card">
      <button
        type="button"
        onClick={onToggle}
        aria-expanded={open}
        className="flex w-full items-center justify-between px-4 py-2.5 text-left"
      >
        <span className="text-sm font-semibold text-secondary">{title}</span>
        {/* Expanded → chevron points DOWN (click collapses); collapsed → UP. */}
        {open ? <ChevronDown size={16} className="text-faint" /> : <ChevronUp size={16} className="text-faint" />}
      </button>
      {open && <div className="border-t border-border px-4 py-3">{children}</div>}
    </div>
  );
}

interface WifiManagedWlanProps {
  /** Selected device id ('' until the device list resolves). */
  deviceId: string;
  /** All registered devices — drives the device selector. */
  devices: Device[];
  /** Device selector callback (lives in the page so the tab badge tracks it). */
  onDeviceChange: (deviceId: string) => void;
}

export default function WifiManagedWlan({ deviceId, devices, onDeviceChange }: WifiManagedWlanProps) {
  const queryClient = useQueryClient();
  const { formatDateTime } = useTimeFormat();

  // SSID detail dialog (row click) + collapsible sections.
  const [selectedSsid, setSelectedSsid] = useState<WlanSsidRecord | null>(null);
  const [profilesOpen, setProfilesOpen] = useState(true);
  const [assignmentsOpen, setAssignmentsOpen] = useState(true);
  const [importsOpen, setImportsOpen] = useState(true);
  const [driftOpen, setDriftOpen] = useState(true);

  const overviewQuery = useQuery({
    queryKey: ['wlan-overview', deviceId],
    queryFn: () => api.wlanOverview({ deviceId }),
    enabled: !!deviceId,
  });
  const importsQuery = useQuery({
    queryKey: ['wlan-imports', deviceId],
    queryFn: () => api.wlanImports({ deviceId }),
    enabled: !!deviceId,
  });
  const driftQuery = useQuery({
    queryKey: ['wlan-drift', deviceId],
    queryFn: () => api.wlanDrift({ deviceId }),
    enabled: !!deviceId,
  });

  // Import = read-only mirror pull; refresh all three views afterwards.
  const importMutation = useMutation({
    mutationFn: () => api.wlanImport({ deviceId }),
    onSuccess: () => {
      void queryClient.invalidateQueries({ queryKey: ['wlan-overview'] });
      void queryClient.invalidateQueries({ queryKey: ['wlan-imports'] });
      void queryClient.invalidateQueries({ queryKey: ['wlan-drift'] });
    },
  });

  const overview = overviewQuery.data;
  const ssids = overview?.ssids ?? [];
  const radioProfiles = overview?.radioProfiles ?? [];
  const assignments = overview?.assignments ?? [];
  const imports = importsQuery.data ?? [];
  const driftEvents = driftQuery.data ?? [];
  const lastImport = overview?.lastImport ?? null;

  // Drift badge — the last import row's drift total (the route reduces the
  // stored diff array to its total); falls back to the overview drift summary
  // when the newest import row carries no drift (e.g. a failed import).
  const driftTotal = lastImport?.driftTotal ?? overview?.driftSummary?.total ?? 0;

  // vendorSsidId → SSID name, for resolving assignment SSID refs.
  const ssidNameByVendorId = new Map(ssids.map((s) => [s.vendorSsidId, s.name]));

  const isEmpty =
    !!overview &&
    !overviewQuery.isLoading &&
    ssids.length === 0 &&
    radioProfiles.length === 0 &&
    assignments.length === 0 &&
    !lastImport;

  const ssidColumns: DataTableColumn<WlanSsidRecord>[] = [
    {
      header: 'Name',
      key: 'name',
      width: 200,
      render: (row) => <span className="font-medium text-foreground">{row.name}</span>,
    },
    {
      header: 'Bands',
      key: 'bands',
      width: 130,
      exportValue: (row) => (row.bands ?? []).join(', '),
      render: (row) =>
        row.bands && row.bands.length > 0 ? (
          <div className="flex flex-wrap gap-1">
            {row.bands.map((b) => (
              <span key={b} className="whitespace-nowrap rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-secondary">
                {b}G
              </span>
            ))}
          </div>
        ) : (
          <span className="text-faint">—</span>
        ),
    },
    {
      header: 'Security',
      key: 'security',
      width: 130,
      render: (row) =>
        row.security ? (
          <span className="rounded bg-accent-indigo/60 px-1.5 py-0.5 text-xs font-medium text-accent-indigo-fg">{row.security}</span>
        ) : (
          <span className="text-faint">—</span>
        ),
    },
    {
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
      header: 'RADIUS profile',
      key: 'radiusProfile',
      width: 150,
      render: (row) =>
        row.radiusProfile ? <span className="text-secondary">{row.radiusProfile}</span> : <span className="text-faint">—</span>,
    },
    {
      header: 'Max clients',
      key: 'maxClients',
      width: 100,
      sortAccessor: (row) => row.maxClients ?? -1,
      render: (row) =>
        row.maxClients !== null && row.maxClients !== undefined ? (
          <span className="font-mono text-sm">{row.maxClients}</span>
        ) : (
          <span className="text-faint">—</span>
        ),
    },
    {
      header: 'Enabled',
      key: 'enabled',
      width: 90,
      sortAccessor: (row) => (row.enabled ? 1 : 0),
      render: (row) =>
        row.enabled ? <span className={chipSuccessCls}>yes</span> : <span className={chipNeutralCls}>no</span>,
    },
  ];

  const vendorExtEntries = Object.entries(selectedSsid?.vendorExt ?? {});

  return (
    <div className="flex flex-col gap-3">
      {/* Header — device selector, last-import summary, drift badge, import action. */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-card p-3">
        <div className="flex flex-wrap items-center gap-2">
          {devices.length > 0 ? (
            <>
              <label htmlFor="wlan-device" className="text-xs font-medium text-secondary">Device</label>
              <select
                id="wlan-device"
                value={deviceId}
                onChange={(e) => onDeviceChange(e.target.value)}
                className={fieldCompactCls}
              >
                {devices.map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.name} ({d.managementAddress})
                  </option>
                ))}
              </select>
            </>
          ) : (
            <span className="text-xs text-muted-foreground">
              No devices registered — the WLAN mirror needs at least one device.
            </span>
          )}
          <span className="text-xs text-muted-foreground">
            {lastImport
              ? `Last import ${formatDateTime(lastImport.importedAt)}${lastImport.importedBy ? ` by ${lastImport.importedBy}` : ''}`
              : 'No imports yet'}
          </span>
          {driftTotal > 0 && (
            <span className={chipWarningCls}>{driftTotal} changes since previous import</span>
          )}
        </div>
        {can('wifi:write') && (
          <button
            type="button"
            onClick={() => importMutation.mutate()}
            disabled={!deviceId || importMutation.isPending}
            className={btnPrimaryCls}
          >
            <Download size={14} />
            {importMutation.isPending ? 'Importing…' : 'Import from controller'}
          </button>
        )}
      </div>

      {/* Import result notice — the summary carries the full drift array shape. */}
      {importMutation.data && (importMutation.data.status === 'ok' ? (
        <div className={bannerSuccessCls}>
          <span>
            Import ok — {importMutation.data.counts?.ssids ?? 0} SSIDs ·{' '}
            {importMutation.data.counts?.radioProfiles ?? 0} radio profiles ·{' '}
            {importMutation.data.counts?.assignments ?? 0} assignments
            {importMutation.data.drift
              ? ` · ${importMutation.data.drift.total} changes since previous import`
              : ''}
          </span>
        </div>
      ) : (
        <div className={bannerDangerCls}>
          <span>Import failed — {importMutation.data.error ?? 'see the server log for details.'}</span>
        </div>
      ))}

      {/* Import HTTP-error notice — the route's 409 (concurrent import) or a
          network failure rejects the mutation; react-query v5 clears `data`
          on error, so this and the resolved-summary banner above never show
          together. The ApiError message carries the route's sanitized text. */}
      {importMutation.isError && (
        <div className={bannerDangerCls}>
          <span>Import failed — {(importMutation.error as Error).message}</span>
        </div>
      )}

      {overviewQuery.isError && (
        <p className="text-sm text-danger-fg">Failed to load WLAN overview: {(overviewQuery.error as Error).message}</p>
      )}

      {!deviceId && devices.length > 0 && overviewQuery.isLoading && (
        <p className="text-sm text-muted-foreground">Loading WLAN config...</p>
      )}

      {isEmpty && (
        <p className="rounded-lg border border-border bg-card p-6 text-center text-sm text-muted-foreground">
          No WLAN config imported yet — run an import to mirror the controller.
        </p>
      )}

      {!isEmpty && overview && (
        <>
          {/* Managed SSIDs — read-only mirror rows; click for the full detail. */}
          <DataTable<WlanSsidRecord>
            columns={ssidColumns}
            rows={ssids}
            rowKey={(row) => row.id}
            storageKey="wifi-managed-ssids"
            searchPlaceholder="Search managed SSIDs…"
            emptyMessage="No managed SSIDs — run an import to mirror the controller."
            onRowClick={(row) => setSelectedSsid(row)}
          />

          {/* Radio profiles — physical WLAN parameter sets. */}
          <Section title="Radio profiles" open={profilesOpen} onToggle={() => setProfilesOpen((o) => !o)}>
            {radioProfiles.length === 0 ? (
              <p className="text-xs text-faint">No radio profiles imported.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-border text-faint">
                      <th className="py-1.5 pr-3 font-medium">Name</th>
                      <th className="py-1.5 pr-3 font-medium">Country</th>
                      <th className="py-1.5 pr-3 font-medium">Channel profile</th>
                      <th className="py-1.5 pr-3 font-medium">Mgmt VLAN</th>
                      <th className="py-1.5 pr-3 font-medium">Client steering</th>
                      <th className="py-1.5 pr-3 font-medium">TX power</th>
                      <th className="py-1.5 font-medium">Bands</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    {radioProfiles.map((rp) => (
                      <tr key={rp.id}>
                        <td className="py-1.5 pr-3 font-medium text-foreground">{rp.name}</td>
                        <td className="py-1.5 pr-3 text-secondary">{orDash(rp.country)}</td>
                        <td className="py-1.5 pr-3 text-secondary">{orDash(rp.channelProfile)}</td>
                        <td className="py-1.5 pr-3 font-mono text-secondary">{orDash(rp.mgmtVlanId)}</td>
                        <td className="py-1.5 pr-3 text-secondary">{orDash(rp.clientSteering)}</td>
                        <td className="py-1.5 pr-3 text-secondary">{orDash(rp.txPower)}</td>
                        <td className="py-1.5 text-secondary">{(rp.bandsEnabled ?? []).join(', ') || '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Section>

          {/* AP assignments — target → WLAN profile → SSID refs matrix. */}
          <Section title="AP assignments" open={assignmentsOpen} onToggle={() => setAssignmentsOpen((o) => !o)}>
            {assignments.length === 0 ? (
              <p className="text-xs text-faint">No AP assignments imported.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-border text-faint">
                      <th className="py-1.5 pr-3 font-medium">Target</th>
                      <th className="py-1.5 pr-3 font-medium">WLAN profile</th>
                      <th className="py-1.5 pr-3 font-medium">Radio profile</th>
                      <th className="py-1.5 pr-3 font-medium">SSIDs</th>
                      <th className="py-1.5 font-medium">Active</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    {assignments.map((a) => (
                      <tr key={a.id}>
                        <td className="py-1.5 pr-3">
                          <span className="font-medium text-foreground">{a.targetLabel ?? a.targetRef}</span>{' '}
                          <span className={clsx(a.targetType === 'default' ? chipInfoCls : chipNeutralCls)}>{a.targetType}</span>{' '}
                          <span className="font-mono text-faint">{a.targetRef}</span>
                        </td>
                        <td className="py-1.5 pr-3 text-secondary">{a.profileName}</td>
                        <td className="py-1.5 pr-3 text-secondary">{orDash(a.radioProfileName)}</td>
                        <td className="py-1.5 pr-3 text-secondary">
                          {(a.ssidRefs ?? []).map((ref) => ssidNameByVendorId.get(ref) ?? ref).join(', ') || '—'}
                        </td>
                        <td className="py-1.5 text-secondary">{yesNo(a.apActive)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Section>

          {/* Recent imports — status, counts, drift total, time. */}
          <Section title="Recent imports" open={importsOpen} onToggle={() => setImportsOpen((o) => !o)}>
            {imports.length === 0 ? (
              <p className="text-xs text-faint">No imports recorded for this device.</p>
            ) : (
              <ul className="divide-y divide-border">
                {imports.map((row) => (
                  <li key={row.id} className="flex flex-wrap items-center gap-2 py-2">
                    <span className={row.status === 'ok' ? chipSuccessCls : chipDangerCls}>{row.status}</span>
                    <span className="font-mono text-xs text-secondary">{formatDateTime(row.importedAt)}</span>
                    {row.importedBy && <span className="text-xs text-muted-foreground">by {row.importedBy}</span>}
                    {row.counts && (
                      <span className="text-xs text-faint">
                        {row.counts.ssids} SSIDs · {row.counts.radioProfiles} radio profiles ·{' '}
                        {row.counts.assignments} assignments
                      </span>
                    )}
                    {typeof row.driftTotal === 'number' && row.driftTotal > 0 && (
                      <span className={chipWarningCls}>{row.driftTotal} changes</span>
                    )}
                    {row.error && <span className="text-xs text-danger-fg">{row.error}</span>}
                  </li>
                ))}
              </ul>
            )}
          </Section>

          {/* Drift events — newest first, one row per added/removed/changed object. */}
          <Section title="Drift events" open={driftOpen} onToggle={() => setDriftOpen((o) => !o)}>
            {driftEvents.length === 0 ? (
              <p className="text-xs text-faint">No drift events — the controller config matches the last import.</p>
            ) : (
              <ul className="divide-y divide-border">
                {driftEvents.map((e) => (
                  <li key={e.id} className="flex flex-wrap items-center gap-2 py-2">
                    <span className={e.kind === 'added' ? chipSuccessCls : e.kind === 'removed' ? chipDangerCls : chipWarningCls}>
                      {e.kind}
                    </span>
                    <span className="text-xs text-secondary">
                      {e.objectType}: <span className="font-medium text-foreground">{e.objectName}</span>
                    </span>
                    {e.kind === 'changed' && e.field && (
                      <span className="font-mono text-xs text-muted-foreground">
                        {e.field}: {orDash(e.before)} → {orDash(e.after)}
                      </span>
                    )}
                    <span className="ml-auto font-mono text-xs text-faint">{formatDateTime(e.tsMs)}</span>
                  </li>
                ))}
              </ul>
            )}
          </Section>
        </>
      )}

      {/* SSID detail — every canonical field + the unmapped vendor columns. */}
      {selectedSsid && (
        <DialogShell
          title={selectedSsid.name}
          subtitle={selectedSsid.vendorSsidId}
          onClose={() => setSelectedSsid(null)}
          maxWidth="max-w-xl"
        >
          <div>
            <DetailRow label="ID" value={selectedSsid.id} />
            <DetailRow label="Device" value={selectedSsid.deviceId} />
            <DetailRow label="Vendor SSID id" value={selectedSsid.vendorSsidId} />
            <DetailRow label="Enabled" value={yesNo(selectedSsid.enabled)} />
            <DetailRow label="Hidden" value={orDash(selectedSsid.hidden)} />
            <DetailRow label="Bands" value={(selectedSsid.bands ?? []).join(', ') || '—'} />
            <DetailRow label="VLAN mode" value={orDash(selectedSsid.vlanMode)} />
            <DetailRow label="VLAN id" value={orDash(selectedSsid.vlanId)} />
            <DetailRow label="Tunnel mode" value={orDash(selectedSsid.tunnelMode)} />
            <DetailRow label="Security" value={orDash(selectedSsid.security)} />
            <DetailRow label="WPA versions" value={(selectedSsid.wpaVersions ?? []).join(', ') || '—'} />
            <DetailRow label="RADIUS profile" value={orDash(selectedSsid.radiusProfile)} />
            <DetailRow label="Client isolation" value={yesNo(selectedSsid.clientIsolation)} />
            <DetailRow label="Max clients" value={orDash(selectedSsid.maxClients)} />
            <DetailRow label="Min RSSI" value={orDash(selectedSsid.minRssi)} />
            <DetailRow label="Disassoc RSSI" value={orDash(selectedSsid.disassocRssi)} />
            <DetailRow label="Timeframe" value={orDash(selectedSsid.timeframe)} />
            <DetailRow label="Raw name" value={orDash(selectedSsid.rawName)} />
            <DetailRow label="Imported" value={selectedSsid.importedAt ? formatDateTime(selectedSsid.importedAt) : '—'} />
            <DetailRow label="Updated" value={selectedSsid.updatedAt ? formatDateTime(selectedSsid.updatedAt) : '—'} />
          </div>
          {vendorExtEntries.length > 0 && (
            <details className="mt-3 rounded border border-border bg-card px-2.5 py-1.5">
              <summary className="cursor-pointer text-xs font-semibold text-secondary">
                Vendor extension fields ({vendorExtEntries.length})
              </summary>
              <div className="mt-1">
                {vendorExtEntries.map(([name, value]) => (
                  <DetailRow key={name} label={name} value={value} />
                ))}
              </div>
            </details>
          )}
        </DialogShell>
      )}
    </div>
  );
}