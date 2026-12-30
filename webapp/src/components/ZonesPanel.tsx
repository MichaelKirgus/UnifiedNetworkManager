import { useMemo, useState } from 'react';
import { useQuery, useQueries } from '@tanstack/react-query';
import clsx from 'clsx';
import { Globe2, Pencil, Plus, Trash2 } from 'lucide-react';
import { api, type CatalogEntry, type DnsRow, type DnsZoneRecordRow, type DnsZoneRow } from '../api/client';
import { DataTable, type DataTableColumn } from './DataTable';
import { DeviceChip } from './DeviceChip';
import { DialogShell } from './DialogShell';
import { ActionDialog } from './ActionDialog';
import { usePluginActionCatalogs } from '../hooks/usePluginActionCatalogs';
import { useTimeFormat } from '../utils/time';
import { actionAllowed, can } from '../auth/permissions';
import {
  correlateDns,
  internalFqdns,
  publicFqdn,
  type CorrelationRow,
  type InternalDnsEntry,
  type PublicDnsRecord,
} from '../lib/dnsCorrelation';

/**
 * Zones tab of the DNS page — the AUTHORITATIVE side of DNS (vendor zone APIs
 * via DNS-provider plugins), fed by `GET /dns/zones` (device_dns_zones /
 * device_dns_records / device_dns_zone_events, maintained by the telemetry
 * worker's dnsZones/dnsRecords ingest. Record writes (add/update/delete) ride
 * the plugin's `dnszone.record.*` catalog actions through the standard
 * plan → 2FA → execute flow (ActionDialog), gated per action on the plugin's
 * advertised catalog + the session's requiredPermission.
 *
 * Sections:
 *  1. Zone table — SOA serial (▲ changed badge), per-type record counts,
 *     DNSSEC badge (decision 4), last-seen + stale flag. Row click opens the
 *     drill-down dialog (records + recent changes).
 *  2. Split-horizon correlation (decision 3) — internal resolver entries
 *     joined against public zone records by FQDN. Mismatches are INFORMATIONAL
 *     (split-DNS: local clients intentionally resolve services to DMZ
 *     addresses). Hidden when the dnsCorrelationEnabled setting is false.
 */

const RECORD_TYPE_ORDER = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'NS', 'SOA', 'SRV', 'CAA', 'PTR'];

function sortRecordTypes(counts: Record<string, number>): string[] {
  return Object.keys(counts).sort((a, b) => {
    const ia = RECORD_TYPE_ORDER.indexOf(a);
    const ib = RECORD_TYPE_ORDER.indexOf(b);
    if (ia === -1 && ib === -1) return a.localeCompare(b);
    if (ia === -1) return 1;
    if (ib === -1) return -1;
    return ia - ib;
  });
}

const stateBadgeCls: Record<CorrelationRow['state'], string> = {
  match: 'bg-success/20 text-success-fg',
  // Informational, NOT alarming — split-horizon makes mismatches expected.
  mismatch: 'bg-info/20 text-info-fg',
  'internal-only': 'bg-muted text-secondary',
  'public-only': 'bg-muted text-secondary',
};

const stateLabel: Record<CorrelationRow['state'], string> = {
  match: 'match',
  mismatch: 'mismatch (info)',
  'internal-only': 'internal only',
  'public-only': 'public only',
};

/** What the drill dialog can open: a catalog action + its prefilled inputs. */
interface ZoneEditState {
  entry: CatalogEntry;
  prefill: Record<string, unknown>;
}

/**
 * Drill-down dialog: one zone's records + recent change events + record writes.
 *
 * Write actions (dnszone.record.add/update/delete) reuse the house ActionDialog
 * (schema-driven form → 1-step plan → 2FA → execute). Each button is gated on
 * the plugin advertising the action AND the session carrying its
 * requiredPermission (actionAllowed). Identities are prefilled from the row —
 * including the vendor record id when the ingest carries it — so the plugin
 * can address the exact record.
 */
function ZoneDrillDialog({
  zone,
  hasAction,
  actionsOf,
  onClose,
}: {
  zone: DnsZoneRow;
  hasAction: (pluginId: string, actionId: string) => boolean;
  actionsOf: (pluginId: string) => CatalogEntry[] | undefined;
  onClose: () => void;
}) {
  const { formatDateTime } = useTimeFormat();
  const recordsQuery = useQuery({
    queryKey: ['dns-zone-records', zone.domain],
    queryFn: () => api.dnsZoneRecords(zone.domain),
  });
  const [editing, setEditing] = useState<ZoneEditState | null>(null);

  const catalog = actionsOf(zone.pluginId) ?? [];
  const addEntry = catalog.find((a) => a.id === 'dnszone.record.add');
  const updateEntry = catalog.find((a) => a.id === 'dnszone.record.update');
  const deleteEntry = catalog.find((a) => a.id === 'dnszone.record.delete');
  const canAdd = !!addEntry && hasAction(zone.pluginId, 'dnszone.record.add') && actionAllowed(addEntry);
  const canUpdate = !!updateEntry && hasAction(zone.pluginId, 'dnszone.record.update') && actionAllowed(updateEntry);
  const canDelete = !!deleteEntry && hasAction(zone.pluginId, 'dnszone.record.delete') && actionAllowed(deleteEntry);

  const columns: DataTableColumn<DnsZoneRecordRow>[] = [
    { header: 'Hostname', key: 'hostname', render: (r) => <span className="font-mono text-xs">{r.hostname}</span> },
    { header: 'Type', key: 'type', width: 80, render: (r) => <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-secondary">{r.type}</span> },
    { header: 'Priority', key: 'priority', width: 70, render: (r) => (r.priority == null ? <span className="text-faint">—</span> : r.priority) },
    { header: 'Destination', key: 'destination', render: (r) => <span className="font-mono text-xs">{r.destination}</span> },
    { header: 'TTL', key: 'ttl', width: 70, render: (r) => (r.ttl == null ? <span className="text-faint">zone</span> : r.ttl) },
    { header: 'State', key: 'state', width: 80, render: (r) => r.state ?? <span className="text-faint">—</span> },
    {
      // Record writes — gated per action (catalog + requiredPermission).
      // Identities (vendorRecordId, oldDestination) come from the row so the
      // plugin addresses the exact record; a stale view refuses safely.
      header: '',
      key: 'actions',
      width: 80,
      render: (r) => {
        if (!canUpdate && !canDelete) return null;
        return (
          <span className="flex items-center gap-1">
            {canUpdate && updateEntry && (
              <button
                type="button"
                title="Edit record (dnszone.record.update)"
                onClick={() =>
                  setEditing({
                    entry: updateEntry,
                    prefill: {
                      domain: zone.domain,
                      hostname: r.hostname,
                      type: r.type,
                      vendorRecordId: r.vendorRecordId ?? undefined,
                      oldDestination: r.destination,
                      destination: r.destination,
                      priority: r.priority ?? undefined,
                    },
                  })
                }
                className="rounded p-1 text-secondary hover:bg-muted hover:text-foreground"
              >
                <Pencil className="h-3.5 w-3.5" />
              </button>
            )}
            {canDelete && deleteEntry && (
              <button
                type="button"
                title="Delete record (dnszone.record.delete — dangerous, public DNS)"
                onClick={() =>
                  setEditing({
                    entry: deleteEntry,
                    prefill: {
                      domain: zone.domain,
                      hostname: r.hostname,
                      type: r.type,
                      vendorRecordId: r.vendorRecordId ?? undefined,
                      destination: r.destination,
                    },
                  })
                }
                className="rounded p-1 text-secondary hover:bg-danger/20 hover:text-danger-fg"
              >
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            )}
          </span>
        );
      },
    },
  ];

  return (
    <>
    <DialogShell
      title={<span className="font-mono">{zone.domain}</span>}
      subtitle={[zone.deviceName ?? zone.deviceId, zone.pluginName ?? zone.pluginId].filter(Boolean).join(' · ')}
      icon={<Globe2 className="h-4 w-4 text-primary" />}
      onClose={onClose}
      tag="div"
    >
      {/* SOA summary */}
      <div className="mb-3 flex flex-wrap gap-x-4 gap-y-1 text-xs text-secondary">
        <span>Serial: <span className="font-mono text-foreground">{zone.serial ?? '—'}</span></span>
        <span>TTL: <span className="font-mono">{zone.ttl ?? '—'}</span></span>
        <span>Refresh: <span className="font-mono">{zone.refresh ?? '—'}</span></span>
        <span>Retry: <span className="font-mono">{zone.retry ?? '—'}</span></span>
        <span>Expire: <span className="font-mono">{zone.expire ?? '—'}</span></span>
        <span>
          DNSSEC:{' '}
          <span className={clsx('rounded px-1.5 py-0.5', zone.dnssec === 'signed' ? 'bg-success/20 text-success-fg' : 'bg-muted text-secondary')}>
            {zone.dnssec ?? 'unknown'}
          </span>
        </span>
      </div>

      {/* Record writes — gated on the plugin's advertised catalog + the
          session's requiredPermission (actionAllowed). */}
      {canAdd && addEntry && (
        <div className="mb-2 flex justify-end">
          <button
            type="button"
            onClick={() => setEditing({ entry: addEntry, prefill: { domain: zone.domain } })}
            className="inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-sm font-medium text-white hover:bg-primary-hover"
          >
            <Plus className="h-3.5 w-3.5" /> Add record
          </button>
        </div>
      )}

      {recordsQuery.isLoading && <p className="text-sm text-muted-foreground">Loading records…</p>}
      {recordsQuery.isError && (
        <p className="text-sm text-danger-fg">Failed to load records: {(recordsQuery.error as Error).message}</p>
      )}
      {recordsQuery.data && (
        <DataTable
          columns={columns}
          rows={recordsQuery.data}
          rowKey={(r) => `${r.hostname}|${r.type}|${r.destination}`}
          storageKey="dns-zone-records"
          searchPlaceholder="Search records…"
          emptyMessage="No records in this zone."
        />
      )}

      {/* Recent changes (from the zone change-event history). */}
      {zone.recentEvents.length > 0 && (
        <div className="mt-3">
          <h4 className="mb-1.5 text-xs font-semibold uppercase tracking-wide text-muted-foreground">Recent changes</h4>
          <ul className="flex flex-col gap-1">
            {zone.recentEvents.map((e, i) => (
              <li key={`${e.detectedAt}|${e.kind}|${i}`} className="flex items-center gap-2 text-xs">
                <span
                  className={clsx(
                    'rounded px-1.5 py-0.5 font-mono',
                    e.kind === 'serial-changed' && 'bg-info/20 text-info-fg',
                    e.kind === 'appeared' && 'bg-success/20 text-success-fg',
                    e.kind === 'disappeared' && 'bg-muted text-secondary',
                  )}
                >
                  {e.kind}
                </span>
                {e.kind === 'serial-changed' && e.previousSerial != null && (
                  <span className="font-mono text-muted-foreground">
                    {e.previousSerial} → <span className="text-foreground">{e.serial ?? '—'}</span>
                  </span>
                )}
                {(e.kind === 'appeared' || e.kind === 'disappeared') && (
                  <span className="font-mono text-muted-foreground">serial {e.serial ?? '—'}</span>
                )}
                <span className="text-faint">{formatDateTime(e.detectedAt)}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
    </DialogShell>
      {editing && (
        <ActionDialog
          deviceId={zone.deviceId}
          pluginId={zone.pluginId}
          entry={editing.entry}
          prefill={editing.prefill}
          onClose={() => setEditing(null)}
        />
      )}
    </>
  );
}

export function ZonesPanel({ internalRows }: { internalRows: DnsRow[] }) {
  const { formatDateTime } = useTimeFormat();
  const zonesQuery = useQuery({
    queryKey: ['dns-zones'],
    queryFn: () => api.dnsZones(),
    refetchInterval: 60_000,
  });

  // Correlation toggle (decision 3): default ON. Readable only with
  // system:read — without it the query stays disabled and the default holds.
  const settingsQuery = useQuery({
    queryKey: ['settings'],
    queryFn: () => api.listSettings(),
    enabled: can('system:read'),
    staleTime: 60_000,
  });
  const correlationEnabled = useMemo(() => {
    const raw = settingsQuery.data?.settings.find((s) => s.key === 'dnsCorrelationEnabled')?.value;
    if (raw === undefined) return true; // default ON
    return raw !== false && raw !== 'false';
  }, [settingsQuery.data]);

  const [drill, setDrill] = useState<DnsZoneRow | null>(null);

  // Record-write gating: the plugins that own ingested zones, catalog-fetched
  // per plugin (same 'dns' namespace key the Entries tab uses — shared cache).
  const pluginIds = useMemo(
    () => [...new Set((zonesQuery.data ?? []).map((z) => z.pluginId))],
    [zonesQuery.data],
  );
  const { hasAction, actionsOf } = usePluginActionCatalogs(pluginIds, 'dns');

  // --- Split-horizon correlation inputs ---------------------------------------
  // Internal side: the Entries-tab rows (GET /dns), expanded to FQDNs.
  const internalEntries: InternalDnsEntry[] = useMemo(() => {
    const byFqdn = new Map<string, string[]>();
    for (const row of internalRows) {
      for (const fqdn of internalFqdns(row)) {
        const prev = byFqdn.get(fqdn) ?? [];
        byFqdn.set(fqdn, [...prev, ...row.ips]);
      }
    }
    return [...byFqdn.entries()].map(([fqdn, ips]) => ({ fqdn, ips }));
  }, [internalRows]);

  // Public side: A/AAAA records of every zone (only those carry an IP).
  const recordQueries = useQueries({
    queries: (zonesQuery.data ?? []).map((z) => ({
      queryKey: ['dns-zone-records', z.domain],
      queryFn: () => api.dnsZoneRecords(z.domain),
      enabled: correlationEnabled,
    })),
  });
  const publicRecords: PublicDnsRecord[] = [];
  (zonesQuery.data ?? []).forEach((z, i) => {
    const recs = recordQueries[i]?.data;
    if (!recs) return;
    for (const r of recs) {
      if (r.type !== 'A' && r.type !== 'AAAA') continue;
      publicRecords.push({ fqdn: publicFqdn(z.domain, r.hostname), ip: r.destination });
    }
  });
  const correlationRows = useMemo(
    () => (correlationEnabled ? correlateDns(internalEntries, publicRecords) : []),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [correlationEnabled, internalEntries, recordQueries.map((q) => q.dataUpdatedAt).join(',')],
  );

  const columns: DataTableColumn<DnsZoneRow>[] = [
    {
      header: 'Zone',
      key: 'domain',
      width: 240,
      exportValue: (z) => z.domain,
      render: (z) => (
        <span className="flex items-center gap-1.5">
          <span className="font-mono text-sm font-medium text-foreground">{z.domain}</span>
          {z.stale && (
            <span className="rounded bg-muted px-1.5 py-0.5 text-xs text-secondary" title="No ingest for over 24h — the provider plugin stopped reporting this zone.">
              stale
            </span>
          )}
        </span>
      ),
    },
    {
      header: 'Provider',
      key: 'provider',
      width: 220,
      exportValue: (z) => `${z.deviceName ?? z.deviceId} [${z.pluginName ?? z.pluginId}]`,
      render: (z) => (
        <DeviceChip
          deviceName={z.deviceName}
          managementAddress={z.managementAddress}
          pluginName={z.pluginName}
          siteName={z.siteName}
          interfaces={[]}
        />
      ),
    },
    {
      // SOA serial — the change token. ▲ badge when the newest event is a
      // serial move (the zone content changed at the vendor since the last
      // poll before that).
      header: 'Serial',
      key: 'serial',
      width: 150,
      exportValue: (z) => z.serial ?? '',
      render: (z) => {
        const changed = z.recentEvents[0]?.kind === 'serial-changed';
        return (
          <span className="flex items-center gap-1.5">
            <span className="font-mono text-xs text-secondary">{z.serial ?? '—'}</span>
            {changed && (
              <span
                className="rounded bg-info/20 px-1.5 py-0.5 text-xs text-info-fg"
                title={`Serial moved: ${z.recentEvents[0].previousSerial ?? '—'} → ${z.recentEvents[0].serial ?? '—'} (${formatDateTime(z.recentEvents[0].detectedAt)})`}
              >
                ▲ changed
              </span>
            )}
          </span>
        );
      },
    },
    {
      header: 'Records',
      key: 'recordCounts',
      width: 220,
      exportValue: (z) => Object.entries(z.recordCounts).map(([t, n]) => `${t}:${n}`).join(' '),
      render: (z) => {
        const types = sortRecordTypes(z.recordCounts);
        if (types.length === 0) return <span className="text-faint">—</span>;
        return (
          <span className="flex flex-wrap gap-1">
            {types.map((t) => (
              <span key={t} className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-secondary">
                {t} {z.recordCounts[t]}
              </span>
            ))}
          </span>
        );
      },
    },
    {
      // DNSSEC badge (decision 4) — vendor-reported signing status.
      header: 'DNSSEC',
      key: 'dnssec',
      width: 100,
      exportValue: (z) => z.dnssec ?? '',
      render: (z) => (
        <span
          className={clsx(
            'rounded px-1.5 py-0.5 text-xs',
            z.dnssec === 'signed' ? 'bg-success/20 text-success-fg' : 'bg-muted text-secondary',
          )}
          title={z.dnssec == null ? 'Vendor reports no DNSSEC status.' : `Vendor DNSSEC status: ${z.dnssec}.`}
        >
          {z.dnssec ?? 'unknown'}
        </span>
      ),
    },
    {
      header: 'Last seen',
      key: 'lastSeenAt',
      width: 160,
      exportValue: (z) => z.lastSeenAt,
      render: (z) => <span className="text-xs text-secondary">{formatDateTime(z.lastSeenAt)}</span>,
    },
  ];

  const correlationColumns: DataTableColumn<CorrelationRow>[] = [
    { header: 'Name', key: 'fqdn', render: (r) => <span className="font-mono text-xs text-foreground">{r.fqdn}</span> },
    {
      header: 'Internal IPs',
      key: 'internalIps',
      width: 240,
      exportValue: (r) => r.internalIps.join(' '),
      render: (r) =>
        r.internalIps.length === 0 ? (
          <span className="text-faint">—</span>
        ) : (
          <span className="flex flex-wrap gap-1">
            {r.internalIps.map((ip) => (
              <span key={ip} className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-secondary">{ip}</span>
            ))}
          </span>
        ),
    },
    {
      header: 'Public IPs',
      key: 'publicIps',
      width: 240,
      exportValue: (r) => r.publicIps.join(' '),
      render: (r) =>
        r.publicIps.length === 0 ? (
          <span className="text-faint">—</span>
        ) : (
          <span className="flex flex-wrap gap-1">
            {r.publicIps.map((ip) => (
              <span key={ip} className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-secondary">{ip}</span>
            ))}
          </span>
        ),
    },
    {
      header: 'State',
      key: 'state',
      width: 130,
      exportValue: (r) => r.state,
      render: (r) => (
        <span className={clsx('rounded px-1.5 py-0.5 text-xs', stateBadgeCls[r.state])}>{stateLabel[r.state]}</span>
      ),
    },
  ];

  return (
    <div className="flex flex-col gap-4">
      {zonesQuery.isLoading && <p className="text-sm text-muted-foreground">Loading DNS zones…</p>}
      {zonesQuery.isError && (
        <p className="text-sm text-danger-fg">Failed to load DNS zones: {(zonesQuery.error as Error).message}</p>
      )}

      {zonesQuery.data && (
        <DataTable
          columns={columns}
          rows={zonesQuery.data}
          rowKey={(z) => `${z.deviceId}|${z.pluginId}|${z.domain}`}
          storageKey="dns-zones"
          onRowClick={(z) => setDrill(z)}
          autoRefresh={{ intervalMs: 60_000, queries: [zonesQuery] }}
          searchPlaceholder="Search zones…"
          emptyMessage="No DNS zones ingested yet — assign a DNS-provider plugin (e.g. netcup-dns) to a device and wait for the next inventory poll."
        />
      )}

      {/* Split-horizon correlation (decision 3) — hidden when disabled in Settings. */}
      {correlationEnabled && (
        <div>
          <div className="mb-1.5 flex items-baseline gap-2">
            <h3 className="text-sm font-semibold text-foreground">Split-horizon correlation</h3>
            <span className="text-xs text-muted-foreground">
              internal resolver entries vs public zone records, matched by full name
            </span>
          </div>
          <p className="mb-2 text-xs text-muted-foreground">
            Mismatches are informational, not errors — with split-horizon DNS, local clients intentionally resolve
            services to DMZ addresses instead of the public zone IPs. Disable this table in Settings → DNS.
          </p>
          <DataTable
            columns={correlationColumns}
            rows={correlationRows}
            rowKey={(r) => r.fqdn}
            storageKey="dns-zones-correlation"
            searchPlaceholder="Search names…"
            emptyMessage={
              internalRows.length === 0
                ? 'No internal DNS entries collected yet.'
                : 'No names to correlate yet — zones or records are still loading.'
            }
          />
        </div>
      )}

      {drill && (
        <ZoneDrillDialog zone={drill} hasAction={hasAction} actionsOf={actionsOf} onClose={() => setDrill(null)} />
      )}
    </div>
  );
}