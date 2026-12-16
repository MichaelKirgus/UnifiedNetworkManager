import { useQuery } from '@tanstack/react-query';
import { Layout } from '../components/Layout';
import { DataTable, DataTableColumn } from '../components/DataTable';
import { DeviceChip } from '../components/DeviceChip';
import { StatusBadge } from '../components/StatusBadge';
import { IpGroupChips } from '../components/IpGroups';
import { api, RouteRow, GatewayGroupRow } from '../api/client';
import { useTimeFormat } from '../utils/time';

/** Small colored pill for the route protocol. */
const PROTOCOL_STYLES: Record<RouteRow['protocol'], string> = {
  static: 'bg-muted text-secondary',
  connected: 'bg-accent-cyan text-accent-cyan-fg',
  ospf: 'bg-accent-indigo text-accent-indigo-fg',
  bgp: 'bg-accent-purple text-accent-purple-fg',
  rip: 'bg-warning text-warning-fg',
  other: 'bg-muted text-secondary',
};

function ProtocolBadge({ protocol }: { protocol: RouteRow['protocol'] }) {
  return (
    <span className={`inline-flex rounded px-1.5 py-0.5 text-xs font-medium uppercase ${PROTOCOL_STYLES[protocol] ?? 'bg-muted text-secondary'}`}>
      {protocol}
    </span>
  );
}

/** "—" for empty/unknown values (the API stores '' for unknown gateways). */
function orDash(v?: string | null): string {
  return v && v.trim() !== '' ? v : '—';
}

/** Member health text color keyed on the appliance's rollup label. */
const MEMBER_LABEL_TEXT: Record<string, string> = {
  success: 'text-success-fg',
  warning: 'text-warning-fg',
  danger: 'text-danger-fg',
};

export default function Routes() {
  const { formatDateTime } = useTimeFormat();
  // The API polls plugins every 30s and upserts these rows — refresh at the
  // same cadence so the view tracks live inventory.
  const routesQuery = useQuery({
    queryKey: ['routes'],
    queryFn: () => api.routes(),
    refetchInterval: 30_000,
  });
  // Gateway groups — membership tiers with per-member live health, joined by
  // the appliance at collection time. Same 30s cadence as the routes table.
  const groupsQuery = useQuery({
    queryKey: ['gatewayGroups'],
    queryFn: () => api.getGatewayGroups(),
    refetchInterval: 30_000,
  });

  const columns: DataTableColumn<RouteRow>[] = [
    {
      header: 'Destination',
      key: 'destination',
      width: 200,
      render: (row) => <IpGroupChips ips={[row.destination]} />,
    },
    {
      header: 'Gateway',
      key: 'gateway',
      width: 190,
      exportValue: (row) => orDash(row.gateway),
      render: (row) => {
        const extra = row.extra ?? {};
        const latency = typeof extra['gatewayLatencyMs'] === 'number' ? (extra['gatewayLatencyMs'] as number) : null;
        const gwStatus = typeof extra['gatewayStatus'] === 'string' ? (extra['gatewayStatus'] as string) : undefined;
        return (
          <div className="flex flex-col gap-0.5">
            <span className="font-mono text-xs">{orDash(row.gateway)}</span>
            {gwStatus && gwStatus !== 'unknown' && (
              <span className={`text-[11px] ${gwStatus === 'online' ? 'text-success-fg' : 'text-danger-fg'}`}>
                gateway {gwStatus}
                {latency !== null ? ` · ${Math.round(latency)} ms` : ''}
              </span>
            )}
          </div>
        );
      },
    },
    {
      header: 'Protocol',
      key: 'protocol',
      width: 110,
      render: (row) => <ProtocolBadge protocol={row.protocol} />,
    },
    {
      header: 'Distance / Metric',
      key: 'distance',
      width: 130,
      exportValue: (row) => [row.distance ?? '', row.metric ?? ''].filter((x) => x !== '').join(' / '),
      render: (row) => {
        const parts = [
          row.distance !== null && row.distance !== undefined ? `dist ${row.distance}` : '',
          row.metric !== null && row.metric !== undefined ? `metric ${row.metric}` : '',
        ].filter(Boolean);
        return parts.length > 0 ? (
          <span className="font-mono text-xs">{parts.join(' · ')}</span>
        ) : (
          <span className="text-faint">—</span>
        );
      },
    },
    {
      header: 'Device',
      key: 'deviceName',
      width: 260,
      exportValue: (row) => `${row.deviceName ?? '?'} (${row.managementAddress ?? '?'})`,
      render: (row) => {
        // LCOS rows carry the route's peer/interface name in extra.peer;
        // OPNsense OSPF-learned rows carry the egress interface in
        // extra.interfaceName (which tunnel carries that prefix).
        const peerRaw = row.protocol === 'ospf' ? row.extra?.['interfaceName'] : row.extra?.['peer'];
        const peer = typeof peerRaw === 'string' && peerRaw.trim() !== '' ? peerRaw : null;
        return (
          <DeviceChip
            deviceName={row.deviceName}
            managementAddress={row.managementAddress}
            pluginName={row.pluginName}
            siteName={row.siteName}
            interfaces={peer ? [peer] : []}
          />
        );
      },
    },
    {
      header: 'Status',
      key: 'status',
      width: 110,
      render: (row) => <StatusBadge status={row.status} />,
    },
    {
      header: 'Collected',
      key: 'collectedAt',
      width: 180,
      sortAccessor: (row) => new Date(row.collectedAt).getTime(),
      render: (row) => formatDateTime(row.collectedAt),
    },
  ];

  const groupColumns: DataTableColumn<GatewayGroupRow>[] = [
    {
      header: 'Name',
      key: 'name',
      width: 170,
      render: (row) => (
        <div className="flex flex-col text-xs leading-tight">
          <span className="font-mono">{row.name}</span>
          {row.descr && <span className="text-muted-foreground">{row.descr}</span>}
        </div>
      ),
    },
    {
      header: 'Trigger',
      key: 'trigger',
      width: 120,
      render: (row) => <span className="text-xs uppercase">{orDash(row.trigger)}</span>,
    },
    {
      header: 'Pool options',
      key: 'poolopts',
      width: 120,
      render: (row) => <span className="text-xs text-secondary">{orDash(row.poolopts)}</span>,
    },
    {
      // Membership tiers with per-member health — tier 1 is the highest
      // priority; lower tiers only carry traffic when the trigger fires.
      header: 'Members',
      key: 'members',
      width: 300,
      exportValue: (row) => (Array.isArray(row.tiers) ? row.tiers : []).flat().map((m) => m.name).join(' > '),
      render: (row) => {
        const tiers = Array.isArray(row.tiers) ? row.tiers : [];
        if (tiers.length === 0) return <span className="text-faint">—</span>;
        return (
          <div className="flex flex-col gap-1">
            {tiers.map((tier, tierIdx) => (
              <div key={tierIdx} className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
                <span className="w-11 shrink-0 text-[10px] uppercase tracking-wide text-faint">tier {tierIdx + 1}</span>
                {tier.length === 0 && <span className="text-faint">—</span>}
                {tier.map((m) => (
                  <span
                    key={m.name}
                    className="flex flex-col text-xs leading-tight"
                    title={`${m.name}: ${m.statusTranslated || m.status || 'unknown'}${m.loss !== null ? ` · loss ${m.loss}` : ''}${m.delay !== null ? ` · ${m.delay} ms` : ''}`}
                  >
                    <span className={`font-mono ${MEMBER_LABEL_TEXT[m.label] ?? 'text-secondary'}`}>{m.name}</span>
                    {(m.statusTranslated || m.status) && (
                      <span className="text-[10px] text-muted-foreground">{m.statusTranslated || m.status}</span>
                    )}
                  </span>
                ))}
              </div>
            ))}
          </div>
        );
      },
    },
    {
      header: 'Device',
      key: 'deviceName',
      width: 220,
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
      header: 'Collected',
      key: 'collectedAt',
      width: 180,
      sortAccessor: (row) => new Date(row.collectedAt).getTime(),
      render: (row) => formatDateTime(row.collectedAt),
    },
  ];

  return (
    <Layout title="Routes">

      {routesQuery.isLoading && <p className="text-sm text-muted-foreground">Loading routes...</p>}
      {routesQuery.isError && (
        <p className="text-sm text-danger-fg">Failed to load routes: {(routesQuery.error as Error).message}</p>
      )}
      {routesQuery.data && (
        <DataTable
          columns={columns}
          rows={routesQuery.data}
          rowKey={(row) => `${row.deviceId}|${row.pluginId}|${row.destination}|${row.protocol}`}
          storageKey="routes"
          autoRefresh={{ intervalMs: 30_000, queries: [routesQuery] }}
          searchPlaceholder="Search routes…"
          emptyMessage="No routes collected yet — assign a routing plugin (e.g. OPNsense, LANCOM LCOS or LANCOM SX) to a device and wait for the next poll."
        />
      )}

      <div className="mt-8">
        <h2 className="mb-2 text-sm font-semibold text-foreground">Gateway Groups</h2>
        {groupsQuery.isLoading && <p className="text-sm text-muted-foreground">Loading gateway groups...</p>}
        {groupsQuery.isError && (
          <p className="text-sm text-danger-fg">Failed to load gateway groups: {(groupsQuery.error as Error).message}</p>
        )}
        {groupsQuery.data && (
          <DataTable
            columns={groupColumns}
            rows={groupsQuery.data}
            rowKey={(row) => `${row.deviceId}|${row.pluginId}|${row.name}`}
            storageKey="gatewayGroups"
            autoRefresh={{ intervalMs: 30_000, queries: [groupsQuery] }}
            searchPlaceholder="Search gateway groups…"
            emptyMessage="No gateway groups collected yet — assign an OPNsense device and wait for the next poll."
          />
        )}
      </div>
    </Layout>
  );
}
