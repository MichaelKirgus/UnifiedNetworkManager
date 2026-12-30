import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { DataTable, type DataTableColumn } from '../components/DataTable';
import { DeviceChip } from '../components/DeviceChip';
import { Layout } from '../components/Layout';
import { api, type SerializedApplication } from '../api/client';
import { useTimeFormat } from '../utils/time';

// List view over the durable application identities (Plan 1 Task 6); the name
// cell links to the detail view with the health panel (Plan 2 Task 9). Log
// access lands in Plan 3 — this page deliberately stays a flat table:
// name / profile / device / kind / status / last seen.
// STALE rows are dimmed but kept: an application PERSISTS when its workload
// disappears (STALE-not-delete), so a dimmed row is a feature, not noise.

/** "Last seen" cell — the columns array is module-level and cannot call
 * hooks, so the user's time prefs come from this per-row component
 * (formatDateTime renders "—" for null/invalid, same as the old helper). */
function LastSeenCell({ iso }: { iso: string | null }) {
  const { formatDateTime } = useTimeFormat();
  return <>{formatDateTime(iso)}</>;
}

const columns: DataTableColumn<SerializedApplication>[] = [
  {
    header: 'Name',
    key: 'name',
    render: (row) => (
      <Link
        to={`/applications/${row.id}`}
        className="font-medium text-secondary hover:text-foreground hover:underline"
      >
        {row.name}
      </Link>
    ),
  },
  {
    header: 'Profile',
    key: 'profileName',
    render: (row) => row.profileName ?? <span className="text-faint">unmatched</span>,
  },
  {
    header: 'Device',
    key: 'deviceName',
    render: (row) => <DeviceChip deviceName={row.deviceName} interfaces={[]} />,
  },
  // Task 5 (A): the resolved probe endpoint — ips[0] + the first published
  // port, falling back to the container-side EXPOSE port (macvlan apps
  // publish nothing). Tooltip carries the full lists.
  {
    header: 'Endpoint',
    key: 'endpoint',
    render: (row) => {
      if (row.ips.length === 0) return <span className="text-faint">—</span>;
      const port = row.ports[0] ?? row.exposedPorts[0];
      const tooltip = [
        row.ips.join(', '),
        `published: ${row.ports.length > 0 ? row.ports.join(', ') : '—'}`,
        `exposed: ${row.exposedPorts.length > 0 ? row.exposedPorts.join(', ') : '—'}`,
      ].join('\n');
      return (
        <span className="font-mono text-xs" title={tooltip}>
          {port ? `${row.ips[0]}:${port}` : row.ips[0]}
        </span>
      );
    },
  },
  { header: 'Kind', key: 'sourceKind', render: (row) => row.sourceKind },
  {
    header: 'Status',
    key: 'status',
    render: (row) => (
      <span
        className="font-mono text-xs"
        title={
          row.healthReasons.length > 0
            ? row.healthReasons.map((r) => r.message).join('\n')
            : undefined
        }
      >
        {row.status}
      </span>
    ),
  },
  {
    header: 'Last seen',
    key: 'lastSeenAt',
    render: (row) => <span className="font-mono text-xs"><LastSeenCell iso={row.lastSeenAt} /></span>,
    sortAccessor: (row) => row.lastSeenAt,
  },
];

export default function Applications() {
  const query = useQuery({ queryKey: ['applications'], queryFn: api.applications });

  return (
    <Layout title="Applications">
      <DataTable<SerializedApplication>
        columns={columns}
        rows={query.data ?? []}
        rowKey={(row) => row.id}
        storageKey="applications"
        searchPlaceholder="Search applications…"
        isFetching={query.isFetching}
        emptyMessage="No applications yet — they are seeded automatically from the container inventory of your managed devices."
        rowClassName={(row) => (row.staleSince ? 'opacity-60' : undefined)}
      />
    </Layout>
  );
}