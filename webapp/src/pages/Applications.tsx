import { useQuery } from '@tanstack/react-query';
import { Link } from 'react-router-dom';
import { DataTable, type DataTableColumn } from '../components/DataTable';
import { DeviceChip } from '../components/DeviceChip';
import { Layout } from '../components/Layout';
import { api, type SerializedApplication } from '../api/client';

// List view over the durable application identities (Plan 1 Task 6); the name
// cell links to the detail view with the health panel (Plan 2 Task 9). Log
// access lands in Plan 3 — this page deliberately stays a flat table:
// name / profile / device / kind / status / last seen.
// STALE rows are dimmed but kept: an application PERSISTS when its workload
// disappears (STALE-not-delete), so a dimmed row is a feature, not noise.

/** ISO timestamp → local string; tolerates null/invalid (fresh rows have none). */
function fmtSeen(iso: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? '—' : d.toLocaleString();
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
  { header: 'Kind', key: 'sourceKind', render: (row) => row.sourceKind },
  {
    header: 'Status',
    key: 'status',
    render: (row) => <span className="font-mono text-xs">{row.status}</span>,
  },
  {
    header: 'Last seen',
    key: 'lastSeenAt',
    render: (row) => <span className="font-mono text-xs">{fmtSeen(row.lastSeenAt)}</span>,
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