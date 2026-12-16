import { useMemo, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Link, useNavigate, useSearchParams } from 'react-router-dom';
import { Layout } from '../components/Layout';
import { DataTable, type DataTableColumn } from '../components/DataTable';
import { TimeRangeFilter, resolveTimeRangeIso, type TimeRangeValue } from '../components/TimeRangeFilter';
import { ALL_PAGES, useServerTable } from '../components/useServerTable';
import { RunStatusBadge } from '../components/diagnostics/DiagnosticResult';
import { formatDurationMs, STATUS_LABELS } from '../components/diagnostics/format';
import { api, type DiagnosticRunSummary, type DiagnosticsTestType } from '../api/client';
import { useTimeFormat } from '../utils/time';

// Human labels for the six probe types. There is no shared map (the DeviceDetail
// section keeps its own copy), so this mirrors those exact user-facing strings.
const TEST_TYPE_LABELS: Record<DiagnosticsTestType, string> = {
  ping: 'Ping',
  'port-check': 'Port check',
  traceroute: 'Traceroute',
  'dns-check': 'DNS check',
  'route-lookup': 'Route lookup',
  capture: 'Capture',
};

const TEST_TYPE_ORDER: DiagnosticsTestType[] = ['ping', 'port-check', 'traceroute', 'dns-check', 'route-lookup', 'capture'];

const STATUS_ORDER: Array<'ok' | 'error' | 'timeout' | 'rejected'> = ['ok', 'error', 'timeout', 'rejected'];

const selectClass = 'w-full rounded-md border border-strong bg-transparent px-2.5 py-1.5 text-sm focus:border-focus-ring focus:outline-none';

/**
 * Top-level Diagnostics history — the AI/human audit trail over every probe/capture
 * run. Server-paginated (startedAt DESC), filterable by device / test type / status /
 * time window. Consumes the `?deviceId=` search param that the DeviceDetail
 * "Recent runs" link lands on, pre-filling the device filter. Row click opens the
 * run detail; the device cell links to the device page instead.
 */
export default function Diagnostics() {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const { formatDateTime } = useTimeFormat();

  // Pre-fill the device filter from the DeviceDetail "Recent runs" deep link
  // (/diagnostics?deviceId=…) so the history is already scoped on first render.
  const [deviceId, setDeviceId] = useState(() => searchParams.get('deviceId') ?? '');
  const [testType, setTestType] = useState('');
  const [status, setStatus] = useState('');
  const [range, setRange] = useState<TimeRangeValue>('24h');

  const extra = useMemo(() => ({ deviceId, testType, status, range }), [deviceId, testType, status, range]);

  const table = useServerTable<typeof extra, DiagnosticRunSummary>({
    fetcher: async (p) => {
      const { from, to } = resolveTimeRangeIso(p.range);
      const all = p.pageSize === ALL_PAGES;
      const res = await api.listDiagnosticRuns({
        deviceId: p.deviceId || undefined,
        testType: p.testType || undefined,
        status: p.status || undefined,
        from,
        to,
        page: all ? undefined : p.page,
        pageSize: all ? undefined : p.pageSize,
        all: all || undefined,
      });
      return { rows: res.rows, total: res.total };
    },
    extra,
    storageKey: 'diagnostics',
  });

  // Device options for the filter — the same fetch the Devices page uses.
  const devicesQuery = useQuery({ queryKey: ['devices'], queryFn: api.devices });
  const devices = devicesQuery.data ?? [];

  const columns: DataTableColumn<DiagnosticRunSummary>[] = [
    {
      header: 'Device',
      key: 'deviceName',
      sortable: false,
      render: (row) =>
        row.deviceName ? (
          // stopPropagation keeps the row handler (run detail) from firing when the
          // user means to open the device page instead.
          <Link
            to={`/devices/${row.deviceId}`}
            onClick={(e) => e.stopPropagation()}
            className="font-medium text-secondary hover:text-foreground"
          >
            {row.deviceName}
          </Link>
        ) : (
          // Device was deleted — show its raw id, with no link to follow.
          <span className="text-secondary">{row.deviceId}</span>
        ),
    },
    {
      header: 'Type',
      key: 'testType',
      sortable: false,
      render: (row) => TEST_TYPE_LABELS[row.testType] ?? row.testType,
    },
    {
      header: 'Status',
      key: 'status',
      sortable: false,
      render: (row) => <RunStatusBadge status={row.status} />,
    },
    {
      header: 'Duration',
      key: 'durationMs',
      sortable: false,
      render: (row) => formatDurationMs(row.durationMs),
    },
    {
      header: 'Started',
      key: 'startedAt',
      sortable: false,
      width: 180,
      render: (row) => <span className="font-mono text-xs">{formatDateTime(row.startedAt)}</span>,
    },
    {
      header: 'Executed by',
      key: 'executedBy',
      sortable: false,
      render: (row) => row.executedBy ?? '—',
    },
  ];

  return (
    <Layout title="Diagnostics">
      <div className="mb-4 grid grid-cols-1 gap-3 rounded-md border border-border bg-card p-3 shadow-sm sm:grid-cols-2 lg:grid-cols-4">
        <label className="block">
          <span className="mb-1 block text-xs font-medium text-secondary">Device</span>
          <select className={selectClass} value={deviceId} onChange={(e) => setDeviceId(e.target.value)}>
            <option value="">All devices</option>
            {devices.map((d) => (
              <option key={d.id} value={d.id}>{d.name}</option>
            ))}
          </select>
        </label>
        <label className="block">
          <span className="mb-1 block text-xs font-medium text-secondary">Test type</span>
          <select className={selectClass} value={testType} onChange={(e) => setTestType(e.target.value)}>
            <option value="">All types</option>
            {TEST_TYPE_ORDER.map((t) => (
              <option key={t} value={t}>{TEST_TYPE_LABELS[t]}</option>
            ))}
          </select>
        </label>
        <label className="block">
          <span className="mb-1 block text-xs font-medium text-secondary">Status</span>
          <select className={selectClass} value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">All statuses</option>
            {STATUS_ORDER.map((s) => (
              <option key={s} value={s}>{STATUS_LABELS[s]}</option>
            ))}
          </select>
        </label>
        <label className="block">
          <span className="mb-1 block text-xs font-medium text-secondary">Time range</span>
          {/* No `label` prop — TimeRangeFilter's own label is a non-associating
              sibling, so this wrapping <label> is what getByLabelText binds to. */}
          <TimeRangeFilter value={range} onChange={setRange} />
        </label>
      </div>

      {table.isError && (
        <p className="mb-2 text-sm text-danger-fg">Failed to load diagnostic runs: {table.error?.message}</p>
      )}

      <DataTable
        columns={columns}
        rows={table.data?.rows ?? []}
        rowKey={(row) => row.id}
        storageKey="diagnostics"
        showSearch={false}
        emptyMessage="No diagnostic runs match these filters yet."
        isFetching={table.isFetching}
        onRowClick={(row) => navigate(`/diagnostics/runs/${row.id}`)}
        serverPagination={{
          total: table.data?.total ?? 0,
          page: table.page,
          pageSize: table.pageSize,
          onPageChange: table.setPage,
          onPageSizeChange: table.setPageSize,
        }}
      />
    </Layout>
  );
}