// @vitest-environment jsdom
/**
 * Regression tests: DataTable must NOT vanish when a search/filter empties
 * the view. Previously `rows.length === 0` returned the compact empty-state
 * div unconditionally — replacing toolbar + header too, so a user who typed a
 * non-matching search lost the very search box that hid their data (and had
 * no way to clear it from within the table). Now: narrowing active → full
 * card with a "No rows match" body state; truly empty → compact emptyMessage.
 */
import { describe, it, expect, vi, afterEach } from 'vitest';
import type { ReactElement } from 'react';
import { render, screen, cleanup, fireEvent, waitFor } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { DataTable, type DataTableColumn } from './DataTable';

// DataTable reads the global page-size options via useQuery(['me']) — mock the
// API and wrap in a provider so no real request is attempted.
vi.mock('../api/client', () => ({ api: { me: vi.fn().mockResolvedValue({}) } }));

interface Row {
  id: string;
  name: string;
}

const columns: DataTableColumn<Row>[] = [
  { header: 'Name', key: 'name' },
];

const rowKey = (row: Row) => row.id;

const serverPagination = {
  total: 0,
  page: 1,
  pageSize: 50,
  onPageChange: vi.fn(),
};

function renderTable(ui: ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return (
    <QueryClientProvider client={qc}>
      {ui}
    </QueryClientProvider>
  );
}

afterEach(() => cleanup());

describe('DataTable empty-state behavior', () => {
  it('keeps the search box + header when a SERVER search narrows to zero rows', async () => {
    render(
      renderTable(
        <DataTable
          columns={columns}
          rows={[]}
          rowKey={rowKey}
          storageKey="datatable-regression-server"
          serverPagination={serverPagination}
          externalSearch="no-such-host"
          emptyMessage="No hosts discovered yet."
        />
      )
    );

    // The toolbar survived — the search box is present and shows the query.
    const input = await screen.findByLabelText('Quick search rows');
    expect(input).toHaveValue('no-such-host');
    // Toolbar controls still reachable (the card did NOT collapse to the
    // compact empty state). Column headers only render with rows — that is the
    // table's existing design for body-empty states.
    expect(screen.getByRole('button', { name: 'Toggle visible columns' })).toBeInTheDocument();
    // Body explains WHY it is empty and offers to clear — instead of the
    // page's "nothing here at all" emptyMessage.
    expect(await screen.findByText(/No rows match the current search\/filters/)).toBeInTheDocument();
    expect(screen.queryByText('No hosts discovered yet.')).not.toBeInTheDocument();
  });

  it('keeps the search box + header when a CLIENT search narrows to zero rows', async () => {
    render(
      renderTable(
        <DataTable
          columns={columns}
          rows={[]}
          rowKey={rowKey}
          storageKey="datatable-regression-client"
          externalSearch="no-such-host"
          emptyMessage="No hosts discovered yet."
        />
      )
    );

    const input = await screen.findByLabelText('Quick search rows');
    expect(input).toHaveValue('no-such-host');
    expect(await screen.findByText(/No rows match the current search\/filters/)).toBeInTheDocument();
    expect(screen.queryByText('No hosts discovered yet.')).not.toBeInTheDocument();
  });

  it('still shows the compact emptyMessage for a truly empty dataset (no narrowing)', () => {
    render(
      renderTable(
        <DataTable
          columns={columns}
          rows={[]}
          rowKey={rowKey}
          storageKey="datatable-regression-empty"
          serverPagination={serverPagination}
          emptyMessage="No hosts discovered yet."
        />
      )
    );

    expect(screen.getByText('No hosts discovered yet.')).toBeInTheDocument();
    // No toolbar at all in the compact state (unchanged behavior).
    expect(screen.queryByLabelText('Quick search rows')).not.toBeInTheDocument();
  });

  it('keeps the card while data is still loading with an active search (no flash to empty)', async () => {
    render(
      renderTable(
        <DataTable
          columns={columns}
          rows={[]}
          rowKey={rowKey}
          storageKey="datatable-regression-loading"
          serverPagination={serverPagination}
          externalSearch="no-such-host"
          isFetching
          emptyMessage="No hosts discovered yet."
        />
      )
    );

    // Fetch strip visible + the narrowing state, not the compact empty card.
    expect(await screen.findByRole('status')).toBeInTheDocument();
    expect(await screen.findByText(/No rows match the current search\/filters/)).toBeInTheDocument();
  });

  it('shows a loading state (not the empty message) while the first fetch is in flight', async () => {
    render(
      renderTable(
        <DataTable
          columns={columns}
          rows={[]}
          rowKey={rowKey}
          storageKey="datatable-regression-loading-initial"
          serverPagination={serverPagination}
          isFetching
          emptyMessage="No hosts discovered yet."
        />
      )
    );

    // The empty card would flash the "nothing here" message for a few seconds
    // under a slow first fetch — instead show the shared LoadingBar loading state.
    expect(await screen.findByRole('progressbar')).toBeInTheDocument();
    expect(screen.getByText(/Loading…/)).toBeInTheDocument();
    expect(screen.queryByText('No hosts discovered yet.')).not.toBeInTheDocument();
  });
});

describe('DataTable per-column Filter button', () => {
  // A server-paginated table whose Source column is marked serverFilter —
  // the shape of the Hosts page after wiring onFiltersChange.
  const filterableColumns: DataTableColumn<Row>[] = [
    { header: 'Name', key: 'name' },
    { header: 'Source', key: 'source', serverFilter: true },
  ];
  const rows: Row[] = [{ id: '1', name: 'router.local' }];

  it('server mode WITHOUT onFiltersChange shows NO Filter button (it would be a dead control)', () => {
    render(
      renderTable(
        <DataTable
          columns={filterableColumns}
          rows={rows}
          rowKey={rowKey}
          storageKey="dt-filter-none"
          serverPagination={{ ...serverPagination }}
        />
      )
    );

    expect(screen.queryByRole('button', { name: 'Filter' })).not.toBeInTheDocument();
  });

  it('server mode WITH onFiltersChange + a serverFilter column shows the Filter button and opens a server filter row', async () => {
    const onFiltersChange = vi.fn();
    render(
      renderTable(
        <DataTable
          columns={filterableColumns}
          rows={rows}
          rowKey={rowKey}
          storageKey="dt-filter-server"
          serverPagination={{ ...serverPagination, filters: {}, onFiltersChange }}
        />
      )
    );

    const filterButton = screen.getByRole('button', { name: 'Filter' });
    fireEvent.click(filterButton);

    // Only the serverFilter-marked column gets an input; it is labelled as a
    // SERVER-side filter so users know it hits the API, not just this page.
    expect(await screen.findByLabelText('Filter by Source (applied on the server)')).toBeInTheDocument();
    expect(screen.queryByLabelText('Filter by Name (applied on the server)')).not.toBeInTheDocument();

    // Typing commits COLUMN KEY → text after the debounce (Hosts maps
    // `sources` to the API's `source` param).
    fireEvent.change(screen.getByLabelText('Filter by Source (applied on the server)'), {
      target: { value: 'dhcp' },
    });
    await waitFor(() => expect(onFiltersChange).toHaveBeenCalledWith({ source: 'dhcp' }));
  });

  it('client mode always shows the Filter button (Devices/Networks behavior)', () => {
    render(
      renderTable(
        <DataTable
          columns={filterableColumns}
          rows={rows}
          rowKey={rowKey}
          storageKey="dt-filter-client"
        />
      )
    );

    expect(screen.getByRole('button', { name: 'Filter' })).toBeInTheDocument();
  });
});
