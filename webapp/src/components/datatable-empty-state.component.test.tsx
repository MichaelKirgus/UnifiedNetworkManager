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
import { render, screen, cleanup } from '@testing-library/react';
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
});
