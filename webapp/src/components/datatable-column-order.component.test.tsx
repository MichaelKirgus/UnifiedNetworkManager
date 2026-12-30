// @vitest-environment jsdom
/**
 * Component tests for DataTable column drag & drop: the drag-handle
 * affordance, the persisted-order render path (localStorage columnOrder →
 * header/body order), order normalization for pages that evolve their columns,
 * and "Reset layout" restoring the page order.
 *
 * The pointer drag itself runs inside @dnd-kit, which measures real layout —
 * jsdom cannot simulate it, so the drop→persist glue is covered by the pure
 * helper unit tests (datatable-column-order.test.ts) instead.
 */
import { describe, it, expect, vi, afterEach } from 'vitest';
import type { ReactElement } from 'react';
import { render, screen, cleanup, fireEvent } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { DataTable, type DataTableColumn } from './DataTable';

// DataTable reads the global page-size options via useQuery(['me']) — mock the
// API and wrap in a provider so no real request is attempted.
vi.mock('../api/client', () => ({ api: { me: vi.fn().mockResolvedValue({}) } }));

interface Row {
  id: string;
  name: string;
  status: string;
  extra: string;
}

const columns: DataTableColumn<Row>[] = [
  { header: 'Name', key: 'name' },
  { header: 'Status', key: 'status' },
  { header: 'Extra', key: 'extra' },
];
const rows: Row[] = [{ id: '1', name: 'router-01', status: 'up', extra: 'x' }];
const rowKey = (r: Row) => r.id;

function renderTable(ui: ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return <QueryClientProvider client={qc}>{ui}</QueryClientProvider>;
}

/** Seed a table's persisted prefs before mount (same shape useTablePrefs writes). */
function seedPrefs(key: string, extra: Record<string, unknown> = {}) {
  window.localStorage.setItem(
    `unm:datatable:${key}`,
    JSON.stringify({ sort: null, hiddenKeys: [], widths: {}, autoRefreshOn: true, ...extra })
  );
}

/** Accessible name of each column header, in rendered order. */
function headerTexts(): string[] {
  return screen.getAllByRole('columnheader').map((th) => (th.textContent ?? '').trim());
}

afterEach(() => {
  cleanup();
  window.localStorage.clear();
});

describe('DataTable column drag & drop', () => {
  it('offers a drag handle on every data-column header', () => {
    render(renderTable(<DataTable columns={columns} rows={rows} rowKey={rowKey} storageKey="dt-dnd-handles" />));

    const handles = screen.getAllByRole('button', { name: /Reorder column/i });
    expect(handles).toHaveLength(3);
    // Each handle lives inside its column header cell.
    for (const h of handles) expect(h.closest('th')).not.toBeNull();
  });

  it('does not put drag handles on the select-all column', () => {
    render(
      renderTable(
        <DataTable columns={columns} rows={rows} rowKey={rowKey} storageKey="dt-dnd-fixed-cols" selectable />
      )
    );

    // Three data columns + one select-all column — only the data ones get a handle.
    expect(screen.getAllByRole('button', { name: /Reorder column/i })).toHaveLength(3);
  });

  it('renders headers and body cells in a saved columnOrder from localStorage', () => {
    seedPrefs('dt-dnd-saved', { columnOrder: ['status', 'extra', 'name'] });
    render(renderTable(<DataTable columns={columns} rows={rows} rowKey={rowKey} storageKey="dt-dnd-saved" />));

    const heads = headerTexts();
    expect(heads[0]).toMatch(/^Status/);
    expect(heads[1]).toMatch(/^Extra/);
    expect(heads[2]).toMatch(/^Name/);
    // Body cells follow the same order — the first cell holds the status value.
    expect(screen.getAllByRole('cell')[0]).toHaveTextContent('up');
  });

  it('drops unknown saved keys and appends columns added after the saved layout', () => {
    // Saved layout mentions a removed column (`ghost`) and predates `extra`/`name`
    // being where they are now — those must append in page order after `extra`.
    seedPrefs('dt-dnd-evolved', { columnOrder: ['ghost', 'extra'] });
    render(renderTable(<DataTable columns={columns} rows={rows} rowKey={rowKey} storageKey="dt-dnd-evolved" />));

    const heads = headerTexts();
    expect(heads[0]).toMatch(/^Extra/);
    expect(heads[1]).toMatch(/^Name/);
    expect(heads[2]).toMatch(/^Status/);
  });

  it('restores the page order via "Reset layout"', async () => {
    seedPrefs('dt-dnd-reset', { columnOrder: ['extra', 'status', 'name'] });
    render(renderTable(<DataTable columns={columns} rows={rows} rowKey={rowKey} storageKey="dt-dnd-reset" />));
    expect(headerTexts()[0]).toMatch(/^Extra/);

    fireEvent.click(screen.getByRole('button', { name: 'Toggle visible columns' }));
    fireEvent.click(await screen.findByRole('button', { name: /Reset layout/i }));

    const heads = headerTexts();
    expect(heads[0]).toMatch(/^Name/);
    expect(heads[1]).toMatch(/^Status/);
    expect(heads[2]).toMatch(/^Extra/);
  });

  it('lists the Columns picker in the current display order', async () => {
    seedPrefs('dt-dnd-picker', { columnOrder: ['status', 'name', 'extra'] });
    render(renderTable(<DataTable columns={columns} rows={rows} rowKey={rowKey} storageKey="dt-dnd-picker" />));

    fireEvent.click(screen.getByRole('button', { name: 'Toggle visible columns' }));
    const checkboxes = await screen.findAllByRole('checkbox');
    const texts = checkboxes.map((cb) => (cb.closest('label')?.textContent ?? '').trim());
    expect(texts[0]).toMatch(/^Status/);
    expect(texts[1]).toMatch(/^Name/);
    expect(texts[2]).toMatch(/^Extra/);
  });
});