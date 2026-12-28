// @vitest-environment jsdom
/**
 * Component tests for the TREE-style expandable rows.
 *
 * The expand chevron is NOT a dedicated leading column: it (or a same-width
 * spacer for leaf rows) renders inside the FIRST visible column's cell,
 * indented one step per nesting level, so every chevron staircases directly
 * beside its own label (file-explorer style) instead of all chevrons sharing
 * one column while the labels drift right.
 *
 * The fixture's renderChild mirrors the page contract: first cell wraps
 * <TreeToggle level={ctx.depth + 1} …> beside the cell content.
 */
import { describe, it, expect, vi, afterEach } from 'vitest';
import type { ReactElement } from 'react';
import { render, screen, cleanup, fireEvent } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { DataTable, TreeToggle, type DataTableColumn, type ExpandChildContext } from './DataTable';

// DataTable reads the global page-size options via useQuery(['me']) — mock the
// API and wrap in a provider so no real request is attempted.
vi.mock('../api/client', () => ({ api: { me: vi.fn().mockResolvedValue({}) } }));

interface Row { id: string; name: string; size: string; [key: string]: string; }

const columns: DataTableColumn<Row>[] = [
  { header: 'Name', key: 'name' },
  { header: 'Size', key: 'size' },
];

// Hierarchy: root → kid → grand (leaf). leafroot is a childless top-level row.
const rows: Row[] = [
  { id: 'root', name: 'root', size: '10' },
  { id: 'leafroot', name: 'leafroot', size: '40' },
];
const kids: Record<string, Row[]> = {
  root: [{ id: 'kid', name: 'kid', size: '20' }],
  kid: [{ id: 'grand', name: 'grand', size: '30' }],
};

function renderTable(ui: ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return <QueryClientProvider client={qc}>{ui}</QueryClientProvider>;
}

/** Fixture child row — the same shape every page's renderChild follows. */
function FixtureChildRow({ child, ctx }: { child: Row; ctx: ExpandChildContext }) {
  return (
    <tr data-testid={`child-${child.id}`}>
      {/* Children are not selectable here — empty cell keeps alignment. */}
      {ctx.selectable && <td />}
      {ctx.columns.map((col, colIdx) => (
        <td key={col.key}>
          {colIdx === 0 ? (
            <span className="flex items-center gap-1.5">
              <TreeToggle
                level={ctx.depth + 1}
                hasChildren={ctx.hasChildren}
                expanded={ctx.expanded}
                onToggle={ctx.onToggle}
                childCount={ctx.childCount}
              />
              <span className="min-w-0">{child[col.key]}</span>
            </span>
          ) : (
            child[col.key]
          )}
        </td>
      ))}
    </tr>
  );
}

function renderExpandable(selectable = false) {
  return render(
    renderTable(
      <DataTable
        columns={columns}
        rows={rows}
        rowKey={(r) => r.id}
        storageKey="dt-expand-tree"
        selectable={selectable}
        expandable={{
          childrenOf: (r) => kids[r.id] ?? [],
          renderChild: (child, _parent, ctx) => <FixtureChildRow child={child} ctx={ctx} />,
        }}
      />
    )
  );
}

/** The tree node (chevron button or spacer) inside a cell's flex wrapper. */
function treeToggleIn(cell: HTMLTableCellElement): HTMLElement {
  const wrapper = cell.firstElementChild as HTMLElement;
  expect(wrapper).not.toBeNull();
  return wrapper.firstElementChild as HTMLElement;
}

afterEach(() => {
  cleanup();
  window.localStorage.clear();
});

describe('DataTable tree-style expandable rows', () => {
  it('has no dedicated leading chevron column — the header is exactly the data columns', () => {
    renderExpandable();
    // Sortable headers append a ↕/↑/↓ sort indicator — strip it for comparison.
    const heads = screen.getAllByRole('columnheader').map((th) => (th.textContent ?? '').replace(/[↕↑↓]/g, '').trim());
    expect(heads).toEqual(['Name', 'Size']);
    expect(document.querySelector('th[aria-label="Expand"]')).toBeNull();
  });

  it('renders the parent chevron inside the first data cell, flush left (level 0)', () => {
    renderExpandable();
    const rootRow = screen.getByText('root').closest('tr') as HTMLTableRowElement;
    // No extra leading cell: the row carries exactly one cell per visible column.
    expect(rootRow.cells).toHaveLength(columns.length);
    const btn = treeToggleIn(rootRow.cells[0]);
    expect(btn.tagName).toBe('BUTTON');
    expect(btn).toHaveAttribute('aria-label', 'Expand row — 1 item');
    expect((btn as HTMLElement).style.marginLeft).toBe('0px');
  });

  it('gives childless top-level rows a same-width spacer so labels stay aligned', () => {
    renderExpandable();
    const row = screen.getByText('leafroot').closest('tr') as HTMLTableRowElement;
    const node = treeToggleIn(row.cells[0]);
    expect(node.tagName).toBe('SPAN'); // spacer, not a button
    expect(node.querySelector('button')).toBeNull();
  });

  it('staircases each nesting level one indent step deeper (16px per level)', () => {
    renderExpandable();
    // Expand root → kid appears at level 1 (16px indent) with its own chevron.
    fireEvent.click(screen.getByRole('button', { name: /Expand row/ }));
    const kidRow = screen.getByTestId('child-kid') as HTMLTableRowElement;
    const kidNode = treeToggleIn(kidRow.cells[0]);
    expect(kidNode.tagName).toBe('BUTTON');
    expect(kidNode).toHaveAttribute('aria-expanded', 'false');
    expect((kidNode as HTMLElement).style.marginLeft).toBe('16px');

    // Expand kid → grandchild (leaf) lands at level 2 (32px) as a spacer.
    fireEvent.click(kidNode);
    const grandRow = screen.getByTestId('child-grand') as HTMLTableRowElement;
    const grandNode = treeToggleIn(grandRow.cells[0]);
    expect(grandNode.tagName).toBe('SPAN');
    expect((grandNode as HTMLElement).style.marginLeft).toBe('32px');
  });

  it('collapses again when the chevron is clicked (aria-expanded flips)', () => {
    renderExpandable();
    const btn = screen.getByRole('button', { name: /Expand row/ });
    fireEvent.click(btn);
    expect(screen.getByTestId('child-kid')).toBeTruthy();
    const collapseBtn = screen.getByRole('button', { name: 'Collapse row' });
    fireEvent.click(collapseBtn);
    expect(screen.queryByTestId('child-kid')).toBeNull();
  });

  it('selectable tables keep the checkbox column first; child rows render an empty selection cell', () => {
    renderExpandable(true);
    const rootRow = screen.getByText('root').closest('tr') as HTMLTableRowElement;
    // [checkbox][Name][Size] — the chevron moved INTO the Name cell.
    expect(rootRow.cells).toHaveLength(columns.length + 1);
    expect(rootRow.cells[0].querySelector('input[type="checkbox"]')).not.toBeNull();
    expect(treeToggleIn(rootRow.cells[1]).tagName).toBe('BUTTON');

    fireEvent.click(screen.getByRole('button', { name: /Expand row/ }));
    const kidRow = screen.getByTestId('child-kid') as HTMLTableRowElement;
    expect(kidRow.cells).toHaveLength(columns.length + 1);
    // Children are NOT selectable — the selection cell stays empty, and the
    // tree node sits in the first DATA cell (index 1) at level 1.
    expect(kidRow.cells[0].querySelector('input')).toBeNull();
    const kidNode = treeToggleIn(kidRow.cells[1]);
    expect((kidNode as HTMLElement).style.marginLeft).toBe('16px');
  });
});