import { Fragment, MouseEvent as ReactMouseEvent, ReactNode, useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState, useSyncExternalStore } from 'react';
import clsx from 'clsx';
import { DndContext, KeyboardSensor, PointerSensor, closestCenter, useSensor, useSensors, type DragEndEvent } from '@dnd-kit/core';
import { SortableContext, arrayMove, horizontalListSortingStrategy, useSortable } from '@dnd-kit/sortable';
import { CSS } from '@dnd-kit/utilities';
import { ChevronDown, ChevronLeft, ChevronRight, Download, Filter, GripVertical, RefreshCw, RotateCcw, Search, SlidersHorizontal, X } from 'lucide-react';
import { mergeColumnOrder, orderColumnsByPref, useTablePrefs } from './useTablePrefs';
import { LoadingBar } from './LoadingBar';
import { ALL_PAGES } from './useServerTable';
import { useTablePageSizeOptions } from '../hooks/useTablePageSizes';
import { btnSecondaryCls } from './styles';

/** Context handed to `expandable.renderChild` for one child row. The page uses
 * this to build a FULL `<tr>` (one cell per visible column) so expanded children
 * stay aligned with the header columns — not a single full-width detail cell. */
export interface ExpandChildContext {
  /** Nesting level (0 = direct child of a top-level row). */
  depth: number;
  /** True when the child itself has children (recursive expansion possible). */
  hasChildren: boolean;
  /** Current expanded state of THIS child — only meaningful when hasChildren. */
  expanded: boolean;
  /** Toggles the child's own expanded state — only meaningful when hasChildren. */
  onToggle?: () => void;
  /** Number of THIS child's direct children — feeds the TreeToggle label. */
  childCount: number;
  /** True when the table has a leading checkbox column (selectable). Child rows
   * must render a selection cell before their first data cell (empty for
   * non-selectable children, a real checkbox where the page makes children
   * selectable — e.g. Updates) to stay aligned with the header and parent rows. */
  selectable?: boolean;
  /** The currently visible columns (same order/widths as the header) so the
   * page can render one aligned `<td>` per column for each child row. The FIRST
   * cell must host the tree node — `<TreeToggle level={ctx.depth + 1} …>` beside
   * the cell content — so chevrons staircase with depth instead of sharing one
   * dedicated column. */
  columns: DataTableColumn<never>[];
}

export interface DataTableColumn<T> {
  header: string;
  key: string;
  render?: (row: T) => ReactNode;
  /** Whether the column can be sorted by clicking its header. Defaults to true. */
  sortable?: boolean;
  /** Optional accessor for sort values (e.g. dates). Falls back to `row[key]`. */
  sortAccessor?: (row: T) => string | number | null | undefined;
  /** Default width in px when the user has not resized this column. Defaults to 160. */
  width?: number;
  /** Whether a per-column filter input is offered for this column (client mode). Defaults to true. */
  filterable?: boolean;
  /** SERVER-PAGINATION MODE ONLY: offer a per-column filter input that is applied
   * on the server — DataTable debounces it and hands the COLUMN KEY + text to
   * `serverPagination.onFiltersChange`; the owning page maps keys to API params.
   * Ignored in client mode (use `filterable` there). */
  serverFilter?: boolean;
  /** Explicit value used by CSV/JSON export (and quick search). Falls back to sortAccessor, then row[key]. */
  exportValue?: (row: T) => string | number | null | undefined;  /** Custom text used ONLY for quick-search / column-filter matching. Lets a
   * parent row be found by data that lives in its children (e.g. a device row
   * matched by one of its package names). Falls back to exportValue/sortAccessor/row[key]. */
  searchText?: (row: T) => string;  /** Exclude this column from CSV/JSON exports (e.g. Actions columns). */
  excludeFromExport?: boolean;
  /** Hidden on first render — useful for secondary/diagnostic data that is
   * available but not worth the default screen space. Users can still enable it
   * via the Columns picker; once they change ANY column visibility (or reset
   * the layout) their explicit choice wins over this default. */
  hiddenByDefault?: boolean;
}

/** A bulk action offered in the selection bar when `selectable` is set. */
export interface DataTableBulkAction<T> {
  label: string;
  /** Optional confirmation dialog text; receives the number of selected rows. */
  confirm?: (count: number) => string;
  /** Called with the currently selected rows, resolved from the row list handed to
   * DataTable. In SERVER-PAGINATION mode that is only the CURRENT PAGE — a
   * selection spanning pages yields fewer rows than `confirm`'s count says; act
   * on row keys (via rowKey) if you need the full cross-page set. */
  onClick: (rows: T[]) => void | Promise<void>;
  /** When set, the button is disabled unless this returns true for the current selection. */
  enabled?: (rows: T[]) => boolean;
}

/** Minimal shape of an auto-refreshing query — satisfied by any useQuery() result.
 * Methods are optional because the query-result union includes placeholder/error
 * variants that don't carry them. */
export interface AutoRefreshable {
  setRefetchInterval?: (interval: false | number) => void;
  refetch?: () => unknown;
}

interface DataTableProps<T> {
  columns: DataTableColumn<T>[];
  rows: T[];
  emptyMessage?: string;
  rowKey: (row: T) => string;
  /** Stable key for persisting layout prefs (sort/hidden/widths) to localStorage. */
  storageKey?: string;
  /** Placeholder for the quick-search input (session-only, not persisted). */
  searchPlaceholder?: string;
  /** Adds a leading checkbox column + select-all + selection bar with bulk actions. */
  selectable?: boolean;
  /** Bulk action buttons rendered in the selection bar (requires `selectable`). */
  bulkActions?: DataTableBulkAction<T>[];
  /** Optional extra CSS classes for one data row (e.g. dimming stale rows).
   * Applied to the `<tr>` after the default hover/selection classes. */
  rowClassName?: (row: T) => string | undefined;
  /** Imperative selection handle — when provided, `ref.current(keys)` selects
   * exactly those row keys (replaces any current selection). Used e.g. to
   * select all duplicate rows of a host with one click before merging them. */
  selectionRef?: React.MutableRefObject<((keys: string[]) => void) | null>;
  /** Called when the pointer enters a row, or leaves the table body entirely.
   * Used e.g. by the WiFi page to highlight matching spectrum bars on hover. */
  onRowHover?: (row: T | null) => void;  /** Optional detail content rendered in a full-width row directly under each
   * data row (e.g. per-plugin self-metrics on the Plugins page). */
  renderRowDetail?: (row: T) => ReactNode;
  /** Optional expandable rows (e.g. ZFS datasets nested hierarchically under
   * their pool on the Storage page). Rows whose `childrenOf` returns a
   * non-empty array are toggleable and render each child via `renderChild`.
   * Children can be nested recursively — a child that itself has children gets
   * its own chevron. The tree lives in the FIRST visible column: every row's
   * first cell leads with a <TreeToggle> (chevron or spacer) indented one step
   * per level, so chevrons staircase beside their own labels instead of sharing
   * a dedicated leading column. Expansion state is session-only (not persisted)
   * and children are excluded from search/export like renderRowDetail. */
  expandable?: {
    /** Child rows for one parent; empty array = not expandable. */
    childrenOf: (row: T) => T[];
    /** Renders ONE child as a full `<tr>` under the expanded parent — one cell
     * per visible column (see `ctx.columns`) so it stays aligned with the
     * header. The FIRST cell must host the tree node: `<TreeToggle
     * level={ctx.depth + 1} …>` beside the cell content, so the chevron
     * staircases with depth (see the fixture in
     * datatable-expand-tree.component.test.tsx). */
    renderChild: (child: T, parent: T, ctx: ExpandChildContext) => ReactNode;
  };  /** Fill the parent's height (parent must have a definite height, e.g. the
   * WiFi table pane behind the splitter). Without it the card grows with its
   * content up to a viewport-based cap; either way the header + filter rows
   * stay pinned while the body scrolls internally. */
  fillHeight?: boolean;
  /** When provided, adds a Live/Paused toggle to the toolbar that pauses or resumes
   * background refetching of the page's polling queries. The choice is persisted per
   * table (via `storageKey`); resuming triggers an immediate refresh and restores
   * `intervalMs`. */
  autoRefresh?: {
    /** Base refresh cadence in ms, restored when toggled back on. */
    intervalMs: number;
    /** The page's auto-refreshing queries (any useQuery result works). */
    queries: AutoRefreshable[];
  };
  /** SERVER-SIDE PAGINATION mode — `rows` is ONE page of a larger server-filtered,
   * set. When set, DataTable stops applying its own search / column-filter pipeline
   * (the API already did), wires the quick-search box to `onSearch` (debounced
   * internally) and renders a pager footer with prev/next (+ optional page-size
   * select). Header sorting stays DISABLED unless `sort` + `onSortChange` are
   * provided — then it cycles asc → desc → off against the server. Per-column
   * filters appear for columns marked `serverFilter: true` when `onFiltersChange`
   * is wired (also debounced internally). */
  serverPagination?: {
    /** Total rows for the current filters (across all pages). */
    total: number;
    /** Current page, 1-based — controlled by the parent. */
    page: number;
    pageSize: number;
    onPageChange: (page: number) => void;
    /** When provided, a rows-per-page select appears in the pager footer. */
    onPageSizeChange?: (size: number) => void;
    /** The select's choices (default [25, 50, 100]). Include 0 to offer an "All"
     * (unpaginated) option — prev/next then hide and every row is shown. */
    pageSizeOptions?: number[];
    /** Current server sort — with `onSortChange`, header sorting works in this mode. */
    sort?: { key: string; dir: 'asc' | 'desc' } | null;
    /** Receives the NEXT sort state (null = off). Cycles asc → desc → off like client mode. */
    onSortChange?: (next: { key: string; dir: 'asc' | 'desc' } | null) => void;
    /** Committed per-column filter values (COLUMN KEY → text, non-empty only) —
     * shown in the server-mode filter row + status chips. */
    filters?: Record<string, string>;
    /** Receives the NEXT full column-filter map (COLUMN KEY → text). Debounced
     * internally like search; pass {} to clear all. Only columns with
     * `serverFilter: true` produce entries — the parent maps keys to API params. */
    onFiltersChange?: (next: Record<string, string>) => void;
  };
  /** A refetch is in flight — dims the body and shows a progress strip under the
   * toolbar so page changes don't flash as "no data". Pair with keepPreviousData. */
  isFetching?: boolean;
  /** Called with the quick-search text on every keystroke — only meaningful together
   * with `serverPagination` (the parent debounces and refetches). */
  onSearch?: (q: string) => void;
  /** Parent-driven search text (e.g. drill-down from a grouped row into the raw list).
   * Synced into the search box whenever it changes; pass '' to clear. */
  externalSearch?: string | null;
  /** Hide the toolbar quick-search input (default: shown). Use when the page
   * carries its own filter-bar search that drives `onSearch`/`externalSearch`. */
  showSearch?: boolean;
  /** Row click handler — adds cursor-pointer + onClick to data rows. */
  onRowClick?: (row: T) => void;
}

const MIN_COL_WIDTH = 80;
const MAX_COL_WIDTH = 640;
const DEFAULT_COL_WIDTH = 160;
const SELECT_COL_WIDTH = 40;
/** One indent step of the expandable tree, in px — applied per nesting level to
 * the tree node inside the first visible column's cell. */
const TREE_INDENT_PX = 16;

function clampWidth(w: number): number {
  return Math.min(MAX_COL_WIDTH, Math.max(MIN_COL_WIDTH, w));
}

/** The tree node of one row: a chevron button (when the row has children) or a
 * same-width spacer (leaf rows keep sibling labels aligned), indented `level`
 * steps from the cell's left edge.
 *
 * There is NO dedicated chevron column: DataTable renders this inside the FIRST
 * visible column's cell for parent rows (level 0), and pages render it the same
 * way in the first cell of their `renderChild` row (level `ctx.depth + 1`).
 * Every chevron therefore sits directly beside its own label and the levels
 * staircase like a file tree, instead of all chevrons sharing one column while
 * the text drifts right. */
export function TreeToggle({ level, hasChildren, expanded, onToggle, childCount, expandTitle, collapseTitle }: {
  /** 0 = top-level row, 1 = direct child, 2 = grandchild, … */
  level: number;
  hasChildren: boolean;
  expanded: boolean;
  onToggle?: () => void;
  /** Child count for the default aria-label/title. */
  childCount?: number;
  /** Page-specific tooltip wording (defaults: "Show N items" / "Collapse"). */
  expandTitle?: string;
  collapseTitle?: string;
}) {
  const n = childCount ?? 0;
  const indent = { marginLeft: level * TREE_INDENT_PX };
  if (!hasChildren) {
    return <span aria-hidden="true" className="inline-block h-6 w-6 shrink-0 align-middle" style={indent} />;
  }
  return (
    <button
      type="button"
      onClick={onToggle}
      aria-expanded={expanded}
      aria-label={expanded ? 'Collapse row' : `Expand row — ${n} item${n === 1 ? '' : 's'}`}
      title={expanded ? (collapseTitle ?? 'Collapse') : (expandTitle ?? `Show ${n} item${n === 1 ? '' : 's'}`)}
      className="flex h-6 w-6 shrink-0 items-center justify-center rounded text-faint hover:bg-muted hover:text-secondary"
      style={indent}
    >
      {expanded ? <ChevronDown size={18} /> : <ChevronRight size={18} />}
    </button>
  );
}

function isEmptyValue(v: unknown): boolean {
  return v === null || v === undefined || (typeof v === 'string' && v.trim() === '');
}

/** Compare two sort values; empty/nullish values are handled by the caller. */
function compareValues(a: unknown, b: unknown): number {
  if (typeof a === 'number' && typeof b === 'number') return a - b;
  // `numeric: true` makes "item2" < "item10", which reads naturally for IDs/versions.
  return String(a).localeCompare(String(b), undefined, { numeric: true });
}

/** Flattens a row's full subtree (self + all descendants, depth-first) so that
 * search and per-column filters can match against nested expandable children —
 * e.g. finding an app by one of its containers' images or volume mounts. */
function collectSubtree<T>(root: T, childrenOf: (r: T) => T[]): T[] {
  const out: T[] = [root];
  const stack: T[] = [...childrenOf(root)];
  while (stack.length > 0) {
    const n = stack.pop() as T;
    out.push(n);
    for (const c of childrenOf(n)) stack.push(c);
  }
  return out;
}

function sortRows<T>(rows: T[], columns: DataTableColumn<T>[], sortKey: string, dir: 'asc' | 'desc'): T[] {
  const col = columns.find((c) => c.key === sortKey);
  if (!col || col.sortable === false) return rows;
  const accessor = (row: T): unknown => (col.sortAccessor ? col.sortAccessor(row) : (row as Record<string, unknown>)[col.key]);
  const factor = dir === 'asc' ? 1 : -1;
  return [...rows].sort((a, b) => {
    const va = accessor(a);
    const vb = accessor(b);
    // Empty values always sink to the bottom regardless of direction.
    if (isEmptyValue(va) && isEmptyValue(vb)) return 0;
    if (isEmptyValue(va) !== isEmptyValue(vb)) return isEmptyValue(va) ? 1 : -1;
    return compareValues(va, vb) * factor;
  });
}

/** Machine-readable value of a cell: exportValue → sortAccessor → row[key]. */
function cellValue<T>(col: DataTableColumn<T>, row: T): unknown {
  if (col.exportValue) return col.exportValue(row);
  if (col.sortAccessor) return col.sortAccessor(row);
  return (row as Record<string, unknown>)[col.key];
}

/** Human-readable text of a cell for search matching. */
function searchText<T>(col: DataTableColumn<T>, row: T): string {
  if (col.searchText) return col.searchText(row);
  const v = cellValue(col, row);
  if (v === null || v === undefined) return '';
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  try {
    return JSON.stringify(v);
  } catch {
    return '';
  }
}

/** RFC-4180 CSV cell escaping. */
function csvCell(v: unknown): string {
  if (v === null || v === undefined) return '';
  const s = typeof v === 'string' ? v : typeof v === 'number' || typeof v === 'boolean' ? String(v) : JSON.stringify(v);
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

function toCsv<T>(columns: DataTableColumn<T>[], rows: T[]): string {
  const cols = columns.filter((c) => !c.excludeFromExport);
  const lines = [cols.map((c) => csvCell(c.header)).join(',')];
  for (const row of rows) lines.push(cols.map((c) => csvCell(cellValue(c, row))).join(','));
  return '\uFEFF' + lines.join('\r\n'); // BOM so Excel opens UTF-8 correctly
}

function toJson<T>(columns: DataTableColumn<T>[], rows: T[]): string {
  const cols = columns.filter((c) => !c.excludeFromExport);
  return JSON.stringify(rows.map((row) => Object.fromEntries(cols.map((c): [string, unknown] => [c.key, cellValue(c, row)]))), null, 2);
}

function downloadFile(filename: string, content: string, mime: string): void {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

/** Mount registry so every DataTable knows how many siblings are visible on the
 * page right now. Drives AUTO FULL-HEIGHT: when exactly ONE table is mounted it
 * can fill the whole page column (list pages like Devices, Sites, Logs…). Pages
 * with splitters or several stacked tables mount ≥2 at once — or nest their
 * table inside a card/grid — so they keep the fixed max-height cap. Explicit
 * `fillHeight` always wins over this auto behavior. */
let dataTableMounts = 0;
const dataTableListeners = new Set<() => void>();
function subscribeDataTableCount(listener: () => void): () => void {
  dataTableListeners.add(listener);
  return () => {
    dataTableListeners.delete(listener);
  };
}
function getDataTableCount(): number {
  return dataTableMounts;
}

/** One data-column header cell: drag handle (column reorder) + sort button +
 * resize grip. Its own component so `useSortable` can run once per column —
 * hooks cannot be called inside the render loop. */
interface ColumnHeaderProps {
  col: { header: string; key: string; sortable?: boolean };
  /** Last visible column — its resize grip sits INSIDE the cell (see below). */
  isLast: boolean;
  sortable: boolean;
  activeDir: 'asc' | 'desc' | null;
  onSortClick: () => void;
  onResizeStart: (e: ReactMouseEvent<HTMLSpanElement>, key: string) => void;
}

function ColumnHeader({ col, isLast, sortable, activeDir, onSortClick, onResizeStart }: ColumnHeaderProps) {
  const { attributes, listeners, setNodeRef, transform, transition, isDragging } = useSortable({ id: col.key });
  return (
    <th
      ref={setNodeRef}
      scope="col"
      aria-sort={sortable ? (activeDir === 'asc' ? 'ascending' : activeDir === 'desc' ? 'descending' : 'none') : undefined}
      // sticky pins the header to the top of the scroll container;
      // opaque bg is required so rows don't show through. The
      // border-b replaces the old table-level divide-y (which would
      // scroll away under the pinned header).
      // While a column drag is in flight dnd-kit puts an inline transform on
      // the cell; the z-index bump lifts it over its sticky neighbours.
      style={transform ? { transform: CSS.Transform.toString(transform), transition, zIndex: 30 } : undefined}
      className={clsx(
        'group sticky top-0 z-10 select-none border-b border-r border-border bg-background px-4 py-2 text-left font-semibold text-secondary last:border-r-0',
        isDragging && 'opacity-50'
      )}
    >
      {/* Column drag handle — left edge, revealed on hover / keyboard focus /
          drag. On its own handle (like the nav customizer) so it never
          competes with the sort click or the resize grip. */}
      <button
        type="button"
        {...attributes}
        {...listeners}
        title={`Drag to reorder the "${col.header}" column`}
        aria-label={`Reorder column ${col.header}`}
        className={clsx(
          'absolute left-0 top-0 flex h-full w-4 cursor-grab items-center justify-center text-faint transition-opacity hover:bg-muted focus-visible:opacity-100 active:cursor-grabbing',
          isDragging ? 'opacity-100' : 'opacity-0 group-hover:opacity-100'
        )}
      >
        <GripVertical className="h-3.5 w-3.5" />
      </button>
      {sortable ? (
        <button type="button" onClick={onSortClick} className="group flex w-full items-center gap-1.5 text-left">
          <span className="truncate">{col.header}</span>
          <span aria-hidden="true" className={clsx('text-xs leading-none', activeDir ? 'text-secondary' : 'text-transparent group-hover:text-faint')}>
            {activeDir === 'asc' ? '▲' : activeDir === 'desc' ? '▼' : '↕'}
          </span>
        </button>
      ) : (
        <span className="block truncate">{col.header}</span>
      )}
      {/* Resize grip on the right edge of the header cell. On the LAST
          column it sits INSIDE the cell (right-0) — straddling the edge
          (-right-1) would push 4px past the table's border-box and keep
          a horizontal scrollbar visible at all times. */}
      <span
        role="separator"
        aria-orientation="vertical"
        title="Drag to resize column"
        onMouseDown={(e) => onResizeStart(e, col.key)}
        className={clsx(
          'absolute top-0 h-full w-2 cursor-col-resize rounded hover:bg-status-neutral/70 active:bg-faint',
          isLast ? 'right-0' : '-right-1'
        )}
      />
    </th>
  );
}

export function DataTable<T>({
  columns,
  rows = [],
  emptyMessage = 'No data available.',
  rowKey,
  storageKey,
  searchPlaceholder = 'Search…',
  selectable = false,
  bulkActions,
  rowClassName,
  selectionRef,
  onRowHover,
  renderRowDetail,
  expandable,
  fillHeight = false,
  autoRefresh,
  serverPagination,
  onSearch,
  externalSearch,
  showSearch = true,
  onRowClick,
  isFetching = false,
}: DataTableProps<T>) {
  const { prefs, setPrefs, reset } = useTablePrefs(storageKey);
  // Rows-per-page choices for server mode — the global `tablePageSizeOptions`
  // setting (via /auth/me); an explicit serverPagination.pageSizeOptions wins.
  const tablePageSizeOptions = useTablePageSizeOptions();
  // AUTO FULL-HEIGHT — register this mount, watch how many tables are visible,
  // and whether we sit directly in the page container (<main>). All three must
  // hold (and no explicit fillHeight) for the table to fill the viewport:
  //   • sole mounted table on the page (no splitters / stacked tables),
  //   • direct child of <main> — nested tables (cards, grids, tab components)
  //     can't own the page column and keep the capped behavior,
  //   • explicit `fillHeight` always wins.
  const mountedTables = useSyncExternalStore(subscribeDataTableCount, getDataTableCount);
  const rootRef = useRef<HTMLDivElement | null>(null);
  const [directPageChild, setDirectPageChild] = useState(false);
  useLayoutEffect(() => {
    dataTableMounts += 1;
    dataTableListeners.forEach((l) => l());
    return () => {
      dataTableMounts -= 1;
      dataTableListeners.forEach((l) => l());
    };
  }, []);
  useLayoutEffect(() => {
    const el = rootRef.current;
    if (!el) return;
    const mainEl = el.closest('main');
    setDirectPageChild(!!mainEl && el.parentElement === mainEl);
  }, []);
  const autoFill = !fillHeight && mountedTables === 1 && directPageChild;
  const [menuOpen, setMenuOpen] = useState(false); // column visibility picker
  const [exportOpen, setExportOpen] = useState(false); // export dropdown
  const menuRef = useRef<HTMLDivElement>(null);
  const [searchText_, setSearchText_] = useState('');
  // Every search-text mutation goes through here so server-pagination mode
  // ALWAYS notifies the parent — including the clear actions below (a stale
  // server `q` would otherwise keep filtering while the box reads empty).
  // Server-mode search commits are debounced HERE so pages don't each re-implement
  // it. Clears (empty text) commit immediately — a stale server filter behind an
  // empty box is confusing.
  const searchTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => () => {
    if (searchTimer.current) clearTimeout(searchTimer.current);
  }, []);
  function emitSearch(v: string) {
    if (!onSearch) return;
    if (searchTimer.current) clearTimeout(searchTimer.current);
    if (v.trim() === '') {
      onSearch(v);
      return;
    }
    searchTimer.current = setTimeout(() => onSearch(v), 300);
  }

  function updateSearch(v: string) {
    setSearchText_(v);
    emitSearch(v);
  }
  // Parent-driven search sync (drill-down etc.) — also runs on mount, which is a
  // no-op when the parent starts with ''/null.
  useEffect(() => {
    if (externalSearch !== undefined) setSearchText_(externalSearch ?? '');
  }, [externalSearch]);

  // SERVER-MODE per-column filter DRAFTS — what the input boxes hold right now.
  // Committed values live in serverPagination.filters; drafts debounce into them
  // via onFiltersChange (same 300ms pattern as quick search). One shared timer:
  // typing across several columns coalesces into a single commit, so the page
  // resets at most once per pause.
  const [serverFilterDrafts, setServerFilterDrafts] = useState<Record<string, string>>({});
  const filterTimer = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => () => {
    if (filterTimer.current) clearTimeout(filterTimer.current);
  }, []);
  function emitFilters(drafts: Record<string, string>) {
    const cb = serverPagination?.onFiltersChange;
    if (!cb) return;
    if (filterTimer.current) clearTimeout(filterTimer.current);
    // Commit immediately when the map becomes empty — a stale server filter behind
    // emptied boxes is confusing (same rule as search).
    if (!Object.values(drafts).some((v) => v.trim() !== '')) {
      cb({});
      return;
    }
    filterTimer.current = setTimeout(() => cb(drafts), 300);
  }
  function updateServerFilter(key: string, value: string) {
    const next = { ...serverFilterDrafts, [key]: value };
    setServerFilterDrafts(next);
    emitFilters(next);
  }
  // Parent-driven CLEAR-ALL sync — when the committed map goes empty while the
  // boxes still hold text, wipe the drafts. Normal commits need no sync: the box
  // already shows what was emitted (empties render as '' via `?? ''`).
  useEffect(() => {
    if (!serverPagination?.onFiltersChange) return;
    const committed = serverPagination.filters ?? {};
    setServerFilterDrafts((prev) =>
      Object.keys(committed).length === 0 && Object.values(prev).some((v) => v.trim() !== '') ? {} : prev
    );
  }, [serverPagination?.filters]);

  const [colFilters, setColFilters] = useState<Record<string, string>>({});
  const [showFilters, setShowFilters] = useState(false);
  const [selectedKeys, setSelectedKeys] = useState<Set<string>>(new Set());
  // Expanded parent rows (expandable prop) — session-only like selection.
  const [expandedKeys, setExpandedKeys] = useState<Set<string>>(new Set());

  // Imperative selection handle for the owning page (see `selectionRef`).
  useEffect(() => {
    if (!selectionRef) return;
    selectionRef.current = (keys: string[]) => setSelectedKeys(new Set(keys));
    return () => {
      selectionRef.current = null;
    };
  }, [selectionRef]);

  // Rows currently passing search + column filters (pre-sort) — used by select-all.
  const filteredRef = useRef<T[]>([]);
  // Native checkbox indeterminate state is not a React prop; set it via ref callback.
  const selectAllRef = useCallback(
    (el: HTMLInputElement | null) => {
      if (el) el.indeterminate = selectedKeys.size > 0 && filteredRef.current.length > 0 && selectedKeys.size < filteredRef.current.length;
    },
    [selectedKeys]
  );

  // Close the column picker / export menu on outside click or Escape.
  useEffect(() => {
    if (!menuOpen && !exportOpen) return;
    function onPointerDown(e: MouseEvent) {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        setMenuOpen(false);
        setExportOpen(false);
      }
    }
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === 'Escape') {
        setMenuOpen(false);
        setExportOpen(false);
      }
    }
    document.addEventListener('mousedown', onPointerDown);
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('mousedown', onPointerDown);
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [menuOpen, exportOpen]);

  // Auto-refresh toggle state lives in the persisted table prefs so each page
  // remembers its choice across reloads (default: on). The queries are kept in a
  // ref — the prop is an inline object whose identity changes every render, and we
  // only want to touch the query timers when the toggle actually flips.
  const autoRefreshOn = prefs.autoRefreshOn !== false;
  const autoRefreshRef = useRef(autoRefresh);
  useEffect(() => {
    autoRefreshRef.current = autoRefresh;
  });
  useEffect(() => {
    const ar = autoRefreshRef.current;
    if (!ar) return;
    for (const q of ar.queries) q.setRefetchInterval?.(autoRefreshOn ? ar.intervalMs : false);
  }, [autoRefreshOn]);

  function toggleAutoRefresh() {
    const next = !autoRefreshOn;
    setPrefs((p) => ({ ...p, autoRefreshOn: next }));
    // Resume with an immediate refresh so the data isn't stale by a full interval.
    if (next && autoRefresh) for (const q of autoRefresh.queries) void q.refetch?.();
  }

  // Column drag & drop sensors — same setup as the nav customizer: pointer with
  // a small activation distance (the handle is the only drag surface anyway, so
  // a stray press never starts a drag) + keyboard.
  const columnSensors = useSensors(
    useSensor(PointerSensor, { activationConstraint: { distance: 4 } }),
    useSensor(KeyboardSensor)
  );

  // Column order: the user-dragged order (persisted prefs) first; columns the
  // page defines that the saved order doesn't mention append in page order —
  // so pages adding columns later don't disturb saved layouts.
  const orderedColumns = useMemo(() => orderColumnsByPref(columns, prefs.columnOrder), [columns, prefs.columnOrder]);

  // Columns a page marks `hiddenByDefault` stay hidden until the user has
  // explicitly customized visibility (or reset to defaults) — so new
  // default-hidden columns also apply for users with pre-existing saved prefs.
  const visibleColumns = useMemo(
    () =>
      orderedColumns.filter((c) => {
        if (prefs.hiddenKeys.includes(c.key)) return false;
        if (!prefs.visibilityTouched && c.hiddenByDefault) return false;
        return true;
      }),
    [orderedColumns, prefs.hiddenKeys, prefs.visibilityTouched]
  );

  /** Commit a finished column drag: the VISIBLE columns take their new relative
   * order; hidden columns keep their slots in the persisted full order. */
  function handleColumnDragEnd(event: DragEndEvent) {
    const { active, over } = event;
    if (!over || active.id === over.id) return;
    const visibleKeys = visibleColumns.map((c) => c.key);
    const oldIndex = visibleKeys.indexOf(String(active.id));
    const newIndex = visibleKeys.indexOf(String(over.id));
    if (oldIndex === -1 || newIndex === -1) return;
    const nextVisible = arrayMove(visibleKeys, oldIndex, newIndex);
    setPrefs((p) => ({ ...p, columnOrder: mergeColumnOrder(orderedColumns.map((c) => c.key), nextVisible) }));
  }

  // Server-pagination mode: the API already applied search/filters/sort — render
  // the page AS-IS and skip the whole client-side pipeline below.
  const serverMode = !!serverPagination;

  // Row pipeline: search (visible cols) → per-column filters (AND) → sort. With
  // expandable rows, matching also considers each row's nested children so an
  // app is found by any of its containers' images/volumes/networks.
  const viewRows = useMemo(() => {
    filteredRef.current = rows;
    if (serverMode) return rows;
    let out = rows;
    const kidsOf = expandable ? (r: T) => expandable.childrenOf(r) : () => [] as T[];
    const q = searchText_.trim().toLowerCase();
    if (q) {
      out = out.filter((row) =>
        visibleColumns.some((col) => collectSubtree(row, kidsOf).some((n) => searchText(col, n).toLowerCase().includes(q)))
      );
    }
    for (const col of visibleColumns) {
      const f = (colFilters[col.key] ?? '').trim().toLowerCase();
      if (!f) continue;
      out = out.filter((row) => collectSubtree(row, kidsOf).some((n) => searchText(col, n).toLowerCase().includes(f)));
    }
    filteredRef.current = out;
    return prefs.sort ? sortRows(out, columns, prefs.sort.key, prefs.sort.dir) : out;
  }, [rows, visibleColumns, colFilters, searchText_, prefs.sort, columns, expandable, serverMode]);

  // Drop selected keys whose rows disappeared from the dataset (e.g. deleted).
  // SERVER MODE: skipped — `rows` is only the CURRENT PAGE, so garbage-collecting
  // against it would wipe selections made on other pages while navigating. The
  // selection therefore persists across page changes (rowKey must be globally
  // unique); rows deleted server-side linger until "Clear selection".
  useEffect(() => {
    if (!selectable || selectedKeys.size === 0 || serverMode) return;
    const current = new Set(rows.map(rowKey));
    for (const k of Array.from(selectedKeys)) {
      if (!current.has(k)) setSelectedKeys((prev) => { const n = new Set(prev); n.delete(k); return n; });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [rows, selectable]);

  // Server-mode column filters — committed values come from the parent (the
  // useServerTable hook); only columns marked `serverFilter: true` participate.
  const serverFilterableCols = visibleColumns.filter((c) => c.serverFilter === true);
  const hasServerFilters = !!serverPagination?.onFiltersChange && serverFilterableCols.length > 0;
  const activeServerFilterCols = serverFilterableCols.filter(
    (c) => ((serverPagination?.filters ?? {})[c.key] ?? '').trim() !== ''
  );

  const hasActiveNarrowing =
    searchText_.trim() !== '' ||
    Object.values(colFilters).some((f) => (f ?? '').trim() !== '') ||
    activeServerFilterCols.length > 0;
  const activeFilterCols = visibleColumns.filter((c) => (colFilters[c.key] ?? '').trim() !== '');

  /** Explicit width for a column (user-resized or declared by the page), if any. */
  function explicitWidth(key: string): number | undefined {
    const w = prefs.widths[key] ?? columns.find((c) => c.key === key)?.width;
    return typeof w === 'number' ? clampWidth(w) : undefined;
  }

  /** Clicking a header cycles asc -> desc -> off. */
  function cycleSort(key: string) {
    setPrefs((p) => {
      if (!p.sort || p.sort.key !== key) return { ...p, sort: { key, dir: 'asc' } };
      if (p.sort.dir === 'asc') return { ...p, sort: { key, dir: 'desc' } };
      return { ...p, sort: null };
    });
  }

  /** Effective hidden state of a column — saved prefs PLUS any `hiddenByDefault`
   * flag while the user has not yet customized visibility. */
  function isColHidden(p: { hiddenKeys: string[]; visibilityTouched?: boolean }, key: string): boolean {
    if (p.hiddenKeys.includes(key)) return true;
    const col = columns.find((c) => c.key === key);
    return !p.visibilityTouched && !!col?.hiddenByDefault;
  }

  function toggleColumn(key: string) {
    setPrefs((p) => {
      // On the FIRST explicit change, adopt the current effective state (which
      // includes any `hiddenByDefault` columns) as the saved baseline — so
      // toggling one column doesn't suddenly reveal other default-hidden ones.
      let baseHidden: string[];
      if (!p.visibilityTouched) {
        const eff = new Set(p.hiddenKeys);
        for (const c of columns) if (c.hiddenByDefault) eff.add(c.key);
        baseHidden = [...eff];
      } else {
        baseHidden = p.hiddenKeys;
      }
      const hidden = baseHidden.includes(key);
      if (hidden) {
        return { ...p, visibilityTouched: true, hiddenKeys: baseHidden.filter((k) => k !== key) };
      }
      // Never allow hiding the last visible column.
      const remainingVisible = columns.length - baseHidden.length;
      if (remainingVisible <= 1) return p;
      return { ...p, visibilityTouched: true, hiddenKeys: [...baseHidden, key] };
    });
  }

  function clearNarrowing() {
    updateSearch('');
    setColFilters({});
    // Server-mode column filters — commit the wipe immediately (no debounce) and
    // empty the local drafts so the boxes read clean at once.
    if (hasServerFilters && serverPagination?.onFiltersChange) {
      setServerFilterDrafts({});
      serverPagination.onFiltersChange({});
    }
  }

  /* ------------------------------ selection ------------------------------ */

  const allSelected = filteredRef.current.length > 0 && filteredRef.current.every((r) => selectedKeys.has(rowKey(r)));

  function toggleSelectAll() {
    setSelectedKeys(() => (allSelected ? new Set() : new Set(filteredRef.current.map(rowKey))));
  }

  function toggleRow(key: string) {
    setSelectedKeys((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  }

  function clearSelection() {
    setSelectedKeys(new Set());
  }

  async function runBulkAction(action: DataTableBulkAction<T>) {
    const selected = rows.filter((r) => selectedKeys.has(rowKey(r)));
    if (selected.length === 0) return;
    if (action.confirm && !window.confirm(action.confirm(selected.length))) return;
    await action.onClick(selected);
  }

  /* ------------------------------- export -------------------------------- */

  function handleExport(format: 'csv' | 'json') {
    const base = storageKey ?? 'export';
    if (format === 'csv') downloadFile(`${base}.csv`, toCsv(visibleColumns, viewRows), 'text/csv;charset=utf-8');
    else downloadFile(`${base}.json`, toJson(visibleColumns, viewRows), 'application/json');
    setExportOpen(false);
  }

  /* ------------------------------ resizing ------------------------------- */

  function startResize(e: ReactMouseEvent<HTMLSpanElement>, key: string) {
    e.preventDefault();
    const startX = e.clientX;
    // Columns without an explicit width are sized by the browser's table layout;
    // measure their rendered width as the resize starting point.
    const th = (e.currentTarget as HTMLElement).closest('th');
    const startWidth = explicitWidth(key) ?? (th ? Math.round(th.getBoundingClientRect().width) : DEFAULT_COL_WIDTH);
    let lastWidth = startWidth;
    function onMove(ev: MouseEvent) {
      lastWidth = clampWidth(startWidth + (ev.clientX - startX));
      setPrefs((p) => ({ ...p, widths: { ...p.widths, [key]: lastWidth } }));
    }
    function onUp() {
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
      document.body.style.cursor = '';
      document.body.style.userSelect = '';
    }
    window.addEventListener('mousemove', onMove);
    window.addEventListener('mouseup', onUp);
    document.body.style.cursor = 'col-resize';
    document.body.style.userSelect = 'none';
  }

  // Recursive renderer for expanded children (expandable prop). A child that
  // itself has children gets its own chevron and renders ITS children below —
  // this is what makes the Storage page's ZFS tree nest to arbitrary depth.
  // `renderChild` returns a full `<tr>` with one cell per visible column, so
  // expanded rows stay aligned with the header (not a single wide detail row).
  const renderChildRows = (parent: T, parentKey: string, depth: number): ReactNode => {
    if (!expandable) return null;
    const kids = expandable.childrenOf(parent);
    if (kids.length === 0) return null;
    return kids.map((child) => {
      const ckey = rowKey(child);
      const childKids = expandable.childrenOf(child);
      const hasChildren = childKids.length > 0;
      const childExpanded = expandedKeys.has(ckey);
      const ctx: ExpandChildContext = {
        depth,
        hasChildren,
        expanded: childExpanded,
        childCount: childKids.length,
        onToggle: hasChildren ? () => setExpandedKeys((prev) => {
          const next = new Set(prev);
          if (next.has(ckey)) next.delete(ckey); else next.add(ckey);
          return next;
        }) : undefined,
        selectable: selectable ?? false,
        columns: visibleColumns as DataTableColumn<never>[],
      };
      return (
        <Fragment key={`${parentKey}>${ckey}`}>
          {expandable.renderChild(child, parent, ctx)}
          {childExpanded && hasChildren ? renderChildRows(child, ckey, depth + 1) : null}
        </Fragment>
      );
    });
  };

  // Truly empty dataset → compact empty state. But when an ACTIVE search or
  // filter is what emptied the view, keep the FULL card (toolbar with the
  // search box, header row) and let the body below render the "no rows match"
  // state with a Clear button — otherwise the whole dataview vanishes and the
  // user can neither see nor clear the very search that hid it.
  // AND while a first fetch is still in flight (isFetching), show a loading
  // state instead of the empty card — under a slow/heavy appliance the empty
  // state would otherwise flash for a few seconds before real data lands.
  if ((!rows || rows.length === 0) && !hasActiveNarrowing) {
    // Sole table on the page → stretch the empty state to fill the column too,
    // so a short/empty list shows a full-height card instead of a small box
    // with dead space below it.
    return (
      <div
        ref={rootRef}
        className={clsx(
          'rounded-md border border-border bg-card p-6 text-center text-sm text-muted-foreground',
          autoFill && 'flex min-h-[160px] flex-1 items-center justify-center'
        )}
      >
        {isFetching ? (
          <div className="flex w-full items-center justify-center">
            <LoadingBar label="Loading…" className="w-full max-w-xs" />
          </div>
        ) : (
          emptyMessage
        )}
      </div>
    );
  }

  const sortKey = prefs.sort?.key ?? null;

  return (
    // NOTE: no overflow-hidden here — the toolbar dropdowns are absolutely
    // positioned and must be allowed to extend beyond the card's edges.
    // Flex column; height strategy:
    //   • fillHeight (explicit) → parent's height is authoritative,
    //   • autoFill (sole mounted table AND direct child of <main>) → flex-1
    //     fills exactly the remaining page column below toolbar/tabs, so list
    //     pages like Devices use the full viewport with no dead gap at the
    //     bottom — splitter/multi-table pages never reach this branch,
    //   • otherwise a viewport-based cap so tall tables scroll INTERNALLY and
    //     the toolbar, status line and (sticky) header rows stay on screen.
    <div
      ref={rootRef}
      className={clsx(
        'flex flex-col rounded-md border border-border bg-card shadow-sm',
        fillHeight ? 'h-full' : autoFill ? 'min-h-0 flex-1' : 'max-h-[calc(100vh-200px)]'
      )}
    >
      {/* Toolbar: quick search + filter toggle | column picker + export */}
      <div className="relative flex shrink-0 flex-wrap items-center gap-2 border-b border-border px-3 py-1.5" ref={menuRef}>
        {showSearch && (
        <div className="relative min-w-[180px] flex-1 sm:max-w-xs">
          <Search className="pointer-events-none absolute left-2 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-faint" />
          <input
            type="text"
            value={searchText_}
            onChange={(e) => updateSearch(e.target.value)}
            placeholder={searchPlaceholder}
            aria-label="Quick search rows"
            className="w-full rounded-md border border-strong py-1 pl-7 pr-2 text-xs text-secondary focus:border-focus-ring focus:outline-none"
          />
        </div>
        )}

        {/* Per-column filters — client-side by default; in server-pagination mode
            they appear only when the parent wired onFiltersChange (applied on the
            server, debounced like search). */}
        {(!serverMode || hasServerFilters) && (
        <button
          type="button"
          onClick={() => setShowFilters((v) => !v)}
          aria-pressed={showFilters}
          title="Toggle per-column filters"
          className={clsx(
            'flex items-center gap-1.5 rounded-md border px-2 py-1 text-xs font-medium',
            showFilters || activeFilterCols.length > 0 || activeServerFilterCols.length > 0
              ? 'border-focus-ring bg-muted text-foreground'
              : 'border-border text-secondary hover:bg-background'
          )}
        >
          <Filter className="h-3.5 w-3.5" />
          Filter
          {(activeFilterCols.length + activeServerFilterCols.length) > 0 && (
            <span className="rounded-full bg-primary-hover px-1.5 text-xs font-semibold leading-4 text-white">{activeFilterCols.length + activeServerFilterCols.length}</span>
          )}
        </button>
        )}

        {autoRefresh && (
          <button
            type="button"
            onClick={toggleAutoRefresh}
            aria-pressed={autoRefreshOn}
            title={
              autoRefreshOn
                ? `Refreshing every ${Math.round(autoRefresh.intervalMs / 1000)} s — click to pause`
                : 'Auto-refresh paused — click to resume'
            }
            className={clsx(
              'flex items-center gap-1.5 rounded-md border px-2 py-1 text-xs font-medium',
              autoRefreshOn
                ? 'border-success-border bg-success text-success-fg'
                : 'border-border text-secondary hover:bg-background'
            )}
          >
            <RefreshCw className={clsx('h-3.5 w-3.5', autoRefreshOn && 'animate-spin [animation-duration:2s]')} />
            {autoRefreshOn ? 'Live' : 'Paused'}
          </button>
        )}

        <div className="ml-auto flex items-center gap-2">
        <button
          type="button"
          onClick={() => setMenuOpen((v) => !v)}
          aria-haspopup="true"
          aria-expanded={menuOpen}
          aria-label="Toggle visible columns"
          title="Columns"
          className={btnSecondaryCls}
        >
          <SlidersHorizontal className="h-3.5 w-3.5" />
          Columns
        </button>
          <div className="relative">
            <button
              type="button"
              onClick={() => setExportOpen((v) => !v)}
              aria-haspopup="true"
              aria-expanded={exportOpen}
              title="Export the current view as CSV or JSON"
              className={btnSecondaryCls}
            >
              <Download className="h-3.5 w-3.5" />
              Export
            </button>
            {exportOpen && (
              // top-full: anchor below the button — without an explicit top, an
              // abspos child of a flex row is vertically CENTERED on it and gets
              // clipped by anything with overflow hidden.
              <div className="absolute right-0 top-full z-20 mt-1 w-44 rounded-md border border-border bg-card p-1 shadow-lg">
                <p className="px-1.5 pb-1 pt-0.5 text-xs font-semibold uppercase tracking-wide text-faint">
                  Export {viewRows.length} row{viewRows.length === 1 ? '' : 's'} ({serverMode ? 'this page only' : 'current view'})
                </p>
                <button type="button" onClick={() => handleExport('csv')} className="block w-full rounded px-1.5 py-1 text-left text-sm text-secondary hover:bg-background">
                  CSV
                </button>
                <button type="button" onClick={() => handleExport('json')} className="block w-full rounded px-1.5 py-1 text-left text-sm text-secondary hover:bg-background">
                  JSON
                </button>
              </div>
            )}
          </div>
        </div>
        {menuOpen && (
          // top-full: open below the toolbar (see export menu note above).
          <div className="absolute right-3 top-full z-20 mt-1 w-52 rounded-md border border-border bg-card p-2 shadow-lg">
            <p className="mb-1 px-1 text-xs font-semibold uppercase tracking-wide text-faint">Visible columns</p>
            {orderedColumns.map((col) => {
              // Effective state — a `hiddenByDefault` column reads as unchecked
              // even before the user has customized anything.
              const hidden = isColHidden(prefs, col.key);
              const isLastVisible = !hidden && visibleColumns.length === 1;
              return (
                <label
                  key={col.key}
                  className={clsx(
                    'flex cursor-pointer items-center gap-2 rounded px-1.5 py-1 text-sm text-secondary hover:bg-background',
                    isLastVisible && 'cursor-not-allowed opacity-40'
                  )}
                >
                  <input
                    type="checkbox"
                    className="h-3.5 w-3.5 rounded border-border text-foreground focus:ring-focus-ring"
                    checked={!hidden}
                    disabled={isLastVisible}
                    onChange={() => toggleColumn(col.key)}
                  />
                  {col.header}
                </label>
              );
            })}
            <div className="mt-1 border-t border-border pt-1">
              <button
                type="button"
                onClick={reset}
                className="flex w-full items-center gap-1.5 rounded px-1.5 py-1 text-left text-xs font-medium text-muted-foreground hover:bg-background hover:text-secondary"
              >
                <RotateCcw className="h-3.5 w-3.5" />
                Reset layout
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Fetch-in-flight strip — keeps page changes from reading as "no data";
          role=status announces the refresh to screen readers (sr-only text). */}
      {isFetching && (
        <div role="status" className="h-0.5 shrink-0 animate-pulse bg-primary">
          <span className="sr-only">Refreshing…</span>
        </div>
      )}

      {/* Status line: row count + active filter chips (only when narrowing). In
          server-pagination mode the denominator is the FILTERED TOTAL, not this page. */}
      {hasActiveNarrowing && (
        <div className="flex shrink-0 flex-wrap items-center gap-1.5 border-b border-border bg-background/60 px-3 py-1 text-xs text-muted-foreground">
          <span>
            {viewRows.length} of {(serverMode ? serverPagination.total : rows.length).toLocaleString()} rows
          </span>
          {searchText_.trim() !== '' && (
            <button
              type="button"
              onClick={() => updateSearch('')}
              className="flex items-center gap-1 rounded-full border border-border bg-card px-2 py-0.5 text-secondary hover:bg-muted"
            >
              search: “{searchText_.trim()}” <X className="h-3 w-3" />
            </button>
          )}
          {activeFilterCols.map((col) => (
            <button
              key={col.key}
              type="button"
              onClick={() => setColFilters((f) => ({ ...f, [col.key]: '' }))}
              className="flex items-center gap-1 rounded-full border border-border bg-card px-2 py-0.5 text-secondary hover:bg-muted"
            >
              {col.header}: “{(colFilters[col.key] ?? '').trim()}” <X className="h-3 w-3" />
            </button>
          ))}
          {activeServerFilterCols.map((col) => (
            <button
              key={col.key}
              type="button"
              onClick={() => updateServerFilter(col.key, '')}
              className="flex items-center gap-1 rounded-full border border-border bg-card px-2 py-0.5 text-secondary hover:bg-muted"
            >
              {col.header}: “{(serverPagination?.filters ?? {})[col.key]?.trim()}” <X className="h-3 w-3" />
            </button>
          ))}
          <button type="button" onClick={clearNarrowing} className="ml-auto font-medium text-muted-foreground underline-offset-2 hover:text-secondary hover:underline">
            Clear all
          </button>
        </div>
      )}

      {/* Selection bar with bulk actions */}
      {selectable && selectedKeys.size > 0 && (
        <div className="flex shrink-0 flex-wrap items-center gap-2 border-b border-border bg-info/60 px-3 py-1.5 text-sm">
          <span className="font-medium text-secondary">{selectedKeys.size} selected</span>
          {(bulkActions ?? []).map((action) => {
            const selectedRows = rows.filter((r) => selectedKeys.has(rowKey(r)));
            const enabled = action.enabled ? action.enabled(selectedRows) : true;
            return (
              <button
                key={action.label}
                type="button"
                disabled={!enabled}
                onClick={() => void runBulkAction(action)}
                className="rounded-md border border-border bg-card px-2.5 py-1 text-xs font-medium text-secondary hover:bg-background disabled:cursor-not-allowed disabled:opacity-40"
              >
                {action.label} ({selectedKeys.size})
              </button>
            );
          })}
          <button type="button" onClick={clearSelection} className="ml-auto text-xs font-medium text-muted-foreground underline-offset-2 hover:text-secondary hover:underline">
            Clear selection
          </button>
        </div>
      )}

      {viewRows.length === 0 ? (
        <div className="p-6 text-center text-sm text-muted-foreground">
          No rows match the current search/filters.{' '}
          <button type="button" onClick={clearNarrowing} className="font-medium text-secondary underline-offset-2 hover:underline">
            Clear
          </button>
        </div>
      ) : (
        // The ONLY scroll container of the card — header rows below are sticky
        // inside it, so they stay visible while the body scrolls. Dimmed (not
        // hidden) while a server refetch is in flight.
        <div className={clsx('min-h-0 flex-1 overflow-auto transition-opacity duration-150', isFetching && 'opacity-60')}>
        {/* Column drag & drop: sortable data-column headers; the select
            column stays fixed. DndContext/SortableContext render no DOM nodes,
            so the table structure is unchanged. */}
        <DndContext sensors={columnSensors} collisionDetection={closestCenter} onDragEnd={handleColumnDragEnd}>
        <SortableContext items={visibleColumns.map((c) => c.key)} strategy={horizontalListSortingStrategy}>
        <table className="min-w-full table-fixed text-sm">
          {/* Only columns with an explicit width (resized or declared) are pinned;
              the rest share the remaining space, so the table fits its container
              and no horizontal scrollbar appears unless the user resizes wider. */}
          <colgroup>
            {selectable && <col key="__select" style={{ width: SELECT_COL_WIDTH }} />}
            {visibleColumns.map((col) => {
              const w = explicitWidth(col.key);
              return <col key={col.key} style={w ? { width: w } : undefined} />;
            })}
          </colgroup>
          <thead className="bg-background">
            <tr>
                {selectable && (
                  // text-left is REQUIRED: browsers center <th> content by default
                  // (Tailwind preflight does not reset text-align), which would
                  // center this checkbox while the row checkboxes below stay
                  // left-aligned — the offset grows whenever the select column
                  // is stretched (table-fixed redistributes slack to widths).
                  <th scope="col" className="sticky top-0 z-10 border-b border-r border-border bg-background px-3 py-2 text-left">
                    <input
                      ref={selectAllRef}
                      type="checkbox"
                      aria-label="Select all visible rows"
                      checked={allSelected}
                      onChange={toggleSelectAll}
                      className="h-3.5 w-3.5 rounded border-border text-foreground focus:ring-focus-ring"
                    />
                  </th>
                )}
              {visibleColumns.map((col, colIdx) => {
                // Client mode: always sortable (unless the page opts out). Server
                // mode: only when the parent wired onSortChange — otherwise sorting
                // one page client-side would be misleading.
                const serverSortable = !serverMode || !!serverPagination?.onSortChange;
                const sortable = col.sortable !== false && serverSortable;
                const active = serverMode
                  ? (serverPagination?.sort?.key === col.key ? serverPagination.sort.dir : null)
                  : (sortKey === col.key && prefs.sort ? prefs.sort.dir : null);
                return (
                  <ColumnHeader
                    key={col.key}
                    col={col}
                    isLast={colIdx === visibleColumns.length - 1}
                    sortable={sortable}
                    activeDir={active}
                    onSortClick={() => {
                      if (serverMode && serverPagination?.onSortChange) {
                        // Same 3-state cycle as client mode: none → asc → desc → off.
                        const cur = serverPagination.sort;
                        serverPagination.onSortChange(
                          !cur || cur.key !== col.key
                            ? { key: col.key, dir: 'asc' }
                            : cur.dir === 'asc'
                              ? { key: col.key, dir: 'desc' }
                              : null
                        );
                      } else {
                        cycleSort(col.key);
                      }
                    }}
                    onResizeStart={startResize}
                  />
                );
              })}
            </tr>
              {showFilters && !serverMode && (
                <tr className="bg-card">
                  {/* top-[37px] = header row height (py-2 + 20px line-height +
                      1px border) — keeps the filter inputs pinned directly
                      under the header with no gap or overlap. */}
                  {selectable && <td className="sticky top-[37px] z-10 border-b border-r border-border bg-card" />}
                  {visibleColumns.map((col) => (
                    <td key={col.key} className="sticky top-[37px] z-10 border-b border-r border-border bg-card px-2 py-1 last:border-r-0">
                      {col.filterable !== false ? (
                        <input
                          type="text"
                          value={colFilters[col.key] ?? ''}
                          onChange={(e) => setColFilters((f) => ({ ...f, [col.key]: e.target.value }))}
                          placeholder={`Filter ${col.header.toLowerCase()}`}
                          aria-label={`Filter by ${col.header}`}
                          className="w-full rounded border border-strong px-1.5 py-0.5 text-xs text-secondary focus:border-focus-ring focus:outline-none"
                        />
                      ) : (
                        <span />
                      )}
                    </td>
                  ))}
                </tr>
              )}
              {/* Server-mode filter row — same sticky placement; only columns the
                  page marked `serverFilter` get an input, values commit to the API. */}
              {showFilters && hasServerFilters && (
                <tr className="bg-card">
                  {expandable && <td className="sticky top-[37px] z-10 border-b border-r border-border bg-card" />}
                  {selectable && <td className="sticky top-[37px] z-10 border-b border-r border-border bg-card" />}
                  {visibleColumns.map((col) => (
                    <td key={col.key} className="sticky top-[37px] z-10 border-b border-r border-border bg-card px-2 py-1 last:border-r-0">
                      {col.serverFilter === true ? (
                        <input
                          type="text"
                          value={serverFilterDrafts[col.key] ?? ''}
                          onChange={(e) => updateServerFilter(col.key, e.target.value)}
                          placeholder={`Filter ${col.header.toLowerCase()}`}
                          aria-label={`Filter by ${col.header} (applied on the server)`}
                          className="w-full rounded border border-strong px-1.5 py-0.5 text-xs text-secondary focus:border-focus-ring focus:outline-none"
                        />
                      ) : (
                        <span />
                      )}
                    </td>
                  ))}
                </tr>
              )}
          </thead>
          <tbody
            className="divide-y divide-border"
            onMouseLeave={() => onRowHover?.(null)}
          >
            {viewRows.map((row) => {
              const key = rowKey(row);
              const detail = renderRowDetail ? renderRowDetail(row) : null;
              // Expandable rows: children are computed per visible parent (cheap —
              // the page's childrenOf is a Map lookup). Expansion state survives
              // search/sort because it is keyed by rowKey. Children can nest
              // recursively — each child with its own children gets a chevron too.
              const children = expandable ? expandable.childrenOf(row) : [];
              const expanded = expandedKeys.has(key);
              return (
                <Fragment key={key}>
                  <tr
                    className={clsx('hover:bg-background', selectable && selectedKeys.has(key) && 'bg-info/40', rowClassName?.(row), onRowClick && 'cursor-pointer')}
                    onClick={onRowClick ? () => onRowClick(row) : undefined}
                    onMouseEnter={() => onRowHover?.(row)}
                  >
                    {selectable && (
                      <td className="px-3 py-2">
                        <input
                          type="checkbox"
                          aria-label={`Select row ${key}`}
                          checked={selectedKeys.has(key)}
                          onChange={() => toggleRow(key)}
                          className="h-3.5 w-3.5 rounded border-border text-foreground focus:ring-focus-ring"
                        />
                      </td>
                    )}
                    {visibleColumns.map((col, colIdx) => {
                      const content = col.render ? col.render(row) : String((row as Record<string, unknown>)[col.key] ?? '');
                      // Tree-style expansion: the FIRST visible column's cell
                      // leads with the row's tree node (chevron or spacer), so
                      // it staircases with depth — no dedicated chevron column.
                      if (expandable && colIdx === 0) {
                        return (
                          <td key={col.key} className="overflow-hidden px-4 py-2 text-secondary">
                            <span className="flex items-center gap-1.5">
                              <TreeToggle
                                level={0}
                                hasChildren={children.length > 0}
                                expanded={expanded}
                                onToggle={() => setExpandedKeys((prev) => {
                                  const next = new Set(prev);
                                  if (next.has(key)) next.delete(key); else next.add(key);
                                  return next;
                                })}
                                childCount={children.length}
                              />
                              <span className="min-w-0">{content}</span>
                            </span>
                          </td>
                        );
                      }
                      return (
                        <td key={col.key} className="overflow-hidden px-4 py-2 text-secondary">
                          {content}
                        </td>
                      );
                    })}
                  </tr>
                  {/* Expanded children — each is a full <tr> built from the same
                      visible columns (see renderChildRows), so it stays aligned
                      with the header. Children nest recursively: a child with its
                      own children gets a chevron and renders ITS children below. */}
                  {expanded && expandable && renderChildRows(row, key, 0)}
                  {/* Full-width detail row directly under the data row. */}
                  {detail !== null && detail !== undefined && (
                    <tr className="bg-background/70">
                      <td colSpan={visibleColumns.length + (selectable ? 1 : 0)} className="px-4 py-2 text-xs text-secondary">
                        {detail}
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </table>
        </SortableContext>
        </DndContext>
        </div>
      )}

      {/* Pager footer — server-pagination mode only. Rendered on TOTAL (not page
          length) so an out-of-range/empty page still shows where the user is. */}
      {serverPagination && serverPagination.total > 0 && (() => {
        const allMode = serverPagination.pageSize === 0; // "All" — one unpaginated response
        const totalPages = Math.max(1, Math.ceil(serverPagination.total / Math.max(1, serverPagination.pageSize)));
        const start = allMode ? 1 : (serverPagination.page - 1) * serverPagination.pageSize + 1;
        const end = allMode ? serverPagination.total : Math.min(serverPagination.total, serverPagination.page * serverPagination.pageSize);
        return (
          <div className="flex shrink-0 flex-wrap items-center justify-between gap-2 border-t border-border px-3 py-1.5 text-xs text-muted-foreground">
            {/* aria-live: page changes announce the new range to screen readers. */}
            <span aria-live="polite">
              Showing {start.toLocaleString()}–{end.toLocaleString()} of {serverPagination.total.toLocaleString()}
            </span>
            <div className="flex items-center gap-2">
              {serverPagination.onPageSizeChange && (
                <select
                  value={serverPagination.pageSize}
                  onChange={(e) => serverPagination.onPageSizeChange?.(Number(e.target.value))}
                  aria-label="Rows per page"
                  className="rounded-md border border-strong bg-transparent px-1.5 py-0.5 text-xs text-secondary focus:border-focus-ring focus:outline-none"
                >
                  {(serverPagination.pageSizeOptions ?? [...tablePageSizeOptions, ALL_PAGES]).map((n) => (
                    <option key={n} value={n}>{n === 0 ? 'All' : n}</option>
                  ))}
                </select>
              )}
              {!allMode && (<>
                <button
                  type="button"
                  disabled={serverPagination.page <= 1}
                  onClick={() => serverPagination.onPageChange(serverPagination.page - 1)}
                  aria-label="Previous page"
                  className="flex h-6 w-6 items-center justify-center rounded border border-border text-secondary hover:bg-background disabled:cursor-not-allowed disabled:opacity-40"
                >
                  <ChevronLeft className="h-3.5 w-3.5" />
                </button>
                <span>{serverPagination.page} / {totalPages.toLocaleString()}</span>
                <button
                  type="button"
                  disabled={serverPagination.page >= totalPages}
                  onClick={() => serverPagination.onPageChange(serverPagination.page + 1)}
                  aria-label="Next page"
                  className="flex h-6 w-6 items-center justify-center rounded border border-border text-secondary hover:bg-background disabled:cursor-not-allowed disabled:opacity-40"
                >
                  <ChevronRight className="h-3.5 w-3.5" />
                </button>
              </>)}
            </div>
          </div>
        );
      })()}
    </div>
  );
}
