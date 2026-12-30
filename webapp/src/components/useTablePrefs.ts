import { useCallback, useEffect, useState } from 'react';

export interface TableSortState {
  key: string;
  dir: 'asc' | 'desc';
}

export interface TablePrefs {
  sort: TableSortState | null;
  hiddenKeys: string[];
  widths: Record<string, number>;
  /** Whether auto-refresh is enabled (tables with an `autoRefresh` prop). Defaults to true. */
  autoRefreshOn: boolean;
  /** True once the user has explicitly changed column visibility (or reset the
   * layout). Until then, columns a page marks `hiddenByDefault` are hidden on
   * top of any saved prefs — so new default-hidden columns apply for existing
   * users too. */
  visibilityTouched?: boolean;
  /** User-chosen column order (column keys, drag & drop). Absent or empty =
   * the page's prop order. Keys of columns the page no longer defines are
   * ignored; columns added later append after the saved ones (see
   * `orderColumnsByPref`). */
  columnOrder?: string[];
}

const DEFAULT_PREFS: TablePrefs = { sort: null, hiddenKeys: [], widths: {}, autoRefreshOn: true };

function storageKeyFor(storageKey?: string): string | null {
  return storageKey ? `unm:datatable:${storageKey}` : null;
}

function normalizeSort(value: unknown): TableSortState | null {
  if (!value || typeof value !== 'object') return null;
  const s = value as Record<string, unknown>;
  if (typeof s.key !== 'string' || (s.dir !== 'asc' && s.dir !== 'desc')) return null;
  return { key: s.key, dir: s.dir };
}

function normalizeHiddenKeys(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((k): k is string => typeof k === 'string') : [];
}

function normalizeWidths(value: unknown): Record<string, number> {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return {};
  const out: Record<string, number> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (typeof v === 'number' && Number.isFinite(v)) out[k] = v;
  }
  return out;
}

function normalizeColumnOrder(value: unknown): string[] | undefined {
  if (!Array.isArray(value)) return undefined;
  const out: string[] = [];
  const seen = new Set<string>();
  for (const k of value) {
    if (typeof k === 'string' && !seen.has(k)) {
      seen.add(k);
      out.push(k);
    }
  }
  return out.length > 0 ? out : undefined;
}

function loadPrefs(key: string | null): TablePrefs {
  if (!key) return DEFAULT_PREFS;
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw) return DEFAULT_PREFS;
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    return {
      sort: normalizeSort(parsed.sort),
      hiddenKeys: normalizeHiddenKeys(parsed.hiddenKeys),
      widths: normalizeWidths(parsed.widths),
      autoRefreshOn: parsed.autoRefreshOn !== false,
      visibilityTouched: parsed.visibilityTouched === true,
      columnOrder: normalizeColumnOrder(parsed.columnOrder),
    };
  } catch {
    return DEFAULT_PREFS;
  }
}

/**
 * Per-table layout preferences (sort state, hidden columns, column widths).
 * When a stable `storageKey` is provided the prefs are persisted to
 * localStorage under `unm:datatable:<key>` so each table keeps its own
 * layout across reloads. Without a key they live in memory only.
 *
 * Note: `storageKey` is expected to be stable for the lifetime of the
 * component (each page passes a constant string).
 */
export function useTablePrefs(storageKey?: string) {
  const key = storageKeyFor(storageKey);
  const [prefs, setPrefs] = useState<TablePrefs>(() => loadPrefs(key));

  useEffect(() => {
    if (!key) return;
    try {
      window.localStorage.setItem(key, JSON.stringify(prefs));
    } catch {
      // Storage may be unavailable (private mode / quota); prefs stay in memory.
    }
  }, [key, prefs]);

  const reset = useCallback(() => setPrefs(DEFAULT_PREFS), []);

  return { prefs, setPrefs, reset };
}

/** Orders columns by a saved key list: saved keys first (in saved order,
 * duplicates collapsed), then any column the page defines that the saved list
 * doesn't mention, in the page's own order — so columns a page adds AFTER the
 * user saved a layout still appear. Same rule the nav customizer syncs by. */
export function orderColumnsByPref<T extends { key: string }>(columns: T[], saved: string[] | undefined): T[] {
  if (!saved || saved.length === 0) return columns;
  const known = new Set(columns.map((c) => c.key));
  const kept: string[] = [];
  const seen = new Set<string>();
  for (const k of saved) {
    if (known.has(k) && !seen.has(k)) {
      seen.add(k);
      kept.push(k);
    }
  }
  const missing = columns.map((c) => c.key).filter((k) => !seen.has(k));
  const byKey = new Map(columns.map((c) => [c.key, c]));
  return [...kept, ...missing].map((k) => byKey.get(k) as T);
}

/** Places a new relative order of the VISIBLE columns back into the FULL column
 * order: hidden columns keep their slots; the visible columns fill the slots
 * they occupied, in their new order. `base` must be the current full order and
 * `visibleNext` a permutation of its visible subset. */
export function mergeColumnOrder(base: string[], visibleNext: string[]): string[] {
  const visibleSet = new Set(visibleNext);
  const slots: number[] = [];
  base.forEach((k, i) => {
    if (visibleSet.has(k)) slots.push(i);
  });
  const out = [...base];
  slots.forEach((slot, i) => {
    out[slot] = visibleNext[i];
  });
  return out;
}
