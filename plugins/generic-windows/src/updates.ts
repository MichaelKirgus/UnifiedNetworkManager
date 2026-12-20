/**
 * Windows Update row builder + per-device cache.
 *
 * The WUA search takes ~80 s on the reference VM — it must NEVER run on the
 * fast poll. index.ts triggers it fire-and-forget (background) and this module
 * serves the cached rows:
 *   - null  → key omitted from /monitoring (search never finished / failed —
 *             NOT authoritative, ingestion keeps previous rows)
 *   - []    → authoritative "no updates pending" (ingestion wipes stale rows)
 */

import type { UpdateRow } from '@unm/plugin-sdk';
import type { WuaUpdate } from './types';

export const UPDATE_ACTION_ID = 'windows.update.install';

/**
 * Map WUA search results to SDK UpdateRow contract.
 * - kind 'os-package' (the Updates page ingests Windows Updates as os-package rows)
 * - name = KB ID when the catalog entry carries one (stable, sortable), else title
 * - applyInput carries the IUpdate.Identity — the install action's handle
 * - available: true always (the search returns IsInstalled=0 only; available:false
 *   rows are dropped at ingestion anyway)
 * - branch carries the channel (single 'windows-update' channel for now)
 */
export function wuaRowsToUpdates(rows: WuaUpdate[]): UpdateRow[] {
  return rows.map((u) => {
    const kbFirst = (u.kb.split(',')[0] ?? '').trim();
    const name = kbFirst ? `KB${kbFirst}` : u.title.slice(0, 100) || u.id;
    return {
      kind: 'os-package',
      name,
      currentVersion: null,
      latestVersion: kbFirst ? `KB${kbFirst}` : u.title.slice(0, 100) || u.id,
      available: true,
      applyActionId: UPDATE_ACTION_ID,
      applyInput: { updateIds: [u.id] },
      rebootRequired: u.reboot,
      branch: 'windows-update',
    };
  });
}

// ---------------------------------------------------------------------------
// Per-device cache (host:port key)
// ---------------------------------------------------------------------------

interface Entry {
  /** null = never successfully searched (omit the key); rows = authoritative. */
  rows: UpdateRow[] | null;
  searchedAt: number;
  searching: boolean;
  lastError?: string;
}

const cache = new Map<string, Entry>();

/** Cached rows for serving: null = omit, otherwise authoritative. */
export function getUpdateRows(hostKey: string): UpdateRow[] | null {
  const e = cache.get(hostKey);
  return e ? e.rows : null;
}

export function getUpdateSearchState(hostKey: string): { searching: boolean; lastError?: string; searchedAt: number } | null {
  const e = cache.get(hostKey);
  return e ? { searching: e.searching, lastError: e.lastError, searchedAt: e.searchedAt } : null;
}

/** Claim the search slot. Returns false when a search is already running. */
export function markSearching(hostKey: string): boolean {
  const e = cache.get(hostKey);
  if (e?.searching) return false;
  cache.set(hostKey, { rows: e?.rows ?? null, searchedAt: e?.searchedAt ?? 0, searching: true });
  return true;
}

/** Finish a background search. rows=null + error = keep previous rows, log error. */
export function finishSearch(hostKey: string, rows: UpdateRow[] | null, error?: string): void {
  const e = cache.get(hostKey);
  cache.set(hostKey, {
    rows: rows ?? e?.rows ?? null,
    searchedAt: Date.now(),
    searching: false,
    lastError: error,
  });
}

/** True when the cache is missing or older than the interval. */
export function shouldSearch(hostKey: string, intervalMs: number): boolean {
  const e = cache.get(hostKey);
  if (!e) return true;
  return Date.now() - e.searchedAt > intervalMs;
}