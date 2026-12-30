import { pollUntil } from '@unm/plugin-sdk';

/**
 * Shared post-write verification primitives for OPNsense staged-config actions.
 *
 * Mirrors the invariants established for the firewall family (PR #374):
 *   - A failed search read is NEVER treated as "state absent" — absence requires
 *     an affirmative `ok` read, so an API error can never fake verification.
 *   - Every poll is bounded (VERIFY_OPTS); there is no sleep-then-hope.
 *   - `verified: true` is reported only after an affirmative re-read confirms the
 *     change landed; a confirmed no-op / already-in-desired-state also confirms.
 *
 * `firewall.ts` keeps its own file-local copies (verified and tested); this module
 * is the shared surface for the remaining action families (dhcp, routes,
 * trafficshaper, dns, ipsec, openvpn, interfaces, services, wireguard, system).
 * Each family supplies its own `search` thunk (the family's list endpoint) and,
 * where the response carries no usable uuid, an identifying-field predicate.
 */

/** Bounded re-read window. Staged config writes are synchronous — the first
 *  probe normally confirms; the window only absorbs transient read errors. */
export const VERIFY_OPTS = { timeoutMs: 10_000, intervalMs: 1_000 };

/** Minimal shape of an OPNsense API result, as consumed by the helpers below. */
export type SearchResult = { ok: boolean; status?: number; data: unknown };

export function dataOf(res: SearchResult): Record<string, unknown> | undefined {
  return res.ok && res.data !== null && typeof res.data === 'object'
    ? (res.data as Record<string, unknown>)
    : undefined;
}

/** Extracts the rows[] array from a search response. */
export function rowsOf(res: SearchResult): Record<string, unknown>[] {
  const d = dataOf(res);
  return Array.isArray(d?.['rows']) ? (d!['rows'] as Record<string, unknown>[]) : [];
}

/** Finds a row by uuid, falling back to `id` for endpoints that key rows by id
 *  (e.g. Kea subnet/reservation recordsets). */
export function findRow(rows: Record<string, unknown>[], uuid: string): Record<string, unknown> | null {
  return rows.find((r) => String(r['uuid'] ?? r['id'] ?? '') === uuid) ?? null;
}

/** True when every non-empty written key matches the row (string-normalized).
 *  Empty/undefined written values are skipped — they were not written. */
export function matchesWritten(row: Record<string, unknown>, written: Record<string, unknown>): boolean {
  return Object.entries(written).every(([k, v]) => {
    if (v === undefined || v === null || v === '') return true;
    return String(row[k] ?? '') === String(v);
  });
}

/** Bounded confirm: a row matching `uuid` exists AND its written fields match.
 *  `search` re-reads the family's list; a failed read yields false (not done),
 *  never "absent". */
export function confirmWritten(
  search: () => Promise<SearchResult>,
  uuid: string,
  written?: Record<string, unknown>,
) {
  return pollUntil(
    async () => {
      const res = await search();
      if (!res.ok) return false;
      const row = findRow(rowsOf(res), uuid);
      return row !== null && (written ? matchesWritten(row, written) : true);
    },
    (confirmed) => confirmed,
    VERIFY_OPTS,
  );
}

/** Bounded confirm: a row matching `uuid` is ABSENT. Requires an affirmative ok
 *  search — a failed read returns false (not "absent"). */
export function confirmAbsent(search: () => Promise<SearchResult>, uuid: string) {
  return pollUntil(
    async () => {
      const res = await search();
      if (!res.ok) return false;
      return findRow(rowsOf(res), uuid) === null;
    },
    (confirmed) => confirmed,
    VERIFY_OPTS,
  );
}

/** Bounded confirm: SOME row satisfies `predicate`. Used when the write response
 *  carries no usable uuid and the row is identified by field values instead. */
export function confirmByMatch(
  search: () => Promise<SearchResult>,
  predicate: (row: Record<string, unknown>) => boolean,
) {
  return pollUntil(
    async () => {
      const res = await search();
      if (!res.ok) return false;
      return rowsOf(res).some(predicate);
    },
    (confirmed) => confirmed,
    VERIFY_OPTS,
  );
}

/** Bounded confirm: NO row satisfies `predicate` (absence by identifying field).
 *  A failed read returns false (not "absent"). */
export function confirmNoMatch(
  search: () => Promise<SearchResult>,
  predicate: (row: Record<string, unknown>) => boolean,
) {
  return pollUntil(
    async () => {
      const res = await search();
      if (!res.ok) return false;
      return !rowsOf(res).some(predicate);
    },
    (confirmed) => confirmed,
    VERIFY_OPTS,
  );
}

/** Maps rows to their uuid/id set. null is the caller's signal for a failed read
 *  (the rows provider returns null); this never returns null itself. */
export function snapshotUuids(rows: Record<string, unknown>[]): string[] {
  return rows.map((r) => String(r['uuid'] ?? r['id'] ?? '')).filter(Boolean);
}

/** Order-independent uuid-set equality: an apply confirms the row SET is
 *  unchanged, not its ordering — a concurrent reorder must not fail a plan. */
export function sameUuidSet(a: string[], b: string[]): boolean {
  return [...a].sort().join('\u0001') === [...b].sort().join('\u0001');
}