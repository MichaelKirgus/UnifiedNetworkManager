/**
 * Shared `ids` body parsing for the bulk endpoints (bulk delete / update /
 * execute / unschedule / regenerate). Eleven route handlers previously
 * re-implemented this identical guard block verbatim — one owner now.
 *
 * Semantics are preserved EXACTLY from the inline copies:
 *  - only `body.ids` arrays are considered; every other shape yields [].
 *  - entries are kept only when they are non-empty strings (no trimming, no
 *    dedupe — callers dedupe separately with `new Set(ids)` where they
 *    already did, and the "missing ids" reports use the raw filtered list).
 *  - empty result → the per-resource "non-empty array" message.
 *  - more than `max` (default 5000) → the per-action cap message.
 *
 * The messages differ per call site only by the resource label ("site ids",
 * "plan ids", …) and the bulk action word (delete/update/execute/…), so both
 * are parameters; every migrated site passes the exact strings it used.
 */

export interface BulkIdsResult {
  /** Filtered non-empty string ids, in request order (duplicates kept). */
  ids?: string[];
  /** Error message to respond with (400) — set when ids is absent. */
  error?: string;
}

/**
 * Parse + validate the `ids` field of a bulk-request body.
 *
 * @param body   request body (anything; only `.ids` is read)
 * @param label  resource label for the empty error, e.g. "site" →
 *               `"ids" must be a non-empty array of site ids`
 * @param action action word for the cap error, e.g. "delete" →
 *               `At most 5000 ids per bulk delete`
 * @param max    inclusive id cap (default 5000, as every site used)
 */
export function parseBulkIds(body: unknown, label: string, action: string, max = 5000): BulkIdsResult {
  const b = (body ?? {}) as { ids?: unknown };
  const ids = Array.isArray(b.ids) ? (b.ids as unknown[]).filter((x): x is string => typeof x === 'string' && !!x) : [];
  if (ids.length === 0) {
    return { error: `"ids" must be a non-empty array of ${label} ids` };
  }
  if (ids.length > max) {
    return { error: `At most ${max} ids per bulk ${action}` };
  }
  return { ids };
}
