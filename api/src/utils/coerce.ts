/**
 * Small value-coercion helpers shared by the internal plugin ingest routes.
 *
 * Extracted from the repeated local `str`/`intOrNull` arrow consts in
 * routes/internal.ts (firewall-events, dns-queries, security-events). Bodies
 * are copied verbatim so every call site keeps its exact semantics:
 *
 * - trimStr: non-strings and blank-after-trim results are null; otherwise the
 *   trimmed value SLICED to maxLen (over-length inputs are truncated, never
 *   rejected).
 * - intInRange: numbers and numeric strings only; the value must be finite
 *   and within [min, max] (inclusive) and is truncated toward zero. Note the
 *   preserved original semantics: Number(null) === 0 and Number(true) === 1,
 *   so those coerce to 0/1 rather than null when within bounds.
 */

/** Trim a string value; null for non-strings and blank results; slice to maxLen. */
export function trimStr(v: unknown, maxLen?: number): string | null {
  if (typeof v !== 'string') return null;
  const t = v.trim();
  return t === '' ? null : t.slice(0, maxLen);
}

/** Coerce to a number; null unless finite and within [min, max]; truncated toward zero. */
export function intInRange(v: unknown, min: number, max: number): number | null {
  const n = typeof v === 'number' ? v : Number(v);
  return Number.isFinite(n) && n >= min && n <= max ? Math.trunc(n) : null;
}
