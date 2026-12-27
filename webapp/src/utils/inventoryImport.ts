/**
 * Shared helpers for the "Import from live inventory" wizards (documented
 * hosts + documented networks). `parseRangesText` and `RangeMode` were
 * byte-identical in both pages before the task-20d extraction and moved here
 * verbatim (GC2).
 *
 * NOTE (GC8): `PublicIpPolicy` was NOT moved — the two pages define divergent
 * unions ('skip-host' vs 'skip-network'), so each page keeps its own local
 * type. See task-20-report.md.
 */

/** Splits the ranges textarea into entries (one per line or comma). */
export function parseRangesText(text: string): string[] {
  return text.split(/[\n,]+/).map((s) => s.trim()).filter((s) => s.length > 0);
}

export type RangeMode = 'keep-all' | 'include-only' | 'exclude';
