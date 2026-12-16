/**
 * Pure formatters for the diagnostics panels (Task 3).
 *
 * Dependency-free by design — no imports, no React, no API types — so the
 * unit tests run in the plain node environment. Every numeric rendered by
 * DiagnosticResult.tsx goes through one of these helpers.
 */

/**
 * Wall-clock duration: sub-second values as whole milliseconds, one second
 * and above as one-decimal seconds. `undefined` (never measured) renders as
 * an em dash.
 */
export function formatDurationMs(ms: number | undefined): string {
  if (ms === undefined) return '—';
  if (ms < 1000) return `${ms} ms`;
  return `${(ms / 1000).toFixed(1)} s`;
}

/**
 * Latency in ms with one decimal. `null` (probe never answered) renders as
 * an em dash.
 */
export function formatLatencyMs(ms: number | null): string {
  if (ms === null) return '—';
  return `${ms.toFixed(1)} ms`;
}

/**
 * Byte count, 1024-based: whole bytes below 1 KB, one decimal for KB and
 * above (B / KB / MB / GB).
 */
export function formatByteCount(n: number): string {
  if (n < 1024) return `${n} B`;
  const units = ['KB', 'MB', 'GB'] as const;
  let value = n / 1024;
  let unit = 0;
  while (value >= 1024 && unit < units.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return `${value.toFixed(1)} ${units[unit]}`;
}

/**
 * Display labels for the four diagnostics run statuses — consumed by
 * RunStatusBadge (history rows) and the panels.
 */
export const STATUS_LABELS: Record<'ok' | 'error' | 'timeout' | 'rejected', string> = {
  ok: 'OK',
  error: 'Error',
  timeout: 'Timeout',
  rejected: 'Rejected',
};
