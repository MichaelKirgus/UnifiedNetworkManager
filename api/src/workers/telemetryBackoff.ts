/**
 * Failure backoff for the telemetry poll scheduler.
 *
 * Why this exists: before this module, a device that was unreachable was
 * re-polled at exactly the same rate as a healthy one (one full plugin round-trip
 * per metrics window, forever). Every failed Shelly detection re-ran its whole
 * probe chain with multi-second timeouts and shipped an error log row to Postgres
 * on top — so N dead devices produced N× the steady-state load of N healthy ones,
 * unbounded by fleet size. A partitioned VLAN could therefore saturate the API,
 * the plugin containers and the database indefinitely (self-DDoS).
 *
 * The scheduler now tracks consecutive unreachable polls per assignment and
 * doubles the delay up to a configured cap; one successful poll resets it.
 * These helpers are pure so they can be unit-tested without the worker's
 * import graph (db, notifications, …).
 */

/** Built-in fallback when no setting value is stored yet — keep in sync with the descriptor default in systemSettings.ts. */
export const DEFAULT_FAILURE_BACKOFF_CAP_MS = 10 * 60_000; // 10 min
/** Hard ceiling for the cap setting (matches the descriptor max). */
export const MAX_FAILURE_BACKOFF_CAP_MS = 3_600_000; // 1 h
/** Streak saturates here: window × 2^16 is beyond any legal cap, and 2^16 keeps the exponent cheap. */
const MAX_STREAK_EXPONENT = 16;

/**
 * Backoff target for a poll that just failed with `streak` consecutive
 * unreachable outcomes: `windowMs × 2^streak`, clamped so it is never below
 * the normal window and (when `capMs ≥ windowMs`) never above the cap.
 *
 * - The floor is the normal window, so backoff never makes polling FASTER than
 *   the healthy rate (a cap set below the window effectively disables it).
 * - `streak` ≤ 0 returns the plain window (nothing failed yet).
 */
export function computeFailureBackoffDelay(windowMs: number, streak: number, capMs: number): number {
  const w = Math.max(0, windowMs);
  if (streak <= 0) return w;
  const grown = w * 2 ** Math.min(Math.max(streak, 1), MAX_STREAK_EXPONENT);
  return Math.max(w, Math.min(capMs, grown));
}

/**
 * Coerce a possibly-invalid stored setting value into a legal cap (ms).
 * Invalid/negative values fall back to the built-in default; values above the
 * ceiling are clamped. A valid `0` is preserved — it means "backoff disabled".
 */
export function normalizeFailureBackoffCap(raw: unknown): number {
  const n = typeof raw === 'number' ? raw : Number(raw);
  if (!Number.isFinite(n) || n < 0) return DEFAULT_FAILURE_BACKOFF_CAP_MS;
  return Math.min(Math.floor(n), MAX_FAILURE_BACKOFF_CAP_MS);
}
