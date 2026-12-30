/**
 * Reconnect helpers for the SSH console session (plan 2026-12-28-console-robustness).
 *
 * Pure functions — no DOM, no timers — so the reconnect loop's arithmetic is
 * unit-testable in isolation (see reconnect.test.ts).
 */

export interface BackoffOptions {
  /** First-attempt delay (default 1000 ms). */
  baseMs?: number;
  /** Ceiling for the exponential ladder (default 15 s). */
  capMs?: number;
  /** Random spread as a fraction of the raw delay (default 0.25 → ±25 %). */
  jitter?: number;
}

/**
 * Exponential backoff delay for reconnect attempt `attempts` (1-based;
 * values < 1 clamp to 1). Capped at `capMs`, with uniform ±`jitter` spread
 * so many consoles reconnecting after a shared outage don't re-mint in lockstep.
 */
export function nextBackoffMs(attempt: number, opts: BackoffOptions = {}): number {
  const baseMs = opts.baseMs ?? 1000;
  const capMs = opts.capMs ?? 15_000;
  const jitter = opts.jitter ?? 0.25;
  const a = Math.max(1, Math.floor(attempt));
  const raw = Math.min(baseMs * 2 ** (a - 1), capMs);
  const spread = raw * jitter;
  return Math.round(raw - spread + Math.random() * 2 * spread);
}

/**
 * True when a WebSocket close code means "unexpected drop" (network/server
 * gone) rather than a clean session end (1000 = normal closure).
 */
export function isUnexpectedWsClose(code: number): boolean {
  return code !== 1000;
}