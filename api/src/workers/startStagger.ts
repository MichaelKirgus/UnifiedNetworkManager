import { getEffectiveValues } from '../systemSettings';

/**
 * Rolling start for leader workers (v0.19.5).
 *
 * At boot every leader worker acquires its advisory lock within the same few
 * seconds and fires its FIRST beat immediately — ~27 first beats hit Postgres
 * at t≈0 (geoip discovery + backfill, flows rollup, reverse-DNS write-back,
 * flow-security baseline scans, …). That boot burst is exactly the load shape
 * that stalled postgres in the v0.19.x incident, even though every individual
 * statement is now guarded.
 *
 * `initialStartDelay()` spreads those starts: each worker waits a random
 * duration in [0, window) before its first beat, so starts roll out over the
 * window instead of bursting (the same idea as the telemetry poll-deadline
 * stagger). The window is the `workerStartStaggerMs` setting (default 30 s —
 * one worker start per second on average with ~27 workers); 0 disables the
 * stagger and restores the legacy t=0 burst. Missing/invalid values fall back
 * to the built-in default, so the spread can never be accidentally removed by
 * a bad setting value (only by explicitly storing 0).
 */

/** Built-in default window (ms) — keep in sync with systemSettings.ts. */
export const DEFAULT_START_STAGGER_MS = 30_000;

/**
 * Resolves after a random delay in [0, windowMs). `windowMs` comes from the
 * `workerStartStaggerMs` setting; a settings read failure or an invalid value
 * falls back to {@link DEFAULT_START_STAGGER_MS}. A window of 0 resolves
 * immediately (stagger disabled). Never throws.
 */
export async function initialStartDelay(): Promise<void> {
  let windowMs = DEFAULT_START_STAGGER_MS;
  try {
    const values = await getEffectiveValues();
    // Explicit 0 is a valid "disabled" value; absent/null/invalid fall back to
    // the built-in default (Number(null) === 0, so null must be excluded first).
    const stored = values?.workerStartStaggerMs;
    if (stored !== null && stored !== undefined) {
      const raw = Number(stored);
      if (Number.isFinite(raw) && raw >= 0) windowMs = Math.floor(raw);
    }
  } catch {
    // Settings unreadable (DB hiccup at boot) — keep the built-in default.
  }
  if (windowMs <= 0) return; // disabled by explicit setting
  const delayMs = Math.floor(Math.random() * windowMs);
  await new Promise((resolve) => setTimeout(resolve, delayMs));
}
