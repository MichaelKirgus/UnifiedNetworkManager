/**
 * rejectBurst — pure decision logic for the RADIUS reject-burst alert
 * (workers/radiusMonitor.ts, job 5).
 *
 * The per-reject audit (job 2) dedupes per username with a 15-min re-fire
 * window, so a client that fails over and over bells once — and EAP-TLS
 * failures often carry NO username at all (the identity is only extracted
 * after the client cert validates). The burst job therefore aggregates
 * radpostauth rejects per CLIENT (MAC-keyed, username fallback) inside a
 * rolling window and alerts once a client crosses the configured threshold.
 *
 * Everything that can be decided without a database lives here: settings
 * parsing (defaults + clamping — the worker reads the values live as strings
 * from the settings store), the client-key derivation (mirrors the SQL CASE
 * in the worker's aggregation query EXACTLY — both sides are pinned by
 * rejectBurst.test.ts / workers/radiusMonitor.rejectBurst.test.ts), and the
 * stale-key diff used to resolve burst notifications whose condition cleared.
 */

/** Defaults when a setting is unset/unreadable (also the descriptor defaults). */
export const REJECT_BURST_DEFAULTS = { enabled: true, threshold: 5, windowMinutes: 60 } as const;

/** Clamp range — matches the descriptor min/max so UI and worker agree. */
export const REJECT_BURST_LIMITS = {
  threshold: { min: 2, max: 1000 },
  windowMinutes: { min: 5, max: 1440 },
} as const;

export interface RejectBurstSettings {
  enabled: boolean;
  threshold: number;
  windowMinutes: number;
}

/**
 * Parse raw settings-store values (stringly typed — getEffectiveSettingValue
 * returns strings; env overrides likewise). Missing/garbage → default;
 * out-of-range → clamped. Never returns NaN.
 */
export function parseRejectBurstSettings(raw: {
  enabled?: unknown;
  threshold?: unknown;
  windowMinutes?: unknown;
}): RejectBurstSettings {
  return {
    // Same read pattern as radiusEnabled: only the literal false disables.
    enabled: raw.enabled === undefined ? REJECT_BURST_DEFAULTS.enabled : String(raw.enabled) !== 'false',
    threshold: clampInt(raw.threshold, REJECT_BURST_DEFAULTS.threshold, REJECT_BURST_LIMITS.threshold),
    windowMinutes: clampInt(raw.windowMinutes, REJECT_BURST_DEFAULTS.windowMinutes, REJECT_BURST_LIMITS.windowMinutes),
  };
}

function clampInt(value: unknown, fallback: number, limits: { min: number; max: number }): number {
  if (value === undefined || value === null) return fallback;
  const text = String(value).trim();
  if (text === '') return fallback;
  const n = Number(text);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(limits.max, Math.max(limits.min, Math.floor(n)));
}

/**
 * Derive a burst-grouping client key from a radpostauth row's identifiers.
 * MUST stay in sync with the SQL CASE in the worker's aggregation query (both
 * sides pinned by tests): a non-empty callingstationid wins (EAP-TLS rejects
 * often lack a username), else a non-empty username, else the row is not
 * attributable and gets no key.
 */
export function burstClientKey(
  callingStationId: string | null | undefined,
  username: string | null | undefined,
): string | null {
  const mac = callingStationId?.trim();
  if (mac) return `mac:${mac.toLowerCase()}`;
  const user = username?.trim();
  if (user) return `user:${user.toLowerCase()}`;
  return null;
}

/**
 * Open burst-notification dedupeKeys that are no longer in the current burst
 * set — the resolve list. An empty current set (alert disabled, worker just
 * restarted, no bursts) resolves everything open: the worker's DB query is
 * the source of truth, never in-memory state.
 */
export function staleBurstKeys(current: Set<string>, open: string[]): string[] {
  return open.filter((key) => !current.has(key));
}