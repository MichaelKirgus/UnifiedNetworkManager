/**
 * Device-health check catalog rules — per-device × per-plugin overrides for
 * plugin-reported health conditions (design: device-health-catalog §4).
 * Muted conditions stay stored, counted and visible-as-muted (muted-but-
 * visible); they just stop driving device status, notifications and
 * automations.
 *
 * This module is the SINGLE SOURCE OF TRUTH for device-health rule semantics:
 *  - parseHealthCheckDescriptors / parseHealthCheckResults — defensive
 *    parsers for the plugin-declared catalog (plugins.healthChecks JSON) and
 *    the per-check results (/monitoring checks[]): malformed entries are
 *    DROPPED, never thrown (house precedent: applications/health.ts
 *    parseHealthChecks).
 *  - validateOverrideInput — route-layer validation (pure).
 *  - globToRegExp / matchOverride — the matcher, used by BOTH the Health-tab
 *    read path and the telemetry worker's derivation chokepoint. No SQL-side
 *    pattern matching anywhere — one matcher, no divergence.
 *  - applyOverrides — the pure transform applied before status derivation:
 *    muted conditions drop out of the health computation, severity overrides
 *    re-grade, and reachability is untouchable (flagged decision 3).
 *
 * Import direction rule: workers/telemetry.ts and routes/deviceHealth.ts
 * import THIS module; this module must never runtime-import from them (cycle).
 * It is pure and DB-free — zero imports. The structural mirror types below
 * (ReasonLike, HealthCheckDescriptorShape, HealthCheckResultShape) mirror
 * @unm/plugin-sdk (HealthReason, HealthCheckDescriptor, HealthCheckResult);
 * the API does not import SDK types at runtime (house precedent:
 * applications/health.ts handles SDK types type-only).
 */

/** Structural mirror of HealthReason (@unm/plugin-sdk) — keep in sync. */
export interface ReasonLike {
  severity: 'warning' | 'critical';
  message: string;
  /** Binds the reason to a catalog check id; absent = uncategorized. */
  checkId?: string;
}

/** Structural mirror of HealthCheckDescriptor (@unm/plugin-sdk) — keep in sync. */
export interface HealthCheckDescriptorShape {
  /** Stable id — the identity overrides bind to. */
  id: string;
  label: string;
  description?: string;
  /** Severity this condition carries by default (plugin-declared). */
  defaultSeverity: 'warning' | 'critical';
  /** Optional display grouping inside the plugin's section. */
  group?: string;
}

/** Structural mirror of HealthCheckResult (@unm/plugin-sdk) — keep in sync. */
export interface HealthCheckResultShape {
  /** MUST match a catalog descriptor id; unknown ids are TOLERATED. */
  id: string;
  status: 'ok' | 'warning' | 'critical' | 'unknown';
  /** Short human-readable detail for this observation. */
  message?: string;
}

/** One override rule (device_health_overrides row shape). */
export interface OverrideRule {
  id: string;
  deviceId: string;
  pluginId: string;
  /** Bound catalog check; null = not check-bound. */
  checkId: string | null;
  /** Wildcard glob (`*`) over the reason message; null = none. */
  matchPattern: string | null;
  action: 'ignore' | 'severity';
  /** Required when action = severity; ignored when action = ignore. */
  severityOverride: 'warning' | 'critical' | null;
  enabled: boolean;
  note: string;
  createdAt: string;
  updatedAt: string;
}

/** Normalized override input (post-validateOverrideInput). */
export interface NormalizedOverrideInput {
  pluginId: string;
  checkId: string | null;
  matchPattern: string | null;
  action: 'ignore' | 'severity';
  severityOverride: 'warning' | 'critical' | null;
  enabled: boolean;
  note: string;
}

export type OverrideValidation =
  | { ok: true; value: NormalizedOverrideInput }
  | { ok: false; error: string };

/** One assignment's poll outcome as fed to applyOverrides. */
export interface HealthOutcome {
  reachable: boolean;
  health: string;
  healthReasons: ReasonLike[];
}

export interface ApplyOverridesResult {
  health: string;
  reasons: ReasonLike[];
  muted: (ReasonLike & { overrideId: string })[];
}

/** Catalog/results caps — a runaway plugin payload must never blow up a poll. */
const MAX_ENTRIES = 40;

const SEVERITIES: ReadonlySet<string> = new Set(['warning', 'critical']);
const RESULT_STATUSES: ReadonlySet<string> = new Set(['ok', 'warning', 'critical', 'unknown']);

/** Accepts an array or a JSON-array string (the plugins.healthChecks column); anything else → []. */
function asArray(raw: unknown): unknown[] {
  if (Array.isArray(raw)) return raw;
  if (typeof raw === 'string') {
    try {
      const parsed = JSON.parse(raw);
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }
  return [];
}

/**
 * Defensive parse of a plugin's declared health-check catalog. Malformed
 * entries are DROPPED (never thrown into the caller); malformed optional
 * fields are ignored (the entry survives without them). Duplicate ids
 * collapse first-wins; capped at MAX_ENTRIES.
 */
export function parseHealthCheckDescriptors(raw: unknown): HealthCheckDescriptorShape[] {
  const out: HealthCheckDescriptorShape[] = [];
  const seen = new Set<string>();
  for (const entry of asArray(raw)) {
    if (out.length >= MAX_ENTRIES) break;
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
    const e = entry as Record<string, unknown>;
    if (typeof e.id !== 'string' || e.id === '') continue;
    if (typeof e.label !== 'string' || e.label === '') continue;
    if (typeof e.defaultSeverity !== 'string' || !SEVERITIES.has(e.defaultSeverity)) continue;
    if (seen.has(e.id)) continue;
    seen.add(e.id);
    const d: HealthCheckDescriptorShape = {
      id: e.id,
      label: e.label,
      defaultSeverity: e.defaultSeverity as 'warning' | 'critical',
    };
    if (typeof e.description === 'string') d.description = e.description;
    if (typeof e.group === 'string') d.group = e.group;
    out.push(d);
  }
  return out;
}

/**
 * Defensive parse of /monitoring checks[]. Malformed entries are DROPPED;
 * capped at MAX_ENTRIES. Ids NOT present in any catalog are TOLERATED —
 * a stale plugin catalog must never blind a real condition (the entry
 * still surfaces, and pattern/plugin-wide rules can still target it).
 */
export function parseHealthCheckResults(raw: unknown): HealthCheckResultShape[] {
  const out: HealthCheckResultShape[] = [];
  for (const entry of asArray(raw)) {
    if (out.length >= MAX_ENTRIES) break;
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
    const e = entry as Record<string, unknown>;
    if (typeof e.id !== 'string' || e.id === '') continue;
    if (typeof e.status !== 'string' || !RESULT_STATUSES.has(e.status)) continue;
    const r: HealthCheckResultShape = { id: e.id, status: e.status as HealthCheckResultShape['status'] };
    if (typeof e.message === 'string') r.message = e.message;
    out.push(r);
  }
  return out;
}

/**
 * Whole-object validation for override create/update. Returns the
 * normalized input on success (trimmed dimensions, defaults filled) or an
 * error naming the offending rule (house 400 shape). checkId and
 * matchPattern are mutually exclusive; severity requires severityOverride;
 * ignore rejects it.
 */
export function validateOverrideInput(input: unknown): OverrideValidation {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, error: 'input must be an object' };
  }
  const body = input as Record<string, unknown>;

  const pluginId = typeof body.pluginId === 'string' ? body.pluginId.trim() : '';
  if (!pluginId) return { ok: false, error: 'pluginId is required' };

  let checkId: string | null = null;
  let matchPattern: string | null = null;
  if (body.checkId !== undefined && body.checkId !== null) {
    if (typeof body.checkId !== 'string' || !body.checkId.trim()) {
      return { ok: false, error: 'checkId must be a non-empty string' };
    }
    checkId = body.checkId.trim();
  }
  if (body.matchPattern !== undefined && body.matchPattern !== null) {
    if (typeof body.matchPattern !== 'string' || !body.matchPattern.trim()) {
      return { ok: false, error: 'matchPattern must be a non-empty string' };
    }
    matchPattern = body.matchPattern.trim();
  }
  if (checkId !== null && matchPattern !== null) {
    return { ok: false, error: 'checkId and matchPattern are mutually exclusive' };
  }

  const action = body.action;
  if (action !== 'ignore' && action !== 'severity') {
    return { ok: false, error: "action must be 'ignore' or 'severity'" };
  }

  let severityOverride: 'warning' | 'critical' | null = null;
  const hasSeverityOverride = body.severityOverride !== undefined && body.severityOverride !== null;
  if (action === 'severity') {
    if (body.severityOverride !== 'warning' && body.severityOverride !== 'critical') {
      return { ok: false, error: "severity action requires severityOverride ('warning' or 'critical')" };
    }
    severityOverride = body.severityOverride;
  } else if (hasSeverityOverride) {
    return { ok: false, error: 'ignore action does not accept severityOverride' };
  }

  let enabled = true;
  if (body.enabled !== undefined) {
    if (typeof body.enabled !== 'boolean') return { ok: false, error: 'enabled must be a boolean' };
    enabled = body.enabled;
  }

  let note = '';
  if (body.note !== undefined) {
    if (typeof body.note !== 'string') return { ok: false, error: 'note must be a string' };
    note = body.note.trim();
  }

  return {
    ok: true,
    value: { pluginId, checkId, matchPattern, action, severityOverride, enabled, note },
  };
}

/**
 * Wildcard glob → anchored, case-insensitive RegExp. `*` is the ONLY
 * wildcard (→ `.*`); every other regex metacharacter in the pattern is
 * escaped, so literal text like `Pool DATA01 (mirror)` or `100% loss`
 * can never leak regex semantics (typo-safety ruling from the
 * suppressions feature).
 */
export function globToRegExp(pattern: string): RegExp {
  let body = '';
  for (const ch of pattern) {
    if (ch === '*') body += '.*';
    else if ('\\^$.|?*+()[]{}'.includes(ch)) body += `\\${ch}`;
    else body += ch;
  }
  return new RegExp(`^${body}$`, 'i');
}

/**
 * The matcher — single source of truth for per-condition rule resolution.
 * Deterministic tier priority for ONE condition:
 *  1. check-bound rule (rule checkId non-null AND equals target.checkId —
 *     the target must carry one),
 *  2. pattern rule (rule checkId null + matchPattern non-null, glob over
 *     target.message ?? ''),
 *  3. plugin-wide rule (both null).
 * Disabled rules never match (defensive — callers pre-filter); rules for
 * other plugins never match. Within a tier, first match in array order
 * wins (load order is createdAt ASC, id — deterministic).
 */
export function matchOverride(
  target: { pluginId: string; checkId?: string | null; message?: string },
  overrides: OverrideRule[],
): OverrideRule | null {
  const eligible = overrides.filter((r) => r.enabled && r.pluginId === target.pluginId);

  const targetCheckId = typeof target.checkId === 'string' && target.checkId !== '' ? target.checkId : null;
  if (targetCheckId !== null) {
    for (const r of eligible) {
      if (r.checkId !== null && r.checkId === targetCheckId) return r;
    }
  }

  const message = target.message ?? '';
  for (const r of eligible) {
    if (r.checkId === null && r.matchPattern !== null && globToRegExp(r.matchPattern).test(message)) return r;
  }

  for (const r of eligible) {
    if (r.checkId === null && r.matchPattern === null) return r;
  }
  return null;
}

/**
 * Pure transform of one assignment's poll outcome — the telemetry worker
 * runs this BEFORE deriveDeviceStatus/hysteresis, so a muted condition
 * never drives a status change.
 *  - !reachable → pass through unchanged: reachability is a transport
 *    fact, not a health condition (flagged decision 3) — a plugin-wide
 *    mute never mutes the offline derivation.
 *  - health 'ok' → pass through unchanged.
 *  - health 'unknown' → reasons are still processed (muted/re-graded) but
 *    the health value stays 'unknown' (nothing was observed to grade).
 *  - otherwise: each reason goes through matchOverride; `ignore` moves it
 *    out of reasons into muted (stamped with overrideId, original severity
 *    kept — muted-but-visible); `severity` replaces its severity (it stays
 *    in reasons); no match → kept as-is. New health = worst surviving
 *    severity (critical > warning); no surviving reasons → 'ok'.
 */
export function applyOverrides(
  outcome: HealthOutcome,
  pluginId: string,
  overrides: OverrideRule[],
): ApplyOverridesResult {
  const reasons = Array.isArray(outcome.healthReasons) ? outcome.healthReasons : [];

  if (!outcome.reachable || outcome.health === 'ok') {
    return { health: outcome.health, reasons: [...reasons], muted: [] };
  }

  // Fleet bare-verdict pass-through: a legacy plugin (no catalog) that
  // reports a bare non-ok verdict with ZERO healthReasons has nothing to
  // match, mute, or recompute from — pass its raw verdict through untouched
  // instead of letting the recompute below normalize it to 'ok'. A fully-
  // muted outcome still has non-empty INPUT reasons (they move to `muted`),
  // so mute-to-'ok' is unaffected by this guard.
  if (reasons.length === 0) {
    return { health: outcome.health, reasons: [...reasons], muted: [] };
  }

  const surviving: ReasonLike[] = [];
  const muted: (ReasonLike & { overrideId: string })[] = [];
  for (const reason of reasons) {
    const match = matchOverride(
      { pluginId, checkId: reason.checkId ?? null, message: reason.message },
      overrides,
    );
    if (!match) {
      surviving.push(reason);
      continue;
    }
    if (match.action === 'ignore') {
      muted.push({ ...reason, overrideId: match.id });
      continue;
    }
    surviving.push({ ...reason, severity: match.severityOverride ?? reason.severity });
  }

  const health =
    outcome.health === 'unknown'
      ? 'unknown'
      : surviving.some((r) => r.severity === 'critical')
        ? 'critical'
        : surviving.length > 0
          ? 'warning'
          : 'ok';

  return { health, reasons: surviving, muted };
}