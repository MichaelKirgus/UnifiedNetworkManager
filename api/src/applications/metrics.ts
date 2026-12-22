/**
 * App metric declarations + value extraction (Plan 3b Task 2, SD1).
 *
 * Pure functions — no I/O. `parseMetricDecls` defensively parses the
 * `app_profiles.metrics` JSON column and DROPS malformed entries (house
 * pattern: parseHealthChecks in applications/health.ts — a bad declaration
 * must never throw into the worker cycle). `extractMetrics` pulls numeric
 * values out of a scraped body via per-field jsonPath (dot-walk into JSON)
 * or regex (capture group 1, else the whole match); non-finite results are
 * skipped, never emitted as NaN.
 */
import { substitutePlaceholders } from './placeholders';

export interface MetricField {
  /** Output key stored in the sample's metrics object. */
  name: string;
  /** Dot-path into the parsed JSON body, e.g. 'nginx.connections_active'. */
  jsonPath?: string;
  /** Regex run against the raw body; capture group 1 (else whole match) is parsed as a number. */
  regex?: string;
  /** Optional display unit carried through for the webapp (informational). */
  unit?: string;
}

/**
 * One declared metric source for an application. Discriminated on `type`:
 * http = fetch `url`, parse the body; exec = run `command` via the
 * workload-access broker (gated by appExecHealthEnabled), parse stdout.
 */
export type AppMetricDecl =
  | { type: 'http'; url: string; fields: MetricField[]; timeoutMs?: number }
  | { type: 'exec'; command: string[]; fields: MetricField[]; timeoutMs?: number };

/** Mirrors DEFAULT_CHECK_TIMEOUT_MS in health.ts — 5s scrape/exec default. */
export const DEFAULT_METRIC_TIMEOUT_MS = 5_000;

function parseMetricFields(raw: unknown): MetricField[] {
  if (!Array.isArray(raw)) return [];
  const out: MetricField[] = [];
  for (const entry of raw) {
    if (!entry || typeof entry !== 'object') continue;
    const f = entry as Record<string, unknown>;
    if (typeof f.name !== 'string' || f.name === '') continue;
    const hasJsonPath = typeof f.jsonPath === 'string' && f.jsonPath !== '';
    const hasRegex = typeof f.regex === 'string' && f.regex !== '';
    if (!hasJsonPath && !hasRegex) continue;
    if (hasRegex) {
      try {
        new RegExp(f.regex as string);
      } catch {
        continue; // invalid pattern — drop the field
      }
    }
    const field: MetricField = { name: f.name };
    if (hasJsonPath) field.jsonPath = f.jsonPath as string;
    if (hasRegex) field.regex = f.regex as string;
    if (typeof f.unit === 'string' && f.unit !== '') field.unit = f.unit;
    out.push(field);
  }
  return out;
}

/** Defensive parse of the metrics JSON column; malformed entries are dropped. */
export function parseMetricDecls(raw: string): AppMetricDecl[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return [];
  }
  if (!Array.isArray(parsed)) return [];
  const out: AppMetricDecl[] = [];
  for (const entry of parsed) {
    if (!entry || typeof entry !== 'object') continue;
    const e = entry as Record<string, unknown>;
    const fields = parseMetricFields(e.fields);
    if (fields.length === 0) continue;
    const timeoutMs =
      typeof e.timeoutMs === 'number' && Number.isFinite(e.timeoutMs) && e.timeoutMs > 0
        ? e.timeoutMs
        : undefined;
    if (e.type === 'http') {
      if (typeof e.url !== 'string' || e.url === '') continue;
      const decl: AppMetricDecl = { type: 'http', url: e.url, fields };
      if (timeoutMs !== undefined) decl.timeoutMs = timeoutMs;
      out.push(decl);
    } else if (e.type === 'exec') {
      if (
        !Array.isArray(e.command) ||
        e.command.length === 0 ||
        !e.command.every((c) => typeof c === 'string' && c !== '')
      ) {
        continue;
      }
      const decl: AppMetricDecl = { type: 'exec', command: e.command as string[], fields };
      if (timeoutMs !== undefined) decl.timeoutMs = timeoutMs;
      out.push(decl);
    }
    // unknown type → dropped
  }
  return out;
}

/**
 * Expand declarations for collection (app-metrics-support Task 1): substitute
 * `{ip}`/`{port}` in http urls from the workload's resolved network target.
 * A declaration whose REFERENCED placeholders have no target value is DROPPED
 * (one console.warn per dropped decl — the Tier-1b "config not applied /
 * inventory missing" case stays graceful); static-url http decls and all exec
 * decls pass through untouched.
 */
export function expandMetricDecls(
  decls: AppMetricDecl[],
  target: { ips: string[]; ports: string[] } | null,
): AppMetricDecl[] {
  const out: AppMetricDecl[] = [];
  for (const decl of decls) {
    if (decl.type === 'exec') {
      out.push(decl); // target-agnostic — runs via the workload broker
      continue;
    }
    const url = substitutePlaceholders(decl.url, target?.ips ?? [], target?.ports ?? []);
    if (url === null) {
      // eslint-disable-next-line no-console
      console.warn(`[app-metrics] metric decl dropped: no target for placeholders in ${decl.url}`);
      continue;
    }
    out.push(url === decl.url ? decl : { ...decl, url });
  }
  return out;
}

/** Finite-number coercion for extracted values; anything else → null (skip). */
function toFiniteNumber(value: unknown): number | null {
  if (typeof value === 'number') return Number.isFinite(value) ? value : null;
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (trimmed === '') return null;
    const n = Number(trimmed);
    return Number.isFinite(n) ? n : null;
  }
  return null; // booleans, null, objects, arrays — never metrics
}

/** Dot-walk a parsed JSON value; missing/non-object levels yield undefined. */
function dotWalk(root: unknown, path: string): unknown {
  let current: unknown = root;
  for (const segment of path.split('.')) {
    if (current === null || typeof current !== 'object') return undefined;
    current = (current as Record<string, unknown>)[segment];
  }
  return current;
}

/**
 * Extract declared metrics from a scraped body. jsonPath fields parse the
 * body as JSON once (malformed JSON skips all jsonPath fields); regex fields
 * run against the raw text. Fields whose value is missing/non-finite are
 * skipped; an all-bad extraction yields {} (the caller drops empty samples).
 */
export function extractMetrics(body: string, fields: MetricField[]): Record<string, number> {
  const out: Record<string, number> = {};
  let parsedJson: unknown;
  let jsonAttempted = false;
  for (const field of fields) {
    if (field.jsonPath) {
      if (!jsonAttempted) {
        try {
          parsedJson = JSON.parse(body);
        } catch {
          parsedJson = undefined; // malformed body — jsonPath fields all miss
        }
        jsonAttempted = true;
      }
      const value = toFiniteNumber(dotWalk(parsedJson, field.jsonPath));
      if (value !== null) out[field.name] = value;
    } else if (field.regex) {
      let match: RegExpExecArray | null;
      try {
        match = new RegExp(field.regex).exec(body);
      } catch {
        continue; // parse-time validation should have dropped these
      }
      if (!match) continue;
      const value = toFiniteNumber(match[1] !== undefined ? match[1] : match[0]);
      if (value !== null) out[field.name] = value;
    }
  }
  return out;
}