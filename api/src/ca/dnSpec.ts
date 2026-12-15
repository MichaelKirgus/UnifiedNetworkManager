/**
 * CA subject DN field helpers — the pure (no network, no DB, no CA) core of
 * the customizable CA subject feature. Plan:
 * docs/superpowers/plans/2026-12-15-ca-custom-dn.md (Task 2).
 *
 * Two namespaces meet here:
 *  - SETTING keys (caOrganization, caOrganizationalUnit, caCountry,
 *    caProvince, caLocality) — the HTTP/settings layer: systemSettings
 *    descriptors, GET /ca/identity `configured`, POST /ca/rebootstrap body.
 *  - DN FIELD keys (organization, organizationalUnit, country, province,
 *    locality) — the CA-container layer: re-bootstrap trigger lines,
 *    /data/ca/ca-dn-spec.json, ca/entrypoint.sh globals, the step
 *    certificate --template subject.
 *
 * buildRebootstrapRequestPayload is the wire contract with the entrypoint:
 * line 1 = caName (plain — the old entrypoint reads `head -1`), then the five
 * `key=value` lines in CA_DN_FIELD_KEYS order, no trailing newline. Values may
 * contain '=' (the entrypoint splits on the FIRST '=' only); newlines and the
 * caName-forbidden character class are rejected at the boundary, so a field
 * value can never inject a line.
 *
 * parseRebootstrapRequestPayload mirrors the entrypoint's bash parser so the
 * round-trip tests pin both sides: line 1 verbatim (never re-read as a
 * field — a caName like `organization=tricky` must not double-parse), field
 * lines from line 2+ only, value = everything after the first '='.
 */

/** DN field shape used inside the CA container (trigger lines, DN spec). */
export interface CaDnFields {
  organization: string;
  organizationalUnit: string;
  country: string;
  province: string;
  locality: string;
}

/** Canonical order of the five `key=value` lines in the trigger file. */
export const CA_DN_FIELD_KEYS = [
  'organization',
  'organizationalUnit',
  'country',
  'province',
  'locality',
] as const;

export type CaDnFieldKey = (typeof CA_DN_FIELD_KEYS)[number];

/** Per-field length caps (country codes are short; DN values never need more). */
export const CA_DN_FIELD_MAX_LENGTHS: Record<CaDnFieldKey, number> = {
  organization: 64,
  organizationalUnit: 64,
  country: 3,
  province: 64,
  locality: 64,
};

/** Setting key (HTTP layer) → DN field key (container layer), canonical order. */
export const CA_DN_SETTING_KEY_TO_FIELD: Record<string, CaDnFieldKey> = {
  caOrganization: 'organization',
  caOrganizationalUnit: 'organizationalUnit',
  caCountry: 'country',
  caProvince: 'province',
  caLocality: 'locality',
};

/**
 * Same forbidden class as caName (POST /ca/rebootstrap): double quote, dollar
 * sign, backslash, backtick, control characters (incl. CR/LF), DEL. These
 * values end up in a line-based trigger file read by the entrypoint and in a
 * step --template subject — a stray quote or newline would corrupt both.
 */
export const CA_DN_FORBIDDEN_RE = /[\x22\x24\x5C\x60\x00-\x1F\x7F]/;

const CA_NAME_MAX_LENGTH = 128;

export const EMPTY_CA_DN_FIELDS: CaDnFields = {
  organization: '',
  organizationalUnit: '',
  country: '',
  province: '',
  locality: '',
};

/**
 * Validate one DN field value. Returns null when the value is acceptable
 * (including '' = attribute omitted), otherwise an error message naming the
 * field key. Shared by the settings descriptors (validate hook) and
 * parseRebootstrapBody, so the API, the settings UI, and the updateSetting
 * path all enforce the same rules.
 */
export function validateCaDnFieldValue(key: CaDnFieldKey, value: string): string | null {
  if (CA_DN_FORBIDDEN_RE.test(value)) {
    return `${key}: must not contain quotes, dollar signs, backticks, backslashes, or control characters`;
  }
  const max = CA_DN_FIELD_MAX_LENGTHS[key];
  if (value.length > max) {
    return `${key}: must be at most ${max} characters`;
  }
  return null;
}

export interface ParsedRebootstrapBody {
  /** Trimmed caName — present even when invalid (callers report errors first). */
  caName: string;
  /**
   * null ⇔ the body carried NONE of the five setting keys (old-client
   * compatibility — inherit everything). Otherwise ONLY the keys the body
   * actually specified: a present-but-empty value is an explicit clear, a
   * missing key inherits — resolveRebootstrapDnFields merges the two.
   */
  fields: Partial<CaDnFields> | null;
  /** All validation failures, gathered (no fail-fast) — the route joins them. */
  errors: string[];
}

/**
 * Parse + validate a POST /ca/rebootstrap body. The caName rules are the
 * route's pre-existing inline logic, verbatim (required, trimmed, 1-128,
 * forbidden class); the field rules come from validateCaDnFieldValue.
 */
export function parseRebootstrapBody(body: Record<string, unknown>): ParsedRebootstrapBody {
  const errors: string[] = [];
  const caName = typeof body.caName === 'string' ? body.caName.trim() : '';
  if (!caName || caName.length > CA_NAME_MAX_LENGTH || CA_DN_FORBIDDEN_RE.test(caName)) {
    errors.push(
      'caName is required (1-128 chars) and must not contain quotes, dollar signs, backticks, backslashes, or control characters',
    );
  }

  let anyFieldKey = false;
  const fields: Partial<CaDnFields> = {};
  for (const [settingKey, fieldKey] of Object.entries(CA_DN_SETTING_KEY_TO_FIELD) as [
    string,
    CaDnFieldKey,
  ][]) {
    if (!(settingKey in body)) continue;
    anyFieldKey = true;
    const raw = body[settingKey];
    if (typeof raw !== 'string') {
      errors.push(`${settingKey} must be a string`);
      continue;
    }
    const value = raw.trim();
    const err = validateCaDnFieldValue(fieldKey, value);
    if (err) {
      errors.push(err);
      continue;
    }
    fields[fieldKey] = value;
  }

  if (errors.length > 0) return { caName, fields: null, errors };
  if (!anyFieldKey) return { caName, fields: null, errors };
  return { caName, fields, errors };
}

/**
 * Merge body-specified fields with the effective settings, PER KEY: a
 * specified value (including '' = explicit clear) wins; a missing key
 * inherits the effective setting value (String-coerced, '' when absent).
 * `effective` is the getEffectiveValues() record, keyed by SETTING key —
 * this is what makes an env-only installation survive a re-bootstrap from
 * a UI that sent no field keys (review-focus 1).
 */
export function resolveRebootstrapDnFields(
  specified: Partial<CaDnFields> | null,
  effective: Record<string, unknown>,
): CaDnFields {
  const resolved: CaDnFields = { ...EMPTY_CA_DN_FIELDS };
  for (const [settingKey, fieldKey] of Object.entries(CA_DN_SETTING_KEY_TO_FIELD) as [
    string,
    CaDnFieldKey,
  ][]) {
    const own = specified?.[fieldKey];
    resolved[fieldKey] = own !== undefined ? own : String(effective[settingKey] ?? '');
  }
  return resolved;
}

/**
 * Build the re-bootstrap trigger file content: line 1 = caName (backward
 * compatible with the old entrypoint's `head -1`), then the five `key=value`
 * lines. No trailing newline.
 */
export function buildRebootstrapRequestPayload(caName: string, fields: CaDnFields): string {
  const lines = [caName];
  for (const key of CA_DN_FIELD_KEYS) {
    lines.push(`${key}=${fields[key]}`);
  }
  return lines.join('\n');
}

export interface ParsedRebootstrapRequest {
  caName: string;
  /** null ⇔ no field lines (old API wrote a bare name). */
  fields: CaDnFields | null;
}

/**
 * Mirror of ca/entrypoint.sh's rebootstrap request parser (see module doc).
 * Used by the round-trip tests; the entrypoint parses the same format in bash.
 */
export function parseRebootstrapRequestPayload(text: string): ParsedRebootstrapRequest {
  const lines = text.split('\n');
  const caName = (lines[0] ?? '').replace(/\r/g, '');
  const acc: Partial<CaDnFields> = {};
  let any = false;
  for (const line of lines.slice(1)) {
    const clean = line.replace(/\r/g, '');
    const eq = clean.indexOf('=');
    if (eq <= 0) continue; // no '=' or empty key → not a field line
    const key = clean.slice(0, eq);
    if (!(CA_DN_FIELD_KEYS as readonly string[]).includes(key)) continue; // unknown key → ignore
    acc[key as CaDnFieldKey] = clean.slice(eq + 1);
    any = true;
  }
  return { caName, fields: any ? { ...EMPTY_CA_DN_FIELDS, ...acc } : null };
}