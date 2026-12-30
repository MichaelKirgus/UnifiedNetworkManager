/**
 * Identity handling for the RADIUS server certificate: parse + validation of
 * the optional issue body (CN + extra SANs) and extraction of the currently
 * deployed identity so the automatic CA-swap re-issuances (re-bootstrap +
 * chain import) keep a custom name instead of silently reverting to the
 * unm-radius defaults.
 *
 * Pure core (no express/fs in the parse function) — the route
 * (POST /ca/radius-server-cert) handles transport, this module handles
 * semantics. Same gathered-errors shape as dnSpec.parseRebootstrapBody.
 */
import { NAME_RE, getRadiusServerCertStatus, type RadiusServerCertStatus } from './serverCert';

export interface ParsedServerCertIssueBody {
  /** null = not specified in the body → library default (CN=unm-radius). */
  cn: string | null;
  /** Extra SAN dNSNames beyond CN + localhost; [] = not specified. */
  sans: string[];
  /** Every validation failure, gathered (no fail-fast) — the route joins them. */
  errors: string[];
}

const isPlainObject = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

/**
 * Validate the optional POST /ca/radius-server-cert body. A missing/empty
 * body means "defaults"; cn '' / sans [] likewise fall back to the library
 * defaults (unm-radius + localhost). Bad input is gathered into `errors` so
 * the route can answer 400 (client error) instead of a 502.
 */
export function parseServerCertIssueBody(body: unknown): ParsedServerCertIssueBody {
  const errors: string[] = [];
  const out: ParsedServerCertIssueBody = { cn: null, sans: [], errors };
  if (body === undefined || body === null) return out;
  if (!isPlainObject(body)) {
    errors.push('body must be a JSON object (optional keys: cn, sans)');
    return out;
  }
  // cn — optional; absent/empty = not specified (library default applies).
  if (body.cn !== undefined && body.cn !== null) {
    if (typeof body.cn !== 'string') {
      errors.push('cn must be a string');
    } else {
      const cn = body.cn.trim();
      if (cn !== '') {
        if (!NAME_RE.test(cn)) {
          errors.push(`cn "${cn}" must be 1-64 chars of [A-Za-z0-9._-] (no spaces, no Unicode)`);
        } else {
          out.cn = cn;
        }
      }
    }
  }
  // sans — optional array of EXTRA dNSNames (the library merges CN + localhost).
  if (body.sans !== undefined && body.sans !== null) {
    if (!Array.isArray(body.sans)) {
      errors.push('sans must be an array of strings');
    } else {
      body.sans.forEach((entry, i) => {
        if (typeof entry !== 'string') {
          errors.push(`sans[${i}] must be a string`);
          return;
        }
        const s = entry.trim();
        if (s === '') {
          errors.push(`sans[${i}] must not be empty`);
        } else if (!NAME_RE.test(s)) {
          errors.push(`sans[${i}] "${s}" must be 1-64 chars of [A-Za-z0-9._-]`);
        } else {
          out.sans.push(s);
        }
      });
    }
  }
  return out;
}

/**
 * The identity currently deployed on the shared radius volume, expressed as
 * issue options. The cert on disk is the record of the desired identity, so
 * the CA-swap re-issuances reproduce it instead of reverting to the defaults.
 * No/parseable cert → {} → library defaults. A CN/SAN that would fail
 * issuance validation is dropped (that field falls back to its default)
 * rather than turning the re-issuance into a hard error.
 */
export function currentServerCertIdentity(
  status: RadiusServerCertStatus = getRadiusServerCertStatus(),
): { cn?: string; sans?: string[] } {
  if (!status.present || status.parseError || !status.subject) return {};
  const m = /(?:^|,)\s*CN=([^,]+)/i.exec(status.subject);
  const cn = m ? m[1].trim() : undefined;
  const validCn = cn && NAME_RE.test(cn) ? cn : undefined;
  const sans = Array.isArray(status.sanDns) ? status.sanDns.filter((s) => NAME_RE.test(s)) : undefined;
  return {
    ...(validCn ? { cn: validCn } : {}),
    ...(sans ? { sans } : {}),
  };
}