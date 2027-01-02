/**
 * Unit tests for the netcup-dns health-check catalog (health-catalog wave-3
 * task 3).
 *
 * The catalog module is PURE (no server, no network) — those tests only need
 * the module import. index.ts starts the plugin server at module load, so the
 * wire-level emission sites are not importable here; the emission-site pins
 * are SOURCE-STRUCTURE GUARDS over src/index.ts (the wave-1/2/3 precedent —
 * pure fs, no module imports of the plugin, no mocks). They pin:
 *   - the no-domains / missing-credentials sites keep their `critical` verdict
 *     and fire their descriptor with `status: 'critical'`,
 *   - the catch-block discriminates `kind === 'auth'` (authentication) from
 *     transient (collection), both `status: 'critical'`,
 *   - the freshness check consumes the SAME condition healthVerdict already
 *     computed (health === 'warning' / result.stale) — no recomputation — and
 *     rides the success response only when non-empty,
 *   - fail() carries optional checks additively (only non-empty arrays),
 *   - /discover advertises the catalog.
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  NETCUP_DNS_AUTHENTICATION,
  NETCUP_DNS_COLLECTION,
  NETCUP_DNS_CREDENTIALS,
  NETCUP_DNS_DOMAINS_CONFIGURED,
  NETCUP_DNS_FRESHNESS,
  NETCUP_DNS_HEALTH_CHECK_CATALOG,
} from './healthChecks';

const INDEX_SRC = fs.readFileSync(path.join(__dirname, 'index.ts'), 'utf8');

/** The slice of `src` between two markers (start inclusive, end exclusive). */
function section(src: string, startMarker: string, endMarker: string): string {
  const start = src.indexOf(startMarker);
  if (start === -1) throw new Error(`start marker not found: ${startMarker}`);
  const end = src.indexOf(endMarker, start + startMarker.length);
  return end === -1 ? src.slice(start) : src.slice(start, end);
}

describe('NETCUP_DNS_HEALTH_CHECK_CATALOG', () => {
  it('catalog declares the pinned checks', () => {
    // Pinned contract (plan task 3): exact ids, labels, default severities,
    // in this order. Ids are stable forever — per-device overrides bind to them.
    expect(
      NETCUP_DNS_HEALTH_CHECK_CATALOG.map((c) => ({ id: c.id, label: c.label, defaultSeverity: c.defaultSeverity }))
    ).toEqual([
      { id: 'netcup-dns-domains-configured', label: 'Domains configured', defaultSeverity: 'critical' },
      { id: 'netcup-dns-credentials', label: 'Credentials', defaultSeverity: 'critical' },
      { id: 'netcup-dns-authentication', label: 'Authentication', defaultSeverity: 'critical' },
      { id: 'netcup-dns-collection', label: 'Monitoring collection', defaultSeverity: 'critical' },
      { id: 'netcup-dns-freshness', label: 'Data freshness', defaultSeverity: 'warning' },
    ]);
  });

  it('descriptors are shared with emission sites', () => {
    // The named descriptors must BE the catalog entries (not copies) so
    // index.ts can reference them at the emission sites and the catalog can
    // never drift from what is emitted.
    expect(NETCUP_DNS_HEALTH_CHECK_CATALOG).toContain(NETCUP_DNS_DOMAINS_CONFIGURED);
    expect(NETCUP_DNS_HEALTH_CHECK_CATALOG).toContain(NETCUP_DNS_CREDENTIALS);
    expect(NETCUP_DNS_HEALTH_CHECK_CATALOG).toContain(NETCUP_DNS_AUTHENTICATION);
    expect(NETCUP_DNS_HEALTH_CHECK_CATALOG).toContain(NETCUP_DNS_COLLECTION);
    expect(NETCUP_DNS_HEALTH_CHECK_CATALOG).toContain(NETCUP_DNS_FRESHNESS);
    expect(NETCUP_DNS_DOMAINS_CONFIGURED.id).toBe('netcup-dns-domains-configured');
    expect(NETCUP_DNS_CREDENTIALS.id).toBe('netcup-dns-credentials');
    expect(NETCUP_DNS_AUTHENTICATION.id).toBe('netcup-dns-authentication');
    expect(NETCUP_DNS_COLLECTION.id).toBe('netcup-dns-collection');
    expect(NETCUP_DNS_FRESHNESS.id).toBe('netcup-dns-freshness');
  });

  it('gives every descriptor a non-empty label', () => {
    for (const c of NETCUP_DNS_HEALTH_CHECK_CATALOG) {
      expect(typeof c.label).toBe('string');
      expect(c.label.length).toBeGreaterThan(0);
    }
  });

  it('declares no duplicate ids', () => {
    const ids = NETCUP_DNS_HEALTH_CHECK_CATALOG.map((c) => c.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it('uses kebab-case, plugin-prefixed ids', () => {
    for (const c of NETCUP_DNS_HEALTH_CHECK_CATALOG) {
      expect(c.id).toMatch(/^netcup-dns-[a-z0-9-]+$/);
    }
  });
});

describe('emission-site source guards (src/index.ts)', () => {
  it('fail() carries optional checks additively (only non-empty arrays ride)', () => {
    expect(INDEX_SRC).toContain('const fail = (health: Health, error: string, checks?: HealthCheckResult[]) => {');
    expect(INDEX_SRC).toContain('...(checks && checks.length > 0 ? { checks } : {})');
  });

  it('no-domains site fires the domains-configured check as critical', () => {
    const body = section(INDEX_SRC, 'if (domains.length === 0) {', 'if (!customerNumber || !apiKey || !apiSecret) {');
    expect(body).toContain("fail('critical'");
    expect(body).toContain('NETCUP_DNS_DOMAINS_CONFIGURED.id');
    expect(body).toContain("status: 'critical'");
    // The existing error text is preserved byte-identically.
    expect(body).toContain('No domains configured — set the "domains" option (comma-separated FQDNs).');
  });

  it('credentials site fires the credentials check as critical', () => {
    const body = section(INDEX_SRC, 'if (!customerNumber || !apiKey || !apiSecret) {', 'try {');
    expect(body).toContain("fail('critical'");
    expect(body).toContain('NETCUP_DNS_CREDENTIALS.id');
    expect(body).toContain("status: 'critical'");
    expect(body).toContain('Missing credentials — bind an "apiKey" secret (API key + API password) and set the customer number.');
  });

  it('freshness check consumes the healthVerdict result, no recomputation', () => {
    const body = section(INDEX_SRC, 'const health = healthVerdict({', 'res.status(200).json({');
    // The existing verdict call is untouched...
    expect(body).toContain('const health = healthVerdict({');
    expect(body).toContain('snapshotAgeMs: result.snapshotAgeMs,');
    // ...and the check mirrors it: fires on the already-computed conditions
    // (warning verdict = >24 h age; stale = served after a failed collection).
    expect(body).toContain("if (health === 'warning' || result.stale) {");
    expect(body).toContain('NETCUP_DNS_FRESHNESS.id');
    expect(body).toContain("status: 'warning'");
    // No re-derived 24 h threshold anywhere in the check block.
    expect(body).not.toContain('24 * 3600');
    // The checks ride the success response ONLY when non-empty — a clean poll
    // (fresh, non-stale) omits the checks key entirely.
    const response = section(INDEX_SRC, 'res.status(200).json({', '} catch (err) {');
    expect(response).toContain('...(firedChecks.length > 0 ? { checks: firedChecks } : {})');
  });

  it('catch block discriminates auth from transient and fires the matching check', () => {
    const body = section(INDEX_SRC, '} catch (err) {', '// --- POST /config');
    expect(body).toContain("kind === 'auth'");
    expect(body).toContain('NETCUP_DNS_AUTHENTICATION.id');
    expect(body).toContain('NETCUP_DNS_COLLECTION.id');
    expect(body).toContain("status: 'critical'");
    expect(body).toContain("fail(\n      'critical',");
    // The existing error texts are preserved byte-identically.
    expect(body).toContain('netcup authentication failed — check the API key/password and customer number: ${message}');
    expect(body).toContain('netcup DNS collection failed: ${message}');
  });

  it('/discover advertises the health-check catalog', () => {
    const body = section(INDEX_SRC, 'discovery: {', 'const app = server.app;');
    expect(body).toContain('healthChecks: NETCUP_DNS_HEALTH_CHECK_CATALOG');
  });
});