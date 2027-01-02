/**
 * Unit tests for the mailcow health-check catalog (health-catalog wave 3,
 * task 10).
 *
 * The catalog module is PURE (no server, no network) — those tests only need
 * the module import. The emission-site pins are SOURCE-STRUCTURE GUARDS over
 * src/index.ts (the wave-1/2/3 precedent: zabbix/mikrotik-routeros/netcup-scp
 * healthChecks tests — pure fs, no module imports of the plugin, no mocks),
 * because src/index.ts starts the plugin server at module load.
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  MAILCOW_ADDRESS_CONFIGURED,
  MAILCOW_ALIASES,
  MAILCOW_AUTHENTICATION,
  MAILCOW_COLLECTION,
  MAILCOW_CREDENTIALS,
  MAILCOW_DOMAINS,
  MAILCOW_HEALTH_CHECK_CATALOG,
  MAILCOW_MAILBOXES,
} from './healthChecks';

const INDEX_SRC = fs.readFileSync(path.join(__dirname, 'index.ts'), 'utf8');

/** The slice of `src` between two markers (start inclusive, end exclusive). */
function section(src: string, startMarker: string, endMarker: string): string {
  const start = src.indexOf(startMarker);
  if (start === -1) throw new Error(`start marker not found: ${startMarker}`);
  const end = src.indexOf(endMarker, start + startMarker.length);
  if (end === -1) throw new Error(`end marker not found: ${endMarker}`);
  return src.slice(start, end);
}

describe('MAILCOW_HEALTH_CHECK_CATALOG', () => {
  it('catalog declares the pinned checks', () => {
    // Pinned contract (plan task 10): exact ids, labels, default severities,
    // in this order. Ids are stable forever — per-device overrides bind to them.
    expect(
      MAILCOW_HEALTH_CHECK_CATALOG.map((c) => ({ id: c.id, label: c.label, defaultSeverity: c.defaultSeverity }))
    ).toEqual([
      { id: 'mailcow-address-configured', label: 'Address configured', defaultSeverity: 'critical' },
      { id: 'mailcow-credentials', label: 'API key', defaultSeverity: 'critical' },
      { id: 'mailcow-authentication', label: 'Authentication', defaultSeverity: 'critical' },
      { id: 'mailcow-collection', label: 'Monitoring collection', defaultSeverity: 'critical' },
      { id: 'mailcow-domains', label: 'Domains', defaultSeverity: 'warning' },
      { id: 'mailcow-mailboxes', label: 'Mailboxes', defaultSeverity: 'warning' },
      { id: 'mailcow-aliases', label: 'Aliases', defaultSeverity: 'warning' },
    ]);
  });

  it('descriptors are shared with emission sites', () => {
    // The named descriptors must BE the catalog entries (not copies) so
    // index.ts can reference them at the emission sites and the catalog can
    // never drift from what is emitted.
    expect(MAILCOW_HEALTH_CHECK_CATALOG).toContain(MAILCOW_ADDRESS_CONFIGURED);
    expect(MAILCOW_HEALTH_CHECK_CATALOG).toContain(MAILCOW_CREDENTIALS);
    expect(MAILCOW_HEALTH_CHECK_CATALOG).toContain(MAILCOW_AUTHENTICATION);
    expect(MAILCOW_HEALTH_CHECK_CATALOG).toContain(MAILCOW_COLLECTION);
    expect(MAILCOW_HEALTH_CHECK_CATALOG).toContain(MAILCOW_DOMAINS);
    expect(MAILCOW_HEALTH_CHECK_CATALOG).toContain(MAILCOW_MAILBOXES);
    expect(MAILCOW_HEALTH_CHECK_CATALOG).toContain(MAILCOW_ALIASES);
    expect(MAILCOW_ADDRESS_CONFIGURED.id).toBe('mailcow-address-configured');
    expect(MAILCOW_CREDENTIALS.id).toBe('mailcow-credentials');
    expect(MAILCOW_AUTHENTICATION.id).toBe('mailcow-authentication');
    expect(MAILCOW_COLLECTION.id).toBe('mailcow-collection');
    expect(MAILCOW_DOMAINS.id).toBe('mailcow-domains');
    expect(MAILCOW_MAILBOXES.id).toBe('mailcow-mailboxes');
    expect(MAILCOW_ALIASES.id).toBe('mailcow-aliases');
  });

  it('gives every descriptor a non-empty label', () => {
    for (const c of MAILCOW_HEALTH_CHECK_CATALOG) {
      expect(typeof c.label).toBe('string');
      expect(c.label.length).toBeGreaterThan(0);
    }
  });

  it('declares no duplicate ids', () => {
    const ids = MAILCOW_HEALTH_CHECK_CATALOG.map((c) => c.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it('is a pure module (only the SDK type import, no side effects)', () => {
    const src = fs.readFileSync(path.join(__dirname, 'healthChecks.ts'), 'utf8');
    // No imports of the plugin's client/config/logger and nothing beyond the
    // SDK type import — the catalog must never drag the server in.
    const imports = src.match(/^import .*$/gm) ?? [];
    expect(imports).toEqual([`import type { HealthCheckDescriptor } from '@unm/plugin-sdk';`]);
  });
});

describe('emission-site source guards (src/index.ts)', () => {
  it('no-address site fires the address-configured check as critical', () => {
    const body = section(INDEX_SRC, 'if (!host) {', 'const { key, error: credError } = resolveKey');
    expect(body).toContain("health: 'critical'");
    expect(body).toContain('MAILCOW_ADDRESS_CONFIGURED.id');
    expect(body).toContain("status: 'critical'");
    // The existing error text is preserved byte-identically.
    expect(body).toContain("'Missing managementAddress'");
  });

  it('no-key site fires the credentials check as critical', () => {
    const body = section(INDEX_SRC, 'const { key, error: credError } = resolveKey', 'const client = buildClient');
    expect(body).toContain("health: 'critical'");
    expect(body).toContain('MAILCOW_CREDENTIALS.id');
    expect(body).toContain("status: 'critical'");
    expect(body).toContain("credError ?? 'Missing credentials'");
  });

  it('empty-version probe fires authentication as critical with the exact wording', () => {
    const body = section(INDEX_SRC, 'if (!version) {', '// Canonical contract: system.swVersion');
    expect(body).toContain('MAILCOW_AUTHENTICATION.id');
    expect(body).toContain("status: 'critical'");
    // Byte-identical wording at this site (API answered without data).
    expect(body).toContain('Invalid mailcow API key or this host is not on the instance API whitelist (API answered without data).');
  });

  it('catch isAuthError fires authentication as critical; generic catch fires collection', () => {
    const body = section(INDEX_SRC, '} catch (err) {\n    // A version/auth failure is the dominant signal.', 'if (firstError && !');
    // Both sites keep their exact existing wording (byte-identical pair).
    expect(body).toContain('Invalid mailcow API key or this host is not on the instance API whitelist (HTTP 401).');
    expect(body).toContain('Monitoring failed: ${errMsg(err)}');
    // isAuthError → authentication check critical; generic → collection check.
    expect(body).toContain('if (isAuthError(err)) {');
    expect(body).toContain('MAILCOW_AUTHENTICATION.id');
    expect(body).toContain('MAILCOW_COLLECTION.id');
    expect(body).toContain("status: 'critical'");
  });

  it('domains/mailboxes/aliases checks emit ONLY under the !isAuthError guard, health logic byte-identical', () => {
    const body = section(INDEX_SRC, "if (domainsRes.status === 'fulfilled') {", '// Security checks (fail2ban + DKIM');
    // The health assignments keep their EXACT original guards and text.
    expect(body).toContain("if (!isAuthError(domainsRes.reason)) health = 'warning';");
    expect(body).toContain("if (!isAuthError(mailboxesRes.reason)) health = 'warning';");
    expect(body).toContain("if (!isAuthError(aliasesRes.reason)) health = 'warning';");
    // The checks mirror the same guard — an auth error on these reads fires
    // neither check (the version probe already covers auth).
    expect(body).toContain('if (!isAuthError(domainsRes.reason)) firedChecks.push({ id: MAILCOW_DOMAINS.id');
    expect(body).toContain("status: 'warning', message: `domain list failed:");
    expect(body).toContain('if (!isAuthError(mailboxesRes.reason)) firedChecks.push({ id: MAILCOW_MAILBOXES.id');
    expect(body).toContain("status: 'warning', message: `mailbox list failed:");
    expect(body).toContain('if (!isAuthError(aliasesRes.reason)) firedChecks.push({ id: MAILCOW_ALIASES.id');
    expect(body).toContain("status: 'warning', message: `alias list failed:");
    // Success response: fired-only emission, clean polls omit the key.
    expect(INDEX_SRC).toContain('...(firedChecks.length > 0 ? { checks: firedChecks } : {})');
    expect(INDEX_SRC).toContain('const firedChecks: HealthCheckResult[] = [];');
  });

  it('no checks are wired into the security/netfilter best-effort blocks', () => {
    const body = section(INDEX_SRC, '// Security checks (fail2ban + DKIM + rspamd', '// Netfilter jail log → Firewall Events page.');
    expect(body).not.toContain('MAILCOW_');
    expect(body).not.toContain('firedChecks');
  });

  it('/discover advertises the health-check catalog', () => {
    const body = section(INDEX_SRC, 'discovery: {', 'const app = server.app;');
    expect(body).toContain('healthChecks: MAILCOW_HEALTH_CHECK_CATALOG');
  });
});