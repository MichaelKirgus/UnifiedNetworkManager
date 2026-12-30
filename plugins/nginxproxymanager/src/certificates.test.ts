/**
 * Certificate mapper tests (Task 5) — RED first.
 *
 * mapNpmCertificates() turns NPM certificate records into UNM CertificateRows
 * in OBSERVE mode (pinning: false). Fixtures are real PEMs generated with
 * openssl (test-fixtures/{ca,leaf,selfsigned}.pem — public test material by
 * design; keys/CSRs were deleted after generation).
 *
 * The fingerprint assertion independently recomputes the SHA256 fingerprint
 * from the leaf PEM (no hardcoded fingerprint string).
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { mapNpmCertificates } from './certificates';
import type { NpmCertificate } from './client/npmClient';

const fixture = (name: string): string =>
  fs.readFileSync(path.join(__dirname, '..', 'test-fixtures', name), 'utf8');

const leafPem = fixture('leaf.pem');
const caPem = fixture('ca.pem');
const selfsignedPem = fixture('selfsigned.pem');

/** Leaf notAfter, read back from the fixture itself (never hardcoded). */
const leafNotAfter = new crypto.X509Certificate(leafPem).validTo;

/** Independent fingerprint recomputation — same convention as the SDK. */
function expectedFingerprint(pem: string): string {
  const raw = new crypto.X509Certificate(pem).raw;
  const b64 = crypto.createHash('sha256').update(raw).digest('base64').replace(/=+$/, '');
  return `SHA256:${b64}`;
}

const HOST = 'npm.example.lan';

describe('mapNpmCertificates — LE-style healthy cert (observe mode)', () => {
  const cert: NpmCertificate = {
    id: 7,
    provider: 'letsencrypt',
    nice_name: 'app.example.com',
    domain_names: ['app.example.com', 'www.app.example.com'],
    expires_on: leafNotAfter,
    meta: { certificate: leafPem, intermediate_certificate: caPem },
  };

  test('emits a full observe-mode row with real chain validation', () => {
    const rows = mapNpmCertificates([cert], { host: HOST });
    expect(rows).toHaveLength(1);
    const row = rows[0];
    expect(row.name).toBe('cert:7');
    expect(row.type).toBe('https');
    expect(row.host).toBe(HOST);
    expect(row.port).toBe(443);
    expect(row.pinning).toBe(false); // observe mode — never pins
    expect(row.cert?.commonName).toBe('app.example.com');
    expect(row.chain).toHaveLength(2); // leaf + intermediate
    expect(row.valid).toBe(true);
    expect(row.invalidReason).toBeNull();
    // Fingerprint independently recomputed from the PEM (not a hardcoded string).
    expect(row.fingerprint).toBe(expectedFingerprint(leafPem));
    // Fixture leaf is valid for 825 days.
    expect(row.daysToExpiry).toBeGreaterThanOrEqual(800);
    expect(row.chainDaysToExpiry).toBeGreaterThanOrEqual(800);
    expect(row.meta).toEqual({ provider: 'letsencrypt', nice_name: 'app.example.com' });
  });

  test('emitted rows carry plain CertificateInfo — no _raw leakage', () => {
    const rows = mapNpmCertificates([cert], { host: HOST });
    for (const ci of [rows[0].cert, ...rows[0].chain]) {
      expect(ci).not.toBeNull();
      expect(Object.keys(ci as object)).not.toContain('_raw');
    }
  });

  test('expired cert (renewal audit): valid false, /expired/ reason, negative daysToExpiry', () => {
    const now = new Date(Date.parse(leafNotAfter) + 86_400_000); // 1 day past expiry
    const rows = mapNpmCertificates([cert], { host: HOST, now });
    const row = rows[0];
    expect(row.valid).toBe(false);
    expect(row.invalidReason).toMatch(/expired/);
    expect(row.daysToExpiry).toBeLessThan(0);
  });
});

describe('mapNpmCertificates — custom self-signed cert', () => {
  test('single-cert chain validates as a self-signed trust anchor', () => {
    const cert: NpmCertificate = {
      id: 8,
      provider: 'custom',
      nice_name: 'x',
      meta: { certificate: selfsignedPem },
    };
    const rows = mapNpmCertificates([cert], { host: HOST });
    const row = rows[0];
    expect(row.chain).toHaveLength(1);
    expect(row.valid).toBe(true); // self-signed terminal — trust anchor, not invalid
    expect(row.cert?.selfSigned).toBe(true);
    expect(row.fingerprint).toBe(expectedFingerprint(selfsignedPem));
    expect(row.meta).toEqual({ provider: 'custom', nice_name: 'x' });
  });
});

describe('mapNpmCertificates — degraded rows (never drop the batch)', () => {
  const now = new Date('2026-01-01T00:00:00Z');

  test('missing PEM degrades to an expiry-only row from expires_on', () => {
    const expiresOn = new Date(now.getTime() + 30 * 86_400_000).toISOString();
    const cert: NpmCertificate = { id: 9, provider: 'custom', expires_on: expiresOn };
    const rows = mapNpmCertificates([cert], { host: HOST, now });
    const row = rows[0];
    expect(row.cert).toBeNull();
    expect(row.chain).toEqual([]);
    expect(row.valid).toBeNull();
    expect(row.invalidReason).toBeNull();
    expect('fingerprint' in row).toBe(false); // no fingerprint key at all
    expect(row.daysToExpiry).toBe(30);
    expect(row.chainDaysToExpiry).toBeNull();
    expect(row.pinning).toBe(false);
  });

  test('corrupt PEM degrades the same way; null daysToExpiry without expires_on', () => {
    const cert: NpmCertificate = {
      id: 10,
      provider: 'custom',
      meta: { certificate: 'not a cert' },
    };
    const rows = mapNpmCertificates([cert], { host: HOST, now });
    const row = rows[0];
    expect(row.cert).toBeNull();
    expect(row.chain).toEqual([]);
    expect(row.valid).toBeNull();
    expect('fingerprint' in row).toBe(false);
    expect(row.daysToExpiry).toBeNull();
    expect(row.chainDaysToExpiry).toBeNull();
  });

  test('a corrupt entry mid-batch degrades but the batch survives', () => {
    const good: NpmCertificate = {
      id: 11,
      provider: 'letsencrypt',
      domain_names: ['app.example.com'],
      meta: { certificate: leafPem },
    };
    const corrupt: NpmCertificate = { id: 12, provider: 'custom', meta: { certificate: 'not a cert' } };
    const good2: NpmCertificate = {
      id: 13,
      provider: 'letsencrypt',
      domain_names: ['app.example.com'],
      meta: { certificate: leafPem },
    };
    const rows = mapNpmCertificates([good, corrupt, good2], { host: HOST });
    expect(rows).toHaveLength(3);
    expect(rows.map((r) => r.name)).toEqual(['cert:11', 'cert:12', 'cert:13']);
    expect(rows[0].valid).toBe(true);
    expect(rows[1].cert).toBeNull();
    expect(rows[2].valid).toBe(true);
  });
});

describe('mapNpmCertificates — edge shapes', () => {
  test('empty list maps to an empty array', () => {
    expect(mapNpmCertificates([], { host: HOST })).toEqual([]);
  });

  test('non-finite or missing id rows are skipped', () => {
    const certs = [
      { id: Number.NaN, provider: 'custom' },
      { provider: 'custom' }, // missing id
      { id: 21, provider: 'custom', meta: { certificate: selfsignedPem } },
    ] as unknown as NpmCertificate[];
    const rows = mapNpmCertificates(certs, { host: HOST });
    expect(rows).toHaveLength(1);
    expect(rows[0].name).toBe('cert:21');
  });

  test('no vendor meta keys → row has no meta key at all (undefined, not {})', () => {
    const cert: NpmCertificate = {
      id: 14,
      meta: { certificate: selfsignedPem },
    };
    const rows = mapNpmCertificates([cert], { host: HOST });
    const row = rows[0];
    expect(row.meta).toBeUndefined();
    expect('meta' in row).toBe(false);
  });
});