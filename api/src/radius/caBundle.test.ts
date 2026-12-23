/**
 * Unit tests for buildCaBundle (radiusRender.ts) — the CA trust bundle that a
 * RADIUS failover slave uses to validate client certs issued by its replication
 * source's CA. The bundle carries the LOCAL CHAIN (root, then intermediate —
 * client certs chain THROUGH the intermediate and a leaf-only supplicant does
 * not send it mid-handshake) before the trusted roots. Pure string logic:
 * no DB, no fs.
 */
import { buildCaBundle } from './radiusRender';

const cert = (label: string): string =>
  `-----BEGIN CERTIFICATE-----\n${Buffer.from(`fake-cert-${label}`).toString('base64')}\n-----END CERTIFICATE-----`;

describe('buildCaBundle', () => {
  it('returns empty when neither source has a certificate', () => {
    expect(buildCaBundle(null, null, '')).toBe('');
    expect(buildCaBundle('', null, 'no pem here')).toBe('');
  });

  it('passes through the local root alone', () => {
    const out = buildCaBundle(cert('local'), null, '');
    expect(out).toContain(cert('local'));
    expect(out.trim().split('\n').filter((l) => l.includes('BEGIN CERTIFICATE')).length).toBe(1);
  });

  it('passes through trusted roots alone (slave without a local CA)', () => {
    const out = buildCaBundle(null, null, cert('primary-root'));
    expect(out).toContain(cert('primary-root'));
  });

  it('concatenates local root first, then trusted roots', () => {
    const out = buildCaBundle(cert('local'), null, `${cert('trusted-a')}\n${cert('trusted-b')}`);
    const ia = out.indexOf(cert('local'));
    const ib = out.indexOf(cert('trusted-a'));
    const ic = out.indexOf(cert('trusted-b'));
    expect(ia).toBeGreaterThanOrEqual(0);
    expect(ib).toBeGreaterThan(ia);
    expect(ic).toBeGreaterThan(ib);
  });

  it('de-duplicates the same certificate appearing in both sources', () => {
    const root = cert('shared-root');
    const out = buildCaBundle(root, null, `${root}\n${cert('extra')}`);
    const count = out.split('BEGIN CERTIFICATE').length - 1;
    expect(count).toBe(2); // shared once + extra
  });

  it('ignores non-certificate PEM blocks (keys, CRLs) and surrounding text', () => {
    const keyPem = '-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----';
    const out = buildCaBundle(null, null, `# comment\n${keyPem}\n${cert('root')}`);
    expect(out).not.toContain('PRIVATE KEY');
    expect(out).toContain(cert('root'));
  });

  it('normalizes whitespace inside a block for de-duplication', () => {
    const compact = cert('x').replace(/\n/g, ' ');
    const out = buildCaBundle(cert('x'), null, compact);
    const count = out.split('BEGIN CERTIFICATE').length - 1;
    expect(count).toBe(1);
  });

  it('places the local intermediate between the root and the trusted roots', () => {
    const root = cert('local-root');
    const inter = cert('local-intermediate');
    const trusted = cert('trusted');
    const out = buildCaBundle(root, inter, trusted);
    expect(out.indexOf(root)).toBeLessThan(out.indexOf(inter));
    expect(out.indexOf(inter)).toBeLessThan(out.indexOf(trusted));
  });

  it('carries an intermediate even without a local root', () => {
    const out = buildCaBundle(null, cert('local-intermediate'), '');
    expect(out).toContain(cert('local-intermediate'));
  });

  it('de-duplicates an intermediate that also arrives via trusted roots', () => {
    const inter = cert('shared-intermediate');
    const out = buildCaBundle(cert('local-root'), inter, inter);
    expect(out.split('BEGIN CERTIFICATE').length - 1).toBe(2);
  });
});
