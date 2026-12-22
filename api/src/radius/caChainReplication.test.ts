/**
 * Regression guard for the CA-CHAIN replication path (2026-12: RADIUS failover
 * slaves validated EAP-TLS client certs with a bundle carrying the ROOT only —
 * every client cert chains through the UNM intermediate and a leaf-only
 * supplicant does not send it mid-handshake, so auth failed with "unable to
 * get local issuer certificate" on slaves that had no shared /data/ca volume).
 * The fix ships the FULL chain (root + intermediate) in the replication
 * payload: backup.ts exports `caChainPem`, push mode forwards it, the inbound
 * endpoint accepts it (plus the legacy root-only `caRootPem`), and the
 * pull-mode export endpoint returns it. Structural by design (reads the TS
 * sources, like intermediateCaDelivery.test.ts mirrors the shell entrypoints)
 * — pins the chain in CI so a future edit cannot silently drop a link.
 */
import fs from 'fs';
import path from 'path';

const ROOT = path.resolve(__dirname, '../../..');
const BACKUP = fs.readFileSync(path.join(ROOT, 'api/src/backup.ts'), 'utf8');
const REPLICATION = fs.readFileSync(path.join(ROOT, 'api/src/replication.ts'), 'utf8');
const ROUTES = fs.readFileSync(path.join(ROOT, 'api/src/routes/backups.ts'), 'utf8');

describe('CA chain replication path', () => {
  it('backup.ts reads BOTH root and intermediate into the chain PEM', () => {
    expect(BACKUP).toContain("'/data/ca/root_ca.crt'");
    expect(BACKUP).toContain("'/data/ca/intermediate_ca.crt'");
    // The chain reader must fold both files into one PEM.
    const fn = BACKUP.slice(BACKUP.indexOf('function readLocalCaChainPem'));
    expect(fn.slice(0, fn.indexOf('\n}'))).toContain('LOCAL_CA_ROOT_PATH');
    expect(fn.slice(0, fn.indexOf('\n}'))).toContain('LOCAL_CA_INTERMEDIATE_PATH');
  });

  it('backup.ts ships caChainPem with the radius section', () => {
    expect(BACKUP).toContain("sections.includes('radius') ? { caChainPem: readLocalCaChainPem() }");
  });

  it('backup.ts apply-side adopts the chain into radiusTrustedCaPem', () => {
    expect(BACKUP).toContain("updateSetting('radiusTrustedCaPem', caChain)");
    // Both the new field and the legacy root-only field must be accepted.
    expect(BACKUP).toContain('archive.caChainPem');
    expect(BACKUP).toContain('archive.caRootPem');
  });

  it('push mode forwards caChainPem to the peer inbound endpoint', () => {
    expect(REPLICATION).toContain('body.caChainPem = archive.caChainPem');
  });

  it('inbound endpoint accepts caChainPem (and legacy caRootPem)', () => {
    expect(ROUTES).toContain('caChainPem?: unknown');
    expect(ROUTES).toContain('caRootPem?: unknown');
    expect(ROUTES).toContain('{ caChainPem: body.caChainPem }');
  });

  it('pull-mode export endpoint RETURNS caChainPem (was silently dropped before)', () => {
    const exportBlock = ROUTES.slice(ROUTES.indexOf("backupsRouter.get('/replication/export'"));
    const block = exportBlock.slice(0, exportBlock.indexOf('\n});'));
    expect(block).toContain('body.caChainPem = archive.caChainPem');
  });

  it('no key material ever crosses the replication boundary', () => {
    // Only the two PUBLIC cert paths may be read by the chain exporter.
    const fn = BACKUP.slice(BACKUP.indexOf('function readLocalCaChainPem'));
    const body = fn.slice(0, fn.indexOf('\n}'));
    expect(body).not.toMatch(/_key|\.key|private/i);
  });
});