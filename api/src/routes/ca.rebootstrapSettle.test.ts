/**
 * Structural contract test for the CA-restart settle wait (prod incident
 * 2026-12-16: the re-bootstrap path re-signed immediately after the CA swap,
 * hit step-ca's post-restart admin-OTT `iat` window, and its server-cert
 * re-issuance 401'd — leaving RADIUS serving the self-signed fallback that
 * clients importing the new root do not trust).
 *
 * The repo has no supertest/HTTP layer (see ca.rebootstrapDn.test.ts); this
 * pins the WIRING: both post-CA-restart paths (re-bootstrap + chain import)
 * wait through the SHARED constant before the first re-sign, and in the
 * re-bootstrap handler the wait sits between the completion check and the
 * re-issuance calls. Same sanctioned pattern as flowsSourcesSql.test.ts
 * (structural source assertions when a mock chain is impractical).
 */
import { readFileSync } from 'fs';
import { join } from 'path';

const src = readFileSync(join(__dirname, 'ca.ts'), 'utf8');

describe('CA-restart settle wait wiring', () => {
  it('defines the shared settle constant at 7s (5s admin-token iat skew + 2s margin)', () => {
    expect(src).toMatch(/const CA_RESTART_SETTLE_MS = 7_000;/);
  });

  it('both post-restart paths (re-bootstrap + chain import) wait through the constant', () => {
    const waits = src.match(/setTimeout\(resolve, CA_RESTART_SETTLE_MS\)/g) ?? [];
    expect(waits).toHaveLength(2);
  });

  it('re-bootstrap waits AFTER the done check and BEFORE the re-issuance calls', () => {
    const doneIdx = src.indexOf("if (!status.startsWith('done'))");
    const waitIdx = src.indexOf('setTimeout(resolve, CA_RESTART_SETTLE_MS)');
    const reissueIdx = src.indexOf('reissueIssuedWifiCerts()');
    const serverCertIdx = src.indexOf('issueRadiusServerCert({ restart: false, ...currentServerCertIdentity() })');
    expect(doneIdx).toBeGreaterThan(-1);
    expect(waitIdx).toBeGreaterThan(doneIdx);
    expect(reissueIdx).toBeGreaterThan(waitIdx);
    expect(serverCertIdx).toBeGreaterThan(waitIdx);
  });
});