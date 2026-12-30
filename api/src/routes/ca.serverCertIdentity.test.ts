/**
 * Structural contract test for the POST /ca/radius-server-cert identity
 * customization wiring (same sanctioned pattern as ca.rebootstrapDn.test.ts —
 * the repo has no supertest/HTTP layer). Pins:
 *  - the route parses the body through parseServerCertIssueBody and 400s on
 *    its gathered errors (bad cn/sans is a client error, never a 502),
 *  - the parsed cn/sans spread into issueRadiusServerCert (omitted keys keep
 *    the library defaults: unm-radius + localhost),
 *  - BOTH automatic CA-swap re-issuance sites (re-bootstrap + chain import)
 *    preserve the currently deployed identity via currentServerCertIdentity(),
 *    so a custom CN/SANs survive a CA re-bootstrap instead of silently
 *    reverting to the defaults.
 */
import { readFileSync } from 'fs';
import { join } from 'path';

const src = readFileSync(join(__dirname, 'ca.ts'), 'utf8');

describe('POST /ca/radius-server-cert identity customization wiring', () => {
  it('parses the body through parseServerCertIssueBody and 400s on its errors', () => {
    expect(src).toContain('parseServerCertIssueBody(req.body)');
    expect(src).toMatch(/parsed\.errors\.length > 0[\s\S]{0,240}res\.status\(400\)/);
  });

  it('spreads the parsed cn/sans into issueRadiusServerCert', () => {
    expect(src).toContain('...(parsed.cn !== null ? { cn: parsed.cn } : {})');
    expect(src).toContain('...(parsed.sans.length > 0 ? { sans: parsed.sans } : {})');
  });

  it('both automatic CA-swap re-issuance sites preserve the current identity', () => {
    const preserves = src.match(/\.\.\.currentServerCertIdentity\(\)/g) ?? [];
    expect(preserves).toHaveLength(2);
    expect(src).not.toContain('issueRadiusServerCert({ restart: false })');
  });
});