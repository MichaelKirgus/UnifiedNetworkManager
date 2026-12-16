/**
 * Structural contract test for the CA re-bootstrap DN wiring (plan
 * docs/superpowers/plans/2026-12-15-ca-custom-dn.md, task 3).
 *
 * The repo has no supertest/HTTP layer, and the re-bootstrap handler's
 * LOGIC lives in api/src/ca/dnSpec.ts (fully unit-tested there). This
 * test pins the WIRING: the route must parse via parseRebootstrapBody,
 * resolve via resolveRebootstrapDnFields (per-field inheritance against
 * the effective settings — review-focus 1), persist all six settings,
 * and write the dnSpec-built payload to the trigger file. Same sanctioned
 * pattern as flowsSourcesSql.test.ts (structural source assertions when
 * a mock chain is impractical).
 */
import { readFileSync } from 'fs';
import { join } from 'path';

const src = readFileSync(join(__dirname, 'ca.ts'), 'utf8');

describe('POST /ca/rebootstrap DN wiring', () => {
  it('imports the dnSpec helpers', () => {
    for (const fn of [
      'parseRebootstrapBody',
      'resolveRebootstrapDnFields',
      'buildRebootstrapRequestPayload',
    ]) {
      expect(src).toContain(fn);
    }
    expect(src).toMatch(/from '\.\.\/ca\/dnSpec'/);
  });

  it('parses the body through parseRebootstrapBody and rejects on its errors', () => {
    expect(src).toContain('parseRebootstrapBody(body)');
    expect(src).toContain('parsed.errors');
  });

  it('resolves the fields per-key against the effective settings', () => {
    expect(src).toContain('resolveRebootstrapDnFields(');
    expect(src).toContain('getEffectiveValues()');
  });

  it('persists caName + all five DN settings', () => {
    for (const key of [
      'caName',
      'caOrganization',
      'caOrganizationalUnit',
      'caCountry',
      'caProvince',
      'caLocality',
    ]) {
      expect(src).toContain(`updateSetting('${key}'`);
    }
  });

  it('writes the dnSpec-built payload to the trigger file', () => {
    expect(src).toMatch(/fs\.writeFileSync\(requestPath,\s*buildRebootstrapRequestPayload\(/);
  });
});