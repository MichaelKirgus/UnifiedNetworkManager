/**
 * CertificateRow additive-contract tests — the observe flag (pinning) and
 * vendor meta must be optional, JSON-round-trippable, and must not break
 * existing row construction (other plugins compile against this dist).
 */
import type { CertificateRow } from './certificates';

const baseRow: CertificateRow = {
  name: 'https:443', type: 'https', host: 'fw.example.com', port: 443,
  cert: null, chain: [], valid: null, invalidReason: null,
  daysToExpiry: null, chainDaysToExpiry: null,
};

describe('CertificateRow observe flag + meta (additive)', () => {
  it('constructs with the new optional fields', () => {
    const row: CertificateRow = { ...baseRow, name: 'cert:7', pinning: false, meta: { provider: 'letsencrypt', nice_name: 'app' } };
    expect(row.pinning).toBe(false);
    expect(row.meta).toEqual({ provider: 'letsencrypt', nice_name: 'app' });
  });

  it('omitting the new fields still compiles (additive contract)', () => {
    expect(baseRow.pinning).toBeUndefined();
    expect(baseRow.meta).toBeUndefined();
  });

  it('survives JSON round-trip (plugin → API wire contract)', () => {
    const row: CertificateRow = { ...baseRow, pinning: false, meta: { provider: 'custom', nice_name: 'x' } };
    expect(JSON.parse(JSON.stringify(row))).toEqual(row);
  });
});