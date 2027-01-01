/**
 * Unit tests for the fbox health-check catalog (health-catalog wave-3 task 1).
 *
 * The catalog module is PURE (no server, no network) — these tests only need
 * the module import. index.ts starts the plugin server at module load, so the
 * wire-level emission sites are not importable here.
 */
import {
  FBOX_ADDRESS_CONFIGURED,
  FBOX_AUTHENTICATION,
  FBOX_CREDENTIALS,
  FBOX_DEVICE_IDENTIFICATION,
  FBOX_COLLECTION,
  FBOX_DATA,
  FBOX_HEALTH_CHECK_CATALOG,
} from '../src/healthChecks';

describe('FBOX_HEALTH_CHECK_CATALOG', () => {
  it('catalog declares the pinned checks', () => {
    // Pinned contract (plan task 1): exact ids, labels, default severities,
    // in this order. Ids are stable forever — per-device overrides bind to them.
    expect(
      FBOX_HEALTH_CHECK_CATALOG.map((c) => ({ id: c.id, label: c.label, defaultSeverity: c.defaultSeverity }))
    ).toEqual([
      { id: 'fbox-address-configured', label: 'Address configured', defaultSeverity: 'critical' },
      { id: 'fbox-credentials', label: 'Credentials', defaultSeverity: 'critical' },
      { id: 'fbox-authentication', label: 'Authentication', defaultSeverity: 'critical' },
      { id: 'fbox-device-identification', label: 'Device identification', defaultSeverity: 'warning' },
      { id: 'fbox-data', label: 'Data', defaultSeverity: 'warning' },
      { id: 'fbox-collection', label: 'Monitoring collection', defaultSeverity: 'critical' },
    ]);
  });

  it('descriptors are shared with emission sites', () => {
    // The named descriptors must BE the catalog entries (not copies) so
    // index.ts can reference them at the fail sites and the catalog can never
    // drift from what is emitted.
    expect(FBOX_HEALTH_CHECK_CATALOG).toContain(FBOX_ADDRESS_CONFIGURED);
    expect(FBOX_HEALTH_CHECK_CATALOG).toContain(FBOX_CREDENTIALS);
    expect(FBOX_HEALTH_CHECK_CATALOG).toContain(FBOX_AUTHENTICATION);
    expect(FBOX_HEALTH_CHECK_CATALOG).toContain(FBOX_DEVICE_IDENTIFICATION);
    expect(FBOX_HEALTH_CHECK_CATALOG).toContain(FBOX_DATA);
    expect(FBOX_HEALTH_CHECK_CATALOG).toContain(FBOX_COLLECTION);
    expect(FBOX_ADDRESS_CONFIGURED.id).toBe('fbox-address-configured');
    expect(FBOX_CREDENTIALS.id).toBe('fbox-credentials');
    expect(FBOX_AUTHENTICATION.id).toBe('fbox-authentication');
    expect(FBOX_DEVICE_IDENTIFICATION.id).toBe('fbox-device-identification');
    expect(FBOX_DATA.id).toBe('fbox-data');
    expect(FBOX_COLLECTION.id).toBe('fbox-collection');
  });

  it('gives every descriptor a non-empty label', () => {
    for (const c of FBOX_HEALTH_CHECK_CATALOG) {
      expect(typeof c.label).toBe('string');
      expect(c.label.length).toBeGreaterThan(0);
    }
  });

  it('declares no duplicate ids', () => {
    const ids = FBOX_HEALTH_CHECK_CATALOG.map((c) => c.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it('uses kebab-case, plugin-prefixed ids', () => {
    for (const c of FBOX_HEALTH_CHECK_CATALOG) {
      expect(c.id).toMatch(/^fbox-[a-z0-9-]+$/);
    }
  });
});