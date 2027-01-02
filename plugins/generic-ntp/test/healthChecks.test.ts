/**
 * Unit tests for the generic-ntp health-check catalog (health-catalog wave-3 task 13).
 *
 * The catalog module is PURE (no server, no network) — these tests only need
 * the module import. index.ts starts the plugin server at module load, so the
 * wire-level emission sites are not importable here.
 */
import {
  GENERIC_NTP_ADDRESS_CONFIGURED,
  GENERIC_NTP_REACHABLE,
  GENERIC_NTP_SYNCHRONIZATION,
  GENERIC_NTP_COLLECTION,
  GENERIC_NTP_HEALTH_CHECK_CATALOG,
} from '../src/healthChecks';

describe('GENERIC_NTP_HEALTH_CHECK_CATALOG', () => {
  it('catalog declares the pinned checks', () => {
    // Pinned contract (plan task 13): exact ids, labels, default severities,
    // in this order. Ids are stable forever — per-device overrides bind to them.
    expect(
      GENERIC_NTP_HEALTH_CHECK_CATALOG.map((c) => ({ id: c.id, label: c.label, defaultSeverity: c.defaultSeverity }))
    ).toEqual([
      { id: 'generic-ntp-address-configured', label: 'Address configured', defaultSeverity: 'critical' },
      { id: 'generic-ntp-reachable', label: 'NTP service reachable', defaultSeverity: 'critical' },
      { id: 'generic-ntp-synchronization', label: 'Clock synchronization', defaultSeverity: 'warning' },
      { id: 'generic-ntp-collection', label: 'Monitoring collection', defaultSeverity: 'critical' },
    ]);
  });

  it('descriptors are shared with emission sites', () => {
    // The named descriptors must BE the catalog entries (not copies) so
    // index.ts can reference them at the fail sites and the catalog can never
    // drift from what is emitted.
    expect(GENERIC_NTP_HEALTH_CHECK_CATALOG).toContain(GENERIC_NTP_ADDRESS_CONFIGURED);
    expect(GENERIC_NTP_HEALTH_CHECK_CATALOG).toContain(GENERIC_NTP_REACHABLE);
    expect(GENERIC_NTP_HEALTH_CHECK_CATALOG).toContain(GENERIC_NTP_SYNCHRONIZATION);
    expect(GENERIC_NTP_HEALTH_CHECK_CATALOG).toContain(GENERIC_NTP_COLLECTION);
    expect(GENERIC_NTP_ADDRESS_CONFIGURED.id).toBe('generic-ntp-address-configured');
    expect(GENERIC_NTP_REACHABLE.id).toBe('generic-ntp-reachable');
    expect(GENERIC_NTP_SYNCHRONIZATION.id).toBe('generic-ntp-synchronization');
    expect(GENERIC_NTP_COLLECTION.id).toBe('generic-ntp-collection');
  });

  it('gives every descriptor a non-empty label and description', () => {
    for (const c of GENERIC_NTP_HEALTH_CHECK_CATALOG) {
      expect(typeof c.label).toBe('string');
      expect(c.label.length).toBeGreaterThan(0);
      expect(typeof c.description).toBe('string');
      expect((c.description as string).length).toBeGreaterThan(0);
    }
  });

  it('declares no duplicate ids', () => {
    const ids = GENERIC_NTP_HEALTH_CHECK_CATALOG.map((c) => c.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it('uses kebab-case, plugin-prefixed ids', () => {
    for (const c of GENERIC_NTP_HEALTH_CHECK_CATALOG) {
      expect(c.id).toMatch(/^generic-ntp-[a-z0-9-]+$/);
    }
  });

  it('addresses the synchronization check as the only warning-severity check', () => {
    // Verdict mapping (plan task 13): unsynchronized → warning; everything
    // else critical. address-configured is ONE check at TWO sites (no address
    // + unparseable target) — the catalog must NOT contain a second id for it.
    const warnings = GENERIC_NTP_HEALTH_CHECK_CATALOG.filter((c) => c.defaultSeverity === 'warning');
    expect(warnings.map((c) => c.id)).toEqual(['generic-ntp-synchronization']);
    const addressIds = GENERIC_NTP_HEALTH_CHECK_CATALOG.filter((c) => c.id.includes('address')).map((c) => c.id);
    expect(addressIds).toEqual(['generic-ntp-address-configured']);
  });
});