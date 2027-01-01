/**
 * Unit tests for the wled health-check catalog (health-catalog wave-2 task 1).
 *
 * The catalog module is PURE (no server, no network) — these tests only need
 * the module import. The wire-level pins (checks[] on /monitoring failures +
 * healthChecks on /discover) live in smoke-test.ts, which boots the real
 * plugin against a mock WLED controller.
 */
import {
  WLED_ADDRESS_CONFIGURED,
  WLED_COLLECTION,
  WLED_HEALTH_CHECK_CATALOG,
  WLED_REACHABLE,
} from '../src/healthChecks';

describe('WLED_HEALTH_CHECK_CATALOG', () => {
  it('catalog declares the pinned checks', () => {
    // Pinned contract (plan task 1): exact ids, labels, default severities,
    // in this order. Ids are stable forever — per-device overrides bind to them.
    expect(
      WLED_HEALTH_CHECK_CATALOG.map((c) => ({ id: c.id, label: c.label, defaultSeverity: c.defaultSeverity }))
    ).toEqual([
      { id: 'wled-address-configured', label: 'Management address configured', defaultSeverity: 'critical' },
      { id: 'wled-reachable', label: 'WLED device reachable', defaultSeverity: 'critical' },
      { id: 'wled-collection', label: 'Monitoring collection', defaultSeverity: 'critical' },
    ]);
  });

  it('descriptors are shared with emission sites', () => {
    // The three named descriptors must BE the catalog entries (not copies) so
    // index.ts can reference them at the fail sites and the catalog can never
    // drift from what is emitted.
    expect(WLED_HEALTH_CHECK_CATALOG).toContain(WLED_ADDRESS_CONFIGURED);
    expect(WLED_HEALTH_CHECK_CATALOG).toContain(WLED_REACHABLE);
    expect(WLED_HEALTH_CHECK_CATALOG).toContain(WLED_COLLECTION);
    expect(WLED_ADDRESS_CONFIGURED.id).toBe('wled-address-configured');
    expect(WLED_REACHABLE.id).toBe('wled-reachable');
    expect(WLED_COLLECTION.id).toBe('wled-collection');
  });

  it('gives every descriptor a non-empty label', () => {
    for (const c of WLED_HEALTH_CHECK_CATALOG) {
      expect(typeof c.label).toBe('string');
      expect(c.label.length).toBeGreaterThan(0);
    }
  });

  it('declares no duplicate ids', () => {
    const ids = WLED_HEALTH_CHECK_CATALOG.map((c) => c.id);
    expect(new Set(ids).size).toBe(ids.length);
  });
});