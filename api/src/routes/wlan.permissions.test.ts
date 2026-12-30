/**
 * Permission-gate test for the /wlan routes — the router builds EVERY route's
 * gate from WLAN_ROUTE_PERMISSIONS (the DIAGNOSTIC_ROUTE_PERMISSIONS house
 * pattern), so pinning this map pins the gates. The three read routes
 * (overview/imports/drift) need `wifi:read`; the import trigger needs the
 * separate `wifi:write` — phase 0 is read-only against the device, but the
 * import writes the UNM registry, so it is gated above plain reads.
 */

// uuid v14 ships an ESM node entry that jest cannot require — importing the
// router reaches it via wlan/import.ts (uuid), the plugin-dispatch chain and
// db. The map test never calls uuid; the mock just lets the module graph load
// (house pattern: diagnostics.permissions.test.ts). The v5 stub only needs to
// survive module load: wlan.ts now imports wlan/mobileconfig.ts, which
// computes its payload-UUID namespace at import time (Task 6).
jest.mock('uuid', () => ({
  v4: () => '00000000-0000-4000-8000-000000000000',
  v5: Object.assign((value: string) => `5-${value}`, {
    DNS: '6ba7b810-9dad-11d1-80b4-00c04fd430c8',
    URL: '6ba7b811-9dad-11d1-80b4-00c04fd430c8',
  }),
}));

import { WLAN_ROUTE_PERMISSIONS } from './wlan';

describe('WLAN_ROUTE_PERMISSIONS', () => {
  it('maps the three read routes to wifi:read', () => {
    const readRoutes = ['overview', 'imports', 'drift'] as const;
    for (const route of readRoutes) {
      expect(WLAN_ROUTE_PERMISSIONS[route]).toBe('wifi:read');
    }
  });

  it('maps the import trigger to wifi:write', () => {
    expect(WLAN_ROUTE_PERMISSIONS.import).toBe('wifi:write');
  });

  it('has exactly the four /wlan routes as keys', () => {
    expect(Object.keys(WLAN_ROUTE_PERMISSIONS).sort()).toEqual([
      'drift',
      'import',
      'imports',
      'overview',
    ]);
  });
});