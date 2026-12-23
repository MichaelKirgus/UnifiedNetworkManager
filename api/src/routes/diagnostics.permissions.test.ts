/**
 * Spec §7 permission-gate test — the diagnostics router builds EVERY route's
 * gate from DIAGNOSTIC_ROUTE_PERMISSIONS, so pinning this map pins the
 * execute-vs-capture distinction (the repo has no HTTP-level test layer;
 * this is the gate test). diagnostics:execute covers probes + history reads;
 * diagnostics:capture covers the sensitive pair (captures + artifacts).
 */

// uuid v14 ships an ESM node entry that jest cannot require — importing the
// router reaches it via auth middleware → db. The map test never calls uuid;
// the mock just lets the module graph load (house pattern: fileRepo.tags.test.ts).
jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));

import { DIAGNOSTIC_ROUTE_PERMISSIONS } from './diagnostics';

describe('DIAGNOSTIC_ROUTE_PERMISSIONS', () => {
  it('maps the five probe types and history to diagnostics:execute', () => {
    for (const purpose of ['ping', 'port-check', 'traceroute', 'dns-check', 'route-lookup', 'runs', 'run-detail']) {
      expect(DIAGNOSTIC_ROUTE_PERMISSIONS[purpose]).toBe('diagnostics:execute');
    }
  });

  it('maps capture and artifact to diagnostics:capture', () => {
    expect(DIAGNOSTIC_ROUTE_PERMISSIONS.capture).toBe('diagnostics:capture');
    expect(DIAGNOSTIC_ROUTE_PERMISSIONS.artifact).toBe('diagnostics:capture');
  });

  it('has exactly the nine known purposes as keys', () => {
    expect(Object.keys(DIAGNOSTIC_ROUTE_PERMISSIONS).sort()).toEqual([
      'artifact',
      'capture',
      'dns-check',
      'ping',
      'port-check',
      'route-lookup',
      'run-detail',
      'runs',
      'traceroute',
    ]);
  });
});