/**
 * devices.healthReasons.test.ts — pin for the additive health-override flags
 * (checkId / muted / overrideId) that Task 6 persists on devices.healthReasons
 * and that GET /devices must surface (device-health-catalog, controller ruling).
 *
 * Without the passthrough in parseHealthReasonsField the list endpoint strips
 * the flags, so the webapp's Devices-list mute affordance (hasMutedReasons)
 * would never fire. parseHealthReasonsField is the pure serializer seam the
 * list endpoint (serializeDevice) and the per-assignment telemetry snapshot
 * both route through — tested directly, minimum-diff equivalent of the
 * dnsZones / serializeRun house pattern (the function is pure, no req/res).
 *
 * Mocks: ../db is mocked so the ESM `uuid` package inside db.ts is never
 * required under Jest's CJS runtime; ../auth/middleware and ../workers/
 * telemetry are stubbed to keep the router's module graph light (the heavy
 * telemetry worker is not exercised here).
 */
jest.mock('uuid', () => ({ v4: () => '99999999-9999-4999-8999-999999999999' }));

jest.mock('../db', () => ({
  db: {
    insert: jest.fn(),
    select: jest.fn(),
    update: jest.fn(),
    delete: jest.fn(),
    query: {},
  },
  pool: { query: jest.fn(), connect: jest.fn() },
  poolTelemetry: { query: jest.fn() },
  dbTelemetry: { query: jest.fn() },
  // db.ts exports these as module-level constants — the mock must match.
  isTelemetrySplit: false,
  DEFAULT_CONNECTION_TIMEOUT_MS: 5000,
  DEFAULT_POOL_MAX: 20,
}));

jest.mock('../auth/middleware', () => ({
  requireAuth: (_req: unknown, _res: unknown, next: () => void) => next(),
  requirePermission: () => (_req: unknown, _res: unknown, next: () => void) => next(),
  requireDeviceAccess: () => (_req: unknown, _res: unknown, next: () => void) => next(),
}));

jest.mock('../workers/telemetry', () => ({
  forceRefreshDevices: jest.fn(),
}));

import { parseHealthReasonsField } from './devices';

describe('parseHealthReasonsField — additive health-override flags', () => {
  it('passes muted/checkId/overrideId through when the stored row carries them', () => {
    const stored = JSON.stringify([
      {
        pluginId: 'zfs',
        pluginName: 'ZFS',
        severity: 'critical',
        message: 'pool rpool is FAULTED',
        checkId: 'pool-state',
        muted: true,
        overrideId: '11111111-2222-4333-8444-555555555555',
      },
    ]);
    const out = parseHealthReasonsField(stored);
    expect(out).toHaveLength(1);
    // Existing coercions stay byte-identical AND the additive flags survive.
    expect(out[0]).toMatchObject({
      pluginId: 'zfs',
      pluginName: 'ZFS',
      severity: 'critical',
      message: 'pool rpool is FAULTED',
      checkId: 'pool-state',
      muted: true,
      overrideId: '11111111-2222-4333-8444-555555555555',
    });
  });

  it('leaves legacy rows (no flags) unchanged — additive fields absent/undefined', () => {
    const stored = JSON.stringify([
      { pluginId: 'zfs', pluginName: 'ZFS', severity: 'warning', message: 'scrubbing' },
    ]);
    const out = parseHealthReasonsField(stored);
    expect(out).toHaveLength(1);
    expect(out[0].checkId).toBeUndefined();
    expect(out[0].overrideId).toBeUndefined();
    // Pinned coercion `o['muted'] === true` yields an explicit boolean false
    // for legacy rows — hasMutedReasons treats false as not-muted, so the
    // Devices-list affordance does not fire (no behavior change).
    expect(out[0].muted).toBe(false);
    // Existing coercions untouched.
    expect(out[0]).toMatchObject({
      pluginId: 'zfs',
      pluginName: 'ZFS',
      severity: 'warning',
      message: 'scrubbing',
    });
  });

  it('coerces a non-boolean muted to false (never undefined-as-truthy)', () => {
    const stored = JSON.stringify([
      { pluginId: 'p', severity: 'warning', message: 'm', muted: 'yes' },
    ]);
    const out = parseHealthReasonsField(stored);
    expect(out[0].muted).toBe(false);
  });

  it('corrupt / empty JSON still degrades to [] (existing safety untouched)', () => {
    expect(parseHealthReasonsField('{not json')).toEqual([]);
    expect(parseHealthReasonsField('')).toEqual([]);
    expect(parseHealthReasonsField(null)).toEqual([]);
    expect(parseHealthReasonsField(undefined)).toEqual([]);
  });
});