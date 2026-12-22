// appAutoSeed.ts wraps the pure sync function under test with the DB worker
// (db/leader/stats). Mock the DB module so the ESM `uuid` package inside db.ts
// is never required (Jest runs CommonJS) — same pattern as reverseDns.worker.test.ts.
jest.mock('../db', () => ({
  db: {},
  pool: {},
  poolTelemetry: {},
  isTelemetrySplit: () => false,
}));

import { computeApplicationSync, type SeenWorkload, type ExistingApplication } from './appAutoSeed';

const seen: SeenWorkload[] = [
  { sourceKind: 'container', sourceDeviceId: 'd1', sourcePluginId: 'ix-truenas', sourceLocator: 'nextcloud', image: 'nextcloud:28', profileId: 'nextcloud' },
];
const NOW = '2026-12-21T00:00:00.000Z';

describe('computeApplicationSync', () => {
  it('inserts a seen workload with no existing application', () => {
    const { upserts, staleIds } = computeApplicationSync({ seen, existing: [], now: NOW });
    expect(upserts).toHaveLength(1);
    expect(upserts[0].sourceLocator).toBe('nextcloud');
    expect(staleIds).toEqual([]);
  });

  it('updates lastSeenAt for an existing application', () => {
    const existing: ExistingApplication[] = [{ id: 'a1', sourceDeviceId: 'd1', sourcePluginId: 'ix-truenas', sourceLocator: 'nextcloud', status: 'UNKNOWN', staleSince: null }];
    const { upserts } = computeApplicationSync({ seen, existing, now: NOW });
    expect(upserts[0].id).toBe('a1');
    expect(upserts[0].lastSeenAt).toBe(NOW);
  });

  // RULING (plan bug): the brief reused the module-level `seen` (nextcloud) but
  // asserted upserts length 0. With seen=[nextcloud] the correct result is
  // upserts=[nextcloud] (length 1). Using an empty `seen` isolates the
  // absent→STALE path and matches the written expectations.
  it('marks an absent application stale', () => {
    const existing: ExistingApplication[] = [{ id: 'a1', sourceDeviceId: 'd1', sourcePluginId: 'ix-truenas', sourceLocator: 'gone', status: 'UNKNOWN', staleSince: null }];
    const { upserts, staleIds } = computeApplicationSync({ seen: [], existing, now: NOW });
    expect(upserts).toHaveLength(0);
    expect(staleIds).toEqual(['a1']);
  });

  it('clears staleSince when a stale app reappears', () => {
    const existing: ExistingApplication[] = [{ id: 'a1', sourceDeviceId: 'd1', sourcePluginId: 'ix-truenas', sourceLocator: 'nextcloud', status: 'STALE', staleSince: '2026-12-20T00:00:00.000Z' }];
    const { upserts } = computeApplicationSync({ seen, existing, now: NOW });
    expect(upserts[0].staleSince).toBeNull();
    expect(upserts[0].status).toBe('UNKNOWN');
  });
});