// appAutoSeed.ts wraps the pure sync function under test with the DB worker
// (db/leader/stats). Mock the DB module so the ESM `uuid` package inside db.ts
// is never required (Jest runs CommonJS) — same pattern as reverseDns.worker.test.ts.
jest.mock('../db', () => ({
  db: {},
  pool: {},
  poolTelemetry: {},
  isTelemetrySplit: () => false,
}));

import {
  computeApplicationSync,
  memberImageRefs,
  resolveSeedTarget,
  MULTI_SERVICE_SEED_MAX_MEMBERS,
  type SeenWorkload,
  type ExistingApplication,
} from './appAutoSeed';
import type { AppProfile } from '../applications/catalog';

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

// Task 7 (D2a): multi-service containers report image:null but carry member
// images in extra.containers[] — seed from the first matching member, capped.
describe('memberImageRefs', () => {
  it('reads member images in order, skipping blanks', () => {
    const extra = JSON.stringify({ containers: [{ image: 'postgres:16' }, { image: '' }, { image: 'docker.litellm.ai/berriai/litellm:l' }] });
    expect(memberImageRefs(extra)).toEqual(['postgres:16', 'docker.litellm.ai/berriai/litellm:l']);
  });

  it('tolerates malformed extra', () => {
    expect(memberImageRefs('{oops')).toEqual([]);
    expect(memberImageRefs(undefined)).toEqual([]);
  });
});

const PROFILES: AppProfile[] = [
  { id: 'litellm', name: 'LiteLLM', kind: 'container', imageMatchers: ['^litellm$'], healthChecks: [], logSources: [], metrics: [], credentialSchema: [], builtin: true },
  { id: 'postgres', name: 'Postgres', kind: 'container', imageMatchers: ['^postgres$'], healthChecks: [], logSources: [], metrics: [], credentialSchema: [], builtin: true },
];

describe('resolveSeedTarget', () => {
  it('seeds image-null rows from the first matching member', () => {
    const extra = JSON.stringify({ containers: [{ image: 'docker.litellm.ai/berriai/litellm:latest' }, { image: 'postgres:16' }] });
    expect(resolveSeedTarget({ image: null, extra }, PROFILES)).toEqual({
      image: 'docker.litellm.ai/berriai/litellm:latest',
      profile: PROFILES[0],
    });
  });

  it('does not seed rows above the member cap', () => {
    // 5 members, first matches a profile — the cap must still block seeding.
    const members = Array.from({ length: MULTI_SERVICE_SEED_MAX_MEMBERS + 1 }, (_, i) => ({ image: `svc${i}:1` }));
    members[0] = { image: 'postgres:16' };
    expect(resolveSeedTarget({ image: null, extra: JSON.stringify({ containers: members }) }, PROFILES)).toBeNull();
  });

  it('rows with an image set keep the direct path (member fallback never runs)', () => {
    const extra = JSON.stringify({ containers: [{ image: 'postgres:16' }] });
    // image set AND matched → direct result, members ignored
    expect(resolveSeedTarget({ image: 'litellm:1', extra }, PROFILES)).toEqual({
      image: 'litellm:1',
      profile: PROFILES[0],
    });
    // image set but unmatched → null even though a member would match
    expect(resolveSeedTarget({ image: 'custom:1', extra }, PROFILES)).toBeNull();
  });
});