/**
 * radiusMonitor.rejectBurst.test.ts — structural contract for the
 * reject-burst job in workers/radiusMonitor.ts.
 *
 * The repo has no HTTP/supertest layer and the worker's aggregation is plain
 * SQL against radpostauth, so (same pattern as ca.serverCertIdentity.test.ts /
 * ca.rebootstrapSettle.test.ts) the wiring is pinned as source fragments:
 * settings read live, pure parser used, probe excluded from the count,
 * clients with a recent ACCEPT suppressed, threshold applied in SQL, the
 * dedupeKey family, and the stale-key resolve path (which also cleans up
 * after the alert is disabled or the worker restarts).
 */

import { readFileSync } from 'fs';
import { join } from 'path';

const src = readFileSync(join(__dirname, 'radiusMonitor.ts'), 'utf8');

describe('reject-burst job wiring (radiusMonitor.ts)', () => {
  it('the job is documented in the header (five jobs, not four)', () => {
    expect(src).toContain('REJECT-BURST');
    expect(src).toContain('Five jobs');
  });

  it('the beat calls scanRejectBursts()', () => {
    expect(src).toContain('await scanRejectBursts();');
  });

  it('all three settings are read live via getEffectiveSettingValue', () => {
    expect(src).toContain("getEffectiveSettingValue('radiusRejectBurstEnabled')");
    expect(src).toContain("getEffectiveSettingValue('radiusRejectBurstThreshold')");
    expect(src).toContain("getEffectiveSettingValue('radiusRejectBurstWindowMinutes')");
  });

  it('values go through the pure parser (defaults + clamping), not raw Number()', () => {
    expect(src).toContain('parseRejectBurstSettings(');
  });

  it('the aggregation SQL excludes the probe client (its rejects are by design)', () => {
    expect(src).toContain('username IS DISTINCT FROM');
  });

  it('the aggregation SQL suppresses clients with a recent ACCEPT in the window', () => {
    expect(src).toContain('NOT EXISTS');
    expect(src).toContain('Access-Accept');
  });

  it('the threshold is applied in SQL (HAVING count)', () => {
    expect(src).toContain('HAVING count(*) >=');
  });

  it('bursts emit under the radius:reject-burst: dedupeKey family via the shared text builder', () => {
    expect(src).toContain('radius:reject-burst:');
    expect(src).toContain('buildRejectBurstNotification(');
  });

  it('stale burst notifications are resolved (open-key query + diff + bulk resolve)', () => {
    expect(src).toContain("LIKE 'radius:reject-burst:%'");
    expect(src).toContain('staleBurstKeys(');
    // The slave-reject path already resolves by dedupeKey; the burst path adds
    // its own resolve call on top.
    expect((src.match(/resolveNotificationsByDedupeKeys\(/g) ?? []).length).toBeGreaterThanOrEqual(2);
  });
});