/**
 * Automation trigger suppression guard (design 2026-12-28 §4, plan Task 7).
 *
 * Source-text guard: the securityFinding trigger scan must skip rows stamped
 * "suppressedBy" — suppressed findings never fire automations in v1 (no
 * opt-in param). Pure fs read; no module graph loaded.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const src = readFileSync(join(__dirname, 'automations.ts'), 'utf-8');

describe('securityFinding trigger suppression guard', () => {
  it('scan excludes rows stamped by a suppression rule', () => {
    const fnStart = src.indexOf('async function evaluateSecurityFindingTriggers');
    expect(fnStart).toBeGreaterThan(-1);
    const fnSrc = src.slice(fnStart, src.indexOf('// ── Container-log triggers', fnStart));

    const selectIdx = fnSrc.indexOf('FROM flow_security_findings');
    expect(selectIdx).toBeGreaterThan(-1);
    const whereBlock = fnSrc.slice(selectIdx, fnSrc.indexOf('ORDER BY', selectIdx));

    expect(whereBlock).toContain('"suppressedBy" IS NULL');
    // The guard belongs to the BASE where (before the optional kinds clause),
    // so it applies regardless of the trigger's kinds filter.
    const guardIdx = whereBlock.indexOf('"suppressedBy" IS NULL');
    const kindsIdx = whereBlock.indexOf('kind = ANY');
    expect(guardIdx).toBeGreaterThan(-1);
    if (kindsIdx > -1) expect(guardIdx).toBeLessThan(kindsIdx);
  });
});