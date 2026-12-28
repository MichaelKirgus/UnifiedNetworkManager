/**
 * Structural source-contract pins for the logRules worker's app_log_micro
 * scan phase (Plan 4a Task 3). The beat is private module state wired to
 * leader/trigger/stats and cannot run in a unit test (worker-harness rule
 * 13), so the contracts that matter are pinned against the source text:
 * the tier-2 scan SQL + watermark guard, the independent app watermark with
 * the same advance contract, name resolution on the CORE pool, the stats
 * field and the handleHit app-context merge. The pure mapping logic itself
 * is covered by logRules/appRows.test.ts.
 */

import { readFileSync } from 'fs';
import { join } from 'path';

const SRC = readFileSync(join(__dirname, 'logRules.ts'), 'utf8');

describe('logRules worker — app_log_micro scan phase (structural)', () => {
  it('scans app_log_micro on the telemetry pool with the tsMs guard', () => {
    expect(SRC).toContain('FROM app_log_micro');
    expect(SRC).toContain('"tsMs" > $1 AND "tsMs" < $2');
    expect(SRC).toContain('ORDER BY "tsMs" ASC LIMIT $3');
    // The scan must read the tier-2 pool, never the core pool.
    expect(SRC).toMatch(/poolTelemetry\.query\(\s*`SELECT "tsMs", "applicationId", "deviceId", "pluginId", level, "srcIp", message\s*FROM app_log_micro/);
  });

  it('keeps an independent app watermark with the same advance contract', () => {
    expect(SRC).toContain('let appWmMs = Date.now();');
    // Full page → advance past the last scanned row (catch-up continues).
    expect(SRC).toContain('appWmMs = Math.max(appWmMs, Number(appScanRows[appScanRows.length - 1].tsMs) + 1);');
    // Partial/empty → advance to the future guard.
    expect(SRC).toContain('appWmMs = Math.max(appWmMs, Date.now() - FUTURE_GUARD_MS);');
  });

  it('fast-forwards the app watermark on the rules-empty path', () => {
    const idx = SRC.indexOf('if (rules.length === 0)');
    expect(idx).toBeGreaterThan(-1);
    const fastPath = SRC.slice(idx, idx + 400);
    expect(fastPath).toContain('appWmMs');
  });

  it('resolves application/device names on the CORE pool (batch, per page)', () => {
    expect(SRC).toContain('FROM applications WHERE id = ANY');
    expect(SRC).toContain('FROM devices WHERE id = ANY');
  });

  it('exposes the app watermark via getLogRulesStats', () => {
    expect(SRC).toContain('appLogWatermarkMs');
  });

  it('handleHit merges the app-log finding context into the finding', () => {
    expect(SRC).toContain('appContext');
    expect(SRC).toContain('Object.assign(context, appContext)');
  });

  it('handleHit enriches the parsed sides with hostnames before upsertFinding', () => {
    // Shared best-effort enrichment seam (documented > inventory > rDNS).
    expect(SRC).toContain('enrichNotificationNames(context, srcIp, dstIp)');
    // Enrichment must run BEFORE the finding is persisted so the row (and its
    // detail/context) carries the resolved names.
    const enrichIdx = SRC.indexOf('enrichNotificationNames(context, srcIp, dstIp)');
    const upsertIdx = SRC.indexOf('await upsertFinding({', enrichIdx);
    expect(enrichIdx).toBeGreaterThan(-1);
    expect(upsertIdx).toBeGreaterThan(enrichIdx);
  });

  it('handleHit appends resolved names to the detail only when a side is named', () => {
    // Null sides are skipped, never fabricated; the raw excerpt is not rewritten.
    expect(SRC).toContain('const srcIp = row.srcIp ?? null;');
    expect(SRC).toContain('const dstIp = row.dstIp ?? null;');
    expect(SRC).toContain('if (srcName || dstName)');
    expect(SRC).toContain('detail += ` — ${labels.join(\' → \')}`;');
  });
});