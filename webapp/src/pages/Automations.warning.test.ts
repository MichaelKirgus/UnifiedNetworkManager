/**
 * Task 12 — source-text guard for the run-history warning chip (plan
 * 2026-12-29-backup-retention-passphrase). The brief calls for a guard, not a
 * render test: Automations.tsx has no page test file and the chip is a
 * one-line wiring change, so this pin reads the page source as text
 * (import-raw, no DOM) and asserts the run-row render references
 * run.warning with warning styling.
 *
 * Non-ASCII is assembled from char codes so this file stays encoding-proof:
 * U+26A0 = warning sign, U+2014 = em dash (—, the row's existing error
 * separator).
 */
import { describe, expect, it } from 'vitest';
import automationsSrc from './Automations.tsx?raw';

const WARN = String.fromCharCode(0x26a0); // ⚠ warning sign
const EM = String.fromCharCode(0x2014); // — em dash (existing error separator)
const BT = '`';

describe('Automations run-history warning chip (source-text guard)', () => {
  it('run row references run.warning', () => {
    expect(automationsSrc).toContain('run.warning');
  });

  it('guards run.warning against null/undefined/empty with a truthy check', () => {
    // Every render site must be conditional — a bare {run.warning} would
    // print "undefined"/"null" chips.
    expect(automationsSrc).toContain('run.warning ?');
  });

  it('succeeded-branch chip uses text-status-warning with title={run.warning}', () => {
    const start = automationsSrc.indexOf("{run.status === 'succeeded'");
    const end = automationsSrc.indexOf("run.status === 'partial'");
    expect(start).toBeGreaterThan(-1);
    expect(end).toBeGreaterThan(start);
    const branch = automationsSrc.slice(start, end);
    expect(branch).toContain('text-status-ok'); // status coloring unchanged
    expect(branch).toContain('text-status-warning');
    expect(branch).toContain('title={run.warning}');
    expect(branch).toContain(`${WARN} {run.warning}`);
    // T12-M1 pin: the chip's OWN truthy guard. Test 2 checks the guard exists
    // somewhere in the file (the append sites satisfy it); without this
    // branch-scoped assertion, a regression dropping ONLY the chip's guard
    // would pass all four tests.
    expect(branch).toContain('run.warning ?');
  });

  it('non-succeeded rows append the warning after the error text (partial/skipped + else)', () => {
    // The append reuses the row's em-dash separator and the warning sign,
    // inside the same span, guarded by a truthy check — exactly two sites.
    const append = '{run.warning ? ' + BT + ' ' + EM + ' ' + WARN + ' ${run.warning}' + BT + " : ''}";
    expect(automationsSrc.split(append).length - 1).toBe(2);
  });
});