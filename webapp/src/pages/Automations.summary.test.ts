/**
 * Task 5 — actionSummary chip text for backup actions (plan 2026-12-28):
 * destination, custom name template and the secrets section show up in the
 * rule list's summary chip ("backup config → repo (name), secrets" style).
 * Pure unit pin — no DOM needed (the function is module-pure).
 */
import { describe, expect, it } from 'vitest';
import { actionSummary } from './Automations';
import type { AutomationActionBlock } from '../api/client';

const backup = (over: Record<string, unknown> = {}) =>
  ({ id: 'a1', type: 'internal', kind: 'backup', preset: 'config', ...over }) as AutomationActionBlock;

describe('actionSummary — backup actions', () => {
  it('preset only: "backup config"', () => {
    expect(actionSummary(backup())).toBe('backup config');
  });

  it('repo destination + name template + secrets section', () => {
    expect(
      actionSummary(backup({ destination: 'repo', nameTemplate: 'unm-{{run.at}}', sections: ['identity', 'secrets'] })),
    ).toBe('backup config → repo (unm-{{run.at}}), secrets');
  });

  it('local destination carries no repo marker', () => {
    expect(actionSummary(backup({ destination: 'local' }))).toBe('backup config');
  });

  it('other internal kinds unchanged', () => {
    expect(actionSummary({ id: 'a2', type: 'internal', kind: 'retentionSweep' } as AutomationActionBlock)).toBe('file retention sweep');
    expect(actionSummary({ id: 'a3', type: 'internal', kind: 'replicationSync' } as AutomationActionBlock)).toBe('replication sync');
  });
});
