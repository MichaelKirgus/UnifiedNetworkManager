/**
 * Task 4 contract — built-in template catalog (plan 2026-12-28):
 * the daily UNM database backup template exists and its draft passes the
 * SAME save-time validation a user-created rule passes (the gate
 * normalizeAutomationTemplates applies to plugin-advertised templates).
 */
import { BUILTIN_TEMPLATES } from './templates';
import { validateAutomationDraft } from './engine';
import type { AutomationDraft } from './types';

// templates.ts imports ../db for catalog assembly — stub it so the module
// loads under jest (house skeleton; db.ts's ESM deps cannot load here).
jest.mock('../db', () => ({
  pool: { query: jest.fn() },
  db: { select: jest.fn() },
}));

describe('built-in templates', () => {
  const backup = BUILTIN_TEMPLATES.find((t) => t.id === 'builtin-unm-db-backup-daily');

  it('ships the daily UNM database backup template', () => {
    expect(backup).toBeDefined();
    expect(backup!.name).toBe('Daily backup of the UNM database');
    expect(typeof backup!.description).toBe('string');
    expect((backup!.description ?? '').length).toBeGreaterThan(0);
  });

  it('its draft passes validateAutomationDraft (same gate as user-created rules)', () => {
    expect(backup).toBeDefined();
    expect(validateAutomationDraft(backup!.draft as unknown as AutomationDraft)).toEqual([]);
  });

  it('fires daily at 02:30 (offset from the 03:00 device-config-backup template)', () => {
    const draft = backup!.draft as unknown as AutomationDraft;
    const sched = draft.triggers.find((t) => t.type === 'schedule') as
      | { schedule?: { kind?: string; time?: string } }
      | undefined;
    expect(sched).toBeDefined();
    expect(sched!.schedule).toEqual({ kind: 'dailyAt', time: '02:30' });
  });

  it('runs an internal backup action: preset config, destination local, no secrets section', () => {
    const draft = backup!.draft as unknown as AutomationDraft;
    const action = draft.actions.find((a) => a.type === 'internal') as
      | { kind?: string; preset?: string; destination?: string; sections?: string[] }
      | undefined;
    expect(action).toBeDefined();
    expect(action!.kind).toBe('backup');
    expect(action!.preset).toBe('config');
    expect(action!.destination).toBe('local');
    // No explicit sections → the config preset applies; it must not include
    // secrets (a secrets section without a passphrase secret fails save-time
    // validation — the template must be one-click usable).
    expect(action!.sections ?? []).not.toContain('secrets');
  });

  it('every built-in draft passes validateAutomationDraft (catalog-wide gate)', () => {
    for (const t of BUILTIN_TEMPLATES) {
      expect(validateAutomationDraft(t.draft as unknown as AutomationDraft)).toEqual([]);
    }
  });
});
