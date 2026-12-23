/**
 * Registry shape test — the mailcow plugin's action catalog contract.
 *
 * The catalog is what /discover advertises and the API persists + validates
 * against, so a silent id/risk change here ripples into stored plans. The
 * exact-list assertion is deliberate: adding an action must be a visible
 * decision, not an accident of module load order.
 *
 * NOTE: this suite must NOT import ./index.ts — that module calls
 * server.listen() at load time and would open a port inside jest.
 */
import { registry } from './actions';
import { MAILCOW_AUTOMATION_TEMPLATES } from './stackUpdateAction';

const EXPECTED_IDS = [
  'mail.domain.create',
  'mail.domain.update',
  'mail.domain.delete',
  'mail.mailbox.create',
  'mail.mailbox.update',
  'mail.mailbox.delete',
  'mail.alias.create',
  'mail.alias.update',
  'mail.alias.delete',
  'mailcow.stack.update',
];

describe('mailcow action registry', () => {
  test('catalog contains exactly the expected action ids', () => {
    const ids = registry.listActions().map((a) => a.id).sort();
    expect(ids).toEqual([...EXPECTED_IDS].sort());
  });

  test('mailcow.stack.update is a dangerous single-device action with a long, non-retryable budget', () => {
    const a = registry.getAction('mailcow.stack.update');
    expect(a).toBeDefined();
    expect(a!.riskLevel).toBe('dangerous');
    expect(a!.deviceCount).toBe(1);
    expect(a!.module).toBe('System');
    // update.sh restarts every container; the run outlives normal action budgets.
    expect(a!.timeoutMs).toBe(900_000);
    // The plan executor must NEVER blindly re-dispatch a dangerous update.
    expect(a!.retryOnDispatchFailure).toBe(false);
    // No input — the action resolves everything from settings/credentials/state.
    expect(a!.inputSchema).toEqual({});
    expect(typeof a!.execute).toBe('function');
  });
});

// ---------------------------------------------------------------------------
// Automation template contract — the ITTT pre-fill for stack updates.
//
// The built-in nightly auto-update template only matches 'app'/'docker-image'
// rows, so mailcow (a 'firmware' row) needs its own template for the
// auto-apply path. The shape mirrors the built-in exactly because the API's
// automation validator is the real gate: a drifted shape saves in the UI but
// fails validation, or worse, matches nothing at runtime.
// ---------------------------------------------------------------------------

describe('mailcow automation templates', () => {
  test('ships exactly one auto-update template wired to mailcow.stack.update semantics', () => {
    expect(MAILCOW_AUTOMATION_TEMPLATES).toHaveLength(1);
    const t = MAILCOW_AUTOMATION_TEMPLATES[0];
    expect(t.id).toBe('mailcow-stack-auto-update-nightly');
    const draft = t.draft as {
      enabled: boolean;
      cooldownSec: number;
      triggers: Array<Record<string, unknown>>;
      actions: Array<Record<string, unknown>>;
    };
    expect(draft.enabled).toBe(true);

    const trigger = draft.triggers[0];
    expect(trigger['type']).toBe('updateAvailable');
    expect(trigger['condition']).toBe('available');
    // mailcow rows are kind 'firmware' (UpdateRow union) with rebootRequired:false.
    expect(trigger['kinds']).toEqual(['firmware']);
    expect(trigger['rebootRequired']).toBe(false);
    // Nightly window — mailcow updates recreate every mail container.
    expect(trigger['defer']).toEqual({ schedule: { kind: 'dailyAt', time: '02:00' } });

    const intent = draft.actions.find((a) => a['type'] === 'intent');
    expect(intent).toBeDefined();
    // actionId comes from the matched row's applyActionId (mailcow.stack.update).
    expect(intent!['resolveFromTrigger']).toBe('update');
    expect(intent!['requireNoReboot']).toBe(true);
    expect(intent!['devices']).toEqual({});
  });
});