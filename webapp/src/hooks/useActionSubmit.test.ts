// @vitest-environment jsdom
/**
 * Unit tests for useActionSubmit — the shared submit core that was repeated
 * byte-identically in components/ActionDialog.tsx and
 * components/BulkActionDialog.tsx before Task 17c. Pins the behavior the
 * migration must preserve:
 *
 *   - the state tuple values/fieldErrors/submitError/pending/savedPlanId with
 *     the original seeding (plain value OR lazy factory);
 *   - execute mode runs Task 14's runAction with the CALLER's create closure
 *     and the shared execute callback (api.executePlan), then navigates to
 *     /plans/{id} — pending stays true on success (preserved quirk: the
 *     original never resets it; the dialog navigates away);
 *   - plan mode short-circuits BEFORE runAction: create() → savedPlanId →
 *     the saved-panel DialogShell (title, banner sentence verbatim, Close
 *     footer, Plan ID line, Open-in-Plans navigation);
 *   - the 401 path is the INLINE error-string keep Task 16 left in place
 *     (task-16-report GC8: ActionDialog.tsx:84 + BulkActionDialog.tsx:141 —
 *     `setSubmitError(...)`, no ReauthDialog), so a 401 maps to the fixed
 *     two-factor sentence and a retry re-runs the whole submit;
 *   - non-401 failures land in submitError (+ the saved-plan suffix when the
 *     error carries a planId) and reset pending;
 *   - readonly mode renders the shared warning banner verbatim.
 *
 * House style: real ExecutionModeProvider (mode via localStorage) + real
 * MemoryRouter (no router mocks, per Devices/Diagnostics tests); only
 * runAction and the api.executePlan network call are mocked.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { renderHook, act, cleanup } from '@testing-library/react';
import { createElement, type ReactElement, type ReactNode } from 'react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { CheckCircle2, EyeOff } from 'lucide-react';
import { ExecutionModeProvider, runAction } from '../executionMode';
import { ApiError, api } from '../api/client';
import { DialogShell } from '../components/DialogShell';
import { bannerSuccessCls, bannerWarningCls } from '../components/styles';
import { useActionSubmit, type UseActionSubmitOptions } from './useActionSubmit';

// The shared attempt runner — the only side effect under test here. The real
// provider/readStored/etc. stay live via importOriginal.
vi.mock('../executionMode', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../executionMode')>();
  return { ...actual, runAction: vi.fn() };
});

const runActionMock = runAction as unknown as ReturnType<typeof vi.fn>;

function propsOf(el: ReactElement | null): Record<string, any> {
  expect(el).not.toBeNull();
  return (el as ReactElement).props as Record<string, any>;
}

// ActionDialog's exact saved-plan sentence — the hook must embed the
// caller's banner content in the success div verbatim.
const ACTION_SAVED_BANNER =
  'Plan saved — it was NOT executed. Open the Plans center to run it later (or schedule it).';

function makeWrapper() {
  const locations: string[] = [];
  function Probe() {
    const loc = useLocation();
    locations.push(loc.pathname);
    return null;
  }
  const wrapper = ({ children }: { children: ReactNode }) =>
    createElement(
      MemoryRouter,
      null,
      createElement(ExecutionModeProvider, null, children, createElement(Probe)),
    );
  return { wrapper, locations };
}

function setup(overrides: Partial<UseActionSubmitOptions> = {}, mode = 'execute') {
  localStorage.setItem('unm-execution-mode', mode);
  const onClose = vi.fn();
  const options: UseActionSubmitOptions = {
    initialValues: { name: 'eth0' },
    onClose,
    savedTitle: 'Restart service',
    savedBanner: ACTION_SAVED_BANNER,
    ...overrides,
  };
  const { wrapper, locations } = makeWrapper();
  const hook = renderHook(() => useActionSubmit(options), { wrapper });
  return { ...hook, onClose, locations, options };
}

beforeEach(() => {
  localStorage.clear();
  runActionMock.mockReset();
  // Default: behave like the real runAction's happy path (create → id).
  runActionMock.mockImplementation(async (create: () => Promise<{ id: string }>) => {
    const plan = await create();
    return plan.id;
  });
});
afterEach(() => {
  vi.restoreAllMocks();
  cleanup();
});

describe('useActionSubmit', () => {
  it('starts idle with the seeded state tuple', () => {
    const { result } = setup();
    expect(result.current.mode).toBe('execute');
    expect(result.current.values).toEqual({ name: 'eth0' });
    expect(result.current.fieldErrors).toEqual({});
    expect(result.current.submitError).toBeNull();
    expect(result.current.pending).toBe(false);
    expect(result.current.savedPlanId).toBeNull();
    expect(result.current.savedDialog).toBeNull();
    expect(result.current.readonlyBanner).toBeNull();
  });

  it('seeds values from a lazy initialValues factory (ActionDialog form)', () => {
    const { result } = setup({
      initialValues: () => ({ ...{ name: 'eth0' }, prefill: true }),
    });
    expect(result.current.values).toEqual({ name: 'eth0', prefill: true });
  });

  it('exposes the setters the dialogs keep for their local form state', () => {
    const { result } = setup();
    act(() => {
      result.current.setValues({ name: 'eth1' });
      result.current.setFieldErrors({ name: 'required' });
    });
    expect(result.current.values).toEqual({ name: 'eth1' });
    expect(result.current.fieldErrors).toEqual({ name: 'required' });
  });

  it('execute mode runs the shared tail with the caller create and navigates to the plan', async () => {
    const executeSpy = vi.spyOn(api, 'executePlan').mockResolvedValue({} as any);
    const { result, locations } = setup();
    const create = vi.fn(async () => ({ id: 'plan-9' }));
    await act(async () => {
      await result.current.submit(create);
    });
    expect(runActionMock).toHaveBeenCalledTimes(1);
    const [createArg, executeArg, modeArg] = runActionMock.mock.calls[0];
    expect(createArg).toBe(create);
    expect(modeArg).toBe('execute');
    // The shared execute callback wires to api.executePlan — same as before.
    await act(async () => {
      await executeArg('plan-9');
    });
    expect(executeSpy).toHaveBeenCalledWith('plan-9');
    expect(locations).toContain('/plans/plan-9');
    expect(result.current.savedPlanId).toBeNull();
    expect(result.current.savedDialog).toBeNull();
    // Preserved quirk: success never resets pending — the dialog navigates away.
    expect(result.current.pending).toBe(true);
    expect(result.current.submitError).toBeNull();
  });

  it('plan mode short-circuits before runAction and flips to the saved panel', async () => {
    const { result, onClose, locations } = setup({}, 'plan');
    const create = vi.fn(async () => ({ id: 'plan-4' }));
    await act(async () => {
      await result.current.submit(create);
    });
    expect(create).toHaveBeenCalledTimes(1);
    expect(runActionMock).not.toHaveBeenCalled();
    expect(result.current.savedPlanId).toBe('plan-4');
    expect(result.current.pending).toBe(true);
    expect(onClose).not.toHaveBeenCalled();
    expect(locations).not.toContain('/plans/plan-4');
    expect(result.current.savedDialog).not.toBeNull();
  });

  it('the saved panel reproduces the DialogShell success block byte-for-byte', async () => {
    const { result, onClose, locations } = setup({}, 'plan');
    await act(async () => {
      await result.current.submit(async () => ({ id: 'plan-4' }));
    });
    const dialog = result.current.savedDialog;
    expect(dialog?.type).toBe(DialogShell);
    const shell = propsOf(dialog);
    expect(shell.title).toBe('Restart service');
    expect(shell.onClose).toBe(onClose);
    // Footer: Close (secondary, calls onClose) + Open in Plans (primary, navigates).
    const footer = shell.footer;
    expect(footer.type).toBe('div');
    const [closeBtn, openBtn] = footer.props.children;
    expect(closeBtn.type).toBe('button');
    expect(closeBtn.props.type).toBe('button');
    expect(closeBtn.props.children).toBe('Close');
    expect(closeBtn.props.onClick).toBe(onClose);
    expect(openBtn.props.children).toBe('Open in Plans');
    act(() => {
      openBtn.props.onClick();
    });
    expect(locations).toContain('/plans/plan-4');
    // Body: space-y-3 wrapper > [success banner div, Plan ID line].
    const body = shell.children;
    expect(body.type).toBe('div');
    expect(body.props.className).toBe('space-y-3');
    const [banner, planIdLine] = body.props.children;
    // Banner: success div with the check icon and the caller's text verbatim.
    expect(banner.type).toBe('div');
    expect(banner.props.className).toBe(`text-success-fg ${bannerSuccessCls}`);
    expect(banner.props.children[0].type).toBe(CheckCircle2);
    expect(banner.props.children[1]).toBe(ACTION_SAVED_BANNER);
    // Plan ID line.
    expect(planIdLine.type).toBe('p');
    expect(planIdLine.props.className).toBe('text-xs text-faint');
    expect(planIdLine.props.children).toEqual(['Plan ID: ', 'plan-4']);
  });

  it('embeds a ReactNode banner (BulkActionDialog count fragment) verbatim', async () => {
    const bulkBanner = createElement(
      'span',
      null,
      'Plan saved with ',
      3,
      ' steps — it was NOT executed. Open the Plans center to run it later (or schedule it).',
    );
    const { result } = setup({ savedBanner: bulkBanner }, 'plan');
    await act(async () => {
      await result.current.submit(async () => ({ id: 'plan-5' }));
    });
    const shell = propsOf(result.current.savedDialog);
    const banner = shell.children.props.children[0];
    expect(banner.props.children[1]).toBe(bulkBanner);
  });

  it('a 401 maps to the inline two-factor sentence (GC8 keep — no reauth dialog)', async () => {
    // Mirror the real runAction failure shape: create succeeds, execute throws
    // the 401 (the mock stands in for the whole runner).
    runActionMock.mockImplementationOnce(async (create: () => Promise<{ id: string }>) => {
      await create();
      throw new ApiError('two-factor required', 401);
    });
    const { result, locations } = setup();
    const create = vi.fn(async () => ({ id: 'plan-9' }));
    await act(async () => {
      await result.current.submit(create);
    });
    expect(result.current.submitError).toBe(
      'Two-factor authentication required — sign in again and retry.',
    );
    expect(result.current.pending).toBe(false);
    expect(result.current.savedDialog).toBeNull();
    expect(locations).not.toContain('/plans/plan-9');
    // Retry re-runs the FULL submit (create runs again) and navigates.
    await act(async () => {
      await result.current.submit(create);
    });
    expect(create).toHaveBeenCalledTimes(2);
    expect(result.current.submitError).toBeNull();
    expect(locations).toContain('/plans/plan-9');
  });

  it('a non-401 failure lands in submitError and resets pending', async () => {
    runActionMock.mockRejectedValueOnce(new Error('plugin exploded'));
    const { result } = setup();
    await act(async () => {
      await result.current.submit(async () => ({ id: 'plan-9' }));
    });
    expect(result.current.submitError).toBe('plugin exploded');
    expect(result.current.pending).toBe(false);
    expect(result.current.savedDialog).toBeNull();
  });

  it('appends the saved-plan suffix when the error carries a planId', async () => {
    runActionMock.mockRejectedValueOnce(
      Object.assign(new Error('exec rejected'), { planId: 'plan-7' }),
    );
    const { result } = setup();
    await act(async () => {
      await result.current.submit(async () => ({ id: 'plan-7' }));
    });
    expect(result.current.submitError).toBe(
      'exec rejected The plan was saved (plan-7) and can be executed from the Plans center.',
    );
    expect(result.current.pending).toBe(false);
  });

  it('a non-Error rejection stringifies into submitError', async () => {
    runActionMock.mockRejectedValueOnce('boom');
    const { result } = setup();
    await act(async () => {
      await result.current.submit(async () => ({ id: 'plan-9' }));
    });
    expect(result.current.submitError).toBe('boom');
  });

  it('readonly mode renders the shared warning banner verbatim', () => {
    const { result } = setup({}, 'readonly');
    expect(result.current.mode).toBe('readonly');
    const banner = result.current.readonlyBanner;
    expect(banner).not.toBeNull();
    const div = propsOf(banner);
    expect(banner!.type).toBe('div');
    expect(div.className).toBe(`mb-3 text-warning-fg ${bannerWarningCls}`);
    expect(div.children[0].type).toBe(EyeOff);
    expect(div.children[1]).toBe(
      'Read-only mode is active — this action cannot be executed or saved. Switch to Plan or Execute in the top bar.',
    );
  });
});
