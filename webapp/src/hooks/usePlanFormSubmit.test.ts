// @vitest-environment jsdom
/**
 * Unit tests for usePlanFormSubmit — the dialog submit core that was repeated
 * byte-identically across the six plan-based dialogs (Mail: Domain/Mailbox/
 * Alias; Vms: AttachDevice/EditDevice/EditVm) before Task 17. Pins the
 * behavior the migration must preserve:
 *
 *   - submit runs Task 14's createAndExecutePlan with the built request as a
 *     single-device step and the dialog's exec mode;
 *   - plan mode flips `saved` (success screen) instead of closing;
 *   - execute mode closes on success;
 *   - non-401 failures land in `error` and reset `saving`, no reauth dialog;
 *   - a 401 opens the reauth dialog through the shared isReauthError check
 *     (Task 16's raw reauth/setReauth state — GC8 embedded-render keeps);
 *   - the reauth dialog's onSuccess re-runs the FULL submit and swallows
 *     retry errors so the dialog stays open;
 *   - buildRequest returning null aborts before any createAndExecutePlan call;
 *   - the saved screen reproduces the DialogShell success block (title,
 *     banner sentence, Close footer) byte-for-byte.
 */
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { renderHook, act, cleanup } from '@testing-library/react';
import type { ReactElement } from 'react';
import { CheckCircle2 } from 'lucide-react';
import { ApiError, isReauthError } from '../api/client';
import { createAndExecutePlan } from '../executionMode';
import { DialogShell } from '../components/DialogShell';
import { ReauthDialog } from '../components/ReauthDialog';
import { bannerSuccessCls } from '../components/styles';
import { usePlanFormSubmit, type UsePlanFormSubmitOptions } from './usePlanFormSubmit';

// Spy on the REAL shared check (house pattern from useReauthAction.test.ts):
// a duck-typed {status: 401} must NOT trigger the reauth path.
vi.mock('../api/client', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../api/client')>();
  return { ...actual, isReauthError: vi.fn(actual.isReauthError) };
});

// Task 14's consolidated attempt — the only side effect under test here.
vi.mock('../executionMode', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../executionMode')>();
  return { ...actual, createAndExecutePlan: vi.fn() };
});

vi.mock('../components/ReauthDialog', () => ({ ReauthDialog: () => null }));

const reauthCheck = isReauthError as unknown as ReturnType<typeof vi.fn>;
const createPlan = createAndExecutePlan as unknown as ReturnType<typeof vi.fn>;

function propsOf(el: ReactElement | null): Record<string, any> {
  expect(el).not.toBeNull();
  return (el as ReactElement).props as Record<string, any>;
}

const REQUEST = {
  pluginId: 'mailcow',
  actionId: 'mail.domain.create',
  deviceId: 'dev-1',
  input: { domain: 'example.org' },
};

// The Domain dialog's exact saved-plan sentence — the hook must embed it in
// the banner slot verbatim (byte-identity is pinned at the dialog level too).
const DOMAIN_SAVED_BANNER =
  'Domain change saved as a plan — it was NOT executed. Open the Plans center to run it later (or schedule it).';

function setup(overrides: Partial<UsePlanFormSubmitOptions> = {}) {
  const onClose = vi.fn();
  const options: UsePlanFormSubmitOptions = {
    buildRequest: () => ({ ...REQUEST, input: { ...REQUEST.input } }),
    onClose,
    execMode: 'execute',
    reauthLabel: 'New mail domain',
    savedTitle: 'New mail domain',
    savedBanner: DOMAIN_SAVED_BANNER,
    ...overrides,
  };
  const hook = renderHook(() => usePlanFormSubmit(options));
  return { ...hook, onClose, buildRequest: options.buildRequest };
}

const STEPS = [{ deviceId: REQUEST.deviceId, input: REQUEST.input }];

beforeEach(() => {
  reauthCheck.mockClear();
  createPlan.mockReset();
});
afterEach(cleanup);

describe('usePlanFormSubmit', () => {
  it('starts idle with no dialogs', () => {
    const { result } = setup();
    expect(result.current.saving).toBe(false);
    expect(result.current.error).toBeNull();
    expect(result.current.saved).toBe(false);
    expect(result.current.reauth).toBe(false);
    expect(result.current.savedDialog).toBeNull();
    expect(result.current.reauthDialog).toBeNull();
  });

  it('submit in execute mode runs createAndExecutePlan with the built request and closes', async () => {
    const { result, onClose } = setup();
    await act(async () => {
      await result.current.submit();
    });
    expect(createPlan).toHaveBeenCalledTimes(1);
    expect(createPlan).toHaveBeenCalledWith(REQUEST.pluginId, REQUEST.actionId, STEPS, 'execute');
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(result.current.saved).toBe(false);
    // Preserved quirk: the original never resets `saving` on success — the
    // dialog unmounts via onClose(), so the stale true is unobservable.
    expect(result.current.saving).toBe(true);
    expect(result.current.error).toBeNull();
  });

  it('submit in plan mode sets saved instead of closing', async () => {
    const { result, onClose } = setup({ execMode: 'plan' });
    await act(async () => {
      await result.current.submit();
    });
    expect(createPlan).toHaveBeenCalledWith(REQUEST.pluginId, REQUEST.actionId, STEPS, 'plan');
    expect(result.current.saved).toBe(true);
    expect(onClose).not.toHaveBeenCalled();
  });

  it('the saved screen reproduces the DialogShell success block byte-for-byte', async () => {
    const { result, onClose } = setup({ execMode: 'plan' });
    await act(async () => {
      await result.current.submit();
    });
    const dialog = result.current.savedDialog;
    expect(dialog?.type).toBe(DialogShell);
    const shell = propsOf(dialog);
    expect(shell.title).toBe('New mail domain');
    expect(shell.onClose).toBe(onClose);
    expect(shell.maxWidth).toBe('max-w-md');
    expect(shell.footer.type).toBe('button');
    expect(shell.footer.props.type).toBe('button');
    expect(shell.footer.props.children).toBe('Close');
    expect(shell.footer.props.onClick).toBe(onClose);
    const banner = shell.children;
    expect(banner.type).toBe('div');
    expect(banner.props.className).toBe(`text-success-fg ${bannerSuccessCls}`);
    expect(banner.props.children[0].type).toBe(CheckCircle2);
    expect(banner.props.children[0].props.size).toBe(14);
    // The banner sentence sits in the text slot verbatim — no wrapping, no
    // reordering, no whitespace added around it.
    expect(banner.props.children[1]).toBe(DOMAIN_SAVED_BANNER);
  });

  it('buildRequest returning null aborts, surfacing the error it set, without calling the attempt', async () => {
    const buildRequest = vi.fn((setError: (message: string) => void) => {
      setError('A domain name is required.');
      return null;
    });
    const { result, onClose } = setup({ buildRequest });
    await act(async () => {
      await result.current.submit();
    });
    expect(buildRequest).toHaveBeenCalledTimes(1);
    expect(createPlan).not.toHaveBeenCalled();
    expect(onClose).not.toHaveBeenCalled();
    expect(result.current.saving).toBe(false);
    expect(result.current.error).toBe('A domain name is required.');
    expect(result.current.reauth).toBe(false);
  });

  it('a non-401 failure lands in error and resets saving', async () => {
    createPlan.mockRejectedValueOnce(new Error('plugin exploded'));
    const { result, onClose } = setup();
    await act(async () => {
      await result.current.submit();
    });
    expect(result.current.error).toBe('plugin exploded');
    expect(result.current.saving).toBe(false);
    expect(result.current.reauth).toBe(false);
    expect(result.current.reauthDialog).toBeNull();
    expect(onClose).not.toHaveBeenCalled();
  });

  it('a non-Error rejection stringifies into error', async () => {
    createPlan.mockRejectedValueOnce('boom');
    const { result } = setup();
    await act(async () => {
      await result.current.submit();
    });
    expect(result.current.error).toBe('boom');
  });

  it('a 401 opens the reauth dialog through the shared isReauthError check', async () => {
    const err = new ApiError('two-factor required', 401);
    createPlan.mockRejectedValueOnce(err);
    const { result } = setup();
    await act(async () => {
      await result.current.submit();
    });
    expect(reauthCheck).toHaveBeenCalledWith(err);
    expect(result.current.reauth).toBe(true);
    expect(result.current.saving).toBe(false);
    expect(result.current.error).toBeNull();
    const wrapper = result.current.reauthDialog;
    expect(wrapper?.type).toBe('div');
    // The GC8 keep: the stopPropagation wrapper around the embedded dialog.
    const stop = vi.fn();
    propsOf(wrapper).onClick({ stopPropagation: stop });
    expect(stop).toHaveBeenCalledTimes(1);
    const inner = propsOf(wrapper).children;
    expect(inner.type).toBe(ReauthDialog);
    expect(inner.props.contextLabel).toBe('New mail domain');
  });

  it('the reauth retry re-runs the FULL submit and closes on success', async () => {
    createPlan.mockRejectedValueOnce(new ApiError('two-factor required', 401));
    const { result, onClose } = setup();
    await act(async () => {
      await result.current.submit();
    });
    expect(result.current.reauth).toBe(true);
    const inner = propsOf(result.current.reauthDialog).children;
    await act(async () => {
      await inner.props.onSuccess();
    });
    expect(createPlan).toHaveBeenCalledTimes(2);
    expect(createPlan).toHaveBeenLastCalledWith(REQUEST.pluginId, REQUEST.actionId, STEPS, 'execute');
    expect(onClose).toHaveBeenCalledTimes(1);
    expect(result.current.reauth).toBe(false);
    expect(result.current.reauthDialog).toBeNull();
  });

  it('the reauth retry swallows errors so the dialog stays open', async () => {
    createPlan
      .mockRejectedValueOnce(new ApiError('two-factor required', 401))
      .mockRejectedValueOnce(new Error('still failing'));
    const { result, onClose } = setup();
    await act(async () => {
      await result.current.submit();
    });
    const inner = propsOf(result.current.reauthDialog).children;
    await act(async () => {
      await inner.props.onSuccess();
    });
    expect(createPlan).toHaveBeenCalledTimes(2);
    expect(result.current.reauth).toBe(false);
    expect(result.current.error).toBe('still failing');
    expect(onClose).not.toHaveBeenCalled();
  });

  it('a second 401 during retry reopens the reauth dialog', async () => {
    createPlan
      .mockRejectedValueOnce(new ApiError('two-factor required', 401))
      .mockRejectedValueOnce(new ApiError('two-factor again', 401));
    const { result } = setup();
    await act(async () => {
      await result.current.submit();
    });
    const inner = propsOf(result.current.reauthDialog).children;
    await act(async () => {
      await inner.props.onSuccess();
    });
    expect(result.current.reauth).toBe(true);
    expect(result.current.reauthDialog).not.toBeNull();
  });

  it('closing the reauth dialog cancels without retrying', async () => {
    createPlan.mockRejectedValueOnce(new ApiError('two-factor required', 401));
    const { result } = setup();
    await act(async () => {
      await result.current.submit();
    });
    const inner = propsOf(result.current.reauthDialog).children;
    act(() => {
      inner.props.onClose();
    });
    expect(result.current.reauth).toBe(false);
    expect(result.current.reauthDialog).toBeNull();
    expect(createPlan).toHaveBeenCalledTimes(1);
  });

  it('exposes setError for the dialogs\' own load failures', () => {
    const { result } = setup();
    act(() => {
      result.current.setError('device list failed to load');
    });
    expect(result.current.error).toBe('device list failed to load');
    expect(result.current.saving).toBe(false);
  });
});
