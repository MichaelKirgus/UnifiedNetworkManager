import {
  createElement,
  useState,
  type Dispatch,
  type MouseEvent as ReactMouseEvent,
  type ReactElement,
  type ReactNode,
  type SetStateAction,
} from 'react';
import { CheckCircle2 } from 'lucide-react';
import { DialogShell } from '../components/DialogShell';
import { ReauthDialog } from '../components/ReauthDialog';
import { bannerSuccessCls, btnPrimaryCls } from '../components/styles';
import { isReauthError } from '../api/client';
import { createAndExecutePlan, type ExecutionMode } from '../executionMode';
import { useReauthAction } from './useReauthAction';

/**
 * The plan request a dialog builds at submit time. Validation happens inside
 * `buildRequest` (Task 17's adaptation of the brief's `buildInput`): the six
 * dialogs this consolidates compute pluginId/actionId/deviceId from form state
 * (mode-dependent action ids, device pickers) and interleave their own error /
 * fieldErrors reporting, so the whole request is returned together — `null`
 * means "validation failed, abort the submit".
 */
export interface PlanFormRequest {
  pluginId: string;
  actionId: string;
  deviceId: string;
  input: Record<string, unknown>;
}

export interface UsePlanFormSubmitOptions {
  /**
   * Validation + input building, run at the top of every submit (including
   * reauth retries). Returning null aborts without touching the shared
   * saving/error state — the callback reports problems through the setError it
   * receives (Mail-style dialogs) or through its own fieldErrors state
   * (Vms-style dialogs).
   */
  buildRequest: (setError: (message: string) => void) => PlanFormRequest | null;
  onClose: () => void;
  execMode: ExecutionMode;
  /** contextLabel for the embedded reauth dialog (the dialog's title). */
  reauthLabel: string;
  /** Saved-plan screen: DialogShell title. */
  savedTitle: ReactNode;
  /** Saved-plan screen: success banner sentence (byte-identical per dialog). */
  savedBanner: ReactNode;
}

export interface UsePlanFormSubmitResult {
  saving: boolean;
  error: string | null;
  /** The error setter itself — Vms dialogs also report load failures through it. */
  setError: Dispatch<SetStateAction<string | null>>;
  saved: boolean;
  reauth: boolean;
  submit: () => Promise<void>;
  /** The saved-plan success screen — non-null once `saved` is true. */
  savedDialog: ReactElement | null;
  /** The embedded reauth dialog render — non-null while `reauth` is true. */
  reauthDialog: ReactElement | null;
}

/**
 * The dialog submit core repeated byte-identically across the six plan-based
 * dialogs (Mail: Domain/Mailbox/Alias; Vms: AttachDevice/EditDevice/EditVm):
 *
 *   setSaving(true) → setError(null) → createAndExecutePlan(
 *   [ {deviceId, input} ], mode) → plan mode: setSaved / execute: onClose,
 *   catch: isReauthError → reauth dialog, else error + setSaving(false)
 *
 * Composition (Task 17 = the dialog layer on top of Tasks 14 and 16):
 *
 *  - the attempt IS Task 14's consolidated `createAndExecutePlan` — same plan
 *    steps, same mode, same onClose timing;
 *  - the 401 state is Task 16's `useReauthAction` raw `reauth`/`setReauth`,
 *    and the check is the shared `isReauthError` (never re-implemented).
 *
 * Why NOT Task 16's `runWithReauth`/`dialog`: these dialogs' 401 path is one
 * of the GC8 keeps Task 16 left in place (task-16-report: "Mail/…/Vms
 * embedded dialog renders"): the shared catch runs `setSaving(false)` on BOTH
 * branches, the embedded render swallows retry errors so the dialog stays
 * open, and the retry re-enters the FULL submit (validation included) through
 * a fresh closure — `runWithReauth`'s attempt-closure retry with error
 * propagation would change all three. The render below reproduces the kept
 * embedded blocks byte-identically (stopPropagation wrapper, clear-before-
 * retry, swallow) instead.
 *
 * The saved-plan screen reproduces the repeated DialogShell success block
 * (maxWidth max-w-md, btnPrimaryCls Close footer, bannerSuccessCls div with
 * CheckCircle2 size 14) — only the title and the banner sentence vary, and
 * those are passed through so each dialog's text stays byte-identical.
 */
export function usePlanFormSubmit(options: UsePlanFormSubmitOptions): UsePlanFormSubmitResult {
  const { buildRequest, onClose, execMode, reauthLabel, savedTitle, savedBanner } = options;

  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const { reauth: reauthRequest, setReauth } = useReauthAction();

  async function submit() {
    const request = buildRequest(setError);
    if (!request) return;
    setSaving(true);
    setError(null);

    const attempt = async () => {
      await createAndExecutePlan(
        request.pluginId,
        request.actionId,
        [{ deviceId: request.deviceId, input: request.input }],
        execMode,
      );
      if (execMode === 'plan') {
        setSaved(true);
        return;
      }
      onClose();
    };

    try {
      await attempt();
    } catch (err) {
      if (isReauthError(err)) setReauth({ label: reauthLabel, retry: submit });
      else setError(err instanceof Error ? err.message : String(err));
      setSaving(false);
    }
  }

  let savedDialog: ReactElement | null = null;
  if (saved) {
    savedDialog = createElement(DialogShell, {
      title: savedTitle,
      onClose,
      maxWidth: 'max-w-md',
      footer: createElement(
        'button',
        { type: 'button', onClick: onClose, className: btnPrimaryCls },
        'Close',
      ),
      children: createElement(
        'div',
        { className: `text-success-fg ${bannerSuccessCls}` },
        createElement(CheckCircle2, { size: 14, className: 'mt-0.5 shrink-0' }),
        savedBanner,
      ),
    });
  }

  let reauthDialog: ReactElement | null = null;
  if (reauthRequest) {
    reauthDialog = createElement(
      'div',
      { onClick: (e: ReactMouseEvent) => e.stopPropagation() },
      createElement(ReauthDialog, {
        contextLabel: reauthLabel,
        onClose: () => setReauth(null),
        onSuccess: async () => {
          setReauth(null);
          // GC8 keep: clear BEFORE the retry, re-enter the full submit through
          // the current closure, and swallow retry errors so the dialog stays
          // open — byte-identical to the embedded blocks this replaces.
          try {
            await submit();
          } catch {
            /* dialog stays open */
          }
        },
      }),
    );
  }

  return {
    saving,
    error,
    setError,
    saved,
    reauth: reauthRequest !== null,
    submit,
    savedDialog,
    reauthDialog,
  };
}
