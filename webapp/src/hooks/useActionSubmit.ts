import {
  createElement,
  useState,
  type Dispatch,
  type ReactElement,
  type ReactNode,
  type SetStateAction,
} from 'react';
import { useNavigate } from 'react-router-dom';
import { CheckCircle2, EyeOff } from 'lucide-react';
import { DialogShell } from '../components/DialogShell';
import { bannerSuccessCls, bannerWarningCls, btnPrimaryCls, btnSecondaryCls } from '../components/styles';
import { ApiError, api } from '../api/client';
import { runAction, savedPlanIdOf, useExecutionMode, type ExecutionMode } from '../executionMode';

/**
 * The shared submit core of the catalog-action dialogs (Task 17c): the state
 * tuple values/fieldErrors/submitError/pending/savedPlanId, the attempt tail
 * (runAction + plan-mode short-circuit + navigate + the inline 401/error
 * catch), the saved-plan success panel and the read-only warning banner —
 * repeated byte-identically in components/ActionDialog.tsx and
 * components/BulkActionDialog.tsx before this hook.
 *
 * Deliberately NOT composed here (documented keeps):
 *  - the 401 path is the INLINE error-string keep Task 16 left in place
 *    (task-16-report GC8 list: ActionDialog.tsx:84 + BulkActionDialog.tsx:141
 *    — `setSubmitError(...)`, no ReauthDialog), so this hook does NOT use
 *    useReauthAction and never opens a reauth dialog;
 *  - the plan-creation closure stays with the caller: ActionDialog creates a
 *    1-step plan, BulkActionDialog creates it and appends one addPlanStep per
 *    remaining port. Folding those into Task 14's createAndExecutePlan would
 *    change the API call shape (its extraSteps ride ONE addPlanStepsBulk
 *    round-trip), so `submit` takes the caller's `create` and runs the shared
 *    tail around it — same endpoints, same order, same payloads;
 *  - guard order, field validation and field-splitting stay local to each
 *    dialog (Action: readonly→validate→confirm; Bulk: validate→readonly→
 *    confirm; Bulk's splitFields/prefill merge is its own machinery).
 */
export interface UseActionSubmitOptions {
  /** Form-value seed — forwarded to useState as-is (plain value or lazy factory). */
  initialValues: Record<string, unknown> | (() => Record<string, unknown>);
  onClose: () => void;
  /** Saved-plan panel: DialogShell title (the action label). */
  savedTitle: ReactNode;
  /**
   * Saved-plan panel: success banner content after the check icon — the
   * caller's exact text/JSX, embedded verbatim (ActionDialog passes a plain
   * sentence; BulkActionDialog passes its count-interpolated fragment).
   */
  savedBanner: ReactNode;
}

export interface UseActionSubmitResult {
  mode: ExecutionMode;
  values: Record<string, unknown>;
  setValues: Dispatch<SetStateAction<Record<string, unknown>>>;
  fieldErrors: Record<string, string>;
  setFieldErrors: Dispatch<SetStateAction<Record<string, string>>>;
  submitError: string | null;
  pending: boolean;
  /** Set when the plan was created in Plan mode (not executed). */
  savedPlanId: string | null;
  /**
   * The shared attempt tail — call it AFTER the dialog's own guards
   * (validation, read-only, dangerous confirm) have passed. Runs the plan-mode
   * short-circuit, then Task 14's runAction + navigate; on failure maps 401 to
   * the fixed two-factor sentence and anything else to its message (+ the
   * saved-plan suffix when the error carries a planId), then clears pending.
   */
  submit: (create: () => Promise<{ id: string }>) => Promise<void>;
  /** The saved-plan success panel — non-null once `savedPlanId` is set. */
  savedDialog: ReactElement | null;
  /** The read-only warning banner — non-null in readonly mode. */
  readonlyBanner: ReactElement | null;
}

export function useActionSubmit(options: UseActionSubmitOptions): UseActionSubmitResult {
  const { initialValues, onClose, savedTitle, savedBanner } = options;
  const navigate = useNavigate();
  const { mode } = useExecutionMode();
  const [values, setValues] = useState<Record<string, unknown>>(initialValues);
  const [fieldErrors, setFieldErrors] = useState<Record<string, string>>({});
  const [submitError, setSubmitError] = useState<string | null>(null);
  const [pending, setPending] = useState(false);
  // Set when the plan was created in Plan mode (not executed) — the dialog
  // switches to a saved-state panel instead of navigating.
  const [savedPlanId, setSavedPlanId] = useState<string | null>(null);

  async function submit(create: () => Promise<{ id: string }>) {
    setPending(true);
    setSubmitError(null);
    try {
      if (mode === 'plan') {
        const plan = await create();
        setSavedPlanId(plan.id);
        return;
      }
      const planId = await runAction(create, (id) => api.executePlan(id), mode);
      navigate(`/plans/${planId}`);
    } catch (err) {
      const savedId = savedPlanIdOf(err);
      if (err instanceof ApiError && err.status === 401) {
        setSubmitError('Two-factor authentication required — sign in again and retry.');
      } else {
        let msg = err instanceof Error ? err.message : String(err);
        if (savedId) msg += ` The plan was saved (${savedId}) and can be executed from the Plans center.`;
        setSubmitError(msg);
      }
      setPending(false);
    }
  }

  let savedDialog: ReactElement | null = null;
  if (savedPlanId) {
    savedDialog = createElement(
      DialogShell,
      {
        title: savedTitle,
        onClose,
        footer: createElement(
          'div',
          { className: 'flex items-center justify-end gap-2' },
          createElement('button', { type: 'button', onClick: onClose, className: btnSecondaryCls }, 'Close'),
          createElement(
            'button',
            { type: 'button', onClick: () => navigate(`/plans/${savedPlanId}`), className: btnPrimaryCls },
            'Open in Plans',
          ),
        ),
        children: createElement(
          'div',
          { className: 'space-y-3' },
          createElement(
            'div',
            { className: `text-success-fg ${bannerSuccessCls}` },
            createElement(CheckCircle2, { className: 'mt-0.5 h-3.5 w-3.5 shrink-0' }),
            savedBanner,
          ),
          createElement('p', { className: 'text-xs text-faint' }, 'Plan ID: ', savedPlanId),
        ),
      },
    );
  }

  let readonlyBanner: ReactElement | null = null;
  if (mode === 'readonly') {
    readonlyBanner = createElement(
      'div',
      { className: `mb-3 text-warning-fg ${bannerWarningCls}` },
      createElement(EyeOff, { className: 'mt-0.5 h-3.5 w-3.5 shrink-0' }),
      'Read-only mode is active — this action cannot be executed or saved. Switch to Plan or Execute in the top bar.',
    );
  }

  return {
    mode,
    values,
    setValues,
    fieldErrors,
    setFieldErrors,
    submitError,
    pending,
    savedPlanId,
    submit,
    savedDialog,
    readonlyBanner,
  };
}
