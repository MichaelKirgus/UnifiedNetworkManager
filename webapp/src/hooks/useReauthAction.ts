import { createElement, useCallback, useState, type Dispatch, type ReactElement, type SetStateAction } from 'react';
import { isReauthError } from '../api/client';
import { ReauthDialog } from '../components/ReauthDialog';

/** What the reauth dialog carries between the failed attempt and the retry. */
export interface ReauthRequest {
  /** Shown in the dialog — “<label>” needs a fresh two-factor check…”. */
  label: string;
  /** The ORIGINAL attempt function. Re-invoked verbatim after revalidation,
   *  so any handling inside it (state updates, plan tracking, navigation)
   *  runs exactly as it did on the first call — same closure, same args. */
  retry: () => Promise<void>;
}

export interface UseReauthActionResult {
  /** The pending reauth request, or null when no dialog is open. */
  reauth: ReauthRequest | null;
  /** Raw state setter — for pages whose ReauthDialog render DIVERGES from the
   *  hook's default (fire-and-forget retry, no clear-on-success, swallowed
   *  retry errors) and keeps its own render block: those pages share the
   *  state and the isReauthError check but render the dialog themselves. */
  setReauth: Dispatch<SetStateAction<ReauthRequest | null>>;
  /** Runs `attempt`; an ApiError-401 (detected via the shared isReauthError —
   *  the single source of truth, never re-implemented) opens the dialog with
   *  the attempt stored as the retry. Any other error goes to `onError`; an
   *  omitted `onError` swallows the error, matching the call sites that had
   *  no else branch. Never throws. */
  runWithReauth: (label: string, attempt: () => Promise<void>, onError?: (err: unknown) => void) => Promise<void>;
  /** The configured <ReauthDialog contextLabel onClose onSuccess /> — or null.
   *  Render it where the page used to render its own `{reauth && <ReauthDialog …>}`
   *  block. Its onSuccess captures the retry, clears the dialog state, then
   *  awaits the retry — the exact capture→clear→retry flow the standard page
   *  renders used, so a rejecting retry propagates to ReauthDialog's own error
   *  handling instead of being swallowed. */
  dialog: ReactElement | null;
}

/**
 * Shared 401-revalidation handling for the plan-running pages. Each page used
 * to carry the same pair inline:
 *
 *   catch (err) {
 *     if (err instanceof ApiError && err.status === 401) setReauth({ label, retry: attempt });
 *     else …page-specific error handling…;
 *   }
 *   …
 *   {reauth && <ReauthDialog contextLabel={reauth.label} onClose={() => setReauth(null)} onSuccess={…} />}
 *
 * The hook replaces both with one state, one shared check and one render.
 * Retry semantics are preserved exactly: after a successful revalidation the
 * ORIGINAL attempt re-runs (same closure, including its post-success handling),
 * and the dialog state is cleared BEFORE the retry — the order every standard
 * page render used. Pages whose render diverges keep their own ReauthDialog
 * block and use `reauth`/`setReauth`/`runWithReauth` from the hook.
 */
export function useReauthAction(): UseReauthActionResult {
  const [reauth, setReauth] = useState<ReauthRequest | null>(null);

  const runWithReauth = useCallback(
    async (label: string, attempt: () => Promise<void>, onError?: (err: unknown) => void) => {
      try {
        await attempt();
      } catch (err) {
        if (isReauthError(err)) setReauth({ label, retry: attempt });
        else onError?.(err);
      }
    },
    [],
  );

  let dialog: ReactElement | null = null;
  if (reauth) {
    // Copy into a const so the closures capture a definitely-present request
    // (and the retry survives the setReauth(null) inside onSuccess).
    const request = reauth;
    dialog = createElement(ReauthDialog, {
      contextLabel: request.label,
      onClose: () => setReauth(null),
      onSuccess: async () => {
        const retry = request.retry;
        setReauth(null);
        await retry();
      },
    });
  }

  return { reauth, setReauth, runWithReauth, dialog };
}
