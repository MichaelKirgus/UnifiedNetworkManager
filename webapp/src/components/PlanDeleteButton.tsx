import { useState } from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { Loader2, Trash2 } from 'lucide-react';
import { isReauthError } from '../api/client';
import { createAndExecuteSystemPlan, useExecutionMode, waitForPlan } from '../executionMode';
import { ReauthDialog } from './ReauthDialog';

/**
 * Icon-only "remove" button that deletes through a 2FA-gated system plan.
 *
 * Extracted from Radius.tsx's `RadiusDeleteButton` + `RadiusProfileDeleteButton`,
 * which were byte-identical except for the plan actionId, the query key to
 * invalidate after an Execute-mode run, and the user-facing wording. All wording
 * (aria-label, confirm text, hover title, reauth context) is passed in ready-built
 * so each call site renders exactly what it did before (GC2). The shared
 * read-only / plan-mode title strings live here because both call sites used them
 * verbatim; only the Execute-mode title varies.
 */
export function PlanDeleteButton({
  actionId,
  invalidateKey,
  id,
  onError,
  ariaLabel,
  confirmText,
  executeTitle,
  reauthContextLabel,
}: {
  actionId: string;
  invalidateKey: string;
  id: string;
  onError?: (msg: string) => void;
  ariaLabel: string;
  confirmText: string;
  executeTitle: string;
  reauthContextLabel: string;
}) {
  const queryClient = useQueryClient();
  const { mode } = useExecutionMode();
  const [busy, setBusy] = useState(false);
  const [reauth, setReauth] = useState(false);

  async function doDelete() {
    if (mode === 'readonly') return; // Read-Only — safety net.
    setBusy(true);
    const attempt = async () => {
      const planId = await createAndExecuteSystemPlan(actionId, { id }, mode);
      if (mode !== 'plan') {
        await waitForPlan(planId);
        void queryClient.invalidateQueries({ queryKey: [invalidateKey] });
      }
    };
    try {
      await attempt();
    } catch (err) {
      if (isReauthError(err)) setReauth(true);
      else onError?.((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <button
        type="button"
        aria-label={ariaLabel}
        onClick={() => {
          if (!window.confirm(confirmText)) return;
          void doDelete();
        }}
        disabled={busy || mode === 'readonly'}
        title={mode === 'readonly' ? 'Read-only mode — switch to Plan or Execute to make changes' : mode === 'plan' ? 'Save removal as plan (not executed)' : executeTitle}
        className="rounded-md p-1.5 text-secondary hover:bg-danger hover:text-danger-fg disabled:opacity-50"
      >
        {busy ? <Loader2 size={16} className="animate-spin" /> : <Trash2 className="h-4 w-4" />}
      </button>
      {reauth && (
        <div onClick={(e) => e.stopPropagation()}>
          <ReauthDialog
            contextLabel={reauthContextLabel}
            onClose={() => setReauth(false)}
            onSuccess={async () => {
              setReauth(false);
              try { await doDelete(); } catch { /* error surfaced via onError */ }
            }}
          />
        </div>
      )}
    </>
  );
}
