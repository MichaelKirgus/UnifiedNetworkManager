import { AlertTriangle } from 'lucide-react';
import clsx from 'clsx';
import { SchemaForm, validateSchema, defaultValues } from './SchemaForm';
import { DialogShell } from './DialogShell';
import { api, CatalogEntry } from '../api/client';
import { bannerDangerCls, btnSecondaryCls } from './styles';
import { useActionSubmit } from '../hooks/useActionSubmit';

/**
 * ActionDialog — the bridge between the device Config page and the plan
 * workflow. Renders a catalog action's inputSchema (seeded with the state
 * document's prefill values) in the standard modal pattern; on submit it
 * creates a 1-step plan for this device AND executes it immediately, then
 * navigates to the plan detail (which polls while executing). Every change —
 * including "dangerous" ones — flows through POST /plans + execute, so the
 * existing 2FA gate (configs:apply) and audit trail apply uniformly.
 */

interface ActionDialogProps {
  deviceId: string;
  pluginId: string;
  entry: CatalogEntry;
  /** Pre-filled input values from the state document's action ref. */
  prefill?: Record<string, unknown>;
  onClose: () => void;
}

export function ActionDialog({ deviceId, pluginId, entry, prefill, onClose }: ActionDialogProps) {
  const {
    mode,
    values,
    setValues,
    fieldErrors,
    setFieldErrors,
    submitError,
    pending,
    submit,
    savedDialog,
    readonlyBanner,
  } = useActionSubmit({
    initialValues: () => ({
      ...defaultValues(entry.inputSchema ?? {}),
      ...(prefill ?? {}),
    }),
    onClose,
    savedTitle: entry.label,
    savedBanner: 'Plan saved — it was NOT executed. Open the Plans center to run it later (or schedule it).',
  });

  const dangerous = entry.riskLevel === 'dangerous';
  const isPlanMode = mode === 'plan';
  // Read-Only: nothing can be executed or saved — the submit control is disabled.
  const isReadOnly = mode === 'readonly';
  // In Plan mode nothing runs — the danger icon/wording only apply to Execute.
  const submitLabel = pending ? (isPlanMode ? 'Saving…' : 'Executing…') : isPlanMode ? 'Save as plan' : 'Execute now';

  async function handleSubmit() {
    if (isReadOnly) return; // Read-Only — the button is disabled; this is a safety net.
    const errors = validateSchema(entry.inputSchema ?? {}, values);
    if (Object.keys(errors).length > 0) {
      setFieldErrors(errors);
      return;
    }
    // Dangerous actions get an explicit second confirmation in the browser.
    if (dangerous && !window.confirm(`"${entry.label}" is a DANGEROUS action and may disrupt this device. Continue?`)) {
      return;
    }
    // 1-step plan for THIS device. In Execute mode it runs immediately — the
    // executor dispatches to the plugin's /config with fresh credentials +
    // settings; in Plan mode it is saved (draft/ready) and NOT executed.
    await submit(() =>
      api.createPlan({
        pluginId,
        intentActionId: entry.id,
        inputs: values,
        devices: [{ deviceId }],
      }),
    );
  }

  // Plan mode: the plan was created but not executed — offer to open it in
  // the Plans center (where it can be run later or scheduled).
  if (savedDialog) return savedDialog;

  return (
    <DialogShell title={entry.label} subtitle={entry.description || undefined} onClose={onClose}>
      <div>
          {readonlyBanner}

          {dangerous && (
            <div className={`mb-3 text-danger-fg ${bannerDangerCls}`}>
              <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
              Dangerous action — this may disrupt traffic or services on the device. It runs as a plan step and is
              recorded in the audit trail.
            </div>
          )}

          {Object.keys(entry.inputSchema ?? {}).length > 0 ? (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                handleSubmit();
              }}
              className="space-y-3"
            >
              <SchemaForm schema={entry.inputSchema ?? {}} values={values} onChange={setValues} fieldErrors={fieldErrors} />
              {submitError && (
                <div className={`text-danger-fg ${bannerDangerCls}`}>{submitError}</div>
              )}
              <div className="flex items-center justify-end gap-2 pt-1">
                <button
                  type="button"
                  onClick={onClose}
                  disabled={pending}
                  className={btnSecondaryCls}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={pending || isReadOnly}
                  title={isReadOnly ? 'Read-only mode — switch to Plan or Execute to make changes' : undefined}
                  className={clsx(
                    'inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-sm font-medium text-white disabled:opacity-40',
                    dangerous && !isPlanMode ? 'bg-danger-solid hover:bg-danger-solid-hover' : 'bg-primary hover:bg-primary-hover'
                  )}
                >
                  {dangerous && !isPlanMode && !pending ? (
                    <>
                      <AlertTriangle className="h-3.5 w-3.5" /> {submitLabel}
                    </>
                  ) : (
                    submitLabel
                  )}
                </button>
              </div>
            </form>
          ) : (
            // Actions without an input schema (e.g. system.reboot) — direct confirm.
            <div className="space-y-3">
              {submitError && (
                <div className={`text-danger-fg ${bannerDangerCls}`}>{submitError}</div>
              )}
              <p className="text-sm text-secondary">
                {isPlanMode
                  ? 'This action takes no input. It will be saved as a plan step without executing.'
                  : 'This action takes no input. It will run immediately as a plan step.'}
              </p>
              <div className="flex items-center justify-end gap-2 pt-1">
                <button
                  type="button"
                  onClick={onClose}
                  disabled={pending}
                  className={btnSecondaryCls}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  onClick={handleSubmit}
                  disabled={pending || isReadOnly}
                  title={isReadOnly ? 'Read-only mode — switch to Plan or Execute to make changes' : undefined}
                  className={clsx(
                    'inline-flex items-center gap-1.5 rounded-md px-3 py-1.5 text-sm font-medium text-white disabled:opacity-40',
                    dangerous && !isPlanMode ? 'bg-danger-solid hover:bg-danger-solid-hover' : 'bg-primary hover:bg-primary-hover'
                  )}
                >
                  {dangerous && !isPlanMode && !pending ? (
                    <>
                      <AlertTriangle className="h-3.5 w-3.5" /> {submitLabel}
                    </>
                  ) : (
                    submitLabel
                  )}
                </button>
              </div>
            </div>
          )}
      </div>
    </DialogShell>
  );
}
