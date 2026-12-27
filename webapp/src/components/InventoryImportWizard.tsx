import { useEffect, useState, type ReactNode } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { DatabaseZap, Loader2 } from 'lucide-react';
import clsx from 'clsx';
import { WizardLayout } from './Wizard';
import { bannerDangerCls, btnGhostCls, btnPrimaryCls, chipInfoCls, chipSuccessCls } from './styles';

/**
 * InventoryImportWizard — shared 3-step "Import from live inventory" shell for
 * the documented-hosts and documented-networks import pages (task 20d
 * extraction). Owns the step machine (OPTIONS filters → PREVIEW dry-run →
 * DONE), the dry-run/apply mutations, the preview auto-rerun effect and every
 * byte-identical chrome string; the pages contribute entity-specific copy,
 * filter fields, plan-table columns and extra summary chips via props.
 *
 * The entity noun is woven into the shared busy/summary/import strings via the
 * `noun` prop; rendered output is byte-identical to the pre-extraction pages
 * (throwaway differential harness — see task-20-report.md).
 */

/** Minimal plan-entry shape the shared chrome relies on. */
export interface InventoryPlanEntry {
  action: 'create' | 'update' | 'skip';
  reason?: string;
}

/** Minimal inventory-import result shape the shared chrome relies on. */
export interface InventoryPlanResult {
  planned: InventoryPlanEntry[];
  created: number;
  updated: number;
  skipped: number;
}

/** Capitalised entity label for the step-3 "Back to …" button. */
const ENTITY_LABEL: Record<'host' | 'network', string> = { host: 'Hosts', network: 'Networks' };

export interface InventoryImportWizardProps<TOptions, TResult extends InventoryPlanResult> {
  /** Entity noun woven into the shared busy/summary/import strings. */
  noun: 'host' | 'network';
  /** Fallback for the ?from= search param (where Cancel/Back return to). */
  defaultFrom: string;
  /** React Query key invalidated after a successful apply. */
  invalidateKey: string;
  /** Builds the shared request body for the dry-run preview and the real import. */
  buildBody: (dryRun: boolean) => TOptions;
  /** Fires the inventory-import API call. */
  runImport: (body: TOptions) => Promise<TResult>;
  /** Filter values that re-run the preview while on the PREVIEW step (effect deps). */
  previewDeps: unknown[];
  /** Live-entity count for the summary line (totalLiveHosts / totalLiveNetworks). */
  totalOf: (result: TResult) => number;
  /** Step 1 — intro paragraph. */
  step1Intro: ReactNode;
  /** Step 1 — filter fields (rendered in the shared options column). */
  step1Filters: ReactNode;
  /** Step 2 — compact filter bar contents (adjustable; preview re-runs). */
  step2Filters: ReactNode;
  /** Step 2 — extra summary chips between "to update (merge)" and "skipped". */
  renderPlanChips?: (plan: TResult) => ReactNode;
  /** Step 3 — extra summary chips between "updated (merged)" and "skipped". */
  renderAppliedChips?: (applied: TResult) => ReactNode;
  /** Step 2 — plan-table header cells before the shared Action column. */
  planHeadCells: ReactNode;
  /** Step 2 — per-row cells before the shared Action column. */
  renderRowCells: (entry: TResult['planned'][number], index: number) => ReactNode;
  /** Step 2 — React key for a plan row. */
  rowKey: (entry: TResult['planned'][number], index: number) => string;
}

export function InventoryImportWizard<TOptions, TResult extends InventoryPlanResult>({
  noun,
  defaultFrom,
  invalidateKey,
  buildBody,
  runImport,
  previewDeps,
  totalOf,
  step1Intro,
  step1Filters,
  step2Filters,
  renderPlanChips,
  renderAppliedChips,
  planHeadCells,
  renderRowCells,
  rowKey,
}: InventoryImportWizardProps<TOptions, TResult>) {
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [searchParams] = useSearchParams();
  // Where "Cancel" returns to (set by the entry point).
  const from = searchParams.get('from') ?? defaultFrom;

  // --- Wizard state -------------------------------------------------------------
  const [step, setStep] = useState<1 | 2 | 3>(1);
  const [plan, setPlan] = useState<TResult | null>(null);
  const [applied, setApplied] = useState<TResult | null>(null);

  const previewMutation = useMutation({
    mutationFn: () => runImport(buildBody(true)),
    onSuccess: (res) => setPlan(res),
  });
  const applyMutation = useMutation({
    mutationFn: () => runImport(buildBody(false)),
    onSuccess: (res) => {
      setApplied(res);
      setStep(3);
      void queryClient.invalidateQueries({ queryKey: [invalidateKey] });
    },
  });

  // Re-run the preview whenever a filter changes while on the PREVIEW step.
  useEffect(() => {
    if (step === 2) previewMutation.mutate();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, previewDeps);

  const plannedCreates = plan?.planned.filter((p) => p.action === 'create').length ?? 0;
  const plannedUpdates = plan?.planned.filter((p) => p.action === 'update').length ?? 0;
  const plannedSkips = plan?.planned.filter((p) => p.action === 'skip').length ?? 0;

  function handlePreview() {
    setStep(2);
    previewMutation.mutate();
  }

  return (
    <WizardLayout
      title="Import from live inventory"
      icon={<DatabaseZap className="h-4 w-4 text-primary" />}
      steps={[{ label: 'Options' }, { label: 'Preview' }, { label: 'Done' }]}
      current={step - 1}
      onExit={() => navigate(from)}
    >
      {/* ================= STEP 1 — options ================= */}
      {step === 1 && (
        <div className="space-y-4">
          {step1Intro}

          <div className="flex flex-col gap-2 text-sm">
            {step1Filters}
          </div>

          {(previewMutation.isError || applyMutation.isError) && (
            <div className={`text-danger-fg ${bannerDangerCls}`}>
              {((previewMutation.error ?? applyMutation.error) as Error).message}
            </div>
          )}

          <div className="flex justify-end gap-2 border-t border-border pt-3">
            <button type="button" onClick={() => navigate(from)} className={btnGhostCls}>
              Cancel
            </button>
            <button
              type="button"
              disabled={previewMutation.isPending}
              onClick={handlePreview}
              className={btnPrimaryCls}
            >
              <DatabaseZap className="h-4 w-4" /> Preview what would change
            </button>
          </div>
        </div>
      )}

      {/* ================= STEP 2 — dry-run preview ================= */}
      {step === 2 && (
        <div className="space-y-4">
          {/* Busy state while the API scans the live inventory. */}
          {previewMutation.isPending && !plan ? (
            <div className="rounded-md border border-border bg-background p-6 text-center">
              <Loader2 className="mx-auto h-6 w-6 animate-spin text-primary" />
              <p className="mt-3 text-sm font-medium text-secondary">Scanning live inventory…</p>
              <p className="mt-1 text-xs text-faint">Computing the additive merge plan against every observed {noun}. This is read-only — nothing is written yet.</p>
              {/* Indeterminate bar — a single server call, so no per-item percentage. */}
              <div className="mx-auto mt-4 h-2 w-full max-w-md overflow-hidden rounded-full bg-muted">
                <div className="h-full w-full animate-pulse rounded-full bg-primary/60" />
              </div>
            </div>
          ) : plan ? (
            <>
              <p className="text-sm text-secondary">
                {totalOf(plan)} live {noun}(s) considered. The merge is additive — existing documented data is preserved, only missing information is added.
              </p>

              <div className="flex flex-wrap gap-2 text-sm">
                <span className="rounded bg-success px-2 py-1 font-medium text-success-fg">{plannedCreates} to create</span>
                <span className="rounded bg-info px-2 py-1 font-medium text-info-fg">{plannedUpdates} to update (merge)</span>
                {renderPlanChips?.(plan)}
                {plannedSkips > 0 && <span className="rounded bg-muted px-2 py-1 font-medium text-secondary">{plannedSkips} skipped</span>}
              </div>

              {/* Filters stay adjustable — the preview re-runs automatically. */}
              <div className="flex flex-wrap items-center gap-x-5 gap-y-2 rounded-md border border-border bg-background p-3 text-sm">
                {step2Filters}
              </div>

              {previewMutation.isPending && (
                <p className="flex items-center gap-2 text-sm text-faint">
                  <Loader2 className="h-3.5 w-3.5 animate-spin" /> Recomputing preview…
                </p>
              )}

              <div className={clsx('max-h-[28rem] overflow-y-auto rounded-md border border-border', previewMutation.isPending && 'opacity-60')}>
                <table className="w-full text-left text-xs">
                  <thead className="sticky top-0 bg-muted">
                    <tr>
                      {planHeadCells}
                      <th className="px-2 py-1.5 font-medium">Action</th>
                    </tr>
                  </thead>
                  <tbody>
                    {plan.planned.slice(0, 300).map((p, i) => (
                      <tr key={rowKey(p, i)} className="border-t border-border">
                        {renderRowCells(p, i)}
                        <td className="px-2 py-1">
                          {p.action === 'create' && <span className={chipSuccessCls}>create</span>}
                          {p.action === 'update' && <span className={chipInfoCls}>merge</span>}
                          {p.action === 'skip' && (
                            <span title={p.reason} className="text-faint">skip{p.reason ? ` — ${p.reason}` : ''}</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {plan.planned.length > 300 && <p className="text-xs text-faint">…and {plan.planned.length - 300} more rows</p>}

              {/* Apply — with its own busy state while the real import runs. */}
              {applyMutation.isPending ? (
                <div className="rounded-md border border-border bg-background p-4 text-center">
                  <Loader2 className="mx-auto h-5 w-5 animate-spin text-primary" />
                  <p className="mt-2 text-sm font-medium text-secondary">Importing {plannedCreates + plannedUpdates} {noun}(s)…</p>
                  <div className="mx-auto mt-3 h-2 w-full max-w-md overflow-hidden rounded-full bg-muted">
                    <div className="h-full w-full animate-pulse rounded-full bg-primary/60" />
                  </div>
                </div>
              ) : (
                <div className="flex justify-end gap-2 border-t border-border pt-3">
                  <button type="button" onClick={() => setStep(1)} className={btnGhostCls}>
                    Back to options
                  </button>
                  <button
                    type="button"
                    disabled={plannedCreates + plannedUpdates === 0}
                    onClick={() => applyMutation.mutate()}
                    className={btnPrimaryCls}
                  >
                    <DatabaseZap className="h-4 w-4" /> Import {plannedCreates + plannedUpdates} {noun}(s)
                  </button>
                </div>
              )}
            </>
          ) : null}
        </div>
      )}

      {/* ================= STEP 3 — done ================= */}
      {step === 3 && applied && (
        <div className="space-y-4">
          <div className="flex flex-wrap gap-2 text-sm">
            <span className="rounded bg-success px-2 py-1 font-medium text-success-fg">{applied.created} created</span>
            <span className="rounded bg-info px-2 py-1 font-medium text-info-fg">{applied.updated} updated (merged)</span>
            {renderAppliedChips?.(applied)}
            {applied.skipped > 0 && <span className="rounded bg-muted px-2 py-1 font-medium text-secondary">{applied.skipped} skipped</span>}
          </div>
          <p className="text-sm text-secondary">
            Existing documented {noun}s were merged additively — no user data was overwritten or deleted.
          </p>
          <div className="flex justify-end gap-2 border-t border-border pt-3">
            <button
              type="button"
              onClick={() => { setPlan(null); setApplied(null); setStep(1); }}
              className={btnGhostCls}
            >
              Import more
            </button>
            <button
              type="button"
              onClick={() => navigate(from)}
              className={btnPrimaryCls}
            >
              Back to Documented {ENTITY_LABEL[noun]}
            </button>
          </div>
        </div>
      )}
    </WizardLayout>
  );
}
