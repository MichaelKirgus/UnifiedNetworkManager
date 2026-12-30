import { useEffect, useMemo, useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ChevronDown, ChevronRight, FlaskConical, Play, Pencil, Plus, Trash2, Workflow } from 'lucide-react';
import { api, Automation, AutomationActionBlock, AutomationDraft, AutomationRun, AutomationTemplate, AutomationTriggerBlock, SimulatedFiring } from '../api/client';
import { AUTOMATION_DRAFT_STORAGE_KEY } from './Updates';
import { can } from '../auth/permissions';
import { DataTable, DataTableColumn } from '../components/DataTable';
import { DialogShell } from '../components/DialogShell';
import { Layout } from '../components/Layout';
import { useTimeFormat } from '../utils/time';
import RuleBuilderDialog from './RuleBuilderDialog';
import { btnPrimaryCls, btnSecondaryCls, chipNeutralCls } from '../components/styles';

/** Dry-run result panel — what a manual apply would do, per simulated firing. */
function DryRunResults({ firings }: { firings: SimulatedFiring[] }) {
  if (firings.length === 0) return <div className="text-sm text-faint">Nothing to simulate.</div>;
  return (
    <div className="max-h-[60vh] space-y-3 overflow-y-auto pr-1">
      {firings.map((f, i) => (
        <div key={i} className="rounded-md border border-border bg-muted/30 p-2.5">
          <div className="mb-1.5 flex items-center gap-2 text-sm font-medium">
            <span className={`rounded-full px-2 py-0.5 text-xs font-medium ${TRIGGER_CHIP[f.trigger.type] ?? 'bg-muted'}`}>{f.trigger.type}</span>
            <span>{f.label}</span>
          </div>
          <ul className="space-y-1">
            {f.actions.map((a) => (
              <li key={a.id} className="text-sm">
                <span className={a.status === 'would-run' ? 'text-status-ok' : a.status === 'skipped' ? 'text-status-warning' : 'text-danger'}>
                  {a.status === 'would-run' ? '→ would run' : a.status === 'skipped' ? '↷ skipped' : '✕ error'}
                </span>{' '}
                <span className="text-secondary">{a.summary}</span>
                {a.detail && <div className="pl-4 text-xs text-faint">{a.detail}</div>}
                {a.plan && (
                  <div className="mt-0.5 pl-4 text-xs text-faint">
                    plan: {a.plan.actionId} on {a.plan.deviceIds.length} device(s) — {a.plan.steps.map((s) => s.actionId).join(', ')}
                  </div>
                )}
              </li>
            ))}
          </ul>
        </div>
      ))}
    </div>
  );
}

/** Short human summary of a trigger block for the list's chip column. */
function triggerSummary(t: AutomationTriggerBlock): string {
  switch (t.type) {
    case 'schedule': {
      if (t.schedule.kind === 'cron') return `cron ${t.schedule.expr}`;
      if (t.schedule.kind === 'interval') return `every ${t.schedule.everyMinutes} min`;
      return `daily at ${t.schedule.time}`;
    }
    case 'metric':
      return t.mode === 'compare' ? `${t.metricKey} ${t.comparator ?? ''} ${String(t.value ?? '')}`.trim() : `${t.metricKey} ~ /${t.pattern}/`;
    case 'log':
      return `${t.source} log ~ /${t.pattern}/`;
    case 'deviceStatus':
      return `status → ${t.toStatuses.join(', ')}`;
    case 'flow': {
      const win = t.windowSec ?? 300;
      const ip = t.ip ? ` ${t.ip}` : '';
      return `traffic${ip} ${t.comparator} ${Math.round(t.thresholdBytes / 1_048_576 * 10) / 10} MB/${win >= 3600 ? `${Math.round(win / 3600)}h` : win >= 60 ? `${Math.round(win / 60)}m` : `${win}s`}`;
    }
    case 'containerLog':
      return `logs ${t.appName} ~ /${t.pattern}/`;
    case 'updateAvailable': {
      const kinds = t.kinds?.length ? `${t.kinds.join('/')} ` : '';
      const defer = t.defer ? (t.defer.schedule.kind === 'dailyAt' ? `, deferred to ${t.defer.schedule.time}` : ', deferred') : '';
      return `update ${t.condition} (${kinds}${t.namePattern ? `~ /${t.namePattern}/` : ''})${defer}`;
    }
    case 'securityFinding': {
      const kinds = t.kinds?.length ? `${t.kinds.join('/')} ` : '';
      return `new ${kinds}finding`;
    }
  }
}

/** Short human summary of an action block for the list's chip column. Exported for the summary unit pin. */
export function actionSummary(a: AutomationActionBlock): string {
  switch (a.type) {
    case 'intent': {
      const s = a.devices.scope;
      const scopeEmpty = !s || ((s.siteIds?.length ?? 0) === 0 && (s.tags?.length ?? 0) === 0 && (s.deviceIds?.length ?? 0) === 0);
      const allMode = a.devices.all === true || (((a.devices.deviceIds ?? []).length === 0) && scopeEmpty);
      const what = a.resolveFromTrigger === 'update' ? 'apply update (from trigger)' : `${a.actionId ?? '?'} on ${allMode ? 'ALL assigned devices' : `${a.devices.deviceIds?.length ?? 'scope'} device(s)`}`;
      return a.requireNoReboot ? `${what} (no-reboot only)` : what;
    }
    case 'webhook':
      return `${(a.method ?? 'POST').toLowerCase()} ${a.url}`;
    case 'notification':
      return `notify (${a.severity})`;
    case 'internal':
      if (a.kind === 'backup') {
        // "backup config → repo (name), secrets" — destination, custom name
        // template and the secrets section all surface in the chip.
        const bits = [`backup ${a.preset ?? 'config'}`];
        if (a.destination === 'repo') bits.push('→ repo');
        if (a.nameTemplate) bits.push(`(${a.nameTemplate})`);
        let out = bits.join(' ');
        if (a.sections?.includes('secrets')) out += ', secrets';
        return out;
      }
      if (a.kind === 'retentionSweep') return 'file retention sweep';
      return `replication sync`;
  }
}

/** Earliest upcoming firing of a rule — the min of its schedule previews and any open deferred-update window. */
function nextRunIso(row: Automation): string | null {
  const candidates = [
    ...Object.values(row.schedulePreviews ?? {}).filter((v): v is string => !!v),
    ...(row.nextUpdateRun ? [row.nextUpdateRun] : []),
  ];
  if (candidates.length === 0) return null;
  return candidates.reduce((min, iso) => (new Date(iso).getTime() < new Date(min).getTime() ? iso : min));
}

const TRIGGER_CHIP: Record<AutomationTriggerBlock['type'], string> = {
  schedule: 'bg-accent-indigo/60 text-accent-indigo-fg',
  metric: 'bg-status-ok/20 text-status-ok',
  log: 'bg-muted text-secondary',
  deviceStatus: 'bg-status-warning/20 text-status-warning',
  flow: 'bg-accent-sky/60 text-accent-sky-fg',
  securityFinding: 'bg-status-critical/20 text-status-critical',
  containerLog: 'bg-accent-teal/60 text-accent-teal-fg',
  updateAvailable: 'bg-status-warning/20 text-status-warning',
};

/** Run-history panel rendered under an expanded rule row. */
function RunHistory({ runs, loading, formatDateTime }: { runs: AutomationRun[]; loading: boolean; formatDateTime: (iso: string) => string }) {
  return (
    <div className="px-4 py-2">
      <div className="mb-1 text-xs font-medium uppercase tracking-wide text-secondary">Recent runs</div>
      {loading ? (
        <div className="text-sm text-faint">Loading…</div>
      ) : runs.length === 0 ? (
        <div className="text-sm text-faint">No runs yet.</div>
      ) : (
        <table className="w-full text-sm">
          <tbody>
            {runs.map((run) => (
              <tr key={run.id} className="border-t border-border/50">
                <td className="py-1 pr-3 whitespace-nowrap">{formatDateTime(run.firedAt)}</td>
                <td className="py-1 pr-3"><span className={`rounded-full px-2 py-0.5 text-xs font-medium ${TRIGGER_CHIP[run.triggerType] ?? 'bg-muted'}`}>{run.triggerType}</span></td>
                <td className="py-1 pr-3">
                  {run.status === 'succeeded' ? (
                    <>
                      <span className="text-status-ok">{run.status}</span>
                      {run.warning ? <span className="ml-2 text-status-warning" title={run.warning}>⚠ {run.warning}</span> : null}
                    </>
                  ) : run.status === 'partial' || run.status === 'skipped' ? (
                    <span className="text-status-warning" title={run.error ?? ''}>{run.status}{run.error ? ` — ${run.error}` : ''}{run.warning ? ` — ⚠ ${run.warning}` : ''}</span>
                  ) : (
                    <span className="text-danger" title={run.error ?? ''}>{run.status}{run.error ? ` — ${run.error}` : ''}{run.warning ? ` — ⚠ ${run.warning}` : ''}</span>
                  )}
                </td>
                {run.planIds.length > 0 && (
                  <td className="py-1">
                    {run.planIds.map((pid) => (
                      <a key={pid} href={`/plans/${pid}`} className="mr-2 text-accent-indigo hover:underline" title={`Plan ${pid}`}>plan</a>
                    ))}
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

/**
 * Actions & Schedules — ITTT-style automation rules. A rule has one or more
 * TRIGGER blocks (schedule / metric / log / device status) and one or more
 * ACTION blocks (intent plan, webhook, notification, internal operation). The
 * API's leader worker evaluates triggers every 15 s; each firing writes a run
 * row that is listed under the rule. Read-gated on automations:read, mutating
 * controls on automations:write.
 */
export default function Automations() {
  const { formatDateTime } = useTimeFormat();
  const queryClient = useQueryClient();
  const canWrite = can('automations:write');

  const [builderOpen, setBuilderOpen] = useState(false);
  const [editing, setEditing] = useState<Automation | null>(null);
  /** Template pre-fill for a fresh rule (set when creating from the catalog). */
  const [templateDraft, setTemplateDraft] = useState<Pick<AutomationDraft, 'name' | 'description' | 'enabled' | 'triggers' | 'actions' | 'cooldownSec'> | null>(null);
  /** Dry-run result panel (rule name + simulated firings), or null when closed. */
  const [dryRunFor, setDryRunFor] = useState<{ name: string; firings: SimulatedFiring[] } | null>(null);

  const automationsQuery = useQuery({ queryKey: ['automations'], queryFn: () => api.automations() });
  const rows = useMemo(() => automationsQuery.data?.automations ?? [], [automationsQuery.data]);
  const templatesQuery = useQuery({ queryKey: ['automation-templates'], queryFn: () => api.automationTemplates(), staleTime: 5 * 60_000 });

  // Consume a rule draft handed off from another page (Updates quick-create):
  // open the builder pre-filled once, then clear the stash so it is one-shot.
  useEffect(() => {
    if (!canWrite) return;
    let raw: string | null = null;
    try { raw = sessionStorage.getItem(AUTOMATION_DRAFT_STORAGE_KEY); } catch { /* no storage */ }
    if (raw === null) return;
    try { sessionStorage.removeItem(AUTOMATION_DRAFT_STORAGE_KEY); } catch { /* ignore */ }
    try {
      const draft = JSON.parse(raw) as Pick<AutomationDraft, 'name' | 'description' | 'enabled' | 'triggers' | 'actions' | 'cooldownSec'>;
      if (draft && Array.isArray(draft.triggers) && draft.triggers.length > 0 && Array.isArray(draft.actions) && draft.actions.length > 0) {
        setTemplateDraft(draft);
        setEditing(null);
        setBuilderOpen(true);
      }
    } catch { /* malformed stash — drop it */ }
  }, [canWrite]);

  // Run history is fetched lazily for the one expanded rule (chevron column).
  const [openRunsFor, setOpenRunsFor] = useState<string | null>(null);
  const runsQuery = useQuery({
    queryKey: ['automation-runs', openRunsFor],
    queryFn: () => api.automationRuns(openRunsFor!, 20),
    enabled: openRunsFor !== null,
  });

  const invalidate = () => {
    queryClient.invalidateQueries({ queryKey: ['automations'] });
    if (openRunsFor) queryClient.invalidateQueries({ queryKey: ['automation-runs', openRunsFor] });
  };

  const toggleMutation = useMutation({
    mutationFn: (id: string) => {
      const row = rows.find((r) => r.id === id);
      return api.updateAutomation(id, { enabled: !row?.enabled });
    },
    onSuccess: invalidate,
  });

  // Manual trigger runs for real (mode "apply"): updateAvailable triggers resolve
  // the currently-available device_updates rows and fire once per row.
  const testMutation = useMutation({
    mutationFn: (id: string) => api.testAutomation(id, { mode: 'apply' }),
    onSuccess: (res, id) => {
      queryClient.invalidateQueries({ queryKey: ['automation-runs', id] });
      const runs = res.runs?.length ? res.runs : [res.run];
      if (runs.length === 1) {
        alert(res.run.status === 'succeeded' ? `Trigger run succeeded.` : `Trigger run ${res.run.status}: ${res.run.error ?? ''}`);
        return;
      }
      const ok = runs.filter((r) => r.status === 'succeeded').length;
      const errs = runs.map((r) => {
        if (!r.error) return null;
        const upd = (r.context as { update?: { name?: string } } | undefined)?.update?.name;
        return `${upd ?? '?'}: ${r.error}`;
      }).filter(Boolean).join('; ');
      alert(`Trigger run finished — ${ok}/${runs.length} succeeded.${errs ? ` ${errs}` : ''}`);
    },
  });

  // Dry run simulates the rule without executing anything (zero side effects) and
  // shows what a manual apply would do — one simulated firing per live update row.
  const dryRunMutation = useMutation({
    mutationFn: (id: string) => api.dryRunAutomation(id),
    onSuccess: (res, id) => {
      setDryRunFor({ name: rows.find((r) => r.id === id)?.name ?? 'rule', firings: res.firings });
    },
  });

  const deleteMutation = useMutation({
    mutationFn: (id: string) => api.deleteAutomation(id),
    onSuccess: invalidate,
  });

  function openCreate() { setEditing(null); setTemplateDraft(null); setBuilderOpen(true); }
  function openFromTemplate(t: AutomationTemplate) {
    if (!canWrite) return;
    setEditing(null);
    // Deep-copy so the dialog's id regeneration never mutates the cached catalog.
    const draft = JSON.parse(JSON.stringify(t.draft)) as Pick<AutomationDraft, 'name' | 'description' | 'enabled' | 'triggers' | 'actions' | 'cooldownSec'>;
    setTemplateDraft(draft);
    setBuilderOpen(true);
  }
  function openEdit(row: Automation) { setEditing(row); setTemplateDraft(null); setBuilderOpen(true); }

  const columns: DataTableColumn<Automation>[] = [
    {
      header: '',
      key: 'runsToggle',
      width: 40,
      sortable: false,
      filterable: false,
      excludeFromExport: true,
      render: (row) => (
        <button
          type="button"
          onClick={() => setOpenRunsFor(openRunsFor === row.id ? null : row.id)}
          aria-expanded={openRunsFor === row.id}
          title={openRunsFor === row.id ? 'Hide run history' : 'Show recent runs'}
          className="flex h-6 w-6 items-center justify-center rounded text-faint hover:bg-muted hover:text-secondary"
        >
          {openRunsFor === row.id ? <ChevronDown className="h-4 w-4" /> : <ChevronRight className="h-4 w-4" />}
        </button>
      ),
    },
    {
      header: 'Name',
      key: 'name',
      width: 260,
      render: (row) => (
        <div>
          <div className="font-medium text-foreground">{row.name}</div>
          {row.description ? <div className="text-xs text-faint">{row.description}</div> : null}
        </div>
      ),
    },
    {
      header: 'Triggers',
      key: 'triggers',
      width: 300,
      render: (row) => (
        <div className="flex flex-wrap gap-1">
          {row.triggers.map((t) => (
            <span key={t.id} title={`trigger ${t.type}`} className={`rounded-full px-2 py-0.5 text-xs font-medium ${TRIGGER_CHIP[t.type]}`}>
              {triggerSummary(t)}
            </span>
          ))}
        </div>
      ),
      exportValue: (row) => row.triggers.map(triggerSummary).join('; '),
    },
    {
      header: 'Actions',
      key: 'actions',
      width: 260,
      render: (row) => (
        <div className="flex flex-wrap gap-1">
          {row.actions.map((a) => (
            <span key={a.id} title={`action ${a.type}`} className="rounded-full bg-muted px-2 py-0.5 text-xs text-secondary">
              {actionSummary(a)}
            </span>
          ))}
        </div>
      ),
      exportValue: (row) => row.actions.map(actionSummary).join('; '),
    },
    {
      header: 'Enabled',
      key: 'enabled',
      width: 90,
      sortable: false,
      filterable: false,
      render: (row) => (
        <input
          type="checkbox"
          checked={row.enabled}
          disabled={!canWrite || toggleMutation.isPending}
          onChange={() => canWrite && toggleMutation.mutate(row.id)}
          aria-label={`Toggle ${row.name}`}
        />
      ),
    },
    {
      header: 'Last fired',
      key: 'lastFiredAt',
      width: 170,
      sortAccessor: (row) => row.lastFiredAt ?? '',
      render: (row) => (row.lastFiredAt ? formatDateTime(row.lastFiredAt) : <span className="text-faint">never</span>),
    },
    {
      header: 'Next run',
      key: 'nextRun',
      width: 170,
      sortAccessor: (row) => nextRunIso(row) ?? '',
      render: (row) => {
        const next = nextRunIso(row);
        if (!next) return <span className="text-faint">—</span>;
        const isUpdateWindow = row.nextUpdateRun !== null && row.nextUpdateRun === next;
        return (
          <span title={isUpdateWindow ? 'Deferred update window — fires at this maintenance slot' : undefined}>
            {formatDateTime(next)}{isUpdateWindow && <span className="ml-1 text-xs text-status-warning">updates</span>}
          </span>
        );
      },
    },
    {
      header: 'Actions',
      key: 'rowActions',
      width: 130,
      sortable: false,
      filterable: false,
      excludeFromExport: true,
      render: (row) => (
        <div className="flex items-center gap-1">
          {canWrite && (
            <>
              <button aria-label={`Trigger ${row.name}`} title="Trigger now — runs the actions for real (update triggers apply currently-available updates)" disabled={testMutation.isPending} onClick={() => testMutation.mutate(row.id)} className="rounded-md p-1.5 text-faint hover:bg-accent-indigo/20 hover:text-accent-indigo">
                <Play className="h-4 w-4" />
              </button>
              <button aria-label={`Dry run ${row.name}`} title="Dry run — simulate what would happen (nothing is executed)" disabled={dryRunMutation.isPending} onClick={() => dryRunMutation.mutate(row.id)} className="rounded-md p-1.5 text-faint hover:bg-accent-teal/20 hover:text-accent-teal">
                <FlaskConical className="h-4 w-4" />
              </button>
              <button aria-label={`Edit ${row.name}`} title="Edit rule" onClick={() => openEdit(row)} className="rounded-md p-1.5 text-faint hover:bg-accent-indigo/20 hover:text-accent-indigo">
                <Pencil className="h-4 w-4" />
              </button>
            </>
          )}
          {canWrite && (
            <button aria-label={`Delete ${row.name}`} title="Delete rule (run history is kept)" onClick={() => { if (confirm(`Delete "${row.name}"? Its run history is kept for audit.`)) deleteMutation.mutate(row.id); }} className="rounded-md p-1.5 text-faint hover:bg-danger hover:text-danger-fg">
              <Trash2 className="h-4 w-4" />
            </button>
          )}
        </div>
      ),
    },
  ];

  return (
    <Layout
      title="Actions & Schedules"
      actions={canWrite ? (
        <button type="button" onClick={openCreate} className={btnPrimaryCls}>
          <Plus className="h-4 w-4" /> New Rule
        </button>
      ) : undefined}
    >
      {automationsQuery.isLoading ? (
        <div className="p-6 text-sm text-faint">Loading rules…</div>
      ) : automationsQuery.isError ? (
        <div className="rounded-md border border-danger/40 bg-danger/10 p-4 text-sm text-danger">{(automationsQuery.error as Error).message}</div>
      ) : (
        <>
          <p className="mb-3 flex items-center gap-2 text-xs text-faint">
            <Workflow className="h-3.5 w-3.5" />
            Rules are evaluated by the automation worker every 15 seconds. A firing runs all of a rule's actions and records one run row (expand a row for history).
          </p>
          {canWrite && templatesQuery.data?.templates.length ? (
            <details className="mb-4 rounded-md border border-border bg-card">
              <summary className="cursor-pointer select-none px-3 py-2 text-sm font-medium text-secondary hover:bg-muted/50">Templates — start from a ready-made rule (built-in + plugin-advertised)</summary>
              <div className="grid grid-cols-1 gap-2 border-t border-border p-3 md:grid-cols-2 xl:grid-cols-3">
                {templatesQuery.data.templates.map((t) => (
                  <button key={`${t.source}:${t.id}`} type="button" onClick={() => openFromTemplate(t)} className={btnSecondaryCls}>
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-sm font-medium text-foreground">{t.name}</span>
                      <span className={`shrink-0 ${chipNeutralCls}`}>{t.sourceName}</span>
                    </div>
                    {t.description && <p className="mt-1 line-clamp-3 text-xs text-secondary">{t.description}</p>}
                  </button>
                ))}
              </div>
            </details>
          ) : null}
          <DataTable<Automation>
            columns={columns}
            rows={rows}
            rowKey={(r) => r.id}
            storageKey="automations-table"
            searchPlaceholder="Search rules…"
            emptyMessage="No automation rules yet — create one to schedule or react to events."
            renderRowDetail={(row) => (openRunsFor === row.id ? <RunHistory runs={runsQuery.data?.runs ?? []} loading={runsQuery.isLoading} formatDateTime={formatDateTime} /> : null)}
          />
        </>
      )}

      {builderOpen && (
        <RuleBuilderDialog
          existing={editing}
          initialDraft={templateDraft ?? undefined}
          onClose={() => { setBuilderOpen(false); setTemplateDraft(null); }}
          onSaved={() => { setBuilderOpen(false); setTemplateDraft(null); invalidate(); }}
        />
      )}

      {dryRunFor && (
        <DialogShell
          title={`Dry run — ${dryRunFor.name}`}
          subtitle="Simulation only — nothing was executed, no plans were kept, and no state changed. This is what a manual apply would do right now."
          icon={<FlaskConical className="h-4 w-4 text-primary" />}
          onClose={() => setDryRunFor(null)}
          maxWidth="max-w-2xl"
        >
          <DryRunResults firings={dryRunFor.firings} />
        </DialogShell>
      )}
    </Layout>
  );
}
