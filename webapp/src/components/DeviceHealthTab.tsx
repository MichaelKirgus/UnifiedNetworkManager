import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { VolumeX, X } from 'lucide-react';
import clsx from 'clsx';
import { api, type Device, type HealthOverrideInput } from '../api/client';
import { StatusBadge } from './StatusBadge';
import { useTimeFormat } from '../utils/time';
import {
  bannerDangerCls,
  btnIconCls,
  btnPrimaryCls,
  btnSecondaryCls,
  chipDangerCls,
  chipNeutralCls,
  chipWarningCls,
  fieldCompactCls,
  helpCls,
} from './styles';

/** Poll-window fallback when the device doesn't override it (system default). */
const DEFAULT_POLL_WINDOW_MS = 60_000;

const SEVERITY_RANK: Record<string, number> = { ok: 0, unknown: 1, warning: 2, critical: 3 };

/** Worst-wins rollup for the header badge (same spirit as the API's health). */
function worstHealth(healths: string[]): string {
  return healths.reduce(
    (worst, h) => ((SEVERITY_RANK[h] ?? 1) > (SEVERITY_RANK[worst] ?? 1) ? h : worst),
    'ok',
  );
}

const STATUS_DOT: Record<string, string> = {
  ok: 'bg-success',
  warning: 'bg-warning',
  critical: 'bg-danger',
};

export interface DeviceHealthTabProps {
  device: Device;
  /** devices:write gate (DeviceDetail's canWriteDevices). When false every
   *  mutating control is hidden and the tables render read-only — the same
   *  gate the server enforces on the PUT/DELETE routes. */
  canWrite: boolean;
}

/** Staged severity choice: the select picked a Severity option; the note +
 *  Save are pending until the operator confirms (Cancel returns to Default). */
interface SeverityDraft {
  severity: 'warning' | 'critical';
  note: string;
}

/**
 * The Device Detail Health tab: each assigned plugin's health-check catalog ×
 * its current per-check state × the operator's overrides. The summary line
 * leads with the EFFECTIVE (post-override) view and states the override count
 * (pinned decision 6) so the difference from the raw snapshot is visible.
 *
 * Reads  GET    /devices/:id/health                → api.deviceHealth
 * Writes PUT    /devices/:id/health/overrides      → api.setHealthOverride
 *        DELETE /devices/:id/health/overrides/:id  → api.deleteHealthOverride
 *
 * `canWrite` mirrors the server's devices:write gate: without it every
 * mutating control is hidden and the tables render read-only.
 */
export default function DeviceHealthTab({ device, canWrite }: DeviceHealthTabProps) {
  const { formatDateTime } = useTimeFormat();
  const queryClient = useQueryClient();
  // Staged severity drafts keyed `${pluginId}:${checkId}` (select → note+Save).
  const [severityDrafts, setSeverityDrafts] = useState<Record<string, SeverityDraft>>({});
  // Open "Mute…" rule form for one uncategorized reason (message → pattern).
  const [muteDraft, setMuteDraft] = useState<{ message: string; pattern: string } | null>(null);

  const healthQuery = useQuery({
    queryKey: ['deviceHealth', device.id],
    queryFn: () => api.deviceHealth(device.id),
  });

  const setOverride = useMutation({
    mutationFn: (input: { deviceId: string; body: HealthOverrideInput }) =>
      api.setHealthOverride(input.deviceId, input.body),
    onSuccess: () => {
      setSeverityDrafts({});
      setMuteDraft(null);
      void queryClient.invalidateQueries({ queryKey: ['deviceHealth', device.id] });
    },
  });
  const removeOverride = useMutation({
    mutationFn: (input: { deviceId: string; overrideId: string }) =>
      api.deleteHealthOverride(input.deviceId, input.overrideId),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ['deviceHealth', device.id] }),
  });

  if (healthQuery.isLoading) {
    return <p className="text-sm text-muted-foreground">Loading health…</p>;
  }
  if (healthQuery.error) {
    return (
      <p className={bannerDangerCls}>
        {healthQuery.error instanceof Error ? healthQuery.error.message : 'Failed to load device health.'}
      </p>
    );
  }

  const assignments = healthQuery.data?.assignments ?? [];
  if (assignments.length === 0) {
    return <p className="text-sm text-muted-foreground">No plugins assigned to this device.</p>;
  }

  // Stale marking: a check_state row whose observedAt aged out past 2× the
  // device's poll window (system default 60 s when unset).
  const staleAfterMs = 2 * (device.pollIntervalMs ?? DEFAULT_POLL_WINDOW_MS);
  const isStale = (observedAt: string): boolean => {
    const t = Date.parse(observedAt);
    return Number.isFinite(t) && Date.now() - t > staleAfterMs;
  };

  const observed = assignments.reduce((n, a) => n + a.checks.length, 0);
  const ignored = assignments.reduce((n, a) => n + a.effective.reasons.filter((r) => r.muted).length, 0);
  const regraded = assignments.reduce(
    (n, a) => n + a.overrides.filter((o) => o.enabled && o.action === 'severity').length,
    0,
  );
  const overrideCount = assignments.reduce((n, a) => n + a.overrides.length, 0);
  const mutationError = setOverride.error ?? removeOverride.error;

  return (
    <div>
      {mutationError && (
        <p className={clsx(bannerDangerCls, 'mb-4')}>
          {mutationError instanceof Error ? mutationError.message : 'Health override update failed.'}
        </p>
      )}

      {/* ── Summary: effective view + override count (pinned decision 6) ── */}
      <section className="mb-6 rounded-md border border-border bg-card p-4 shadow-sm">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <StatusBadge status={worstHealth(assignments.map((a) => a.effective.health))} />
          <span className="text-xs text-secondary">
            {observed} checks observed · {ignored} ignored · {regraded} re-graded · {overrideCount}{' '}
            {overrideCount === 1 ? 'override' : 'overrides'}
          </span>
        </div>
        <p className={helpCls}>
          Overrides apply on the next poll; status changes settle after the 60 s stability window
        </p>
      </section>

      {assignments.map((a) => {
        // Check ids muted in the effective view — covers check-bound ignores
        // AND pattern rules that matched a check-bound reason.
        const mutedCheckIds = new Set(
          a.effective.reasons.filter((r) => r.muted && r.checkId).map((r) => r.checkId as string),
        );
        return (
          <section key={a.pluginId} className="mb-6 rounded-md border border-border bg-card p-4 shadow-sm">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-semibold uppercase tracking-wide text-muted-foreground">
                {a.pluginName ?? a.pluginId}
              </h2>
              <StatusBadge status={a.effective.health} />
            </div>

            {a.catalog.length === 0 ? (
              <p className="mb-3 text-sm text-muted-foreground">
                This plugin declares no health-check catalog yet — conditions below are uncategorized; you can still mute them individually or plugin-wide.
              </p>
            ) : (
              <table className="w-full text-left text-sm">
                <thead>
                  <tr className="border-b border-border text-xs uppercase tracking-wide text-faint">
                    <th className="py-2 pr-3 font-medium">Check</th>
                    <th className="py-2 pr-3 font-medium">Default</th>
                    <th className="py-2 pr-3 font-medium">Current</th>
                    <th className="py-2 font-medium">Override</th>
                  </tr>
                </thead>
                <tbody>
                  {a.catalog.map((d) => {
                    const obs = a.checks.find((c) => c.checkId === d.id);
                    const rule = a.overrides.find((o) => o.checkId === d.id && o.enabled);
                    const ignoredRow = Boolean(rule && rule.action === 'ignore') || mutedCheckIds.has(d.id);
                    const key = `${a.pluginId}:${d.id}`;
                    const draft = severityDrafts[key];
                    return (
                      <tr
                        key={d.id}
                        className={clsx('border-b border-border last:border-0', ignoredRow && 'opacity-60')}
                      >
                        {/* Check */}
                        <td className="py-2 pr-3 align-top" title={d.description}>
                          <span className="font-medium text-foreground">{d.label}</span>{' '}
                          <span className="text-xs text-faint">{d.id}</span>
                          {ignoredRow && (
                            <VolumeX className="ml-1 inline h-3.5 w-3.5 text-faint" aria-label="Muted by override" />
                          )}
                        </td>
                        {/* Default */}
                        <td className="py-2 pr-3 align-top">
                          <span className={d.defaultSeverity === 'critical' ? chipDangerCls : chipWarningCls}>
                            {d.defaultSeverity}
                          </span>
                        </td>
                        {/* Current */}
                        <td className="py-2 pr-3 align-top">
                          {!obs ? (
                            <span className="text-faint">—</span>
                          ) : (
                            <span className="inline-flex items-center gap-1.5">
                              <span
                                className={clsx(
                                  'inline-block h-2 w-2 rounded-full',
                                  STATUS_DOT[obs.status] ?? 'bg-muted',
                                )}
                                aria-hidden="true"
                              />
                              <span className="text-foreground">{obs.message ?? obs.status}</span>
                              {isStale(obs.observedAt) ? (
                                <span className="text-xs text-faint" title={formatDateTime(obs.observedAt)}>
                                  stale
                                </span>
                              ) : (
                                <span className="text-xs text-faint">{formatDateTime(obs.observedAt)}</span>
                              )}
                            </span>
                          )}
                        </td>
                        {/* Override */}
                        <td className="py-2 align-top">
                          {rule ? (
                            <span className="inline-flex items-center gap-1.5">
                              <span className={chipNeutralCls}>
                                {rule.action === 'ignore' ? 'Ignored' : `Severity: ${rule.severityOverride ?? '?'}`}
                              </span>
                              {canWrite && (
                                <button
                                  type="button"
                                  aria-label={`Remove override for ${d.label}`}
                                  className={btnIconCls}
                                  onClick={() =>
                                    removeOverride.mutate({ deviceId: device.id, overrideId: rule.id })
                                  }
                                >
                                  <X className="h-3.5 w-3.5" aria-hidden="true" />
                                </button>
                              )}
                            </span>
                          ) : canWrite ? (
                            draft ? (
                              <span className="inline-flex items-center gap-1.5">
                                <input
                                  type="text"
                                  aria-label={`Note for ${d.label}`}
                                  className={fieldCompactCls}
                                  placeholder="Optional note"
                                  value={draft.note}
                                  onChange={(e) =>
                                    setSeverityDrafts((prev) => ({
                                      ...prev,
                                      [key]: { severity: draft.severity, note: e.target.value },
                                    }))
                                  }
                                />
                                <button
                                  type="button"
                                  className={btnPrimaryCls}
                                  onClick={() =>
                                    setOverride.mutate({
                                      deviceId: device.id,
                                      body: {
                                        pluginId: a.pluginId,
                                        checkId: d.id,
                                        action: 'severity',
                                        severityOverride: draft.severity,
                                        note: draft.note,
                                      },
                                    })
                                  }
                                >
                                  Save
                                </button>
                                <button
                                  type="button"
                                  className={btnSecondaryCls}
                                  onClick={() =>
                                    setSeverityDrafts((prev) => {
                                      const next = { ...prev };
                                      delete next[key];
                                      return next;
                                    })
                                  }
                                >
                                  Cancel
                                </button>
                              </span>
                            ) : (
                              <select
                                aria-label={`Override for ${d.label}`}
                                className={fieldCompactCls}
                                value=""
                                onChange={(e) => {
                                  const v = e.target.value;
                                  if (v === 'ignore') {
                                    // Save-on-change: a mute is atomic, so it PUTs immediately.
                                    setOverride.mutate({
                                      deviceId: device.id,
                                      body: { pluginId: a.pluginId, checkId: d.id, action: 'ignore' },
                                    });
                                  } else if (v === 'severity:warning' || v === 'severity:critical') {
                                    setSeverityDrafts((prev) => ({
                                      ...prev,
                                      [key]: { severity: v.split(':')[1] as 'warning' | 'critical', note: '' },
                                    }));
                                  }
                                }}
                              >
                                <option value="">Default</option>
                                <option value="ignore">Ignore</option>
                                <option value="severity:warning">Severity: warning</option>
                                <option value="severity:critical">Severity: critical</option>
                              </select>
                            )
                          ) : (
                            <span className="text-xs text-faint">—</span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}

            {a.uncategorized.length > 0 && (
              <div className="mt-4">
                <h3 className="mb-2 text-xs font-semibold uppercase tracking-wide text-faint">
                  Uncategorized conditions
                </h3>
                <ul className="space-y-1.5">
                  {a.uncategorized.map((r, idx) => {
                    // The effective view's twin for this raw reason (matched by
                    // message) carries the muted flag when a rule silenced it.
                    const isMuted = a.effective.reasons.some((e) => e.muted && e.message === r.message);
                    const draft = muteDraft && muteDraft.message === r.message ? muteDraft : null;
                    return (
                      <li key={`${r.message}-${idx}`} className="flex flex-wrap items-center gap-2 text-sm">
                        <span className={r.severity === 'critical' ? chipDangerCls : chipWarningCls}>
                          {r.severity}
                        </span>
                        <span className={clsx('text-foreground', isMuted && 'text-faint line-through')}>
                          {r.message}
                        </span>
                        {isMuted ? (
                          <span className="inline-flex items-center gap-1 text-xs text-faint">
                            <VolumeX className="h-3.5 w-3.5" aria-hidden="true" /> Muted
                          </span>
                        ) : canWrite ? (
                          draft ? (
                            <span className="inline-flex items-center gap-1.5">
                              <input
                                type="text"
                                aria-label={`Pattern for "${r.message}"`}
                                className={fieldCompactCls}
                                value={draft.pattern}
                                onChange={(e) => setMuteDraft({ message: draft.message, pattern: e.target.value })}
                              />
                              <button
                                type="button"
                                className={btnPrimaryCls}
                                onClick={() =>
                                  setOverride.mutate({
                                    deviceId: device.id,
                                    body: {
                                      pluginId: a.pluginId,
                                      checkId: null,
                                      matchPattern: draft.pattern,
                                      action: 'ignore',
                                    },
                                  })
                                }
                              >
                                Mute
                              </button>
                              <button type="button" className={btnSecondaryCls} onClick={() => setMuteDraft(null)}>
                                Cancel
                              </button>
                            </span>
                          ) : (
                            <button
                              type="button"
                              className={btnSecondaryCls}
                              onClick={() => setMuteDraft({ message: r.message, pattern: r.message })}
                            >
                              Mute…
                            </button>
                          )
                        ) : null}
                      </li>
                    );
                  })}
                </ul>
              </div>
            )}

            {canWrite && (
              <div className="mt-4 flex justify-end">
                <button
                  type="button"
                  className={btnSecondaryCls}
                  onClick={() =>
                    setOverride.mutate({
                      deviceId: device.id,
                      body: { pluginId: a.pluginId, checkId: null, matchPattern: null, action: 'ignore' },
                    })
                  }
                >
                  Mute all conditions from this plugin
                </button>
              </div>
            )}
          </section>
        );
      })}
    </div>
  );
}