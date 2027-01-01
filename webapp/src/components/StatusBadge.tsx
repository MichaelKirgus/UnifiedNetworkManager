import { clsx } from 'clsx';

const STATUS_STYLES: Record<string, string> = {
  online: 'bg-success text-success-fg border-success-border',
  ok: 'bg-success text-success-fg border-success-border',
  degraded: 'bg-warning text-warning-fg border-warning-border',
  warning: 'bg-warning text-warning-fg border-warning-border',
  offline: 'bg-danger text-danger-fg border-danger-border',
  critical: 'bg-danger text-danger-fg border-danger-border',
  queued: 'bg-muted text-foreground border-border',
  running: 'bg-info text-info-fg border-info-border',
  succeeded: 'bg-success text-success-fg border-success-border',
  failed: 'bg-danger text-danger-fg border-danger-border',
  pending: 'bg-background text-secondary border-border',
  // Plan-level "skipped" (a due schedule was skipped per policy) and step-level
  // "skipped" (not run — dependency failed / cancelled) share this style.
  skipped: 'bg-muted text-muted-foreground border-border line-through',
  ready: 'bg-info text-info-fg border-info-border',
  scheduled: 'bg-primary/15 text-primary border-primary/40',
  executing: 'bg-info text-info-fg border-info-border',
  cancelled: 'bg-muted text-secondary border-border',
  // Applied without error, but the plugin could not confirm the resulting state.
  unverified: 'bg-warning text-warning-fg border-warning-border',
  // Tunnel states (Tunnels page): live up/down vs. config-level enabled/disabled.
  up: 'bg-success text-success-fg border-success-border',
  down: 'bg-danger text-danger-fg border-danger-border',
  enabled: 'bg-info text-info-fg border-info-border',
  disabled: 'bg-muted text-muted-foreground border-border line-through',
  // Service states (Services page) — `running`/`failed` reuse the plan-step
  // styles above; only `stopped` needs a dedicated entry.
  stopped: 'bg-muted text-secondary border-border',
  // Route states (Routes page): installed/active vs. configured-but-inactive.
  active: 'bg-success text-success-fg border-success-border',
  inactive: 'bg-muted text-muted-foreground border-border line-through',
  // Storage states (Storage page): ZFS pool/dataset + disk health.
  healthy: 'bg-success text-success-fg border-success-border',
  faulted: 'bg-danger text-danger-fg border-danger-border',
  unavail: 'bg-danger text-danger-fg border-danger-border',
  unknown: 'bg-muted text-secondary border-border',
  // Application health states (app-observability worker, Plan 2) — the
  // applications.status column stores UPPERCASE values.
  HEALTHY: 'bg-success text-success-fg border-success-border',
  UNHEALTHY: 'bg-danger text-danger-fg border-danger-border',
  UNKNOWN: 'bg-muted text-secondary border-border',
  STALE: 'bg-warning text-warning-fg border-warning-border',
};

/**
 * Builds the hover tooltip for a non-ok status badge from its reasons — one
 * line per finding, worst first (the API already sorts them). Entries muted
 * by a health-override rule carry a ` — muted` suffix so the suppression is
 * visible instead of silent. Returns null for healthy/unknown statuses or
 * when no reasons are available.
 */
export function statusReasonsTitle(
  status: string,
  reasons?: {
    pluginName?: string | null;
    severity: 'warning' | 'critical';
    message: string;
    /** True when a health-override rule muted this reason (Task 6/9). */
    muted?: boolean;
  }[]
): string | null {
  if (!reasons || reasons.length === 0) return null;
  const lines = reasons.map(
    (r) =>
      `${r.pluginName ? `[${r.pluginName}] ` : ''}${r.message}${r.muted ? ' — muted' : ''}`
  );
  // Prefix with the status so the tooltip reads as a full sentence.
  return [status, ...lines].join('\n');
}

/**
 * True when at least one health reason was muted by a health-override rule —
 * gates the Devices-list VolumeX affordance (Task 9). Tolerates null/undefined
 * (rows without stored reasons) and legacy entries lacking the flag.
 */
export function hasMutedReasons(reasons?: { muted?: boolean }[] | null): boolean {
  return !!reasons && reasons.some((r) => r?.muted === true);
}

export function StatusBadge({ status, title }: { status: string; title?: string | null }) {
  const style = STATUS_STYLES[status] ?? STATUS_STYLES.unknown;
  return (
    <span
      title={title || undefined}
      className={clsx(
        'inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium capitalize',
        style
      )}
    >
      {status}
    </span>
  );
}

/**
 * Workload state pill (Containers / Vms). Shares the rounded-pill chrome with
 * StatusBadge but takes a SEPARATE `styles` map per caller instead of merging
 * into STATUS_STYLES: the two pages' state maps genuinely diverge — Containers'
 * STOPPED/EXITED/CREATED carry `dark:text-foreground/85` while Vms' STOPPED
 * does not, and only Vms has SUSPENDED — so one extended map cannot reproduce
 * both byte-for-byte. Lookup is case-tolerant (inventory states are UPPERCASE,
 * live probe states are lowercase) and unknown states fall back to the warning
 * style; the label is rendered lower-cased.
 */
export function StateBadge({ state, styles }: { state: string; styles: Record<string, string> }) {
  const style = styles[state] ?? styles[state.toUpperCase()] ?? 'bg-warning text-warning-fg border-warning-border';
  return (
    <span className={clsx('inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium', style)}>
      {state.toLowerCase()}
    </span>
  );
}
