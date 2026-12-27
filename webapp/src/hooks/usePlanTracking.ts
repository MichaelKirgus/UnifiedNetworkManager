import { useEffect, useRef, useState } from 'react';
import { useQueryClient, type QueryKey } from '@tanstack/react-query';
import { api, type PlanDetail } from '../api/client';

/** One tracked plan: the devices (and, where the page names its rows, the
 * record names) its steps touch. */
export interface TrackedPlanEntry {
  deviceIds: string[];
  names?: string[];
}

export interface UsePlanTrackingOptions {
  /** Query key invalidated once a tracked plan settles (the page's own data). */
  invalidateKey: QueryKey;
  /** Sink for the error notice — the page's `setNotice`. Omit to stay silent
   * (the hook still refreshes + invalidates on settle). */
  onNotice?: (notice: { kind: 'error'; text: string }) => void;
  /** Error-notice text for plans that settle as failed/cancelled. Defaults to
   * the shared "A plan for <first name, else device ids> finished with errors
   * — check the Plans page." interpolation; pages with a fixed message (Mail,
   * Vms, …) pass their literal here. */
  errorMessage?: string;
  /** Called for EVERY terminal settle (any terminal status) AFTER the device
   * refresh + query invalidation and BEFORE the error notice — Containers uses
   * it for the settle watch, Dhcp for its second (hosts) invalidation. */
  onSettled?: (plan: PlanDetail, entry: TrackedPlanEntry) => void;
}

/** Statuses that end plan tracking — a plan in any other status keeps polling.
 * (NOTE: 'unverified' is deliberately NOT terminal here; the Updates page has
 * its own local polling block because it treats 'unverified' as terminal.) */
const TERMINAL_STATUSES = ['succeeded', 'failed', 'cancelled'];

/**
 * Shared plan tracking for pages that kick off plans in Execute mode: the
 * created plan id is registered with `trackPlan`, and while it runs a 3 s
 * interval polls `api.getPlan`. When the plan reaches a terminal status the
 * touched devices are force-refreshed once (`api.refreshDevices`), the page's
 * query is invalidated, and a failed/cancelled plan raises an error notice.
 *
 * This is the block the eleven plan-running pages used to carry verbatim
 * (only the invalidate key / notice text differed); it now lives here once.
 * Polling cadence, the terminal-status set, the refresh/invalidation order
 * and the unmount cleanup are exactly the pre-extraction behaviour.
 */
export function usePlanTracking({ invalidateKey, onNotice, errorMessage, onSettled }: UsePlanTrackingOptions) {
  const queryClient = useQueryClient();
  /** Plan id → the devices (and names) its steps touch. */
  const [pendingPlans, setPendingPlans] = useState<Record<string, TrackedPlanEntry>>({});
  const pendingRef = useRef(pendingPlans);
  useEffect(() => { pendingRef.current = pendingPlans; }, [pendingPlans]);

  /** Track a plan created by this page so its devices refresh on settle. */
  function trackPlan(planId: string, deviceIds: string[], names?: string[]) {
    setPendingPlans((prev) => ({ ...prev, [planId]: { deviceIds, names } }));
  }

  useEffect(() => {
    if (Object.keys(pendingPlans).length === 0) return;
    const timer = setInterval(async () => {
      for (const [planId, entry] of Object.entries(pendingRef.current)) {
        let p;
        try {
          p = await api.getPlan(planId);
        } catch { continue; } // transient API error — keep waiting
        if (!p || !TERMINAL_STATUSES.includes(p.status)) continue;
        setPendingPlans((prev) => {
          const next = { ...prev };
          delete next[planId];
          return next;
        });
        try { await api.refreshDevices(entry.deviceIds); } catch { /* fall back to the 30s poll */ }
        void queryClient.invalidateQueries({ queryKey: invalidateKey });
        onSettled?.(p, entry);
        if (p.status !== 'succeeded') {
          const what = entry.names?.[0] ?? entry.deviceIds.join(', ');
          onNotice?.({ kind: 'error', text: errorMessage ?? `A plan for ${what} finished with errors — check the Plans page.` });
        }
      }
    }, 3000);
    return () => clearInterval(timer);
  }, [pendingPlans, queryClient]);

  return { trackPlan, pendingPlans, isTracking: Object.keys(pendingPlans).length > 0 };
}
