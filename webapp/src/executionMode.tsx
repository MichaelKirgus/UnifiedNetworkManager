import { createContext, useCallback, useContext, useMemo, useState, type ReactNode } from 'react';
import { api } from './api/client';

/**
 * Global execution mode — the top-bar toggle that decides what happens when a
 * page triggers an action. Ordered from safest to most dangerous:
 *
 *  - `readonly`: NO actions are executed or saved. A banner informs the user;
 *    any attempted action is rejected with a clear error.
 *  - `plan`: the plan is created but NOT executed — it lands in the Plans
 *    center as draft/ready and can be executed later by the user (or scheduled).
 *  - `execute` (default): actions run immediately through the plan workflow
 *    (create plan + execute), exactly as before.
 *
 * The mode is persisted per browser (localStorage) so it survives reloads.
 * Pages that have no plan-based actions render the toggle DISABLED — see
 * `useExecutionMode().applicable` / `setApplicable`.
 */

export type ExecutionMode = 'readonly' | 'plan' | 'execute';

const STORAGE_KEY = 'unm-execution-mode';

interface ExecutionModeContextValue {
  mode: ExecutionMode;
  setMode: (mode: ExecutionMode) => void;
  /** Whether the current page has plan-based actions. Drives the toggle's
   *  enabled/disabled state in the top bar. */
  applicable: boolean;
  setApplicable: (v: boolean) => void;
}

const ExecutionModeContext = createContext<ExecutionModeContextValue | null>(null);

function readStored(): ExecutionMode {
  try {
    const v = localStorage.getItem(STORAGE_KEY);
    if (v === 'readonly' || v === 'plan') return v;
    return 'execute';
  } catch {
    return 'execute';
  }
}

export function ExecutionModeProvider({ children }: { children: ReactNode }) {
  const [mode, setModeState] = useState<ExecutionMode>(readStored);
  const [applicable, setApplicable] = useState(false);

  const setMode = useCallback((m: ExecutionMode) => {
    setModeState(m);
    try {
      localStorage.setItem(STORAGE_KEY, m);
    } catch {
      /* private mode — in-memory only */
    }
  }, []);

  const value = useMemo(
    () => ({ mode, setMode, applicable, setApplicable }),
    [mode, setMode, applicable]
  );

  return <ExecutionModeContext.Provider value={value}>{children}</ExecutionModeContext.Provider>;
}

export function useExecutionMode(): ExecutionModeContextValue {
  const ctx = useContext(ExecutionModeContext);
  if (!ctx) throw new Error('useExecutionMode must be used inside <ExecutionModeProvider>');
  return ctx;
}

/** Shared user-facing message for a blocked read-only action. */
export const READONLY_MESSAGE =
  'Read-only mode is active — no actions can be executed or saved. Switch to Plan or Execute in the top bar.';

/** Error thrown when an action is attempted while in Read-Only mode. */
export class ReadOnlyError extends Error {
  constructor() {
    super(READONLY_MESSAGE);
    this.name = 'ReadOnlyError';
  }
}

/**
 * Shared action runner — the single place where "execute now" vs. "save as plan"
 * diverges. In `plan` mode it returns the created (unexecuted) plan id so pages
 * can surface a friendly notice instead of tracking execution progress for a
 * plan that will never run on its own. In `readonly` mode NOTHING is created —
 * it rejects with {@link ReadOnlyError} before any API call.
 */
export async function runAction(
  create: () => Promise<{ id: string }>,
  execute: (planId: string) => Promise<unknown>,
  mode: ExecutionMode,
): Promise<string> {
  if (mode === 'readonly') throw new ReadOnlyError();
  const plan = await create();
  if (mode === 'execute') {
    try {
      await execute(plan.id);
    } catch (err) {
      // The plan EXISTS even though execution was rejected — annotate the error
      // with its id so callers can tell the user where to pick it up. The
      // original error is rethrown UNCHANGED: a 401 must still reach the
      // caller's two-factor revalidation flow (err instanceof ApiError check).
      if (err && typeof err === 'object') {
        try {
          Object.assign(err, { planId: plan.id });
        } catch {
          /* frozen error — nothing to annotate */
        }
      }
      throw err;
    }
  }
  return plan.id;
}

/** True when an action error carries a saved (unexecuted) plan id. */
export function savedPlanIdOf(err: unknown): string | undefined {
  if (err && typeof err === 'object' && 'planId' in err) {
    const v = (err as { planId?: unknown }).planId;
    return typeof v === 'string' ? v : undefined;
  }
  return undefined;
}

/** Creates a plan for ONE plugin. In Execute mode it is also executed in the
 * background (no navigation); in Plan mode it is saved WITHOUT executing and
 * only its id is returned — callers surface a "saved" notice instead of
 * tracking execution progress. Throws on failure — callers catch ApiError 401
 * to offer two-factor revalidation and then retry from scratch.
 *
 * Extra bulk steps, appended after `steps[1..]` in ONE addPlanStepsBulk
 * round-trip (skipped entirely when there are none, as before):
 *  - `extraSteps`: further steps that each carry their OWN actionId (e.g. the
 *    DHCP reservation flows, where a mutation step is followed by a
 *    reconfigure step on the same plan).
 *  - `staged`: `{ applyActionId }` — for staged vendors, ONE extra step per
 *    step of `steps` (INCLUDING the first, which rides on createPlan itself)
 *    is appended with this actionId and empty input, so the mutation only
 *    becomes live after the operator confirms the apply (e.g. Firewall's
 *    `firewall.apply`). The actionId is a parameter, not baked in, so this
 *    module stays free of plugin-specific intent ids.
 * The 4-argument call shape is unchanged; both new parameters are optional. */
export async function createAndExecutePlan(
  pluginId: string,
  actionId: string,
  steps: Array<{ deviceId: string; input: Record<string, unknown> }>,
  mode: ExecutionMode,
  extraSteps?: Array<{ deviceId: string; actionId: string; input: Record<string, unknown> }>,
  staged?: { applyActionId: string },
): Promise<string> {
  const first = steps[0];
  const create = async () => {
    const plan = await api.createPlan({
      pluginId,
      intentActionId: actionId,
      inputs: first.input,
      devices: [{ deviceId: first.deviceId }],
    });
    const bulk: Array<{ deviceId: string; actionId: string; input: Record<string, unknown> }> = [];
    for (const s of steps.slice(1)) {
      bulk.push({ deviceId: s.deviceId, actionId, input: s.input });
    }
    if (extraSteps) {
      for (const s of extraSteps) {
        bulk.push({ deviceId: s.deviceId, actionId: s.actionId, input: s.input });
      }
    }
    if (staged) {
      for (const s of steps) {
        bulk.push({ deviceId: s.deviceId, actionId: staged.applyActionId, input: {} });
      }
    }
    if (bulk.length > 0) {
      await api.addPlanStepsBulk(plan.id, bulk);
    }
    return plan;
  };
  return runAction(create, (id) => api.executePlan(id), mode);
}

/** Creates a SYSTEM plan for one local RADIUS/CA mutation — no device, no plugin.
 * Same execution-mode contract as {@link createAndExecutePlan}: in Execute mode
 * the plan is created AND executed through the 2FA-gated workflow; in Plan mode
 * it is saved without executing (callers surface a "saved" notice); in Read-Only
 * mode nothing happens. Throws on failure — callers catch ApiError 401 to offer
 * two-factor revalidation and then retry from scratch. */
export async function createAndExecuteSystemPlan(
  intentActionId: string,
  inputsOrSteps: Record<string, unknown> | Array<{ input: Record<string, unknown> }>,
  mode: ExecutionMode,
): Promise<string> {
  const body = Array.isArray(inputsOrSteps) ? { intentActionId, steps: inputsOrSteps } : { intentActionId, inputs: inputsOrSteps };
  return runAction(() => api.createSystemPlan(body), (id) => api.executePlan(id), mode);
}

/** The per-step outcome details of a step result. The executor stores
 * `{ success, result: { verified, ...details } | { error } }` — this unwraps the
 * inner `result` object so callers can read e.g. an enrolled cert's serial or a
 * failed step's error message directly. */
export function stepResultOf(step: { result?: Record<string, unknown> | null }): Record<string, unknown> {
  const r = (step.result ?? {}) as Record<string, unknown>;
  return (r.result && typeof r.result === 'object' ? (r.result as Record<string, unknown>) : r) as Record<string, unknown>;
}

/** Polls a plan until it reaches a terminal status. Returns the final detail —
 * callers read `steps[].result` for per-step outcomes via {@link stepResultOf}
 * (e.g. the new serial of an enrolled EAP-TLS client cert). Throws on timeout or
 * when the plan ends failed/cancelled, with the first step error as the message. */
export async function waitForPlan(
  planId: string,
  opts?: { timeoutMs?: number; intervalMs?: number },
): Promise<import('./api/client').PlanDetail> {
  const timeout = opts?.timeoutMs ?? 120_000;
  const interval = opts?.intervalMs ?? 750;
  const startedAt = Date.now();
  for (;;) {
    const plan = await api.getPlan(planId);
    if (plan.status === 'succeeded' || plan.status === 'unverified') return plan;
    if (plan.status === 'failed' || plan.status === 'cancelled' || plan.status === 'skipped') {
      const firstError = plan.steps.map((s) => stepResultOf(s).error ?? s.result?.error).find((e): e is string => typeof e === 'string' && e.length > 0) ?? plan.error ?? `Plan ${plan.status}`;
      throw new Error(String(firstError));
    }
    if (Date.now() - startedAt > timeout) throw new Error('Timed out waiting for the plan to finish');
    await new Promise((r) => setTimeout(r, interval));
  }
}
