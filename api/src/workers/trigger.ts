/**
 * Manual worker re-trigger (Workers & HA page → "Run now").
 *
 * Every leader-gated worker registers its beat here when it starts (and
 * unregisters on stop), so the API can fire ONE extra execution of any
 * running worker on demand — the troubleshooting escape hatch for "the
 * schedule is fine but I want to see this beat run right now".
 *
 * Semantics:
 *  - Only works while THIS instance holds leadership for the worker (that is
 *    when it is registered). On a standby replica the endpoint answers 409.
 *  - A manual trigger that lands while another one (manual or scheduled) is
 *    still in flight is rejected with 409 — workers are not re-entrant, and
 *    piling up copies of a slow beat is exactly what saturated prod once.
 *  - The route fires the beat and answers 202 immediately; progress shows up
 *    in the worker row (beats / last-beat duration / last error) and as
 *    `manual-trigger` events in the Events tab.
 */

import { recordEvent, setWorkerSchedule } from './stats';

/** A beat invocation: resolves when the beat completes, rejects on failure. */
export type WorkerRunNow = () => Promise<unknown>;

const triggers = new Map<string, WorkerRunNow>();
const manualInFlight = new Set<string>();

/**
 * Registers a worker's manual-trigger hook (called from its start function).
 * `periodMs` is the nominal beat period — it seeds the "next planned execution"
 * estimate on the Workers page. Omit it for workers that schedule dynamically;
 * those call setWorkerSchedule() with their exact chosen delay instead.
 */
export function registerWorkerTrigger(name: string, runNow: WorkerRunNow, periodMs?: number): void {
  triggers.set(name, runNow);
  setWorkerSchedule(name, periodMs ?? null);
}

/** Removes the hook (called from the worker's stop closure). */
export function unregisterWorkerTrigger(name: string): void {
  triggers.delete(name);
  manualInFlight.delete(name);
  setWorkerSchedule(name, null);
}

export interface WorkerTriggerState {
  /** True while this instance runs the worker (holds leadership). */
  registered: boolean;
  /** True while a manual trigger fired from the UI is still executing. */
  inFlight: boolean;
}

/** Read-only state for the /system/status rows + the pre-checks in the route. */
export function getWorkerTriggerState(name: string): WorkerTriggerState {
  return { registered: triggers.has(name), inFlight: manualInFlight.has(name) };
}

/** Error with an HTTP status — thrown by {@link triggerWorker} for pre-check failures. */
export class WorkerTriggerError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = 'WorkerTriggerError';
    this.status = status;
  }
}

/**
 * Fires one manual beat of a running worker.
 *
 * @throws WorkerTriggerError(409) if the worker is not running on this
 *   instance or a manual trigger is already in flight.
 * @throws (re-thrown) the beat's own error after recording it as an event —
 *   trackBeat has already updated the worker row's lastError/beatErrors.
 */
export async function triggerWorker(name: string): Promise<void> {
  const runNow = triggers.get(name);
  if (!runNow) {
    throw new WorkerTriggerError(409, `worker "${name}" is not running on this instance`);
  }
  if (manualInFlight.has(name)) {
    throw new WorkerTriggerError(409, `a manual trigger for "${name}" is already running`);
  }

  manualInFlight.add(name);
  recordEvent('manual-trigger', `${name}: manual beat started`, name);
  try {
    await runNow();
    recordEvent('manual-trigger', `${name}: manual beat finished`, name);
  } catch (err) {
    recordEvent('manual-trigger', `${name}: manual beat failed — ${(err as Error).message}`, name);
    throw err;
  } finally {
    manualInFlight.delete(name);
  }
}
