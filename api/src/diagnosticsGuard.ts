/**
 * Diagnostics in-flight guard.
 *
 * A bounded per-device concurrency gate for device-originated diagnostics
 * (Plan 2, Task 3). While a run is in flight it holds one slot for its device;
 * the broker (deviceDiagnostics.ts) acquires before forwarding and releases in
 * a `finally`. Two policies are pinned here (Task 4's capture route consumes
 * them):
 *
 *   - LIMIT: a device may hold at most `maxConcurrent` in-flight runs
 *     (probes + captures together). Over the limit → { ok:false,
 *     reason:'limit' } (the broker answers 409, never queues).
 *   - CAPTURE EXCLUSIVITY: only ONE capture may be in flight per device at a
 *     time — a second concurrent capture → { ok:false,
 *     reason:'capture-exclusive' } even when probe slots are free (captures
 *     are expensive and produce artifacts; they never run alongside each
 *     other). A capture still takes a regular slot when admitted.
 *
 * release() is idempotent-safe: a double release must never drive the counter
 * below zero (each acquire hands back a one-shot closure guarded by a flag).
 *
 * Pure module state — no DB, no I/O. Test hook: __resetDiagnosticsGuard().
 */

export type DiagnosticGuardAcquire =
  | { ok: true; release: () => void }
  | { ok: false; reason: 'limit' | 'capture-exclusive' };

interface DeviceSlotState {
  probes: number;
  captures: number;
}

const slots = new Map<string, DeviceSlotState>();

/**
 * Try to take one in-flight slot for (deviceId, testType). Returns a one-shot
 * release() on success. Never throws; never blocks.
 */
export function tryAcquireDiagnosticSlot(
  deviceId: string,
  testType: string,
  maxConcurrent: number
): DiagnosticGuardAcquire {
  const state = slots.get(deviceId) ?? { probes: 0, captures: 0 };
  const inFlight = state.probes + state.captures;

  if (testType === 'capture') {
    // Captures are exclusive per device — checked BEFORE the slot limit so a
    // saturated device still gets the precise capture-exclusive reason.
    if (state.captures > 0) return { ok: false, reason: 'capture-exclusive' };
    if (inFlight >= maxConcurrent) return { ok: false, reason: 'limit' };
    state.captures += 1;
  } else {
    if (inFlight >= maxConcurrent) return { ok: false, reason: 'limit' };
    state.probes += 1;
  }
  slots.set(deviceId, state);

  let released = false;
  return {
    ok: true,
    release: () => {
      if (released) return; // one-shot — double release must not corrupt counts
      released = true;
      const s = slots.get(deviceId);
      if (!s) return;
      if (testType === 'capture') s.captures = Math.max(0, s.captures - 1);
      else s.probes = Math.max(0, s.probes - 1);
      if (s.probes === 0 && s.captures === 0) slots.delete(deviceId);
    },
  };
}

/** Test hook — clears all guard state between tests. */
export function __resetDiagnosticsGuard(): void {
  slots.clear();
}