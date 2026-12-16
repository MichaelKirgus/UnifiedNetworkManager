/**
 * Unit tests for the diagnostics in-flight guard (diagnosticsGuard.ts).
 * Pure module state — every test resets via __resetDiagnosticsGuard().
 * Semantics pinned by Plan 2 Task 3 (capture exclusivity + double-release
 * safety are consumed by Task 4's capture route).
 */
import { tryAcquireDiagnosticSlot, __resetDiagnosticsGuard } from './diagnosticsGuard';

describe('tryAcquireDiagnosticSlot', () => {
  beforeEach(() => {
    __resetDiagnosticsGuard();
  });

  it('allows up to maxConcurrent runs then rejects with reason limit', () => {
    const a = tryAcquireDiagnosticSlot('dev-1', 'ping', 2);
    const b = tryAcquireDiagnosticSlot('dev-1', 'ping', 2);
    expect(a.ok).toBe(true);
    expect(b.ok).toBe(true);
    const c = tryAcquireDiagnosticSlot('dev-1', 'ping', 2);
    expect(c).toEqual({ ok: false, reason: 'limit' });
  });

  it('release frees a slot — next acquire succeeds', () => {
    const a = tryAcquireDiagnosticSlot('dev-1', 'ping', 2);
    const b = tryAcquireDiagnosticSlot('dev-1', 'ping', 2);
    expect(a.ok).toBe(true);
    expect(b.ok).toBe(true);
    if (a.ok) a.release();
    const c = tryAcquireDiagnosticSlot('dev-1', 'ping', 2);
    expect(c.ok).toBe(true);
  });

  it('rejects a second concurrent capture with reason capture-exclusive', () => {
    const first = tryAcquireDiagnosticSlot('dev-1', 'capture', 2);
    expect(first.ok).toBe(true);
    const second = tryAcquireDiagnosticSlot('dev-1', 'capture', 2);
    expect(second).toEqual({ ok: false, reason: 'capture-exclusive' });
  });

  it('allows a capture alongside a non-capture when a slot is free', () => {
    const probe = tryAcquireDiagnosticSlot('dev-1', 'ping', 2);
    const capture = tryAcquireDiagnosticSlot('dev-1', 'capture', 2);
    expect(probe.ok).toBe(true);
    expect(capture.ok).toBe(true);
  });

  it('double release does not corrupt the counter', () => {
    const a = tryAcquireDiagnosticSlot('dev-1', 'ping', 2);
    if (!a.ok) throw new Error('expected first acquire to succeed');
    a.release();
    a.release(); // must be a no-op — must not decrement below zero
    // With a corrupted (double-decremented) counter a third acquire would
    // wrongly succeed; with maxConcurrent=2 the third must hit the limit.
    const b = tryAcquireDiagnosticSlot('dev-1', 'ping', 2);
    const c = tryAcquireDiagnosticSlot('dev-1', 'ping', 2);
    const d = tryAcquireDiagnosticSlot('dev-1', 'ping', 2);
    expect(b.ok).toBe(true);
    expect(c.ok).toBe(true);
    expect(d).toEqual({ ok: false, reason: 'limit' });
  });

  it('tracks devices independently', () => {
    const a = tryAcquireDiagnosticSlot('dev-1', 'ping', 1);
    expect(a.ok).toBe(true);
    const blocked = tryAcquireDiagnosticSlot('dev-1', 'ping', 1);
    expect(blocked).toEqual({ ok: false, reason: 'limit' });
    const other = tryAcquireDiagnosticSlot('dev-2', 'ping', 1);
    expect(other.ok).toBe(true);
  });
});