/**
 * Unit tests for utils/crashGuards.ts — v0.19.3 process-level last line of
 * defense: an unhandled promise rejection must be absorbed (logged, keep
 * serving) instead of killing the process, and the installer must be
 * idempotent so re-imports never stack handlers.
 */
import { getCrashGuardStats, installCrashGuards } from './crashGuards';

describe('installCrashGuards', () => {
  it('installs handlers for both fatal event types', () => {
    installCrashGuards();
    expect(process.listenerCount('unhandledRejection')).toBeGreaterThan(0);
    expect(process.listenerCount('uncaughtException')).toBeGreaterThan(0);
  });

  it('is idempotent — re-installing does not stack handlers', () => {
    installCrashGuards();
    const rej = process.listenerCount('unhandledRejection');
    const exc = process.listenerCount('uncaughtException');
    installCrashGuards();
    expect(process.listenerCount('unhandledRejection')).toBe(rej);
    expect(process.listenerCount('uncaughtException')).toBe(exc);
  });

  it('absorbs an unhandled rejection: counted, logged, process stays alive', () => {
    installCrashGuards();
    const before = getCrashGuardStats().unhandledRejections;
    const spy = jest.spyOn(console, 'error').mockImplementation(() => {});
    // emit directly — the installed handler must absorb it (no crash).
    (process as unknown as { emit(event: string, reason?: unknown): boolean }).emit(
      'unhandledRejection',
      new Error('test-rejection')
    );
    expect(getCrashGuardStats().unhandledRejections).toBe(before + 1);
    expect(spy).toHaveBeenCalledWith(expect.stringContaining('unhandled promise rejection'), expect.anything());
    spy.mockRestore();
  });
});
