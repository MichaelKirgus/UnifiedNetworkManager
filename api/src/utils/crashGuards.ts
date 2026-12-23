/**
 * Process-level last line of defense against postgres-caused crashes (v0.19.3).
 *
 * On Node ≥ 15 an UNHANDLED PROMISE REJECTION kills the process by default.
 * The v0.19.x incident showed exactly that: a single deadlock error (40P01)
 * inside a fire-and-forget cache write took the whole API container down while
 * postgres was merely briefly overloaded. For a security system the rule is:
 *   - unhandledRejection → log loudly, KEEP SERVING. A rejected promise means
 *     one operation failed; the process state is still consistent and every
 *     other request can be served normally.
 *   - uncaughtException  → log loudly, exit(1) for a clean docker restart.
 *     An exception thrown outside any handler can leave process-internal
 *     state (sockets, timers) inconsistent — restarting is the safe play.
 */

let rejectionCount = 0;

export function installCrashGuards(): void {
  if (process.listenerCount('unhandledRejection') > 0) return; // already installed (tests re-import)
  process.on('unhandledRejection', (reason: unknown) => {
    rejectionCount += 1;
    // eslint-disable-next-line no-console
    console.error(
      `[crash-guards] unhandled promise rejection #${rejectionCount} — logged, continuing to serve:`,
      reason instanceof Error ? (reason.stack ?? reason.message) : reason
    );
  });
  process.on('uncaughtException', (err: Error) => {
    // eslint-disable-next-line no-console
    console.error('[crash-guards] uncaught exception — exiting for clean restart:', err);
    process.exit(1);
  });
}

/** Number of unhandled rejections absorbed since boot (for /healthz-style checks). */
export function getCrashGuardStats(): { unhandledRejections: number } {
  return { unhandledRejections: rejectionCount };
}
