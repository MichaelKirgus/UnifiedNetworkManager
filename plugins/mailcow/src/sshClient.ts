/**
 * Mailcow plugin — SSH data path for the stack-update action (mailcow.stack.update).
 *
 * Wraps the SDK's process-wide SSH pool exactly like the generic-ssh plugin's
 * client: host-key pinning runs inside the handshake via dynamicSshHostVerifier
 * (resolves UNM's CURRENT trusted fingerprint per host — a re-keyed box is
 * verified against the current inventory, not one baked in at pool-creation
 * time), and the per-call timeout rides on the exec itself so a pooled session
 * created with a short budget cannot cap a long command.
 *
 * Credentials come exclusively from the UNM secrets pipeline (the optional
 * 'ssh' credential slot) and are never logged.
 */

import { dynamicSshHostVerifier } from '@unm/plugin-sdk';
import { createSshPool } from '@unm/plugin-sdk/ssh';
import type { ExecResult, SshCredentials } from '@unm/plugin-sdk';

/** Process-wide SSH pool (one session per host|port|username). */
const sshPool = createSshPool();

/** Closes every pooled connection (plugin shutdown). */
export function closeMailcowSshPool(): void {
  try {
    sshPool.closeAll();
  } catch {
    /* noop */
  }
}

/**
 * Runs one command on `host:port` as `creds`. Throws SshError/SshAuthError/
 * SshHostKeyError/SshTimeoutError on failure — the calling action catches them
 * and reports a plain (non-retryable) failure.
 */
export async function mailcowSshExec(host: string, port: number, creds: SshCredentials, command: string, timeoutMs: number): Promise<ExecResult> {
  const client = await sshPool.get(host, port, creds, {
    hostKeyVerifier: dynamicSshHostVerifier(host, port),
    timeoutMs,
  });
  return client.exec(command, creds, timeoutMs);
}