/**
 * @unm/plugin-sdk — internal SSH connect-path helpers.
 *
 * The ssh2 connect path was re-implemented near-identically in ssh.ts
 * (SshClient), sftp.ts (SftpSession) and terminal.ts (SshTerminalConnection):
 * a pin-checking hostVerifier closure (computeFingerprint/fingerprintMatches →
 * SshHostKeyError + cb(false)) and the ConnectConfig assembly (host/port/
 * username, readyTimeout ≥ 3000, keepalive 30 s × 3, privateKey|passphrase
 * normalization). jscpd flagged a 119×5 self-clone cluster between the sftp
 * and terminal copies. This module owns the shared pieces so the pin-check
 * semantics, error messages and timeout/keepalive values live in ONE audited
 * place.
 *
 * INTERNAL ONLY: not re-exported from the SDK entry points ('./index' or
 * './ssh') — the public SSH surface (SshClient, SftpSession,
 * SshTerminalConnection, pools, primitives) is unchanged. The ConnectConfig
 * type comes from ssh2 (type-only import, erased at runtime), which is why
 * these helpers live here rather than in the ssh2-free ./sshPrimitives.
 */

import type { ConnectConfig } from 'ssh2';
import {
  SshHostKeyError,
  computeFingerprint,
  normalizeFingerprint,
  fingerprintMatches,
  normalizePrivateKey,
} from './sshPrimitives';
import type { SshCredentials, SshFingerprint } from './sshPrimitives';

// ---------------------------------------------------------------------------
// Host-key verification
// ---------------------------------------------------------------------------

/** The pin-checking hostVerifier callback shape ssh2 invokes during the handshake. */
export type SshHostVerifierFn = (key: unknown, cb: (ok: boolean) => void) => void;

/** Options for buildHostVerifier. */
export interface HostVerifierOptions {
  host: string;
  port: number;
  /** Pinned host-key fingerprint — strict verification when set (see normalizeFingerprint). */
  hostKeyFingerprint?: string | null;
  /** Called with the OBSERVED fingerprint on every accepted key. */
  onHostKey?: (fingerprint: SshFingerprint) => void;
  /** Called with the SshHostKeyError when the pin check fails, BEFORE cb(false). */
  onHostKeyMismatch?: (err: SshHostKeyError) => void;
}

/**
 * Builds the hostVerifier closure shared by all three connect paths. ssh2's
 * hostVerifier receives the RAW SSH wire-format blob of the server host key
 * (string(type) || key material) — exactly what OpenSSH hashes for its
 * SHA-256 fingerprints, so computeFingerprint() yields the same value
 * `ssh-keygen -lf` prints. We either enforce the pin (mismatch →
 * onHostKeyMismatch + cb(false), so the caller surfaces SshHostKeyError) or
 * surface the fingerprint via onHostKey for logging/pinning. The verifier
 * must never throw into ssh2's internals.
 */
export function buildHostVerifier(opts: HostVerifierOptions): SshHostVerifierFn {
  const pinned = normalizeFingerprint(opts.hostKeyFingerprint);
  return (key: unknown, cb: (ok: boolean) => void): void => {
    try {
      if (!Buffer.isBuffer(key)) {
        cb(true); // unexpected shape — accept (nothing to compare against)
        return;
      }
      const fp = computeFingerprint(key);
      if (pinned && !fingerprintMatches(pinned, fp)) {
        opts.onHostKeyMismatch?.(new SshHostKeyError(
          `Host key mismatch for ${opts.host}:${opts.port} — expected ${pinned}, observed ${fp}`,
          fp
        ));
        cb(false); // reject the handshake; the caller surfaces SshHostKeyError
        return;
      }
      opts.onHostKey?.(fp);
      cb(true);
    } catch {
      cb(true); // verifier must never throw into ssh2's internals
    }
  };
}

// ---------------------------------------------------------------------------
// ConnectConfig assembly
// ---------------------------------------------------------------------------

/** Options for buildConnectConfig (target + handshake budget + verifier). */
export interface ConnectConfigOptions {
  host: string;
  port: number;
  /** Handshake budget in ms — readyTimeout is clamped to ≥ 3000 (all call sites agree). */
  timeoutMs: number;
  hostVerifier: SshHostVerifierFn;
}

/**
 * Assembles the ssh2 ConnectConfig shared by all three connect paths:
 * host/port/username, readyTimeout (clamped to ≥ 3000 ms), keepalive 30 s × 3
 * (keeps the session alive across idle gaps so NAT/firewalls don't drop it and
 * force a re-auth), and privateKey|passphrase|password handling. No agent /
 * known-hosts files — credentials come exclusively from the UNM secrets
 * pipeline (ssh2 only consults agents when explicitly configured).
 * normalizePrivateKey re-encodes ed25519 PKCS#8 → OpenSSH format, which is
 * the ONLY ed25519 form ssh2's parser accepts.
 */
export function buildConnectConfig(creds: SshCredentials, opts: ConnectConfigOptions): ConnectConfig {
  return {
    host: opts.host,
    port: opts.port,
    username: creds.username,
    readyTimeout: Math.max(3000, opts.timeoutMs),
    keepaliveInterval: 30_000,
    keepaliveCountMax: 3,
    ...(creds.privateKey ? { privateKey: normalizePrivateKey(creds.privateKey, creds.passphrase) as Buffer | string } : {}),
    ...(creds.passphrase ? { passphrase: creds.passphrase } : {}),
    ...(creds.password ? { password: creds.password } : {}),
    hostVerifier: opts.hostVerifier,
  };
}
