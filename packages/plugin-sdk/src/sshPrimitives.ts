/**
 * @unm/plugin-sdk - pure SSH helpers.
 *
 * Credential resolution, privilege wrapping, fingerprint normalization, and PEM
 * key normalization. These symbols carry NO ssh2/ws dependency, so the SDK root
 * entry re-exports them without pulling in the optional peer dependencies. The
 * ssh2-dependent client/pool lives in ./ssh.ts (published as the
 * "@unm/plugin-sdk/ssh" subpath).
 *
 * Security invariant (inherited from ssh.ts): private keys are NEVER logged or
 * embedded in error messages.
 */

import * as crypto from 'crypto';
import { pickString } from './settings';

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/** Base class for all SSH failures (plugins can catch this to skip the path). */
export class SshError extends Error {
  constructor(message: string) {
    super(message);
    this.name = new.target.name;
  }
}

/** Authentication failed (bad username/password or key/passphrase). */
export class SshAuthError extends SshError {}

/** The host presented a different key than the pinned fingerprint. */
export class SshHostKeyError extends SshError {
  /** Fingerprint actually observed on the wire. */
  readonly observedFingerprint: string;
  constructor(message: string, observedFingerprint: string) {
    super(message);
    this.observedFingerprint = observedFingerprint;
  }
}

/** Connect or exec exceeded its timeout budget. */
export class SshTimeoutError extends SshError {}

// ---------------------------------------------------------------------------
// Credentials
// ---------------------------------------------------------------------------

/** Normalized SSH credentials (resolved from a monitoring/config body). */
export interface SshCredentials {
  /** Login user — defaults to 'root' when the secret carries none. */
  username: string;
  /** Password auth (mutually exclusive with privateKey in practice). */
  password?: string;
  /** PEM-encoded private key (ed25519/rsa/ecdsa all work via ssh2). */
  privateKey?: string;
  /** Passphrase protecting the private key, when set. */
  passphrase?: string;
}

/** Options for resolveSshCredentials. */
export interface ResolveSshOptions {
  /** When true, ONLY a bound `ssh` slot is considered — the primary secret is
   *  NEVER used as an SSH credential. Use this when the plugin's PRIMARY type
   *  itself looks like SSH credentials (e.g. TrueNAS username/password login):
   *  the user must explicitly bind an ssh slot to enable the SSH data path. */
  slotOnly?: boolean;
}

/** Extracts normalized SshCredentials from one field map (or undefined). */
function resolveFromFields(src: Record<string, unknown>): SshCredentials | undefined {
  const username = pickString(src, ['username']);
  const password = pickString(src, ['password']);
  const privateKey = pickString(src, ['privateKey']);
  const passphrase = pickString(src, ['passphrase']) ?? undefined;
  if (privateKey) {
    return { username: username || 'root', privateKey, ...(passphrase ? { passphrase } : {}) };
  }
  if (username && password) {
    return { username, password };
  }
  return undefined;
}

/**
 * Resolves SSH credentials from a StepCredentials body (the `credentials` field
 * of POST /monitoring or POST /config). Preference order:
 *   1. A bound credential slot named 'ssh' (fields under slots.ssh) — this is
 *      the documented convention; use it whenever the plugin declares an ssh slot.
 *   2. The PRIMARY secret fields at top level, but only when they actually look
 *      like SSH credentials (a privateKey, or username+password). A primary of a
 *      different type (apiKey, snmp, ...) yields undefined — never misread.
 * Pass `{ slotOnly: true }` to enforce rule 1 exclusively (skip the primary
 * fallback) — required when the plugin's primary secret is itself a
 * username/password that must NOT be reused for SSH.
 * Returns undefined when no usable SSH credential is present; callers treat the
 * whole SSH path as best-effort and skip it.
 */
export function resolveSshCredentials(
  creds?: Record<string, unknown> | null,
  opts?: ResolveSshOptions
): SshCredentials | undefined {
  if (!creds || typeof creds !== 'object') return undefined;
  const slots = (creds['slots'] ?? {}) as Record<string, Record<string, string>>;
  // Slot wins over primary — a plugin whose PRIMARY is an API key must not be
  // authenticated to the device with that key.
  const sshSlot: unknown = slots['ssh'];
  if (opts?.slotOnly) {
    return sshSlot && typeof sshSlot === 'object' ? resolveFromFields(sshSlot as Record<string, unknown>) : undefined;
  }
  const src: Record<string, unknown> = sshSlot && typeof sshSlot === 'object' ? (sshSlot as Record<string, unknown>) : creds;
  return resolveFromFields(src);
}

/** Resolves the fields of ONE named credential slot from a StepCredentials body. */
export function resolveSlotFields(creds: Record<string, unknown> | null | undefined, name: string): Record<string, string> | undefined {
  if (!creds || typeof creds !== 'object') return undefined;
  const slots = (creds['slots'] ?? {}) as Record<string, unknown>;
  const slot = slots[name];
  return slot && typeof slot === 'object' ? (slot as Record<string, string>) : undefined;
}

/** Resolves the dedicated `root` credential slot (a second SSH login with root
 *  access) into SshCredentials — undefined when the slot is unbound or carries
 *  no usable fields. Plugins use it for privilege escalation: they log in as the
 *  primary user and run elevated commands through this account via sudo. */
export function resolveRootSlotCredentials(creds?: Record<string, unknown> | null): SshCredentials | undefined {
  const fields = resolveSlotFields(creds, 'root');
  return fields ? resolveFromFields(fields) : undefined;
}

// ---------------------------------------------------------------------------
// Privilege escalation (sudo) — for plugins whose login user is not root but
// may be able to elevate. See wrapSudo / probePrivilege below.
// ---------------------------------------------------------------------------

/** A command runner that can execute with or without privilege elevation. */
export interface SudoExecBackend {
  /** Run a plain command as the logged-in user. */
  exec(command: string, timeoutMs?: number): Promise<ExecResult>;
}

/** How a host should be addressed for commands that need root. */
export type PrivilegeMode = 'root' | 'sudo';

/** Result of probePrivilege — one probe per (host, mode) is cached by the caller. */
export interface PrivilegeProbe {
  /** The effective mode: 'root' when no elevation is needed/possible, else 'sudo'. */
  mode: PrivilegeMode;
  /** True when a root-level command actually ran successfully under this mode. */
  verified: boolean;
}

/** Shell-quotes a value for safe embedding in a sudo command line (single quotes). */
export function shQuote(v: string): string {
  return `'${v.replace(/'/g, "'\\''")}'`;
}

/**
 * Wraps a shell script so it runs with root privileges when `mode` is 'sudo':
 * the whole script is passed to `sh -c` under sudo (optionally as another user).
 * In 'root' mode the script is returned unchanged. The script body must be a
 * single-quoted-safe string — callers build it from validated inputs only.
 */
export function wrapSudo(script: string, mode: PrivilegeMode, sudoUser?: string): string {
  if (mode !== 'sudo') return script;
  const user = sudoUser && sudoUser.trim() !== '' ? shQuote(sudoUser.trim()) : '';
  // `sh -c <script>` under sudo — the script runs in a fresh shell as root, so
  // relative paths / env assumptions of the login user do not leak in.
  return `sudo ${user} sh -c ${shQuote(script)}`;
}

/**
 * Probes whether a host needs (and supports) privilege elevation for one
 * logged-in user:
 *   - already uid 0            → { mode: 'root', verified: true }
 *   - `sudo -n true` succeeds  → { mode: 'sudo', verified: true }
 *   - otherwise                → { mode: 'sudo', verified: false } (best effort —
 *     root-only sections will fail with a clear error, user-level reads still work)
 * Never throws; transport failures resolve to the unverified sudo fallback.
 */
export async function probePrivilege(backend: SudoExecBackend): Promise<PrivilegeProbe> {
  try {
    const uid = await backend.exec('id -u', 10_000);
    if (uid && uid.code === 0 && uid.stdout.trim() === '0') return { mode: 'root', verified: true };
  } catch { /* fall through to the sudo probe */ }
  try {
    const r = await backend.exec('sudo -n true', 10_000);
    if (r && r.code === 0) return { mode: 'sudo', verified: true };
  } catch { /* no passwordless sudo — or transport failure */ }
  return { mode: 'sudo', verified: false };
}

// ---------------------------------------------------------------------------
// Host-key fingerprints
// ---------------------------------------------------------------------------

/** Canonical fingerprint form: "SHA256:<base64>" (OpenSSH known_hosts style). */
export type SshFingerprint = string;

/**
 * Normalizes a user-supplied fingerprint to canonical "SHA256:<base64>" form.
 * Accepts "SHA256:abc", "sha256 abc", bare base64, and strips whitespace AND
 * trailing '=' padding — so a value copied from `ssh-keygen -lf` (which omits
 * the padding) matches the SDK's own padded computation of the same key.
 * Returns null when the input is not usable (so callers can treat it as "no pin").
 */
export function normalizeFingerprint(input?: string | null): SshFingerprint | null {
  if (!input) return null;
  let s = String(input).trim();
  if (!s) return null;
  const m = s.match(/^(?:SHA256|sha256)\s*[:=]?\s*(.+)$/);
  if (m) s = m[1].trim();
  // Bare base64 (may contain + / and trailing '=' padding). Anything else is not
  // a fingerprint we can use.
  if (!/^[A-Za-z0-9+\/]+={0,2}$/.test(s)) return null;
  return `SHA256:${s.replace(/=+$/, '')}`;
}

/** True when two fingerprints denote the same key (case-insensitive base64). */
export function fingerprintMatches(a?: string | null, b?: string | null): boolean {
  const na = normalizeFingerprint(a);
  const nb = normalizeFingerprint(b);
  return !!na && !!nb && na === nb;
}

/**
 * Computes the OpenSSH-style SHA-256 fingerprint of a public key: sha256 over
 * the FULL SSH wire-format blob (type-name string + key material), base64-encoded
 * WITHOUT trailing '=' padding — byte-for-byte what `ssh-keygen -lf` prints and
 * what ssh2's hostVerifier receives as its input.
 */
export function computeFingerprint(keyBlob: Buffer): SshFingerprint {
  return `SHA256:${crypto.createHash('sha256').update(keyBlob).digest('base64').replace(/=+$/, '')}`;
}

/** One length-prefixed string in the OpenSSH key wire format. */
function sshString(b: Buffer): Buffer {
  const len = b.length >>> 0;
  return Buffer.concat([Buffer.from([(len >>> 24) & 0xff, (len >>> 16) & 0xff, (len >>> 8) & 0xff, len & 0xff]), b]);
}

/**
 * Normalizes a PEM private key into a format ssh2 can parse.
 *
 * ssh2's built-in parser handles OpenSSH-format keys and RSA/ECDSA PKCS#1/PKCS#8 —
 * but NOT raw PKCS#8 ed25519 (the "BEGIN PRIVATE KEY" form that Node crypto, the
 * UNM secrets provider and most generators emit). For ed25519 we re-encode the
 * key into OpenSSH's private-key format ("BEGIN OPENSSH PRIVATE KEY") so ssh2
 * accepts it. Everything else is passed through untouched; keys Node cannot parse
 * are also passed through (ssh2 surfaces its own error in that case).
 */
export function normalizePrivateKey(privateKey: string, passphrase?: string): string {
  if (!privateKey || /OPENSSH PRIVATE KEY/.test(privateKey)) return privateKey;
  let keyObj: crypto.KeyObject | null = null;
  try {
    keyObj = crypto.createPrivateKey(privateKey);
  } catch {
    // Possibly a passphrase-protected PKCS#8 — retry with the provided passphrase.
    if (passphrase) {
      try {
        keyObj = crypto.createPrivateKey({ key: privateKey, format: 'pem', type: 'pkcs8', passphrase });
      } catch { /* unparseable — pass through */ }
    }
  }
  if (!keyObj || keyObj.asymmetricKeyType !== 'ed25519') return privateKey;
  try {
    const jwk = keyObj.export({ format: 'jwk' }) as { kty?: string; crv?: string; d?: string; x?: string };
    if (jwk.kty !== 'OKP' || jwk.crv !== 'Ed25519' || !jwk.d || !jwk.x) return privateKey;
    const seed = Buffer.from(jwk.d, 'base64url');
    const pub = Buffer.from(jwk.x, 'base64url');
    if (seed.length !== 32 || pub.length !== 32) return privateKey;
    // OpenSSH private-key file layout (verified against ssh-keygen output AND
    // ssh2's own keyParser.js):
    //   "openssh-key-v1\0"            fixed magic, NOT length-prefixed
    //   string ciphername ("none") | string kdfname ("none") | string kdfoptions ("")
    //   uint32 keyCount (1)
    //   string pubData[keyCount]      each = string type + string pubkey(32)
    //   string privBlob               the ENTIRE private section, length-prefixed:
    //     uint32 checkint x2          must be equal
    //     per key: string type | (ed25519: string edpub(32) + string edpriv(seed||pub=64)) | string comment
    //     padding bytes 1,2,3,… to an 8-byte boundary
    const pubBlob = Buffer.concat([sshString(Buffer.from('ssh-ed25519', 'ascii')), sshString(pub)]);
    const check = crypto.randomBytes(4);
    let privSection = Buffer.concat([
      check,
      check,
      sshString(Buffer.from('ssh-ed25519', 'ascii')),
      sshString(pub), // edpub — 32-byte public key (repeated in the private section)
      sshString(Buffer.concat([seed, pub])), // edpriv — seed || pubkey (64 bytes)
      sshString(Buffer.alloc(0)), // comment
    ]);
    const padLen = (8 - (privSection.length % 8)) % 8;
    if (padLen > 0) {
      const pad = Buffer.alloc(padLen);
      for (let i = 0; i < padLen; i++) pad[i] = i + 1;
      privSection = Buffer.concat([privSection, pad]);
    }
    const body = Buffer.concat([
      Buffer.from('openssh-key-v1\0'), // fixed magic (15 bytes incl. NUL)
      sshString(Buffer.from('none', 'ascii')), // ciphername
      sshString(Buffer.from('none', 'ascii')), // kdfname
      sshString(Buffer.alloc(0)), // kdfoptions
      Buffer.from([0, 0, 0, 1]), // keyCount = 1
      sshString(pubBlob), // public blob[0]
      sshString(privSection), // privBlob — length-prefixed private section
    ]);
    const b64 = body.toString('base64').match(/.{1,70}/g)?.join('\n') ?? '';
    return `-----BEGIN OPENSSH PRIVATE KEY-----\n${b64}\n-----END OPENSSH PRIVATE KEY-----\n`;
  } catch {
    return privateKey;
  }
}

/** Result of one remote command. */
export interface ExecResult {
  /** Process exit code (0 = success). */
  code: number;
  stdout: string;
  stderr: string;
}
