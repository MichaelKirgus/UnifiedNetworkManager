/**
 * Unit tests for the internal ssh2 connect-path helpers (sshConnect.ts).
 *
 * buildHostVerifier is a pure function over Buffer + callback (no ssh2 runtime
 * needed — ConnectConfig is a type-only import), so these tests exercise the
 * real pin-check logic directly: accept / wrong-pin reject / no-pin surface /
 * non-Buffer accept / never-throws, plus the exact SshHostKeyError message and
 * observedFingerprint the three connect paths (ssh.ts, sftp.ts, terminal.ts)
 * have always produced. buildConnectConfig covers the readyTimeout clamp,
 * keepalive values and credential spreading.
 */
import * as crypto from 'crypto';
import { buildHostVerifier, buildConnectConfig } from './sshConnect';
import { SshHostKeyError, computeFingerprint } from './sshPrimitives';

/** Build a realistic SSH wire-format host-key blob (string(type) || key material). */
function keyBlob(type = 'ssh-ed25519', material: Buffer = crypto.randomBytes(32)): Buffer {
  const s = (b: Buffer): Buffer => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(b.length);
    return Buffer.concat([len, b]);
  };
  return Buffer.concat([s(Buffer.from(type)), s(material)]);
}

describe('buildHostVerifier', () => {
  const blob = keyBlob();
  const fp = computeFingerprint(blob);

  it('accepts a key matching the pin and surfaces the observed fingerprint', () => {
    const seen: string[] = [];
    const v = buildHostVerifier({
      host: 'h', port: 22, hostKeyFingerprint: fp, onHostKey: (f) => seen.push(f),
    });
    let ok: boolean | null = null;
    v(blob, (r) => { ok = r; });
    expect(ok).toBe(true);
    expect(seen).toEqual([fp]);
  });

  it('accepts a pin in loose form (sha256 prefix, no padding)', () => {
    const loose = fp.replace(/^SHA256:/, '').replace(/=+$/, '');
    const v = buildHostVerifier({ host: 'h', port: 22, hostKeyFingerprint: `sha256 ${loose}` });
    let ok: boolean | null = null;
    v(blob, (r) => { ok = r; });
    expect(ok).toBe(true);
  });

  it('rejects a wrong pin with SshHostKeyError (exact message) and cb(false)', () => {
    const other = computeFingerprint(keyBlob('ssh-rsa', crypto.randomBytes(64)));
    const mismatches: SshHostKeyError[] = [];
    const v = buildHostVerifier({
      host: 'fw.example', port: 2222, hostKeyFingerprint: other,
      onHostKeyMismatch: (e) => mismatches.push(e),
    });
    let ok: boolean | null = null;
    v(blob, (r) => { ok = r; });
    expect(ok).toBe(false);
    expect(mismatches).toHaveLength(1);
    const e = mismatches[0];
    expect(e).toBeInstanceOf(SshHostKeyError);
    expect(e.message).toBe(`Host key mismatch for fw.example:2222 — expected ${other}, observed ${fp}`);
    expect(e.observedFingerprint).toBe(fp);
  });

  it('mismatch callback fires BEFORE cb(false) (callers capture it for the connect error)', () => {
    const order: string[] = [];
    const v = buildHostVerifier({
      host: 'h', port: 22, hostKeyFingerprint: computeFingerprint(keyBlob('ssh-rsa')),
      onHostKeyMismatch: () => order.push('mismatch'),
    });
    v(blob, () => order.push('cb'));
    expect(order).toEqual(['mismatch', 'cb']);
  });

  it('without a pin, accepts any key and surfaces the fingerprint via onHostKey', () => {
    const seen: string[] = [];
    const v = buildHostVerifier({ host: 'h', port: 22, onHostKey: (f) => seen.push(f) });
    let ok: boolean | null = null;
    v(blob, (r) => { ok = r; });
    expect(ok).toBe(true);
    expect(seen).toEqual([fp]);
  });

  it('accepts a non-Buffer key without comparing (nothing to compare against)', () => {
    const seen: string[] = [];
    const v = buildHostVerifier({
      host: 'h', port: 22, hostKeyFingerprint: fp, onHostKey: (f) => seen.push(f),
    });
    let ok: boolean | null = null;
    v('not-a-buffer', (r) => { ok = r; });
    expect(ok).toBe(true);
    expect(seen).toEqual([]); // fingerprint never computed → nothing surfaced
  });

  it('never throws into ssh2: a throwing onHostKey still yields cb(true)', () => {
    const v = buildHostVerifier({
      host: 'h', port: 22, onHostKey: () => { throw new Error('boom'); },
    });
    let ok: boolean | null = null;
    expect(() => v(blob, (r) => { ok = r; })).not.toThrow();
    expect(ok).toBe(true);
  });
});

describe('buildConnectConfig', () => {
  const verifier = (): void => undefined;

  it('assembles host/port/username and the shared verifier', () => {
    const c = buildConnectConfig({ username: 'admin' }, { host: 'h', port: 2222, timeoutMs: 15_000, hostVerifier: verifier });
    expect(c.host).toBe('h');
    expect(c.port).toBe(2222);
    expect(c.username).toBe('admin');
    expect(c.hostVerifier).toBe(verifier);
  });

  it('clamps readyTimeout to a 3000 ms floor and passes larger budgets through', () => {
    expect(buildConnectConfig({ username: 'u' }, { host: 'h', port: 22, timeoutMs: 500, hostVerifier: verifier }).readyTimeout).toBe(3000);
    expect(buildConnectConfig({ username: 'u' }, { host: 'h', port: 22, timeoutMs: 15_000, hostVerifier: verifier }).readyTimeout).toBe(15_000);
  });

  it('keeps the shared keepalive policy (30 s interval, 3 misses)', () => {
    const c = buildConnectConfig({ username: 'u' }, { host: 'h', port: 22, timeoutMs: 10_000, hostVerifier: verifier });
    expect(c.keepaliveInterval).toBe(30_000);
    expect(c.keepaliveCountMax).toBe(3);
  });

  it('spreads password / privateKey+passphrase credentials and omits unset ones', () => {
    const pw = buildConnectConfig({ username: 'u', password: 'secret' }, { host: 'h', port: 22, timeoutMs: 10_000, hostVerifier: verifier });
    expect(pw.password).toBe('secret');
    expect(pw.privateKey).toBeUndefined();
    expect(pw.passphrase).toBeUndefined();

    // An OpenSSH-format key passes through normalizePrivateKey untouched.
    const pem = '-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n';
    const key = buildConnectConfig(
      { username: 'u', privateKey: pem, passphrase: 'pp' },
      { host: 'h', port: 22, timeoutMs: 10_000, hostVerifier: verifier },
    );
    expect(key.privateKey).toBe(pem);
    expect(key.passphrase).toBe('pp');
    expect(key.password).toBeUndefined();

    const bare = buildConnectConfig({ username: 'u' }, { host: 'h', port: 22, timeoutMs: 10_000, hostVerifier: verifier });
    expect(bare.privateKey).toBeUndefined();
    expect(bare.passphrase).toBeUndefined();
    expect(bare.password).toBeUndefined();
  });

  it('re-encodes a PKCS#8 ed25519 key into OpenSSH format (normalizePrivateKey wiring)', () => {
    const { privateKey } = crypto.generateKeyPairSync('ed25519');
    const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }) as string;
    const c = buildConnectConfig({ username: 'u', privateKey: pem }, { host: 'h', port: 22, timeoutMs: 10_000, hostVerifier: verifier });
    expect(typeof c.privateKey).toBe('string');
    expect(c.privateKey).toContain('BEGIN OPENSSH PRIVATE KEY');
  });
});
