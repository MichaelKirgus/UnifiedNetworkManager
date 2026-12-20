/**
 * Pure-TypeScript RC4 (ARC4) — a port of ntlm-auth 1.5.0's `_PythonARC4`
 * (MIT, Jordan Borean).
 *
 * Why not node:crypto: OpenSSL 3 removed RC4 from the default provider.
 *
 * Used for:
 *  - NTLM message sealing (MS-NLMP 3.4.3) via ./ntlm.ts SessionSecurity
 *  - decrypting the client's random session key (KEY_EXCH, MS-NLMP 3.4.5.1)
 *
 * The instance is a continuous keystream cipher: state persists across
 * `update()` calls, which is exactly what MS-NLMP requires for sealing
 * (the keystream must NOT restart per message).
 */
export class RC4 {
  private readonly s: Uint8Array;
  private i = 0;
  private j = 0;

  constructor(key: Buffer) {
    if (key.length === 0) throw new Error('RC4: empty key');
    this.s = new Uint8Array(256);
    for (let n = 0; n < 256; n++) this.s[n] = n;
    // Key-scheduling algorithm (KSA)
    let j = 0;
    for (let n = 0; n < 256; n++) {
      j = (j + this.s[n] + key[n % key.length]) & 0xff;
      const tmp = this.s[n];
      this.s[n] = this.s[j];
      this.s[j] = tmp;
    }
  }

  /** Pseudo-random generation algorithm (PRGA); XOR `data` with the keystream. */
  update(data: Buffer): Buffer {
    const out = Buffer.alloc(data.length);
    for (let n = 0; n < data.length; n++) {
      this.i = (this.i + 1) & 0xff;
      this.j = (this.j + this.s[this.i]) & 0xff;
      const tmp = this.s[this.i];
      this.s[this.i] = this.s[this.j];
      this.s[this.j] = tmp;
      out[n] = data[n] ^ this.s[(this.s[this.i] + this.s[this.j]) & 0xff];
    }
    return out;
  }
}