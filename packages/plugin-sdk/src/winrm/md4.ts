/**
 * Pure-TypeScript MD4 implementation ([RFC 1320]).
 *
 * Why not node:crypto: OpenSSL 3 (shipped with Node) no longer exposes MD4
 * outside the legacy provider, and the plugin SDK stays dependency-free
 * (no native modules, no third-party crypto).
 *
 * This is a direct port of the spike implementation (`winrm_spike.py`),
 * verified against the RFC 1320 A.5 test vectors (7/7 PASS) and exercised
 * end-to-end against a real Windows 11 WinRM service on 2026-12-19.
 * See docs/superpowers/specs/2026-12-18-generic-windows-plugin-design.md §4.2.
 *
 * Used for NTLM hashing (NTOWFv1 / NTLMv2 hash) — see ./ntlm.ts.
 *
 * [RFC 1320]: https://www.rfc-editor.org/rfc/rfc1320
 */

const S1 = [3, 7, 11, 19];
const S2 = [3, 5, 9, 13];
const S3 = [3, 9, 11, 15];

const ORDER2 = [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15];
const ORDER3 = [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];

const rotl32 = (n: number, s: number): number => ((n << s) | (n >>> (32 - s))) >>> 0;

const F = (x: number, y: number, z: number): number => ((x & y) | (~x & z)) >>> 0;
const G = (x: number, y: number, z: number): number => ((x & y) | (x & z) | (y & z)) >>> 0;
const H = (x: number, y: number, z: number): number => (x ^ y ^ z) >>> 0;

/** Compute the MD4 digest of `message` (RFC 1320). */
export function md4(message: Buffer): Buffer {
  const len = message.length;
  const bitLen = len * 8;
  // padding: 0x80 byte, zeros until length ≡ 56 (mod 64), then 8-byte LE bit length
  const padZeros = (56 - ((len + 1) % 64) + 64) % 64;
  const total = len + 1 + padZeros + 8;

  const msg = Buffer.alloc(total);
  message.copy(msg, 0);
  msg[len] = 0x80;
  msg.writeUInt32LE(bitLen >>> 0, total - 8);
  msg.writeUInt32LE(Math.floor(len / 0x20000000), total - 4); // high 32 bits of bit length

  let a = 0x67452301;
  let b = 0xefcdab89;
  let c = 0x98badcfe;
  let d = 0x10325476;

  const X = new Uint32Array(16);

  for (let off = 0; off < total; off += 64) {
    for (let i = 0; i < 16; i++) X[i] = msg.readUInt32LE(off + i * 4);
    const aa = a;
    const bb = b;
    const cc = c;
    const dd = d;

    // Round 1: rotate A,D,C,B; F(x,y,z) = (x&y)|(~x&z); no additive constant.
    for (let i = 0; i < 16; i++) {
      const s = S1[i % 4];
      switch (i % 4) {
        case 0: a = rotl32((a + F(b, c, d) + X[i]) >>> 0, s); break;
        case 1: d = rotl32((d + F(a, b, c) + X[i]) >>> 0, s); break;
        case 2: c = rotl32((c + F(d, a, b) + X[i]) >>> 0, s); break;
        default: b = rotl32((b + F(c, d, a) + X[i]) >>> 0, s); break;
      }
    }

    // Round 2: rotate A,D,C,B; G(x,y,z) = (x&y)|(x&z)|(y&z); + 0x5A827999.
    for (let i = 0; i < 16; i++) {
      const k = ORDER2[i];
      const s = S2[i % 4];
      switch (i % 4) {
        case 0: a = rotl32((a + G(b, c, d) + X[k] + 0x5a827999) >>> 0, s); break;
        case 1: d = rotl32((d + G(a, b, c) + X[k] + 0x5a827999) >>> 0, s); break;
        case 2: c = rotl32((c + G(d, a, b) + X[k] + 0x5a827999) >>> 0, s); break;
        default: b = rotl32((b + G(c, d, a) + X[k] + 0x5a827999) >>> 0, s); break;
      }
    }

    // Round 3: rotate A,D,C,B; H(x,y,z) = x^y^z; + 0x6ED9EBA1.
    for (let i = 0; i < 16; i++) {
      const k = ORDER3[i];
      const s = S3[i % 4];
      switch (i % 4) {
        case 0: a = rotl32((a + H(b, c, d) + X[k] + 0x6ed9eba1) >>> 0, s); break;
        case 1: d = rotl32((d + H(a, b, c) + X[k] + 0x6ed9eba1) >>> 0, s); break;
        case 2: c = rotl32((c + H(d, a, b) + X[k] + 0x6ed9eba1) >>> 0, s); break;
        default: b = rotl32((b + H(c, d, a) + X[k] + 0x6ed9eba1) >>> 0, s); break;
      }
    }

    a = (a + aa) >>> 0;
    b = (b + bb) >>> 0;
    c = (c + cc) >>> 0;
    d = (d + dd) >>> 0;
  }

  const out = Buffer.alloc(16);
  out.writeUInt32LE(a, 0);
  out.writeUInt32LE(b, 4);
  out.writeUInt32LE(c, 8);
  out.writeUInt32LE(d, 12);
  return out;
}