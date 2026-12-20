/**
 * MD4 — RFC 1320 A.5 test vectors (the same set the Python spike passed 7/7
 * before the TS port). These pin the NTLM hashing primitives.
 */

import { md4 } from './md4';

const VECTORS: Array<[string, string]> = [
  ['', '31d6cfe0d16ae931b73c59d7e0c089c0'],
  ['a', 'bde52cb31de33e46245e05fbdbd6fb24'],
  ['abc', 'a448017aaf21d8525fc10ae87aa6729d'],
  ['message digest', 'd9130a8164549fe818874806e1c7014b'],
  ['abcdefghijklmnopqrstuvwxyz', 'd79e1c308aa5bbcdeea8ed63df412da9'],
  [
    'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789',
    '043f8582f241db351ce627e153e7f0e4',
  ],
  ['12345678901234567890123456789012345678901234567890123456789012345678901234567890',
    'e33b4ddc9c38f2199c3e7b164fcc0536'],
];

describe('md4 (RFC 1320 A.5)', () => {
  it.each(VECTORS)('md4(%p) = %s', (input, expected) => {
    expect(md4(Buffer.from(input, 'utf8')).toString('hex')).toBe(expected);
  });

  it('is deterministic', () => {
    const a = md4(Buffer.from('determinism check'));
    const b = md4(Buffer.from('determinism check'));
    expect(a.equals(b)).toBe(true);
  });

  it('handles multi-block padding boundaries (55..65 bytes) without crashing', () => {
    // No independent expected values here — the 80-byte vector above already
    // exercises the 56-byte boundary; this guards regressions on every
    // padding length class.
    for (let len = 55; len <= 65; len++) {
      const input = Buffer.alloc(len, 0x61);
      const out = md4(input);
      expect(out.length).toBe(16);
      expect(out.equals(md4(input))).toBe(true);
    }
  });
});