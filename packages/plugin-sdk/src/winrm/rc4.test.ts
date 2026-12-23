/**
 * RC4 — classic published test vectors + the continuous-keystream property
 * MS-NLMP sealing depends on (state persists across update() calls).
 */

import { RC4 } from './rc4';

const hex = (b: Buffer): string => b.toString('hex').toUpperCase();

describe('RC4', () => {
  it('Key/Plaintext -> BBF316E8D940AF0AD3', () => {
    const c = new RC4(Buffer.from('Key', 'latin1'));
    expect(hex(c.update(Buffer.from('Plaintext', 'latin1')))).toBe('BBF316E8D940AF0AD3');
  });

  it('Wiki/pedia -> 1021BF0420', () => {
    const c = new RC4(Buffer.from('Wiki', 'latin1'));
    expect(hex(c.update(Buffer.from('pedia', 'latin1')))).toBe('1021BF0420');
  });

  it('keystream continues across update() calls (MS-NLMP sealing requirement)', () => {
    const key = Buffer.from('session-key-material', 'latin1');
    const plain = Buffer.from('the quick brown fox jumps over the lazy dog', 'latin1');
    const whole = new RC4(key).update(plain);
    const chunked = new RC4(key);
    const got = Buffer.concat([
      chunked.update(plain.subarray(0, 7)),
      chunked.update(plain.subarray(7, 8)),
      chunked.update(plain.subarray(8)),
    ]);
    expect(got.equals(whole)).toBe(true);
  });

  it('decrypts its own output (XOR symmetry)', () => {
    const key = Buffer.from('k', 'latin1');
    const plain = Buffer.from('round trip', 'latin1');
    const sealed = new RC4(key).update(plain);
    const opened = new RC4(key).update(sealed);
    expect(opened.equals(plain)).toBe(true);
  });

  it('rejects an empty key', () => {
    expect(() => new RC4(Buffer.alloc(0))).toThrow(/empty key/);
  });
});