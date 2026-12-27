/**
 * Unit tests for isHexSerial (ca/serial.ts).
 *
 * The 1–64-hex-chars guard was inlined four times in routes/ca.ts (revoke,
 * wifi-cert download, wifi-cert mobileconfig, wifi-cert password); it is now
 * this single pure predicate. The regex itself is unchanged — these tests pin
 * its accepted/rejected shapes, including the exact length boundaries.
 */

import { isHexSerial } from './serial';

describe('isHexSerial', () => {
  it('accepts 1–64 hex chars (both cases)', () => {
    expect(isHexSerial('a')).toBe(true);
    expect(isHexSerial('ABCDEF0123456789')).toBe(true);
    expect(isHexSerial('abcdef')).toBe(true);
    expect(isHexSerial('0'.repeat(64))).toBe(true);
    expect(isHexSerial('f'.repeat(64))).toBe(true);
  });

  it('rejects the empty string and strings longer than 64 chars', () => {
    expect(isHexSerial('')).toBe(false);
    expect(isHexSerial('0'.repeat(65))).toBe(false);
  });

  it('rejects non-hex characters', () => {
    expect(isHexSerial('gh')).toBe(false);
    expect(isHexSerial('abc-123')).toBe(false);
    expect(isHexSerial('abc 123')).toBe(false);
    expect(isHexSerial('0x1234')).toBe(false);
    expect(isHexSerial('über')).toBe(false);
  });

  it('rejects embedded newlines (regex is not multiline-anchored per line)', () => {
    expect(isHexSerial('abc\n')).toBe(false);
    expect(isHexSerial('\nabc')).toBe(false);
  });
});
