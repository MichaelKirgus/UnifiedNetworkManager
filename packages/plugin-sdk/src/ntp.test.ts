/**
 * Unit tests for the SDK NTP client's reference-ID formatting.
 *
 * The 4-byte Reference Identifier field can hold arbitrary bytes. Postgres
 * text/jsonb columns reject U+0000, so a raw control byte inside a reference
 * id fails the whole INSERT cycle — observed in prod (a public pool server
 * returned referenceId bytes 0x32 0x00 0x02 0x00, i.e. "2\0\2\0", and the
 * ntp_reference_readings upsert died with "Failed query"). formatReferenceId
 * must therefore only ever return printable, storage-safe strings: ASCII tags
 * stay human-readable, anything with control/high bytes is hex-encoded.
 */

import { formatReferenceId } from './ntp';

/** Builds a 16-byte buffer carrying the given bytes in the Reference ID field (offsets 12..15). */
function refBuf(...bytes: number[]): Buffer {
  const b = Buffer.alloc(16);
  bytes.forEach((v, i) => {
    b[12 + i] = v;
  });
  return b;
}

describe('formatReferenceId', () => {
  it('formats the reference as a dotted quad for stratum <= 1 (KOD / primary server)', () => {
    expect(formatReferenceId(refBuf(192, 0, 2, 1), 1)).toBe('192.0.2.1');
    expect(formatReferenceId(refBuf(10, 0, 0, 1), 0)).toBe('10.0.0.1');
  });

  it('keeps a printable ASCII tag, stripping trailing NUL padding', () => {
    expect(formatReferenceId(refBuf(0x47, 0x50, 0x53, 0x00), 2)).toBe('GPS'); // "GPS\0"
    expect(formatReferenceId(refBuf(0x4c, 0x4f, 0x43, 0x4c), 2)).toBe('LOCL'); // no padding
  });

  it('trims trailing whitespace like the previous ASCII handling', () => {
    expect(formatReferenceId(refBuf(0x47, 0x50, 0x53, 0x20), 2)).toBe('GPS');
  });

  it('hex-encodes the field when control bytes are embedded (the prod failure)', () => {
    // 0x32 0x00 0x02 0x00 — trailing-NUL strip leaves an INTERNAL NUL + 0x02,
    // which Postgres text cannot store. Hex is lossless and always safe.
    expect(formatReferenceId(refBuf(0x32, 0x00, 0x02, 0x00), 2)).toBe('32000200');
  });

  it('hex-encodes non-ASCII (high-bit) bytes losslessly', () => {
    expect(formatReferenceId(refBuf(0xc3, 0xa9, 0x41, 0x42), 3)).toBe('c3a94142');
  });

  it('returns an empty string for an all-NUL field', () => {
    expect(formatReferenceId(refBuf(0, 0, 0, 0), 2)).toBe('');
  });

  it('never returns control characters for any stratum/byte combination', () => {
    const nasty = [
      [0x32, 0x00, 0x02, 0x00],
      [0x00, 0x01, 0x02, 0x03],
      [0x1b, 0x41, 0x00, 0x42],
      [0x0a, 0x0d, 0x09, 0x00],
    ];
    for (let stratum = 0; stratum <= 15; stratum++) {
      for (const bytes of nasty) {
        const out = formatReferenceId(Buffer.from(bytes), stratum);
        expect(out).not.toMatch(/[\x00-\x1f\x7f]/);
      }
    }
  });
});