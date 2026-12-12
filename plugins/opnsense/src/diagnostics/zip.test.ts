/**
 * Tests for the minimal zip reader (diagnostics Task 1).
 *
 * OPNsense's capture archive endpoint (`packet_capture/archive`) zips the
 * job's per-interface pcaps with Python's zipfile; this reader parses the
 * result without any npm dependency (node:zlib + manual central-directory
 * parse, per the plan's constraints).
 *
 * Fixtures are hand-built zips: local file headers + central directory +
 * EOCD written byte-by-byte below. CRC32 is deliberately zeroed in the
 * fixtures — the reader does not verify CRC32 (documented limitation;
 * inflateRawSync still detects corrupt deflate streams).
 */

import { deflateRawSync } from 'node:zlib';
import { readZipEntries, ZipError } from './zip';

const SIG_LFH = 0x04034b50; // PK\x03\x04 local file header
const SIG_CD = 0x02014b50; // PK\x01\x02 central directory
const SIG_EOCD = 0x06054b50; // PK\x05\x06 end of central directory

function sigBytes(sig: number): Buffer {
  return Buffer.from([sig & 0xff, (sig >>> 8) & 0xff, (sig >>> 16) & 0xff, (sig >>> 24) & 0xff]);
}

interface ZipEntrySpec {
  name: string;
  data: Buffer;
  method?: 0 | 8; // 0 stored (default), 8 deflate
  /** Simulate a data-descriptor writer: flag bit 3 set, sizes zeroed in the LOCAL header. */
  localSizesZero?: boolean;
  /** Set the encryption flag bit (reader must reject). */
  encrypted?: boolean;
  /** Force a compression method the reader does not support (e.g. 12 = bzip2). */
  forceMethod?: number;
  /** Extra field bytes in the LOCAL header only (data offset must skip them). */
  localExtra?: Buffer;
}

/** Builds a minimal single-disk zip: local headers, central directory, EOCD. */
function buildZip(entries: ZipEntrySpec[]): Buffer {
  const locals: Buffer[] = [];
  const centrals: Buffer[] = [];
  let offset = 0;

  for (const e of entries) {
    const method = e.forceMethod ?? e.method ?? 0;
    const compData = method === 8 ? deflateRawSync(e.data) : e.data;
    const nameBuf = Buffer.from(e.name, 'utf8');
    const flags = (e.localSizesZero ? 0x8 : 0) | (e.encrypted ? 0x1 : 0);
    const localExtra = e.localExtra ?? Buffer.alloc(0);

    const local = Buffer.alloc(30);
    local.writeUInt32LE(SIG_LFH, 0);
    local.writeUInt16LE(20, 4); // version needed
    local.writeUInt16LE(flags, 6);
    local.writeUInt16LE(method, 8);
    local.writeUInt16LE(0, 10); // mod time
    local.writeUInt16LE(0x21, 12); // mod date (1980-01-01)
    local.writeUInt32LE(0, 14); // crc32 — not verified by the reader
    local.writeUInt32LE(e.localSizesZero ? 0 : compData.length, 18);
    local.writeUInt32LE(e.localSizesZero ? 0 : e.data.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(localExtra.length, 28);
    locals.push(Buffer.concat([local, nameBuf, localExtra, compData]));

    const central = Buffer.alloc(46);
    central.writeUInt32LE(SIG_CD, 0);
    central.writeUInt16LE(20, 4); // version made by
    central.writeUInt16LE(20, 6); // version needed
    central.writeUInt16LE(flags, 8);
    central.writeUInt16LE(method, 10);
    central.writeUInt16LE(0, 12); // mod time
    central.writeUInt16LE(0x21, 14); // mod date
    central.writeUInt32LE(0, 16); // crc32
    central.writeUInt32LE(compData.length, 20); // central sizes are authoritative
    central.writeUInt32LE(e.data.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt16LE(0, 30); // extra len (central)
    central.writeUInt16LE(0, 32); // comment len
    central.writeUInt16LE(0, 34); // disk start
    central.writeUInt16LE(0, 36); // internal attrs
    central.writeUInt32LE(0, 38); // external attrs
    central.writeUInt32LE(offset, 42); // local header offset
    centrals.push(Buffer.concat([central, nameBuf]));

    offset += 30 + nameBuf.length + localExtra.length + compData.length;
  }

  const cdOffset = offset;
  const cd = Buffer.concat(centrals);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(SIG_EOCD, 0);
  eocd.writeUInt16LE(0, 4); // disk number
  eocd.writeUInt16LE(0, 6); // disk with central directory
  eocd.writeUInt16LE(entries.length, 8); // entries on this disk
  eocd.writeUInt16LE(entries.length, 10); // total entries
  eocd.writeUInt32LE(cd.length, 12); // central directory size
  eocd.writeUInt32LE(cdOffset, 16); // central directory offset
  eocd.writeUInt16LE(0, 20); // comment len

  return Buffer.concat([...locals, cd, eocd]);
}

const BINARY_DATA = Buffer.from([0x00, 0xff, 0x1a, 0x2b, 0x00, 0x00, 0xde, 0xad, 0xbe, 0xef, 0x00, 0x80]);

describe('readZipEntries — round-trips', () => {
  it('reads a stored entry verbatim (binary-safe)', () => {
    const zip = buildZip([{ name: 'a.pcap', data: BINARY_DATA, method: 0 }]);
    const entries = readZipEntries(zip);
    expect(entries).toHaveLength(1);
    expect(entries[0]!.name).toBe('a.pcap');
    expect(entries[0]!.data.equals(BINARY_DATA)).toBe(true);
  });

  it('reads a deflate entry (inflateRawSync)', () => {
    const data = Buffer.concat([Buffer.alloc(4000, 0x41), Buffer.alloc(4000, 0x42), BINARY_DATA]);
    const zip = buildZip([{ name: 'big.pcap', data, method: 8 }]);
    const entries = readZipEntries(zip);
    expect(entries).toHaveLength(1);
    expect(entries[0]!.data.equals(data)).toBe(true);
  });

  it('reads mixed entries in central-directory order (job.json + pcap)', () => {
    const json = Buffer.from('{"uuid":"test"}', 'utf8');
    const pcap = Buffer.from([0xd4, 0xc3, 0xb2, 0xa1, 0x00, 0x11, 0x22, 0x33]);
    const zip = buildZip([
      { name: 'job.json', data: json, method: 0 },
      { name: 'job_wan.pcap', data: pcap, method: 8 },
    ]);
    const entries = readZipEntries(zip);
    expect(entries.map((e) => e.name)).toEqual(['job.json', 'job_wan.pcap']);
    expect(entries[0]!.data.equals(json)).toBe(true);
    expect(entries[1]!.data.equals(pcap)).toBe(true);
  });

  it('returns [] for an empty zip (0 entries)', () => {
    expect(readZipEntries(buildZip([]))).toEqual([]);
  });

  it('uses central-directory sizes when the local header is zeroed (data descriptor, flag bit 3)', () => {
    const data = Buffer.concat([Buffer.alloc(2000, 0x5a), BINARY_DATA]);
    const zip = buildZip([{ name: 'dd.pcap', data, method: 8, localSizesZero: true }]);
    const entries = readZipEntries(zip);
    expect(entries).toHaveLength(1);
    expect(entries[0]!.data.equals(data)).toBe(true);
  });

  it('skips a local extra field when locating entry data', () => {
    const zip = buildZip([
      { name: 'x.pcap', data: BINARY_DATA, method: 0, localExtra: Buffer.from([0x01, 0x02, 0x03, 0x04]) },
    ]);
    const entries = readZipEntries(zip);
    expect(entries[0]!.data.equals(BINARY_DATA)).toBe(true);
  });

  it('decodes a UTF-8 entry name', () => {
    const zip = buildZip([{ name: 'café.pcap', data: BINARY_DATA }]);
    expect(readZipEntries(zip)[0]!.name).toBe('café.pcap');
  });

  it('round-trips a large deflate entry (100 KB, semi-compressible)', () => {
    const data = Buffer.alloc(100_000);
    for (let i = 0; i < data.length; i += 7) {
      data.writeUInt8(i & 0xff, i);
    }
    const zip = buildZip([{ name: 'large.pcap', data, method: 8 }]);
    expect(readZipEntries(zip)[0]!.data.equals(data)).toBe(true);
  });
});

describe('readZipEntries — ZipError cases', () => {
  const expectZipError = (buf: Buffer, pattern: RegExp): void => {
    let err: unknown;
    try {
      readZipEntries(buf);
    } catch (e) {
      err = e;
    }
    expect(err).toBeInstanceOf(ZipError);
    expect((err as Error).message).toMatch(pattern);
  };

  it('rejects a buffer that is not a zip', () => {
    expectZipError(Buffer.from('hello world, definitely not a zip file at all'), /not a zip|zip/i);
  });

  it('rejects an empty buffer', () => {
    expectZipError(Buffer.alloc(0), /not a zip|zip/i);
  });

  it('rejects a truncated zip (cut in half)', () => {
    const zip = buildZip([{ name: 'a.pcap', data: BINARY_DATA }]);
    expectZipError(zip.subarray(0, Math.floor(zip.length / 2)), /zip/i);
  });

  it('rejects a zip with the EOCD record cut off', () => {
    const zip = buildZip([{ name: 'a.pcap', data: BINARY_DATA }]);
    expectZipError(zip.subarray(0, zip.length - 15), /zip/i);
  });

  it('rejects an unsupported compression method (12 = bzip2) with the method number', () => {
    const zip = buildZip([{ name: 'a.pcap', data: BINARY_DATA, forceMethod: 12 }]);
    expectZipError(zip, /unsupported compression method 12/);
  });

  it('rejects encrypted entries', () => {
    const zip = buildZip([{ name: 'a.pcap', data: BINARY_DATA, encrypted: true }]);
    expectZipError(zip, /encrypted/i);
  });

  it('rejects zip64 archives (EOCD 0xFFFF marker)', () => {
    const zip = buildZip([{ name: 'a.pcap', data: BINARY_DATA }]);
    const eocd = zip.indexOf(sigBytes(SIG_EOCD));
    zip.writeUInt16LE(0xffff, eocd + 10); // total entries → zip64 marker
    expectZipError(zip, /zip64/i);
  });

  it('rejects multi-disk archives (entry count mismatch)', () => {
    const zip = buildZip([{ name: 'a.pcap', data: BINARY_DATA }]);
    const eocd = zip.indexOf(sigBytes(SIG_EOCD));
    zip.writeUInt16LE(0, eocd + 8); // entries on this disk ≠ total
    expectZipError(zip, /multi-disk/i);
  });

  it('rejects a corrupt central directory signature', () => {
    const zip = buildZip([{ name: 'a.pcap', data: BINARY_DATA }]);
    const cd = zip.indexOf(sigBytes(SIG_CD));
    zip.writeUInt8(zip[cd]! ^ 0xff, cd);
    expectZipError(zip, /central directory/i);
  });

  it('rejects a corrupt local file header signature', () => {
    const zip = buildZip([{ name: 'a.pcap', data: BINARY_DATA }]);
    zip.writeUInt8(zip[0]! ^ 0xff, 0);
    expectZipError(zip, /local file header/i);
  });

  it('rejects entry data that runs past the end of the buffer (tampered central size)', () => {
    const zip = buildZip([{ name: 'a.pcap', data: BINARY_DATA }]);
    const cd = zip.indexOf(sigBytes(SIG_CD));
    zip.writeUInt32LE(0x7fffffff, cd + 20); // central compSize → out of bounds
    expectZipError(zip, /out of bounds|truncated|zip/i);
  });

  it('rejects a corrupt deflate stream', () => {
    const zip = buildZip([{ name: 'a.pcap', data: Buffer.alloc(3000, 0x41), method: 8 }]);
    // Corrupt the compressed payload (first local header data bytes).
    const dataStart = 30 + 'a.pcap'.length;
    zip.writeUInt8(zip[dataStart]! ^ 0xff, dataStart);
    expectZipError(zip, /deflate|corrupt|zip/i);
  });

  it('ZipError carries the ZipError name and is an Error', () => {
    const err = new ZipError('boom');
    expect(err).toBeInstanceOf(Error);
    expect(err).toBeInstanceOf(ZipError);
    expect(err.name).toBe('ZipError');
    expect(err.message).toBe('boom');
  });
});