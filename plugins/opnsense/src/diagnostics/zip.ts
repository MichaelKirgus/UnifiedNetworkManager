/**
 * Minimal zip reader (diagnostics Task 1).
 *
 * Parses OPNsense capture archives (`packet_capture/archive` zips the job's
 * per-interface pcaps with Python's zipfile) without any npm dependency:
 * node:zlib + a manual End Of Central Directory / central-directory parse,
 * per the plan's "no new dependencies" constraint.
 *
 * Scope decisions:
 *   - compression method 0 (stored) and 8 (deflate, via inflateRawSync) only;
 *     anything else → ZipError naming the method number
 *   - central-directory sizes are authoritative — writers that set the local
 *     header sizes to zero (data descriptor, flag bit 3) still read correctly
 *   - CRC32 is NOT verified (documented limitation; inflateRawSync detects
 *     corrupt deflate streams, and the pcap consumer re-parses the data)
 *   - zip64, multi-disk, and encrypted archives → ZipError (OPNsense never
 *     produces them; failing loudly beats silently misparsing)
 *   - entry names decoded as UTF-8 (ASCII names are identical either way)
 *
 * Every failure mode — bad signatures, truncation, out-of-bounds offsets —
 * surfaces as ZipError with a clear message; no raw RangeError leaks.
 */

import { inflateRawSync } from 'node:zlib'

const SIG_EOCD = 0x06054b50 // PK\x05\x06
const SIG_CD = 0x02014b50 // PK\x01\x02
const SIG_LFH = 0x04034b50 // PK\x03\x04
const MAX_COMMENT = 0xffff

export class ZipError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'ZipError'
  }
}

export function readZipEntries(bytes: Buffer): { name: string; data: Buffer }[] {
  try {
    return parse(bytes)
  } catch (err) {
    if (err instanceof ZipError) throw err
    // Any RangeError etc. from a malformed structure → typed error, never a crash.
    throw new ZipError(`corrupt zip: ${err instanceof Error ? err.message : String(err)}`)
  }
}

function parse(bytes: Buffer): { name: string; data: Buffer }[] {
  if (bytes.length < 22) {
    throw new ZipError('not a zip file (buffer too short for an end-of-central-directory record)')
  }

  // Locate the EOCD by scanning backwards (a comment may trail it).
  let eocd = -1
  const minStart = Math.max(0, bytes.length - 22 - MAX_COMMENT)
  for (let i = bytes.length - 22; i >= minStart; i--) {
    if (bytes.readUInt32LE(i) === SIG_EOCD) {
      eocd = i
      break
    }
  }
  if (eocd < 0) {
    throw new ZipError('not a zip file (no end-of-central-directory record found)')
  }

  const commentLen = bytes.readUInt16LE(eocd + 20)
  if (eocd + 22 + commentLen > bytes.length) {
    throw new ZipError('corrupt zip: end-of-central-directory record extends past the buffer')
  }

  const entriesOnDisk = bytes.readUInt16LE(eocd + 8)
  const totalEntries = bytes.readUInt16LE(eocd + 10)
  const cdSize = bytes.readUInt32LE(eocd + 12)
  const cdOffset = bytes.readUInt32LE(eocd + 16)

  if (totalEntries === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
    throw new ZipError('zip64 archives are not supported')
  }
  if (entriesOnDisk !== totalEntries) {
    throw new ZipError(
      `multi-disk zip archives are not supported (entry count mismatch ${entriesOnDisk}/${totalEntries})`,
    )
  }
  if (cdOffset + cdSize > eocd) {
    throw new ZipError('corrupt zip: central directory extends past the end-of-central-directory record')
  }

  const entries: { name: string; data: Buffer }[] = []
  let p = cdOffset
  for (let n = 0; n < totalEntries; n++) {
    if (p + 46 > bytes.length) {
      throw new ZipError(`corrupt zip: truncated central directory entry ${n}`)
    }
    if (bytes.readUInt32LE(p) !== SIG_CD) {
      throw new ZipError(`corrupt zip: bad central directory signature at entry ${n}`)
    }
    const flags = bytes.readUInt16LE(p + 8)
    const method = bytes.readUInt16LE(p + 10)
    const compSize = bytes.readUInt32LE(p + 20)
    const nameLen = bytes.readUInt16LE(p + 28)
    const extraLen = bytes.readUInt16LE(p + 30)
    const commentLen2 = bytes.readUInt16LE(p + 32)
    const localOffset = bytes.readUInt32LE(p + 42)
    if (p + 46 + nameLen > bytes.length) {
      throw new ZipError(`corrupt zip: truncated entry name at entry ${n}`)
    }
    const name = bytes.toString('utf8', p + 46, p + 46 + nameLen)

    if (flags & 0x1) {
      throw new ZipError(`encrypted zip entries are not supported ('${name}')`)
    }

    // The LOCAL header governs the data layout; the central directory's
    // compSize is authoritative (data-descriptor writers zero the local sizes).
    if (localOffset + 30 > bytes.length) {
      throw new ZipError(`corrupt zip: local file header out of bounds for '${name}'`)
    }
    if (bytes.readUInt32LE(localOffset) !== SIG_LFH) {
      throw new ZipError(`corrupt zip: bad local file header signature for '${name}'`)
    }
    const localNameLen = bytes.readUInt16LE(localOffset + 26)
    const localExtraLen = bytes.readUInt16LE(localOffset + 28)
    const dataStart = localOffset + 30 + localNameLen + localExtraLen
    if (dataStart + compSize > bytes.length) {
      throw new ZipError(`corrupt zip: entry data out of bounds for '${name}'`)
    }
    const raw = bytes.subarray(dataStart, dataStart + compSize)

    let data: Buffer
    if (method === 0) {
      data = Buffer.from(raw) // copy — stored entries alias the input buffer
    } else if (method === 8) {
      try {
        data = inflateRawSync(raw)
      } catch {
        throw new ZipError(`corrupt zip: deflate stream corrupted in '${name}'`)
      }
    } else {
      throw new ZipError(`unsupported compression method ${method} for '${name}'`)
    }

    entries.push({ name, data })
    p += 46 + nameLen + extraLen + commentLen2
  }
  return entries
}