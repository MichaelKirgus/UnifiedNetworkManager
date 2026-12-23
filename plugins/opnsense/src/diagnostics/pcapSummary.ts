/**
 * Pcap summarizer (diagnostics Task 1).
 *
 * Pure parser for the per-interface pcap files OPNsense writes during a
 * packet capture (references/scripts_interfaces_capture.py shells out to
 * tcpdump). No dependencies beyond Buffer; no device calls.
 *
 * Supported (honest scope, per the plan):
 *   - magic 0xa1b2c3d4 / 0xd4c3b2a1 (µs) and 0xa1b23c4d / 0x4d3cb2a1 (ns),
 *     either byte order; timestamps are ignored
 *   - version 2.x only — any other version throws (capture.ts maps the
 *     throw to a typed error); malformed headers throw too
 *   - linktypes: 0 (NULL/loopback, AF_INET=2 / AF_INET6=28 in file byte
 *     order), 1 (Ethernet, incl. 802.1Q 0x8100 and QinQ 0x88a8 peeling),
 *     12 (RAW IP), 113 (Linux SLL). Unknown linktypes still count
 *     packets/bytes but leave topTalkers/protocols empty — honest
 *     degradation, never a wrong answer.
 *   - records: 16-byte header + caplen bytes. Parsing STOPS at the first
 *     malformed/truncated record and returns what was parsed (a truncated
 *     capture still yields a usable summary; no mid-stream throw).
 *   - protocol buckets (the plan's explicit four): IPv4 proto 6→tcp,
 *     17→udp, 1→icmp; IPv6 next headers 6→tcp, 17→udp, 58→icmp6. Packets
 *     with other protocol numbers (ARP, GRE, extension headers, …) count
 *     toward packetCount/byteCount/topTalkers but get no bucket — generic-ssh's
 *     'arp'/'other' fallback buckets are deliberately NOT mirrored.
 *   - byteCount = Σ caplen over counted records (what tcpdump actually
 *     captured, not the wire length).
 *
 * topTalkers MIRRORS plugins/generic-ssh/src/diagnostics/parsers.ts
 * (parseTcpdumpTextOutput) exactly: the SOURCE ip of each IP packet counts
 * +1 per packet (the destination is NOT counted), entries sort by count
 * desc then by key asc via localeCompare, and the result is sliced to the
 * top 5. NOTE: the task brief's prose says "an IP counts once per packet
 * whether src or dst" — generic-ssh counts src only, and the brief instructs
 * matching generic-ssh where they differ; the deviation is flagged in the
 * task report. (protocols use the same sort; the slice(0, 5) is a no-op
 * because at most four distinct buckets can exist — kept to mirror
 * generic-ssh's shape.)
 *
 * IPv6 addresses are formatted RFC 5952-style: lowercase, leading zeros
 * stripped, longest run of ≥2 zero groups compressed to '::' (leftmost run
 * wins ties; a single zero group is never compressed).
 */

export interface PcapSummary {
  packetCount: number
  byteCount: number
  topTalkers: { ip: string; count: number }[]
  protocols: { proto: string; count: number }[]
}

/** What a frame yielded: the source IP, plus a protocol bucket when mapped. */
interface FrameInfo {
  src: string
  proto: string | null
}

const V4_PROTO: Record<number, string> = { 1: 'icmp', 6: 'tcp', 17: 'udp' }
const V6_PROTO: Record<number, string> = { 6: 'tcp', 17: 'udp', 58: 'icmp6' }
const VLAN_TPIDS = new Set([0x8100, 0x88a8])

export function summarizePcap(bytes: Buffer): PcapSummary {
  if (bytes.length < 24) {
    throw new Error('pcap: buffer shorter than the 24-byte global header')
  }

  const magic = bytes.readUInt32LE(0)
  let bigEndian: boolean
  switch (magic) {
    case 0xa1b2c3d4: // µs, little-endian file
    case 0xa1b23c4d: // ns, little-endian file
      bigEndian = false
      break
    case 0xd4c3b2a1: // µs, big-endian file
    case 0x4d3cb2a1: // ns, big-endian file
      bigEndian = true
      break
    default:
      throw new Error(
        `pcap: bad magic 0x${magic.toString(16).padStart(8, '0')} (not a pcap file)`,
      )
  }

  const r16 = (o: number): number => (bigEndian ? bytes.readUInt16BE(o) : bytes.readUInt16LE(o))
  const r32 = (o: number): number => (bigEndian ? bytes.readUInt32BE(o) : bytes.readUInt32LE(o))

  const major = r16(4)
  const minor = r16(6)
  if (major !== 2) {
    throw new Error(`pcap: unsupported version ${major}.${minor} (only 2.x supported)`)
  }
  const linktype = r32(20)

  const talkers = new Map<string, number>()
  const protos = new Map<string, number>()
  let packetCount = 0
  let byteCount = 0

  let off = 24
  while (off + 16 <= bytes.length) {
    const caplen = r32(off + 8)
    if (off + 16 + caplen > bytes.length) break // truncated record — keep what we have
    const start = off + 16
    const end = start + caplen

    packetCount++
    byteCount += caplen

    const info = parseFrame(bytes, start, end, linktype, bigEndian)
    if (info) {
      talkers.set(info.src, (talkers.get(info.src) ?? 0) + 1)
      if (info.proto) protos.set(info.proto, (protos.get(info.proto) ?? 0) + 1)
    }
    off = end
  }

  const topTalkers = [...talkers.entries()]
    .map(([ip, count]) => ({ ip, count }))
    .sort((a, b) => b.count - a.count || a.ip.localeCompare(b.ip))
    .slice(0, 5)
  const protocols = [...protos.entries()]
    .map(([proto, count]) => ({ proto, count }))
    .sort((a, b) => b.count - a.count || a.proto.localeCompare(b.proto))
    .slice(0, 5) // no-op with ≤4 buckets; mirrors generic-ssh's shape

  return { packetCount, byteCount, topTalkers, protocols }
}

function parseFrame(
  bytes: Buffer,
  start: number,
  end: number,
  linktype: number,
  bigEndian: boolean,
): FrameInfo | null {
  switch (linktype) {
    case 0: {
      // DLT_NULL: 4-byte address family in the FILE's byte order, then the IP packet.
      if (end - start < 4) return null
      const af = bigEndian ? bytes.readUInt32BE(start) : bytes.readUInt32LE(start)
      const ip = start + 4
      if (af === 2) return parseIpv4(bytes, ip, end)
      if (af === 28) return parseIpv6(bytes, ip, end) // AF_INET6
      return null
    }
    case 1: {
      // Ethernet II, peeling 802.1Q (0x8100) and QinQ/service (0x88a8) tags.
      let off = start + 12
      if (end - off < 2) return null
      let ethertype = bytes.readUInt16BE(off)
      // Each peel step consumes TCI (2) + the next ethertype (2), so require 6
      // bytes from the current ethertype position: the follow-up read must stay
      // inside the record. A runt VLAN frame (snaplen truncation, truncated
      // final record) then falls through unattributed instead of reading past
      // the record/buffer (RangeError) or consuming the next record's bytes.
      while (VLAN_TPIDS.has(ethertype) && end - off >= 6) {
        off += 4 // TCI (2) + next ethertype (2)
        ethertype = bytes.readUInt16BE(off)
      }
      const ip = off + 2
      if (ethertype === 0x0800) return parseIpv4(bytes, ip, end)
      if (ethertype === 0x86dd) return parseIpv6(bytes, ip, end)
      return null
    }
    case 12: {
      // RAW IP: the IP header starts at offset 0.
      if (end - start < 1) return null
      const version = bytes[start] >> 4
      if (version === 4) return parseIpv4(bytes, start, end)
      if (version === 6) return parseIpv6(bytes, start, end)
      return null
    }
    case 113: {
      // Linux SLL (cooked capture): 16-byte header, ethertype at offset 14.
      if (end - start < 16) return null
      const ethertype = bytes.readUInt16BE(start + 14)
      const ip = start + 16
      if (ethertype === 0x0800) return parseIpv4(bytes, ip, end)
      if (ethertype === 0x86dd) return parseIpv6(bytes, ip, end)
      return null
    }
    default:
      return null // unknown linktype — counted, but no endpoint attribution
  }
}

function parseIpv4(bytes: Buffer, start: number, end: number): FrameInfo | null {
  if (end - start < 20) return null
  const vi = bytes[start]
  if ((vi >> 4) !== 4) return null
  const hdrLen = (vi & 0x0f) * 4
  if (hdrLen < 20 || start + hdrLen > end) return null
  const src = `${bytes[start + 12]}.${bytes[start + 13]}.${bytes[start + 14]}.${bytes[start + 15]}`
  return { src, proto: V4_PROTO[bytes[start + 9]] ?? null }
}

function parseIpv6(bytes: Buffer, start: number, end: number): FrameInfo | null {
  if (end - start < 40) return null
  if ((bytes[start] >> 4) !== 6) return null
  const src = formatIpv6(bytes, start + 8)
  return { src, proto: V6_PROTO[bytes[start + 6]] ?? null }
}

/** RFC 5952-style: lowercase, no leading zeros, longest zero run (≥2) → '::'. */
function formatIpv6(bytes: Buffer, off: number): string {
  const groups: string[] = []
  for (let i = 0; i < 8; i++) {
    groups.push(bytes.readUInt16BE(off + i * 2).toString(16))
  }

  // Longest run of ≥2 '0' groups; leftmost run wins ties.
  let bestStart = -1
  let bestLen = 0
  let curStart = -1
  let curLen = 0
  for (let i = 0; i < 8; i++) {
    if (groups[i] === '0') {
      if (curStart === -1) {
        curStart = i
        curLen = 1
      } else {
        curLen++
      }
      if (curLen > bestLen) {
        bestStart = curStart
        bestLen = curLen
      }
    } else {
      curStart = -1
      curLen = 0
    }
  }

  if (bestLen < 2) return groups.join(':')
  const head = groups.slice(0, bestStart).join(':')
  const tail = groups.slice(bestStart + bestLen).join(':')
  return `${head}::${tail}`
}