/**
 * Tests for the pcap summarizer (diagnostics Task 1).
 *
 * Fixtures are hand-built pcap files: a 24-byte global header + 16-byte
 * record headers + synthetic Ethernet/VLAN/SLL/NULL/RAW-IP frames. No
 * external fixture files, no new dependencies.
 *
 * topTalkers semantics MIRROR plugins/generic-ssh/src/diagnostics/parsers.ts
 * exactly: the SOURCE IP of each IP packet is counted once (+1 per packet),
 * sorted by count desc then key asc (localeCompare), top 5. NOTE: the plan's
 * prose says "an IP counts once per packet whether src or dst" — generic-ssh
 * counts src only ("Talkers = source IPs of IP/IP6 lines"), and the task
 * instructions say to match generic-ssh where they differ. Deviation noted
 * in the task report.
 *
 * Protocol buckets are the plan's explicit four: tcp/udp/icmp (IPv4 proto
 * 6/17/1) and tcp/udp/icmp6 (IPv6 next headers 6/17/58). Packets with other
 * protocol numbers count toward packetCount/byteCount/topTalkers but get no
 * protocol bucket (generic-ssh's 'arp'/'other' fallback buckets are NOT
 * mirrored — the plan enumerates exactly these four).
 */

import { summarizePcap } from './pcapSummary';

// --- frame builders ---------------------------------------------------------------------------

/** IPv4 header (20 bytes, IHL 5) + payload. src/dst as 4-byte arrays. */
function ipv4Packet(src: number[], dst: number[], proto: number, payloadLen = 8): Buffer {
  const b = Buffer.alloc(20 + payloadLen)
  b[0] = 0x45 // version 4, IHL 5
  b.writeUInt16BE(20 + payloadLen, 2) // total length
  b.writeUInt16BE(0x1234, 4) // id
  b[8] = 64 // ttl
  b[9] = proto
  b.writeUInt16BE(0, 10) // checksum — parser ignores
  Buffer.from(src).copy(b, 12)
  Buffer.from(dst).copy(b, 16)
  return b
}

/** IPv6 header (40 bytes) + payload. src/dst as 16-byte arrays. */
function ipv6Packet(src: number[], dst: number[], nextHeader: number, payloadLen = 8): Buffer {
  const b = Buffer.alloc(40 + payloadLen)
  b[0] = 0x60 // version 6
  b.writeUInt16BE(payloadLen, 4) // payload length — parser ignores
  b[6] = nextHeader
  b[7] = 64 // hop limit
  Buffer.from(src).copy(b, 8)
  Buffer.from(dst).copy(b, 24)
  return b
}

const v4 = (ip: string): number[] => ip.split('.').map(Number)

function ethFrame(ethertype: number, payload: Buffer): Buffer {
  const h = Buffer.alloc(14)
  h.set([0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55], 0)
  h.writeUInt16BE(ethertype, 12)
  return Buffer.concat([h, payload])
}

/** 802.1Q-tagged frame: [eth hdr: tpid][TCI][inner ethertype][payload]. */
function vlanFrame(tpid: number, innerEthertype: number, payload: Buffer, vlanId = 100): Buffer {
  const tci = Buffer.alloc(2)
  tci.writeUInt16BE(0x0064 | (vlanId & 0x0fff), 0)
  const next = Buffer.alloc(2)
  next.writeUInt16BE(innerEthertype, 0)
  return ethFrame(tpid, Buffer.concat([tci, next, payload]))
}

/** Linux cooked capture (DLT_LINUX_SLL): 16-byte header, ethertype at offset 14. */
function sllFrame(ethertype: number, payload: Buffer): Buffer {
  const h = Buffer.alloc(16)
  h.writeUInt16BE(ethertype, 14)
  return Buffer.concat([h, payload])
}

/** DLT_NULL: 4-byte address family (file endianness) + IP packet. */
function nullFrame(af: number, payload: Buffer, bigEndian: boolean): Buffer {
  const h = Buffer.alloc(4)
  if (bigEndian) h.writeUInt32BE(af, 0)
  else h.writeUInt32LE(af, 0)
  return Buffer.concat([h, payload])
}

// --- pcap file builders ------------------------------------------------------------------------

interface PcapOpts {
  bigEndian?: boolean
  nano?: boolean
  versionMajor?: number
  versionMinor?: number
}

/** 24-byte global header + the given (already-framed) records. */
function pcapFile(linktype: number, records: Buffer[], opts: PcapOpts = {}): Buffer {
  const be = opts.bigEndian ?? false
  const w16 = (buf: Buffer, val: number, off: number): void => {
    if (be) buf.writeUInt16BE(val, off)
    else buf.writeUInt16LE(val, off)
  }
  const w32 = (buf: Buffer, val: number, off: number): void => {
    if (be) buf.writeUInt32BE(val, off)
    else buf.writeUInt32LE(val, off)
  }
  const h = Buffer.alloc(24)
  w32(h, opts.nano ? 0xa1b23c4d : 0xa1b2c3d4, 0)
  w16(h, opts.versionMajor ?? 2, 4)
  w16(h, opts.versionMinor ?? 0, 6)
  w32(h, 0, 8) // thiszone
  w32(h, 0, 12) // sigfigs
  w32(h, 65535, 16) // snaplen
  w32(h, linktype, 20)
  return Buffer.concat([h, ...records])
}

/** 16-byte record header (timestamps zeroed — parser ignores them) + frame. */
function rec(frame: Buffer, opts: { caplen?: number; wireLen?: number; bigEndian?: boolean } = {}): Buffer {
  const be = opts.bigEndian ?? false
  const h = Buffer.alloc(16)
  const caplen = opts.caplen ?? frame.length
  const wire = opts.wireLen ?? frame.length
  if (be) {
    h.writeUInt32BE(caplen, 8)
    h.writeUInt32BE(wire, 12)
  } else {
    h.writeUInt32LE(caplen, 8)
    h.writeUInt32LE(wire, 12)
  }
  return Buffer.concat([h, frame])
}

// --- tests --------------------------------------------------------------------------------------

describe('summarizePcap — IPv4 over Ethernet', () => {
  const tcp = ethFrame(0x0800, ipv4Packet(v4('10.0.0.1'), v4('10.0.0.2'), 6, 20))
  const udp = ethFrame(0x0800, ipv4Packet(v4('10.0.0.1'), v4('10.0.0.2'), 17, 8))
  const icmp = ethFrame(0x0800, ipv4Packet(v4('10.0.0.3'), v4('10.0.0.1'), 1, 12))
  const frames = [tcp, udp, icmp]
  const expectedBytes = frames.reduce((s, f) => s + f.length, 0)

  it('counts packets, bytes, src-only talkers, and protocol buckets', () => {
    const s = summarizePcap(pcapFile(1, frames.map((f) => rec(f))))
    expect(s.packetCount).toBe(3)
    expect(s.byteCount).toBe(expectedBytes)
    // generic-ssh mirror: SOURCE IPs only, +1 per packet (dst not counted).
    expect(s.topTalkers).toEqual([
      { ip: '10.0.0.1', count: 2 },
      { ip: '10.0.0.3', count: 1 },
    ])
    // all counts 1 → sorted by proto asc (localeCompare): icmp, tcp, udp
    expect(s.protocols).toEqual([
      { proto: 'icmp', count: 1 },
      { proto: 'tcp', count: 1 },
      { proto: 'udp', count: 1 },
    ])
  })

  it('produces the identical summary for a big-endian file', () => {
    const s = summarizePcap(pcapFile(1, frames.map((f) => rec(f, { bigEndian: true })), { bigEndian: true }))
    expect(s.packetCount).toBe(3)
    expect(s.byteCount).toBe(expectedBytes)
    expect(s.topTalkers).toEqual([
      { ip: '10.0.0.1', count: 2 },
      { ip: '10.0.0.3', count: 1 },
    ])
    expect(s.protocols).toEqual([
      { proto: 'icmp', count: 1 },
      { proto: 'tcp', count: 1 },
      { proto: 'udp', count: 1 },
    ])
  })

  it('accepts nanosecond magic (timestamps ignored)', () => {
    const s = summarizePcap(pcapFile(1, frames.map((f) => rec(f)), { nano: true }))
    expect(s.packetCount).toBe(3)
    expect(s.topTalkers).toEqual([
      { ip: '10.0.0.1', count: 2 },
      { ip: '10.0.0.3', count: 1 },
    ])
  })

  it('accepts version 2.5 (any 2.x minor)', () => {
    const s = summarizePcap(pcapFile(1, [rec(tcp)], { versionMinor: 5 }))
    expect(s.packetCount).toBe(1)
  })

  it('counts byteCount from caplen, not the wire length', () => {
    // A truncated capture: 54 bytes captured of a 1500-byte wire frame.
    const partial = tcp.subarray(0, 54)
    const s = summarizePcap(pcapFile(1, [rec(partial, { wireLen: 1500 })]))
    expect(s.packetCount).toBe(1)
    expect(s.byteCount).toBe(54)
  })
})

describe('summarizePcap — linktypes', () => {
  it('parses 802.1Q VLAN-tagged frames (0x8100 and 0x88a8)', () => {
    const a = vlanFrame(0x8100, 0x0800, ipv4Packet(v4('10.0.0.9'), v4('10.0.0.8'), 6))
    const b = vlanFrame(0x88a8, 0x0800, ipv4Packet(v4('10.0.0.9'), v4('10.0.0.8'), 17))
    const s = summarizePcap(pcapFile(1, [rec(a), rec(b)]))
    expect(s.packetCount).toBe(2)
    expect(s.topTalkers).toEqual([{ ip: '10.0.0.9', count: 2 }])
    expect(s.protocols).toEqual([
      { proto: 'tcp', count: 1 },
      { proto: 'udp', count: 1 },
    ])
  })

  it('peels QinQ (double-tagged) frames', () => {
    const ethertype = (v: number): Buffer => {
      const b = Buffer.alloc(2)
      b.writeUInt16BE(v, 0)
      return b
    }
    const tci = Buffer.alloc(2)
    // [eth 0x8100][TCI][0x88a8][TCI][0x0800][IPv4]
    const outer = ethFrame(
      0x8100,
      Buffer.concat([
        tci,
        ethertype(0x88a8),
        tci,
        ethertype(0x0800),
        ipv4Packet(v4('10.9.9.9'), v4('10.8.8.8'), 6),
      ]),
    )
    const s = summarizePcap(pcapFile(1, [rec(outer)]))
    expect(s.packetCount).toBe(1)
    expect(s.protocols).toEqual([{ proto: 'tcp', count: 1 }])
    expect(s.topTalkers).toEqual([{ ip: '10.9.9.9', count: 1 }])
  })

  it('does not read past a runt VLAN-tagged record truncated at the buffer boundary', () => {
    // [eth hdr: 0x8100][TCI …] with NO inner ethertype — the peel step must
    // stop at the record boundary instead of reading past it. The record is
    // the last in the file, so an unbounded peel read runs off the buffer end
    // (snaplen-truncated captures on VLAN interfaces hit exactly this shape).
    for (const tail of [2, 3]) {
      const runt = ethFrame(0x8100, Buffer.alloc(tail, 0x64))
      const pcap = pcapFile(1, [rec(runt)]) // record ends exactly at the buffer end
      expect(() => summarizePcap(pcap)).not.toThrow()
      const s = summarizePcap(pcap)
      expect(s.packetCount).toBe(1)
      expect(s.byteCount).toBe(runt.length)
      expect(s.topTalkers).toEqual([])
      expect(s.protocols).toEqual([])
    }
  })

  it('counts a runt VLAN record without attributing it and still parses the next record', () => {
    // Mid-buffer variant: the runt record's peel must not consume the next
    // record's header bytes as an ethertype.
    const runt = ethFrame(0x8100, Buffer.from([0x00, 0x64])) // no inner ethertype
    const good = ethFrame(0x0800, ipv4Packet(v4('10.0.0.7'), v4('10.0.0.8'), 6))
    const s = summarizePcap(pcapFile(1, [rec(runt), rec(good)]))
    expect(s.packetCount).toBe(2)
    expect(s.byteCount).toBe(runt.length + good.length)
    expect(s.topTalkers).toEqual([{ ip: '10.0.0.7', count: 1 }])
    expect(s.protocols).toEqual([{ proto: 'tcp', count: 1 }])
  })

  it('parses RAW IP frames (linktype 12), v4 and v6', () => {
    const v4f = ipv4Packet(v4('172.16.0.1'), v4('172.16.0.2'), 17)
    const v6f = ipv6Packet(
      [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
      [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3],
      58,
    )
    const s = summarizePcap(pcapFile(12, [rec(v4f), rec(v6f)]))
    expect(s.packetCount).toBe(2)
    expect(s.topTalkers).toEqual([
      { ip: '172.16.0.1', count: 1 },
      { ip: '2001:db8::2', count: 1 },
    ])
    expect(s.protocols).toEqual([
      { proto: 'icmp6', count: 1 },
      { proto: 'udp', count: 1 },
    ])
  })

  it('parses Linux SLL frames (linktype 113, ethertype at offset 14)', () => {
    const s = summarizePcap(pcapFile(113, [rec(sllFrame(0x0800, ipv4Packet(v4('10.1.1.1'), v4('10.1.1.2'), 6)))]))
    expect(s.packetCount).toBe(1)
    expect(s.topTalkers).toEqual([{ ip: '10.1.1.1', count: 1 }])
    expect(s.protocols).toEqual([{ proto: 'tcp', count: 1 }])
  })

  it('parses NULL/loopback frames (linktype 0): AF_INET=2 → v4, AF_INET6=28 → v6', () => {
    const v4f = nullFrame(2, ipv4Packet(v4('127.0.0.1'), v4('127.0.0.1'), 6), false)
    const v6f = nullFrame(
      28,
      ipv6Packet(
        [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
        58,
      ),
      false,
    )
    const s = summarizePcap(pcapFile(0, [rec(v4f), rec(v6f)]))
    expect(s.packetCount).toBe(2)
    expect(s.topTalkers).toEqual([
      { ip: '127.0.0.1', count: 1 },
      { ip: 'fe80::1', count: 1 },
    ])
    expect(s.protocols).toEqual([
      { proto: 'icmp6', count: 1 },
      { proto: 'tcp', count: 1 },
    ])
  })

  it('reads the NULL address family in the file endianness (BE file)', () => {
    const ip = ipv6Packet(
      [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9],
      [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 10],
      17,
    )
    const s = summarizePcap(pcapFile(0, [rec(nullFrame(28, ip, true), { bigEndian: true })], { bigEndian: true, nano: true }))
    expect(s.packetCount).toBe(1)
    expect(s.topTalkers).toEqual([{ ip: '2001:db8::9', count: 1 }])
    expect(s.protocols).toEqual([{ proto: 'udp', count: 1 }])
  })

  it('degrades honestly for unknown linktypes: counts packets/bytes, empty summaries', () => {
    const frame = ethFrame(0x0800, ipv4Packet(v4('10.0.0.1'), v4('10.0.0.2'), 6))
    const s = summarizePcap(pcapFile(144, [rec(frame), rec(frame)]))
    expect(s.packetCount).toBe(2)
    expect(s.byteCount).toBe(frame.length * 2)
    expect(s.topTalkers).toEqual([])
    expect(s.protocols).toEqual([])
  })
})

describe('summarizePcap — IPv6 protocol buckets and address formatting', () => {
  const v6 = (src: number[]): Buffer =>
    ethFrame(
      0x86dd,
      ipv6Packet(src, [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 6),
    )

  it('buckets IPv6 next headers 6/17/58 as tcp/udp/icmp6', () => {
    const mk = (nh: number): Buffer =>
      ethFrame(
        0x86dd,
        ipv6Packet(
          [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, nh, 1],
          [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
          nh,
        ),
      )
    const s = summarizePcap(pcapFile(1, [rec(mk(6)), rec(mk(17)), rec(mk(58))]))
    expect(s.protocols).toEqual([
      { proto: 'icmp6', count: 1 },
      { proto: 'tcp', count: 1 },
      { proto: 'udp', count: 1 },
    ])
    expect(s.packetCount).toBe(3)
  })

  it('gives extension-header packets (nh 44) no protocol bucket but counts them', () => {
    const frag = ethFrame(
      0x86dd,
      ipv6Packet(
        [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5],
        [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        44,
      ),
    )
    const s = summarizePcap(pcapFile(1, [rec(frag)]))
    expect(s.packetCount).toBe(1)
    expect(s.byteCount).toBe(frag.length)
    expect(s.protocols).toEqual([])
    expect(s.topTalkers).toEqual([{ ip: '2001:db8::5', count: 1 }])
  })

  it.each<[string, number[]]>([
    ['2001:db8::1', [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]],
    ['::', [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]],
    // Longest zero run wins over an earlier, shorter run (RFC 5952 §4.2.3).
    ['2001:db8:0:1::1', [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1]],
    ['fe80::1', [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]],
  ])('formats the source address %s (RFC 5952-style, lowercase, longest zero run)', (expected, srcBytes) => {
    const s = summarizePcap(pcapFile(1, [rec(v6(srcBytes))]))
    expect(s.topTalkers).toEqual([{ ip: expected, count: 1 }])
  })
})

describe('summarizePcap — counting rules and degradation', () => {
  it('counts packets with unparseable payloads (no talker/proto)', () => {
    const junk = ethFrame(0x0800, Buffer.alloc(10, 0xaa)) // version nibble ≠ 4
    const wrongVersion = ethFrame(0x0800, Buffer.from([0x50, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])) // version 5
    const shortIp = ethFrame(0x0800, ipv4Packet(v4('10.0.0.1'), v4('10.0.0.2'), 6).subarray(0, 10)) // truncated header
    const s = summarizePcap(pcapFile(1, [rec(junk), rec(wrongVersion), rec(shortIp)]))
    expect(s.packetCount).toBe(3)
    expect(s.byteCount).toBe(junk.length + wrongVersion.length + shortIp.length)
    expect(s.topTalkers).toEqual([])
    expect(s.protocols).toEqual([])
  })

  it('counts ARP frames without endpoint attribution', () => {
    const arp = ethFrame(0x0806, Buffer.alloc(28, 0x11))
    const s = summarizePcap(pcapFile(1, [rec(arp)]))
    expect(s.packetCount).toBe(1)
    expect(s.topTalkers).toEqual([])
    expect(s.protocols).toEqual([])
  })

  it('gives non-mapped IPv4 protocols (GRE, proto 47) no protocol bucket', () => {
    const gre = ethFrame(0x0800, ipv4Packet(v4('10.0.0.1'), v4('10.0.0.2'), 47))
    const s = summarizePcap(pcapFile(1, [rec(gre)]))
    expect(s.packetCount).toBe(1)
    expect(s.protocols).toEqual([])
    expect(s.topTalkers).toEqual([{ ip: '10.0.0.1', count: 1 }])
  })

  it('counts zero-caplen records as packets', () => {
    const s = summarizePcap(pcapFile(1, [rec(Buffer.alloc(0), { caplen: 0, wireLen: 0 })]))
    expect(s.packetCount).toBe(1)
    expect(s.byteCount).toBe(0)
    expect(s.topTalkers).toEqual([])
  })

  it('stops at the first truncated record and returns what was parsed', () => {
    const f1 = ethFrame(0x0800, ipv4Packet(v4('10.0.0.1'), v4('10.0.0.2'), 6))
    const f2 = ethFrame(0x0800, ipv4Packet(v4('10.0.0.3'), v4('10.0.0.4'), 17))
    const f3 = ethFrame(0x0800, ipv4Packet(v4('10.0.0.5'), v4('10.0.0.6'), 1))
    // Third record claims 200 captured bytes but only 30 are present.
    const pcap = pcapFile(1, [rec(f1), rec(f2), rec(f3.subarray(0, 30), { caplen: 200 })])
    const s = summarizePcap(pcap)
    expect(s.packetCount).toBe(2)
    expect(s.byteCount).toBe(f1.length + f2.length)
    expect(s.topTalkers).toEqual([
      { ip: '10.0.0.1', count: 1 },
      { ip: '10.0.0.3', count: 1 },
    ])
  })

  it('stops cleanly on a dangling record header (< 16 bytes)', () => {
    const f1 = ethFrame(0x0800, ipv4Packet(v4('10.0.0.1'), v4('10.0.0.2'), 6))
    const pcap = Buffer.concat([pcapFile(1, [rec(f1)]), Buffer.alloc(8)])
    const s = summarizePcap(pcap)
    expect(s.packetCount).toBe(1)
    expect(s.byteCount).toBe(f1.length)
  })

  it('caps topTalkers at 5, sorted by count desc', () => {
    const frames: Buffer[] = []
    for (let i = 1; i <= 7; i++) {
      for (let n = 0; n < 8 - i; n++) {
        frames.push(ethFrame(0x0800, ipv4Packet(v4(`10.0.0.${i}`), v4('10.0.0.99'), 6)))
      }
    }
    const s = summarizePcap(pcapFile(1, frames.map((f) => rec(f))))
    expect(s.packetCount).toBe(28)
    expect(s.topTalkers).toEqual([
      { ip: '10.0.0.1', count: 7 },
      { ip: '10.0.0.2', count: 6 },
      { ip: '10.0.0.3', count: 5 },
      { ip: '10.0.0.4', count: 4 },
      { ip: '10.0.0.5', count: 3 },
    ])
  })

  it('breaks count ties by IP ascending via localeCompare (generic-ssh ordering, incl. lexicographic quirk)', () => {
    const a = ethFrame(0x0800, ipv4Packet(v4('10.0.0.2'), v4('10.0.0.99'), 6))
    const b = ethFrame(0x0800, ipv4Packet(v4('10.0.0.10'), v4('10.0.0.99'), 6))
    const s = summarizePcap(pcapFile(1, [rec(a), rec(b)]))
    // generic-ssh sorts with localeCompare — '10.0.0.10' < '10.0.0.2' lexicographically.
    expect(s.topTalkers).toEqual([
      { ip: '10.0.0.10', count: 1 },
      { ip: '10.0.0.2', count: 1 },
    ])
  })

  it('returns zeros for a header-only pcap', () => {
    const s = summarizePcap(pcapFile(1, []))
    expect(s).toEqual({ packetCount: 0, byteCount: 0, topTalkers: [], protocols: [] })
  })
})

describe('summarizePcap — header errors (thrown; capture.ts maps to a typed error)', () => {
  it('throws on a bad magic', () => {
    const bad = Buffer.alloc(24)
    bad.writeUInt32LE(0xdeadbeef, 0)
    expect(() => summarizePcap(bad)).toThrow(/magic/)
  })

  it('throws on unsupported versions (1.0, 3.0)', () => {
    expect(() => summarizePcap(pcapFile(1, [], { versionMajor: 1 }))).toThrow(/version/)
    expect(() => summarizePcap(pcapFile(1, [], { versionMajor: 3 }))).toThrow(/version/)
  })

  it('throws on a buffer shorter than the 24-byte global header', () => {
    expect(() => summarizePcap(Buffer.alloc(10))).toThrow(/24-byte|header/)
  })
})