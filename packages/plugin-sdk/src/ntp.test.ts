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

import dgram from 'dgram';
import dns from 'dns';
import { formatReferenceId, queryNtp } from './ntp';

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

/**
 * Tests for queryNtp's multi-address fallback. Public NTP references are anycast
 * and rotate their A-record set per query, and some members are unreachable from
 * a given network. Querying only the FIRST address made one dead member fail the
 * whole poll (the prod "all NTP references unreachable" alternation), so queryNtp
 * must try every resolved address until one answers.
 *
 * These exercise the real socket path against loopback UDP servers: a silent
 * server (127.0.0.1) forces a timeout, a responding server (127.0.0.2) answers
 * with a recognizable reference id. dns.promises.lookup is mocked to return a
 * controlled, ordered address list.
 */

type AddrInfo = { address: string; family: number };

interface ServerOpts {
  respond: boolean;
  /** Reference-id ASCII tag echoed back when respond is true (max 4 chars). */
  refTag?: string;
  /** When true, reply with a too-short (malformed) datagram instead of a valid one. */
  malformed?: boolean;
}

interface TestServer {
  port: number;
  close(): Promise<void>;
}

/** Builds a minimal valid 48-byte NTP v4 server reply with a non-zero transmit timestamp. */
function buildNtpReply(refTag: string): Buffer {
  const resp = Buffer.alloc(48);
  resp[0] = (0 << 6) | (4 << 3) | 4; // LI=0, VN=4, mode=4 (server)
  resp[1] = 2; // stratum 2
  for (let i = 0; i < 4 && i < refTag.length; i++) {
    resp[12 + i] = refTag.charCodeAt(i) & 0xff;
  }
  // Transmit timestamp (offset 40) must be non-zero or parseNtpResponse rejects it.
  const ntpSeconds = Math.floor(Date.now() / 1000) + 2_208_988_800;
  resp.writeUInt32BE(ntpSeconds, 40);
  return resp;
}

/**
 * Binds a UDP server on (addr, port). port=0 picks an ephemeral port (read it
 * back from the returned .port). respond=false swallows datagrams (the client
 * sees a timeout); otherwise it replies with a valid — or, if malformed, short —
 * packet carrying refTag.
 */
function startUdpServer(addr: string, port: number, opts: ServerOpts): Promise<TestServer> {
  return new Promise((resolve, reject) => {
    const s = dgram.createSocket('udp4');
    s.on('message', (_msg, rinfo) => {
      if (!opts.respond) return;
      const reply = opts.malformed
        ? Buffer.from([0x1b, 0x01])
        : buildNtpReply(opts.refTag ?? 'TEST');
      s.send(reply, rinfo.port, rinfo.address);
    });
    s.once('error', reject);
    s.bind(port, addr, () => {
      const actual = (s.address() as { port: number }).port;
      resolve({
        port: actual,
        close: () =>
          new Promise<void>((res) => {
            s.close(() => res());
          }),
      });
    });
  });
}

/** Replaces dns.promises.lookup with a fixed result (address list or rejection). */
function mockDnsLookup(result: AddrInfo[] | Error): void {
  const spy = jest.spyOn(dns.promises, 'lookup') as unknown as jest.Mock;
  if (result instanceof Error) spy.mockRejectedValue(result);
  else spy.mockResolvedValue(result);
}

describe('queryNtp address fallback', () => {
  afterEach(() => {
    jest.restoreAllMocks();
  });

  it('falls back to a later address when an earlier one is silent', async () => {
    const alive = await startUdpServer('127.0.0.2', 0, { respond: true, refTag: 'LIVE' });
    const silent = await startUdpServer('127.0.0.1', alive.port, { respond: false });
    mockDnsLookup([
      { address: '127.0.0.1', family: 4 }, // silent → burns the full timeout
      { address: '127.0.0.2', family: 4 }, // alive → answers
    ]);
    try {
      const started = Date.now();
      const r = await queryNtp('ntp.fallback.test', alive.port, 600);
      const elapsed = Date.now() - started;
      expect(r.ok).toBe(true);
      expect(r.referenceId).toBe('LIVE');
      // The silent first address must have consumed its timeout before the
      // fallback answered — proves addresses are tried in order, not skipped.
      expect(elapsed).toBeGreaterThanOrEqual(500);
      expect(r.rttMs ?? Infinity).toBeLessThan(300);
    } finally {
      await silent.close();
      await alive.close();
    }
  });

  it('reports every tried address when all of them are silent', async () => {
    const a = await startUdpServer('127.0.0.1', 0, { respond: false });
    const b = await startUdpServer('127.0.0.2', a.port, { respond: false });
    mockDnsLookup([
      { address: '127.0.0.1', family: 4 },
      { address: '127.0.0.2', family: 4 },
    ]);
    try {
      const r = await queryNtp('ntp.dead.test', a.port, 300);
      expect(r.ok).toBe(false);
      expect(r.error).toContain('tried 2 address(es)');
      expect(r.error).toContain('127.0.0.1');
      expect(r.error).toContain('127.0.0.2');
    } finally {
      await a.close();
      await b.close();
    }
  });

  it('skips a malformed reply and falls back to a well-formed one', async () => {
    const malformed = await startUdpServer('127.0.0.1', 0, { respond: true, malformed: true });
    const good = await startUdpServer('127.0.0.2', malformed.port, { respond: true, refTag: 'GOOD' });
    mockDnsLookup([
      { address: '127.0.0.1', family: 4 },
      { address: '127.0.0.2', family: 4 },
    ]);
    try {
      const r = await queryNtp('ntp.malformed.test', malformed.port, 600);
      expect(r.ok).toBe(true);
      expect(r.referenceId).toBe('GOOD');
    } finally {
      await malformed.close();
      await good.close();
    }
  });

  it('queries a literal IP directly without calling DNS', async () => {
    const srv = await startUdpServer('127.0.0.2', 0, { respond: true, refTag: 'LITA' });
    const lookupSpy = jest.spyOn(dns.promises, 'lookup');
    try {
      const r = await queryNtp('127.0.0.2', srv.port, 600);
      expect(r.ok).toBe(true);
      expect(r.referenceId).toBe('LITA');
      expect(lookupSpy).not.toHaveBeenCalled();
    } finally {
      await srv.close();
    }
  });

  it('returns a DNS error when resolution fails', async () => {
    mockDnsLookup(new Error('ENOTFOUND ntp.nxdomain.test'));
    const r = await queryNtp('ntp.nxdomain.test', 123, 300);
    expect(r.ok).toBe(false);
    expect(r.error).toContain('DNS lookup failed');
    expect(r.error).toContain('ENOTFOUND');
  });
});