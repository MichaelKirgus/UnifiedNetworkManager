/**
 * Tests for the packet-capture runner (diagnostics Task 4).
 *
 * runCapture drives the firmware's packet_capture job: set → start → poll
 * search_jobs until the job's tcpdump has exited (row status 'stopped' — how
 * the count-driven stop surfaces) or the window deadline hits → stop →
 * download the device-side ZIP → extract the per-interface .pcap → summarize
 * → remove the job in a finally (R-T2: cleanup never masks the outcome).
 *
 * No appliance, no network: the axios client is faked (frrRest.test.ts /
 * probes.test.ts recipe) with a scripted call sequence; every call is
 * recorded and the exact sequence asserted. Fixtures are hand-built from the
 * firmware references:
 *   - references/PacketCaptureController.php — set/start/stop/remove/search
 *     envelopes; downloadAction streams the archive as application/octet-stream;
 *   - references/scripts_interfaces_capture.py — job rows (settings + id +
 *     status 'running'|'stopped' from capture_pids) and the archive action
 *     (ZIP over <TEMP_DIR><job>* files: one <job>_<intf>.pcap + <job>.json);
 *   - references/mvc_app_models_OPNsense_Diagnostics_PacketCapture.xml — the
 *     settings node fields (Required flags + defaults).
 * The exact live shapes are confirmed in Task 6; until then these are
 * script-derived. Anything unrecognisable must fail loudly (JobError /
 * CaptureValidationError), never a silent empty result.
 *
 * Timing note: the poll interval is fixed at 2000ms, so the multi-poll tests
 * pass a small durationMs — the deadline clips the inter-poll sleep and the
 * tests complete in a few hundred ms of real time instead of 30s.
 */
import { deflateRawSync } from 'node:zlib';
import type { AxiosInstance } from 'axios';
import { runCapture, CaptureValidationError } from './capture';
import { JobError } from './jobs';
import { parsePhpForm } from '../client/http';

const UUID = 'job-uuid-1';
const BASE = '/api/diagnostics/packet_capture';
const SET_PATH = `${BASE}/set/`;
const SEARCH_PATH = `${BASE}/search_jobs/`;
const START_PATH = `${BASE}/start/${UUID}`;
const STOP_PATH = `${BASE}/stop/${UUID}`;
const REMOVE_PATH = `${BASE}/remove/${UUID}`;
const DOWNLOAD_PATH = `${BASE}/download/${UUID}/`;

// --- Fake device ---------------------------------------------------------------------------

interface Body {
  status: number;
  data: unknown;
}

interface Call {
  method: 'get' | 'post';
  path: string;
  body?: unknown;
  /** Per-request axios config (GETs — the download call asserts its bound). */
  config?: Record<string, unknown>;
}

interface DeviceScript {
  create?: Body;
  start?: Body;
  stop?: Body;
  remove?: Body;
  /** search_jobs responses, in order; the last body repeats. */
  search?: Body[];
  searchThrows?: Error;
  download?: Body;
  downloadThrows?: Error;
}

const ok = (data: unknown): Body => ({ status: 200, data });

/** A job row exactly as the firmware's `list` action merges it (settings JSON + id + status). */
function captureRow(status: 'running' | 'stopped'): Record<string, unknown> {
  return {
    interface: 'wan',
    description: '',
    promiscuous: '0',
    fam: 'any',
    protocol_not: '0',
    protocol: 'any',
    host: '10.0.0.1',
    port_not: '0',
    port: '',
    snaplen: '',
    count: '20000',
    id: UUID,
    status,
  };
}

/** The default search_jobs answer: the job already finished (first-poll completion). */
const DEFAULT_SEARCH = [ok({ total: 1, rows: [captureRow('stopped')] })];

function makeDevice(script: DeviceScript = {}) {
  const calls: Call[] = [];
  let searchIndex = 0;
  const client = {
    post: async (path: string, body?: unknown) => {
      // request() form-encodes POST bodies (OPNsense getPost ignores JSON) — decode for assertions.
      calls.push({ method: 'post', path, body: parsePhpForm(String(body ?? '')) });
      if (path === SET_PATH) return script.create ?? ok({ result: 'ok', uuid: UUID });
      if (path === START_PATH) return script.start ?? ok({ status: 'ok' });
      if (path === STOP_PATH) return script.stop ?? ok({ status: 'ok' });
      if (path === REMOVE_PATH) return script.remove ?? ok({ status: 'ok' });
      return { status: 404, data: {} };
    },
    get: async (path: string, config?: Record<string, unknown>) => {
      calls.push({ method: 'get', path, config });
      if (path === SEARCH_PATH) {
        if (script.searchThrows !== undefined) throw script.searchThrows;
        const queue = script.search ?? DEFAULT_SEARCH;
        const body = queue[Math.min(searchIndex, queue.length - 1)];
        searchIndex += 1;
        return body;
      }
      if (path === DOWNLOAD_PATH) {
        if (script.downloadThrows !== undefined) throw script.downloadThrows;
        return script.download ?? ok(new ArrayBuffer(0));
      }
      return { status: 404, data: {} };
    },
  } as unknown as AxiosInstance;
  return { client, calls };
}

type Device = ReturnType<typeof makeDevice>;

const paths = (dev: Device): string[] => dev.calls.map((c) => c.path);
const searchCount = (dev: Device): number => dev.calls.filter((c) => c.path === SEARCH_PATH).length;
const downloadCalls = (dev: Device): Call[] => dev.calls.filter((c) => c.path === DOWNLOAD_PATH);
const setBody = (dev: Device): unknown => dev.calls.find((c) => c.path === SET_PATH)?.body;

// --- Synthetic pcap fixtures (pcapSummary.test.ts builders, local copies) ----------------------

const v4 = (ip: string): number[] => ip.split('.').map(Number);

/** IPv4 header (20 bytes, IHL 5) + payload. */
function ipv4Packet(src: number[], dst: number[], proto: number, payloadLen = 8): Buffer {
  const b = Buffer.alloc(20 + payloadLen);
  b[0] = 0x45; // version 4, IHL 5
  b.writeUInt16BE(20 + payloadLen, 2); // total length
  b.writeUInt16BE(0x1234, 4); // id
  b[8] = 64; // ttl
  b[9] = proto;
  b.writeUInt16BE(0, 10); // checksum — parser ignores
  Buffer.from(src).copy(b, 12);
  Buffer.from(dst).copy(b, 16);
  return b;
}

function ethFrame(ethertype: number, payload: Buffer): Buffer {
  const h = Buffer.alloc(14);
  h.set([0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55], 0);
  h.writeUInt16BE(ethertype, 12);
  return Buffer.concat([h, payload]);
}

/** 24-byte global header (little-endian, v2.4, DLT_EN10MB) + the given records. */
function pcapFile(records: Buffer[]): Buffer {
  const h = Buffer.alloc(24);
  h.writeUInt32LE(0xa1b2c3d4, 0); // µs magic
  h.writeUInt16LE(2, 4); // version major
  h.writeUInt16LE(4, 6); // version minor
  h.writeUInt32LE(0, 8); // thiszone
  h.writeUInt32LE(0, 12); // sigfigs
  h.writeUInt32LE(65535, 16); // snaplen
  h.writeUInt32LE(1, 20); // linktype: Ethernet
  return Buffer.concat([h, ...records]);
}

/** 16-byte record header (timestamps zeroed — parser ignores them) + frame. */
function rec(frame: Buffer): Buffer {
  const h = Buffer.alloc(16);
  h.writeUInt32LE(frame.length, 8); // caplen
  h.writeUInt32LE(frame.length, 12); // wirelen
  return Buffer.concat([h, frame]);
}

/** Three IPv4 packets over Ethernet: tcp + udp from .1, icmp from .2 (payload 8). */
const THREE_PACKET_PCAP = pcapFile([
  rec(ethFrame(0x0800, ipv4Packet(v4('10.0.0.1'), v4('10.0.0.2'), 6, 8))),
  rec(ethFrame(0x0800, ipv4Packet(v4('10.0.0.1'), v4('10.0.0.3'), 17, 8))),
  rec(ethFrame(0x0800, ipv4Packet(v4('10.0.0.2'), v4('10.0.0.1'), 1, 8))),
]);
// 24-byte global header + 3 × (16-byte record header + 42-byte frame) = 198 bytes.
const THREE_PACKET_SIZE = 24 + 3 * (16 + 42);

/** One IPv4 packet with a 2000-byte payload → 2074-byte pcap (oversize fixture). */
const BIG_PCAP = pcapFile([rec(ethFrame(0x0800, ipv4Packet(v4('10.0.0.1'), v4('10.0.0.2'), 6, 2000)))]);
const BIG_PCAP_SIZE = 24 + 16 + 14 + 20 + 2000;

const ONE_PACKET_PCAP = pcapFile([rec(ethFrame(0x0800, ipv4Packet(v4('10.0.0.9'), v4('10.0.0.8'), 6, 8)))]);
const TWO_PACKET_PCAP = pcapFile([
  rec(ethFrame(0x0800, ipv4Packet(v4('10.0.0.9'), v4('10.0.0.8'), 6, 8))),
  rec(ethFrame(0x0800, ipv4Packet(v4('10.0.0.9'), v4('10.0.0.8'), 17, 8))),
]);

// --- Synthetic zip fixture (zip.test.ts buildZip, local copy) -----------------------------------

const SIG_LFH = 0x04034b50; // PK\x03\x04 local file header
const SIG_CD = 0x02014b50; // PK\x01\x02 central directory
const SIG_EOCD = 0x06054b50; // PK\x05\x06 end of central directory

interface ZipEntrySpec {
  name: string;
  data: Buffer;
  method?: 0 | 8;
}

/** Builds a minimal single-disk zip: local headers, central directory, EOCD (CRC32 zeroed). */
function buildZip(entries: ZipEntrySpec[]): Buffer {
  const locals: Buffer[] = [];
  const centrals: Buffer[] = [];
  let offset = 0;

  for (const e of entries) {
    const method = e.method ?? 0;
    const compData = method === 8 ? deflateRawSync(e.data) : e.data;
    const nameBuf = Buffer.from(e.name, 'utf8');

    const local = Buffer.alloc(30);
    local.writeUInt32LE(SIG_LFH, 0);
    local.writeUInt16LE(20, 4); // version needed
    local.writeUInt16LE(0, 6); // flags
    local.writeUInt16LE(method, 8);
    local.writeUInt16LE(0, 10); // mod time
    local.writeUInt16LE(0x21, 12); // mod date (1980-01-01)
    local.writeUInt32LE(0, 14); // crc32 — not verified by the reader
    local.writeUInt32LE(compData.length, 18);
    local.writeUInt32LE(e.data.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(0, 28); // extra len (local)
    locals.push(Buffer.concat([local, nameBuf, compData]));

    const central = Buffer.alloc(46);
    central.writeUInt32LE(SIG_CD, 0);
    central.writeUInt16LE(20, 4); // version made by
    central.writeUInt16LE(20, 6); // version needed
    central.writeUInt16LE(0, 8); // flags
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

    offset += 30 + nameBuf.length + compData.length;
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

/** The <job>.json entry the firmware archive contains alongside the pcap. */
const JOB_JSON = Buffer.from(
  JSON.stringify({
    interface: 'wan',
    description: '',
    promiscuous: '0',
    fam: 'any',
    protocol_not: '0',
    protocol: 'any',
    host: '10.0.0.1',
    port_not: '0',
    port: '',
    snaplen: '',
    count: '20000',
  }),
);

/** A realistic device archive: <job>.json (stored) + one <job>_wan.pcap (deflated). */
function archiveWith(pcap: Buffer): Buffer {
  return buildZip([
    { name: `${UUID}.json`, data: JOB_JSON, method: 0 },
    { name: `${UUID}_wan.pcap`, data: pcap, method: 8 },
  ]);
}

/** axios returns ArrayBuffer bodies for responseType:'arraybuffer' — mimic exactly. */
function toArrayBuffer(buf: Buffer): ArrayBuffer {
  const ab = new ArrayBuffer(buf.length);
  new Uint8Array(ab).set(buf);
  return ab;
}

function downloadBody(pcap: Buffer): Body {
  return ok(toArrayBuffer(archiveWith(pcap)));
}

// --- Happy path ----------------------------------------------------------------------------------

describe('runCapture — happy path', () => {
  it('runs set→start→search×2→stop→download→remove in exact order with exact payloads', async () => {
    const dev = makeDevice({
      search: [
        ok({ total: 1, rows: [captureRow('running')] }),
        ok({ total: 1, rows: [captureRow('stopped')] }),
      ],
      download: downloadBody(THREE_PACKET_PCAP),
    });
    // Small window so the 2000ms poll interval clips to ~400ms of real time;
    // the second poll (status stopped) must complete before it.
    const result = await runCapture(dev.client, { filter: 'host 10.0.0.1', interface: 'wan', durationMs: 400 });

    expect(paths(dev)).toEqual([SET_PATH, START_PATH, SEARCH_PATH, SEARCH_PATH, STOP_PATH, DOWNLOAD_PATH, REMOVE_PATH]);
    // set/ payload: the packetcapture node, explicit interface, defaults filled.
    expect(setBody(dev)).toEqual({
      packetcapture: {
        settings: {
          interface: ['wan'],
          fam: 'any',
          promiscuous: '0',
          protocol: 'any',
          protocol_not: '0',
          port_not: '0',
          host: '10.0.0.1',
          count: '20000',
        },
      },
    });
    // start/stop/remove carry the empty configd body.
    expect(dev.calls[1]).toMatchObject({ method: 'post', path: START_PATH, body: {} });
    expect(dev.calls[4]).toMatchObject({ method: 'post', path: STOP_PATH, body: {} });
    expect(dev.calls[6]).toMatchObject({ method: 'post', path: REMOVE_PATH, body: {} });
    // The download call bypasses http.ts (responseType) — assert its bound.
    expect(downloadCalls(dev)[0]?.config).toEqual({
      responseType: 'arraybuffer',
      timeout: 30_000,
      maxContentLength: 10_485_760 + 1_048_576,
    });

    expect(result).toEqual({
      summary: {
        packetCount: 3,
        // File bytes (what generic-ssh reports from stat -c %s), NOT Σ caplen (126).
        byteCount: THREE_PACKET_SIZE,
        durationMs: expect.any(Number),
        filter: 'host 10.0.0.1',
        truncated: false,
        topTalkers: [
          { ip: '10.0.0.1', count: 2 },
          { ip: '10.0.0.2', count: 1 },
        ],
        protocols: [
          { proto: 'icmp', count: 1 },
          { proto: 'tcp', count: 1 },
          { proto: 'udp', count: 1 },
        ],
      },
      pcapBase64: THREE_PACKET_PCAP.toString('base64'),
    });
    expect(result.error).toBeUndefined();
  }, 10_000);

  it('completes on the first poll when the job already stopped (search×1, no sleep)', async () => {
    const dev = makeDevice({ download: downloadBody(ONE_PACKET_PCAP) });
    const result = await runCapture(dev.client, { filter: 'tcp', interface: 'wan' });
    expect(searchCount(dev)).toBe(1);
    expect(paths(dev)).toEqual([SET_PATH, START_PATH, SEARCH_PATH, STOP_PATH, DOWNLOAD_PATH, REMOVE_PATH]);
    expect(result.summary).toMatchObject({ packetCount: 1, truncated: false });
  });

  it('maps maxPackets to the model count and the filter to fam/host', async () => {
    const dev = makeDevice({ download: downloadBody(ONE_PACKET_PCAP) });
    await runCapture(dev.client, { filter: 'ip6 and host 2001:db8::1', interface: 'wan', maxPackets: 500 });
    expect(setBody(dev)).toEqual({
      packetcapture: {
        settings: {
          interface: ['wan'],
          fam: 'ip6',
          promiscuous: '0',
          protocol: 'any',
          protocol_not: '0',
          port_not: '0',
          host: '2001:db8::1',
          count: '500',
        },
      },
    });
  });

  it('maps negated protocol: protocol_not is the string flag "1" (capture.py compares == \'1\')', async () => {
    const dev = makeDevice({ download: downloadBody(ONE_PACKET_PCAP) });
    await runCapture(dev.client, { filter: 'not tcp and host 10.0.0.1', interface: 'wan' });
    const settings = (setBody(dev) as { packetcapture: { settings: Record<string, unknown> } }).packetcapture.settings;
    expect(settings).toMatchObject({ protocol: 'tcp', protocol_not: '1', host: '10.0.0.1' });
    expect(typeof settings.protocol_not).toBe('string');
  });

  it('maps port + negation: port 443 with port_not flag 1', async () => {
    const dev = makeDevice({ download: downloadBody(ONE_PACKET_PCAP) });
    await runCapture(dev.client, { filter: 'host 10.0.0.1 and not port 443', interface: 'wan' });
    const settings = (setBody(dev) as { packetcapture: { settings: Record<string, unknown> } }).packetcapture.settings;
    expect(settings).toMatchObject({ host: '10.0.0.1', port: '443', port_not: '1' });
    expect(settings.protocol).toBe('any');
    expect(settings.protocol_not).toBe('0');
  });
});

// --- Caps / truncated -------------------------------------------------------------------------------

describe('runCapture — caps and truncated', () => {
  it('oversize pcap → truncated true, still returned in full, never re-captured', async () => {
    const dev = makeDevice({
      download: { status: 200, data: toArrayBuffer(archiveWith(BIG_PCAP)) },
    });
    const result = await runCapture(dev.client, { filter: 'tcp', interface: 'wan', maxBytes: 1024 });

    expect(result.summary.truncated).toBe(true);
    expect(result.summary.byteCount).toBe(BIG_PCAP_SIZE);
    expect(result.summary.packetCount).toBe(1);
    expect(result.pcapBase64).toBe(BIG_PCAP.toString('base64'));
    expect(result.error).toBeUndefined();
    // One download only — oversize is flagged, never retried or dropped.
    expect(downloadCalls(dev)).toHaveLength(1);
    // The explicit axios bound scales with the caller's maxBytes.
    expect(downloadCalls(dev)[0]?.config).toMatchObject({ maxContentLength: 1024 + 1_048_576 });
  });

  it('deadline → window elapsed → truncated true; stop still called; result returned', async () => {
    const dev = makeDevice({
      // The job never reports stopped — tcpdump keeps running past the window.
      search: [ok({ total: 1, rows: [captureRow('running')] })],
      download: downloadBody(THREE_PACKET_PCAP),
    });
    const result = await runCapture(dev.client, { filter: 'host 10.0.0.1', interface: 'wan', durationMs: 120 });

    expect(result.summary.truncated).toBe(true);
    expect(result.summary.durationMs).toBeGreaterThanOrEqual(100);
    expect(result.error).toBeUndefined();
    // The deadline path must stop the job before downloading (else the pcap
    // is still being written) and remove it afterwards.
    expect(paths(dev)).toContain(STOP_PATH);
    expect(paths(dev)).toContain(DOWNLOAD_PATH);
    expect(paths(dev)).toContain(REMOVE_PATH);
  }, 10_000);
});

// --- Validation before any device call ----------------------------------------------------------------

describe('runCapture — validation before any device call', () => {
  it('missing interface → CaptureValidationError, zero device calls', async () => {
    const dev = makeDevice();
    await expect(runCapture(dev.client, { filter: 'host 10.0.0.1' })).rejects.toThrow(CaptureValidationError);
    await expect(runCapture(dev.client, { filter: 'host 10.0.0.1' })).rejects.toThrow(/requires an interface/);
    expect(dev.calls).toHaveLength(0);
  });

  it('blank interface → CaptureValidationError, zero device calls', async () => {
    const dev = makeDevice();
    await expect(runCapture(dev.client, { filter: 'tcp', interface: '   ' })).rejects.toThrow(CaptureValidationError);
    expect(dev.calls).toHaveLength(0);
  });

  it('invalid filter → CaptureValidationError with the translator message, zero device calls', async () => {
    const dev = makeDevice();
    const err = await runCapture(dev.client, { filter: '-w /tmp/cap.pcap', interface: 'wan' }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(CaptureValidationError);
    expect((err as Error).message).toMatch(/invalid capture filter/);
    expect(dev.calls).toHaveLength(0);
  });
});

// --- Failure paths: the job is removed on every exit path (R-T2) -----------------------------------------

describe('runCapture — failure paths (job hygiene)', () => {
  it('create failure: JobError propagates; no uuid exists, so nothing is removed', async () => {
    const dev = makeDevice({ create: ok({ result: 'failed', messages: ['interface is required'] }) });
    const err = await runCapture(dev.client, { filter: 'tcp', interface: 'wan' }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(JobError);
    expect((err as Error).message).toMatch(/interface is required/);
    // set/ failed before generateUUID() — there is no job to clean up.
    expect(paths(dev)).toEqual([SET_PATH]);
  });

  it('start failure: JobError propagates but remove still runs', async () => {
    const dev = makeDevice({ start: ok({ status: 'failed', status_msg: 'already active (pids: 42)' }) });
    await expect(runCapture(dev.client, { filter: 'tcp', interface: 'wan' })).rejects.toThrow(/already active \(pids: 42\)/);
    expect(paths(dev)).toEqual([SET_PATH, START_PATH, REMOVE_PATH]);
  });

  it('search transport error propagates as-is and remove still runs', async () => {
    const boom = new Error('connect ECONNREFUSED');
    const dev = makeDevice({ searchThrows: boom });
    await expect(runCapture(dev.client, { filter: 'tcp', interface: 'wan' })).rejects.toBe(boom);
    expect(paths(dev)).toEqual([SET_PATH, START_PATH, SEARCH_PATH, REMOVE_PATH]);
  });

  it('search JobError (403) propagates and remove still runs', async () => {
    const dev = makeDevice({ search: [{ status: 403, data: { messages: ['forbidden'] } }] });
    await expect(runCapture(dev.client, { filter: 'tcp', interface: 'wan' })).rejects.toThrow(JobError);
    expect(paths(dev)).toContain(REMOVE_PATH);
  });

  it('download non-2xx → JobError with the HTTP status; remove still runs', async () => {
    const dev = makeDevice({ download: { status: 404, data: new ArrayBuffer(0) } });
    await expect(runCapture(dev.client, { filter: 'tcp', interface: 'wan' })).rejects.toThrow(
      /download failed: HTTP 404/,
    );
    expect(paths(dev)).toContain(REMOVE_PATH);
  });

  it('download transport error propagates as-is and remove still runs', async () => {
    const boom = new Error('connect ECONNRESET');
    const dev = makeDevice({ downloadThrows: boom });
    await expect(runCapture(dev.client, { filter: 'tcp', interface: 'wan' })).rejects.toBe(boom);
    expect(paths(dev)).toContain(REMOVE_PATH);
  });

  it('corrupt zip → JobError (archive failure folded in, no crash); remove still runs', async () => {
    const dev = makeDevice({ download: { status: 200, data: toArrayBuffer(Buffer.from('this is not a zip file')) } });
    const err = await runCapture(dev.client, { filter: 'tcp', interface: 'wan' }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(JobError);
    expect((err as Error).message).toMatch(/not a zip file/);
    expect(paths(dev)).toContain(REMOVE_PATH);
  });

  it('zip without any .pcap entry → CaptureValidationError; remove still runs', async () => {
    const dev = makeDevice({
      download: { status: 200, data: toArrayBuffer(buildZip([{ name: `${UUID}.json`, data: JOB_JSON }])) },
    });
    const err = await runCapture(dev.client, { filter: 'tcp', interface: 'wan' }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(CaptureValidationError);
    expect((err as Error).message).toBe('capture archive contains no pcap');
    expect(paths(dev)).toContain(REMOVE_PATH);
  });

  it('multiple .pcap entries → the first by name is picked (job_wan before job_zebra)', async () => {
    // Insertion order is deliberately worst-case (zebra before wan) — the
    // selection must sort by name, not trust archive order.
    const dev = makeDevice({
      download: {
        status: 200,
        data: toArrayBuffer(
          buildZip([
            { name: `${UUID}.json`, data: JOB_JSON },
            { name: `${UUID}_zebra.pcap`, data: TWO_PACKET_PCAP, method: 8 },
            { name: `${UUID}_wan.pcap`, data: ONE_PACKET_PCAP },
          ]),
        ),
      },
    });
    const result = await runCapture(dev.client, { filter: 'tcp', interface: 'wan' });
    // 1 packet = the _wan entry; 2 packets would mean the _zebra entry won.
    expect(result.summary.packetCount).toBe(1);
    expect(result.pcapBase64).toBe(ONE_PACKET_PCAP.toString('base64'));
  });
});

// --- R1: an unparseable pcap must not lose the capture ------------------------------------------------

describe('runCapture — R1 parse-failure discipline', () => {
  it('malformed pcap → zeroed summary + "pcap parse failed" error; pcapBase64 kept; job removed', async () => {
    const garbage = Buffer.from('NOT A PCAP');
    const dev = makeDevice({ download: downloadBody(garbage) });
    const result = await runCapture(dev.client, { filter: 'tcp', interface: 'wan' });

    expect(result.error).toBe('pcap parse failed: pcap: buffer shorter than the 24-byte global header');
    expect(result.summary).toEqual({
      packetCount: 0,
      // byteCount is still the buffer length (R1).
      byteCount: garbage.length,
      durationMs: expect.any(Number),
      filter: 'tcp',
      truncated: false,
      topTalkers: [],
      protocols: [],
    });
    expect(result.pcapBase64).toBe(garbage.toString('base64'));
    expect(paths(dev)).toContain(REMOVE_PATH);
  });
});

// --- R-T2: cleanup must never mask the primary outcome -------------------------------------------------

describe('runCapture — R-T2 cleanup discipline', () => {
  it('remove failure inside finally keeps the result and warns', async () => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      const dev = makeDevice({
        remove: { status: 500, data: { messages: ['remove exploded'] } },
        download: downloadBody(THREE_PACKET_PCAP),
      });
      const result = await runCapture(dev.client, { filter: 'host 10.0.0.1', interface: 'wan' });
      expect(result.summary.packetCount).toBe(3);
      expect(result.error).toBeUndefined();
      expect(warn).toHaveBeenCalledTimes(1);
      expect(String(warn.mock.calls[0][0])).toContain('remove exploded');
      expect(paths(dev)).toContain(REMOVE_PATH);
    } finally {
      warn.mockRestore();
    }
  });

  it('remove failure does not mask a primary JobError either', async () => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      const dev = makeDevice({
        download: { status: 500, data: new ArrayBuffer(0) },
        remove: { status: 500, data: {} },
      });
      await expect(runCapture(dev.client, { filter: 'tcp', interface: 'wan' })).rejects.toThrow(/HTTP 500/);
      expect(warn).toHaveBeenCalledTimes(1);
    } finally {
      warn.mockRestore();
    }
  });
});