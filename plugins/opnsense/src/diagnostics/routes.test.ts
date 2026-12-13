/**
 * Route-level tests for POST /diagnostics/* (Task 5).
 *
 * handleDiagnosticsRequest is unit-tested with a fake axios client — no
 * express, no live calls (recipe: generic-ssh diagnostics/routes.test.ts +
 * this plugin's capture.test.ts makeDevice / probes.test.ts makeSyncDevice).
 * The fake serves the OPNsense REST contract the runners speak:
 *   POST <controller>/set/                      → { result:'ok', uuid }
 *   POST <controller>/start|stop|remove/<uuid>  → { status:'ok' }
 *   GET  <controller>/search_jobs/              → recordset of job rows
 *   GET  <controller>/download/<uuid>/          → octet-stream (arraybuffer)
 * Scripted bodies are keyed by exact path; anything unscripted 404s (the
 * "old firmware" behaviour probes.test.ts documents).
 */

import { deflateRawSync } from 'node:zlib';
import type { AxiosInstance } from 'axios';
import type { Express } from 'express';
import { CertificatePinningError, type DiagnosticsCaptureResult } from '@unm/plugin-sdk';
import { parsePhpForm } from '../client/http';
import {
  DIAGNOSTICS_TYPES,
  handleDiagnosticsRequest,
  registerOpnsenseDiagnosticsRoutes,
} from './routes';

const UUID = 'job-uuid-1';
const ADDR = { managementAddress: '198.51.100.10' };
const CREDS = { apiKey: 'test-ak-000', apiSecret: 'test-as-000' };

// --- Fake device ---------------------------------------------------------------------------

interface Body {
  status: number;
  data: unknown;
}

const ok = (data: unknown): Body => ({ status: 200, data });

interface Call {
  method: 'get' | 'post';
  path: string;
  body?: unknown;
  /** Per-request axios config (the sync probes assert their fixed budgets). */
  config?: Record<string, unknown>;
}

interface DeviceScript {
  /** Scripted response bodies keyed by exact endpoint path (checked first). */
  routes?: Record<string, Body>;
  /** Every call rejects with this error (transport failure → route 502). */
  throws?: Error;
  /** search_jobs responses, in order; the last body repeats. */
  search?: Body[];
  /** packet_capture download response (GET <controller>/download/<uuid>/). */
  download?: Body;
}

function makeDevice(script: DeviceScript = {}): { client: AxiosInstance; calls: Call[] } {
  const calls: Call[] = [];
  let searchIndex = 0;
  const client = {
    post: async (path: string, body?: unknown, config?: Record<string, unknown>) => {
      // request() form-encodes POST bodies (OPNsense getPost ignores JSON) — decode for assertions.
      calls.push({ method: 'post', path, body: parsePhpForm(String(body ?? '')), config });
      if (script.throws !== undefined) throw script.throws;
      const canned = script.routes?.[path];
      if (canned !== undefined) return canned;
      // jobs.ts contract defaults: set/ → {result:'ok', uuid};
      // start/stop/remove/<uuid> → {status:'ok'}.
      if (path.endsWith('/set/')) return ok({ result: 'ok', uuid: UUID });
      if (/\/(start|stop|remove)\/[^/]+\/?$/.test(path)) return ok({ status: 'ok' });
      return { status: 404, data: {} };
    },
    get: async (path: string, config?: Record<string, unknown>) => {
      calls.push({ method: 'get', path, config });
      if (script.throws !== undefined) throw script.throws;
      const canned = script.routes?.[path];
      if (canned !== undefined) return canned;
      if (path.endsWith('/search_jobs/')) {
        const queue = script.search ?? [ok({ total: 1, rows: [{ id: UUID, status: 'stopped' }] })];
        const body = queue[Math.min(searchIndex, queue.length - 1)];
        searchIndex += 1;
        return body;
      }
      if (path.includes('/download/')) return script.download ?? ok(new ArrayBuffer(0));
      return { status: 404, data: {} };
    },
  } as unknown as AxiosInstance;
  return { client, calls };
}

function depsFor(client: AxiosInstance) {
  return { clientFor: jest.fn(async () => client) };
}

const paths = (calls: Call[]): string[] => calls.map((c) => c.path);

// --- Synthetic pcap fixtures (capture.test.ts builders, local copies) -------------------------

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

// --- Synthetic zip fixture (capture.test.ts buildZip, local copy) ------------------------------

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

// --- Advertised types ---------------------------------------------------------------------------

describe('DIAGNOSTICS_TYPES', () => {
  it('advertises the six served types in descriptor order', () => {
    expect([...DIAGNOSTICS_TYPES]).toEqual([
      'ping',
      'port-check',
      'traceroute',
      'dns-check',
      'route-lookup',
      'capture',
    ]);
  });
});

// --- Happy paths --------------------------------------------------------------------------------

describe('handleDiagnosticsRequest — happy paths', () => {
  it('ping: runs the job lifecycle and returns the mapped result', async () => {
    const dev = makeDevice({
      search: [
        ok({
          total: 1,
          rows: [
            {
              id: UUID,
              status: 'stopped',
              send: 4,
              received: 4,
              avg: 13.05,
              'std-dev': 0.12,
              loss: '0.00 %',
              min: 12.9,
              max: 13.2,
            },
          ],
        }),
      ],
    });
    const out = await handleDiagnosticsRequest(
      'ping',
      { ...ADDR, credentials: CREDS, host: '198.51.100.1', count: 4 },
      depsFor(dev.client),
    );

    expect(out.status).toBe(200);
    expect(out.body).toEqual({
      reachable: true,
      avgMs: 13.05,
      jitterMs: 0.12,
      lossPercent: 0,
      sent: 4,
      received: 4,
    });
    expect(dev.calls[0]).toMatchObject({
      method: 'post',
      path: '/api/diagnostics/ping/set/',
      body: { ping: { settings: { hostname: '198.51.100.1', fam: 'ip', interval: '1' } } },
    });
    expect(paths(dev.calls)).toEqual([
      '/api/diagnostics/ping/set/',
      `/api/diagnostics/ping/start/${UUID}`,
      '/api/diagnostics/ping/search_jobs/',
      `/api/diagnostics/ping/stop/${UUID}`,
      `/api/diagnostics/ping/remove/${UUID}`,
    ]);
  });

  it('port-check: posts the scan settings with the fixed 15s budget and maps a succeeded probe', async () => {
    const dev = makeDevice({
      routes: {
        '/api/diagnostics/portprobe/set/': ok({
          result: 'ok',
          response: {
            message: 'Connection to 198.51.100.1 80 port [tcp/http] succeeded!',
            payload: '',
          },
        }),
      },
    });
    const out = await handleDiagnosticsRequest(
      'port-check',
      { ...ADDR, credentials: CREDS, host: '198.51.100.1', port: 80 },
      depsFor(dev.client),
    );

    expect(out.status).toBe(200);
    expect(out.body).toEqual({
      host: '198.51.100.1',
      port: 80,
      protocol: 'tcp',
      open: true,
      latencyMs: null,
    });
    expect(dev.calls).toEqual([
      {
        method: 'post',
        path: '/api/diagnostics/portprobe/set/',
        body: { portprobe: { settings: { hostname: '198.51.100.1', port: '80', ipproto: 'inet', showtext: '0' } } },
        config: { timeout: 15_000, headers: { 'Content-Type': 'application/x-www-form-urlencoded' } },
      },
    ]); // synchronous probe — no job lifecycle
  });

  it('traceroute: maps the device rows to typed hops (multi-probe triples, star hop)', async () => {
    const dev = makeDevice({
      routes: {
        '/api/diagnostics/traceroute/set/': ok({
          result: 'ok',
          response: {
            rows: [
              { ttl: '1', AS: 'AS0', host: 'gw.example.net', address: '192.168.1.1', probes: '2.5 ms 3.75 ms' },
              { ttl: '4', AS: '', host: '*', address: '', probes: '*' },
            ],
          },
        }),
      },
    });
    const out = await handleDiagnosticsRequest(
      'traceroute',
      { ...ADDR, credentials: CREDS, target: 'example.com' },
      depsFor(dev.client),
    );

    expect(out.status).toBe(200);
    expect(out.body).toEqual({
      target: 'example.com',
      completed: true,
      hops: [
        { hop: 1, ip: '192.168.1.1', rttMs: [2.5, 3.75, 3.75] },
        { hop: 4, ip: null, rttMs: null },
      ],
    });
    expect(dev.calls[0]).toMatchObject({
      method: 'post',
      path: '/api/diagnostics/traceroute/set/',
      body: { traceroute: { settings: { hostname: 'example.com', ipproto: 'inet', protocol: 'udp' } } },
      config: { timeout: 30_000 },
    });
  });

  it('dns-check: maps answers, servers and the first query time', async () => {
    const dev = makeDevice({
      routes: {
        '/api/diagnostics/dns_diagnostics/set/': ok({
          result: 'ok',
          response: {
            A: {
              answers: [
                'example.com. 3600 IN CNAME example.com.cdn.example.net.',
                'example.com.cdn.example.net. 30 IN A 93.184.216.34',
                'example.com.cdn.example.net. 30 IN A 93.184.216.35',
              ],
              query_time: '3 msec',
              server: '127.0.0.1#53(127.0.0.1)',
            },
            AAAA: {
              answers: ['example.com.cdn.example.net. 30 IN AAAA 2001:db8::1'],
              query_time: '4 msec',
              server: '127.0.0.1#53(127.0.0.1)',
            },
          },
        }),
      },
    });
    const out = await handleDiagnosticsRequest(
      'dns-check',
      { ...ADDR, credentials: CREDS, name: 'example.com' },
      depsFor(dev.client),
    );

    expect(out.status).toBe(200);
    expect(out.body).toEqual({
      name: 'example.com',
      // CNAME line skipped (type-column filter); A then AAAA in response order
      addresses: ['93.184.216.34', '93.184.216.35', '2001:db8::1'],
      serversUsed: ['127.0.0.1#53(127.0.0.1)'],
      latencyMs: 3,
    });
    expect(dev.calls[0]).toMatchObject({
      method: 'post',
      path: '/api/diagnostics/dns_diagnostics/set/',
      body: { dns: { settings: { hostname: 'example.com', server: '' } } },
      config: { timeout: 10_000 },
    });
  });

  it('route-lookup: reads the ARP table and maps neighbour rows', async () => {
    const dev = makeDevice({
      routes: {
        '/api/diagnostics/interface/search_arp/': ok({
          total: 1,
          rowCount: 1,
          current: 1,
          rows: [{ mac: 'aa:bb:cc:dd:ee:ff', ip: '198.51.100.1', intf: 'igb1', manufacturer: '', intf_description: 'LAN' }],
        }),
      },
    });
    const out = await handleDiagnosticsRequest(
      'route-lookup',
      { ...ADDR, credentials: CREDS, target: '198.51.100.1' },
      depsFor(dev.client),
    );

    expect(out.status).toBe(200);
    expect(out.body).toEqual({
      target: '198.51.100.1',
      route: null, // no kernel-route REST API — documented limitation
      arp: [{ ip: '198.51.100.1', mac: 'aa:bb:cc:dd:ee:ff', interface: 'igb1' }],
    });
    expect(dev.calls).toEqual([
      { method: 'post', path: '/api/diagnostics/interface/search_arp/', body: {}, config: { headers: { 'Content-Type': 'application/x-www-form-urlencoded' } } },
    ]);
  });

  it('capture: runs the job lifecycle, downloads the archive and returns summary + pcap', async () => {
    const dev = makeDevice({
      download: ok(toArrayBuffer(archiveWith(THREE_PACKET_PCAP))),
    });
    const out = await handleDiagnosticsRequest(
      'capture',
      { ...ADDR, credentials: CREDS, filter: 'tcp', interface: 'wan', durationMs: 400 },
      depsFor(dev.client),
    );

    expect(out.status).toBe(200);
    const body = out.body as DiagnosticsCaptureResult;
    expect(body.summary.packetCount).toBe(3);
    expect(body.summary.byteCount).toBe(THREE_PACKET_SIZE);
    expect(body.summary.filter).toBe('tcp');
    expect(body.summary.truncated).toBe(false);
    expect(Buffer.from(body.pcapBase64, 'base64')).toEqual(THREE_PACKET_PCAP);
    expect(dev.calls[0]).toMatchObject({
      method: 'post',
      path: '/api/diagnostics/packet_capture/set/',
      body: {
        packetcapture: {
          settings: {
            interface: ['wan'],
            fam: 'any',
            promiscuous: '0',
            protocol: 'tcp',
            protocol_not: '0',
            port_not: '0',
            count: '20000',
          },
        },
      },
    });
    expect(paths(dev.calls)).toEqual([
      '/api/diagnostics/packet_capture/set/',
      `/api/diagnostics/packet_capture/start/${UUID}`,
      '/api/diagnostics/packet_capture/search_jobs/',
      `/api/diagnostics/packet_capture/stop/${UUID}`,
      `/api/diagnostics/packet_capture/download/${UUID}/`,
      `/api/diagnostics/packet_capture/remove/${UUID}`,
    ]);
  });
});

// --- 400s: everything below is rejected BEFORE any device call -----------------------------------

describe('handleDiagnosticsRequest — 400s (before any device call)', () => {
  it('rejects a non-object body', async () => {
    const deps = depsFor(makeDevice().client);
    const out = await handleDiagnosticsRequest('ping', null, deps);
    expect(out.status).toBe(400);
    expect((out.body as { error: string }).error).toMatch(/JSON object/);
    expect(deps.clientFor).not.toHaveBeenCalled();
  });

  it('rejects a ping without host (SDK validator)', async () => {
    const deps = depsFor(makeDevice().client);
    const out = await handleDiagnosticsRequest('ping', { ...ADDR, credentials: CREDS }, deps);
    expect(out.status).toBe(400);
    expect((out.body as { error: string }).error).toMatch(/host/);
    expect(deps.clientFor).not.toHaveBeenCalled();
  });

  it('rejects an out-of-range port (SDK validator)', async () => {
    const deps = depsFor(makeDevice().client);
    const out = await handleDiagnosticsRequest(
      'port-check',
      { ...ADDR, credentials: CREDS, host: '198.51.100.1', port: 70000 },
      deps,
    );
    expect(out.status).toBe(400);
    expect(deps.clientFor).not.toHaveBeenCalled();
  });

  it('rejects an injection host (SDK validator safe-value allowlist)', async () => {
    const deps = depsFor(makeDevice().client);
    const out = await handleDiagnosticsRequest(
      'ping',
      { ...ADDR, credentials: CREDS, host: 'h; rm -rf /' },
      deps,
    );
    expect(out.status).toBe(400);
    expect(deps.clientFor).not.toHaveBeenCalled();
  });

  it('rejects a udp port-check with the TCP-only ruling (R-T3)', async () => {
    const deps = depsFor(makeDevice().client);
    const out = await handleDiagnosticsRequest(
      'port-check',
      { ...ADDR, credentials: CREDS, host: '198.51.100.1', port: 53, protocol: 'udp' },
      deps,
    );
    expect(out.status).toBe(400);
    expect(out.body).toEqual({ error: 'OPNsense portprobe is TCP-only' });
    expect(deps.clientFor).not.toHaveBeenCalled();
  });

  it('rejects a bad capture filter (route pre-check of translateCaptureFilter)', async () => {
    const deps = depsFor(makeDevice().client);
    const out = await handleDiagnosticsRequest(
      'capture',
      { ...ADDR, credentials: CREDS, filter: 'tcp or udp', interface: 'wan' },
      deps,
    );
    expect(out.status).toBe(400);
    expect((out.body as { error: string }).error).toMatch(/invalid capture filter/);
    expect(deps.clientFor).not.toHaveBeenCalled();
  });

  it('rejects a capture without an interface', async () => {
    const deps = depsFor(makeDevice().client);
    const out = await handleDiagnosticsRequest(
      'capture',
      { ...ADDR, credentials: CREDS, filter: 'tcp' },
      deps,
    );
    expect(out.status).toBe(400);
    expect((out.body as { error: string }).error).toMatch(/interface/);
    expect(deps.clientFor).not.toHaveBeenCalled();
  });

  it('rejects a missing managementAddress', async () => {
    const deps = depsFor(makeDevice().client);
    const out = await handleDiagnosticsRequest('ping', { credentials: CREDS, host: '198.51.100.1' }, deps);
    expect(out.status).toBe(400);
    expect((out.body as { error: string }).error).toMatch(/managementAddress/);
    expect(deps.clientFor).not.toHaveBeenCalled();
  });

  it('rejects missing credentials', async () => {
    const deps = depsFor(makeDevice().client);
    const out = await handleDiagnosticsRequest('ping', { ...ADDR, host: '198.51.100.1' }, deps);
    expect(out.status).toBe(400);
    expect((out.body as { error: string }).error).toMatch(/credentials/);
    expect(deps.clientFor).not.toHaveBeenCalled();
  });
});

// --- 200 + error: the diagnostic ran but the device failed it ------------------------------------

describe('handleDiagnosticsRequest — 200 + error (device-side failure)', () => {
  it('ping: a failed set/ surfaces as error in the typed result, nothing to remove', async () => {
    const dev = makeDevice({
      routes: {
        '/api/diagnostics/ping/set/': { status: 200, data: { result: 'failed', messages: ['hostname is required'] } },
      },
    });
    const out = await handleDiagnosticsRequest(
      'ping',
      { ...ADDR, credentials: CREDS, host: '198.51.100.1' },
      depsFor(dev.client),
    );

    expect(out.status).toBe(200);
    expect(out.body).toMatchObject({ reachable: false, lossPercent: 100, sent: 4, received: 0 });
    expect((out.body as { error?: string }).error).toMatch(/hostname is required/);
    // set/ failed before generateUUID() — the device never created a job, so
    // there is nothing to clean up and no remove can be attempted.
    expect(paths(dev.calls)).toEqual(['/api/diagnostics/ping/set/']);
  });

  it('port-check: an unrecognisable probe result surfaces as error with open:false', async () => {
    const dev = makeDevice({
      routes: {
        '/api/diagnostics/portprobe/set/': ok({ result: 'ok', response: { message: '', payload: '' } }),
      },
    });
    const out = await handleDiagnosticsRequest(
      'port-check',
      { ...ADDR, credentials: CREDS, host: '198.51.100.1', port: 80 },
      depsFor(dev.client),
    );

    expect(out.status).toBe(200);
    expect(out.body).toMatchObject({
      host: '198.51.100.1',
      port: 80,
      protocol: 'tcp',
      open: false,
      latencyMs: null,
    });
    expect((out.body as { error?: string }).error).toMatch(/unrecognisable/);
  });

  it('route-lookup: a device failure the runner folds into the result passes through', async () => {
    const dev = makeDevice({
      routes: {
        '/api/diagnostics/interface/search_arp/': { status: 403, data: { messages: ['not privileged'] } },
      },
    });
    const out = await handleDiagnosticsRequest(
      'route-lookup',
      { ...ADDR, credentials: CREDS, target: '198.51.100.1' },
      depsFor(dev.client),
    );

    expect(out.status).toBe(200);
    expect(out.body).toMatchObject({ target: '198.51.100.1', route: null, arp: [] });
    expect((out.body as { error?: string }).error).toMatch(/search_arp failed/);
  });
});

// --- 502s: transport-level failures ----------------------------------------------------------------

describe('handleDiagnosticsRequest — 502s (transport/pinning)', () => {
  it('maps a transport failure to 502', async () => {
    const dev = makeDevice({ throws: new Error('connect ECONNRESET 198.51.100.10:443') });
    const out = await handleDiagnosticsRequest(
      'ping',
      { ...ADDR, credentials: CREDS, host: '198.51.100.1' },
      depsFor(dev.client),
    );
    expect(out.status).toBe(502);
    expect((out.body as { error: string }).error).toMatch(/ECONNRESET/);
  });

  it('maps a certificate-pinning failure to 502', async () => {
    const deps = {
      clientFor: jest.fn(async () => {
        throw new CertificatePinningError(
          'certificate pin mismatch for 198.51.100.10',
          'SHA256:expected',
          'SHA256:observed',
        );
      }),
    };
    const out = await handleDiagnosticsRequest(
      'ping',
      { ...ADDR, credentials: CREDS, host: '198.51.100.1' },
      deps,
    );
    expect(out.status).toBe(502);
    expect((out.body as { error: string }).error).toMatch(/mismatch/);
  });
});

// --- capture: R-T4b pass-through + R-T2 remove discipline -------------------------------------------

describe('capture — R-T4b pass-through + R-T2 remove discipline', () => {
  it('passes the runner truncated verdict through unchanged (deadline stop → truncated)', async () => {
    const dev = makeDevice({
      search: [ok({ total: 1, rows: [{ id: UUID, status: 'running' }] })], // never stops → deadline
      download: ok(toArrayBuffer(archiveWith(THREE_PACKET_PCAP))),
    });
    // Small window so the 2000ms poll interval clips to ~120ms of real time;
    // the route must NOT recompute the runner's truncated verdict (R-T4b).
    const out = await handleDiagnosticsRequest(
      'capture',
      { ...ADDR, credentials: CREDS, filter: 'tcp', interface: 'wan', durationMs: 120 },
      depsFor(dev.client),
    );

    expect(out.status).toBe(200);
    const body = out.body as DiagnosticsCaptureResult;
    expect(body.summary.truncated).toBe(true);
    expect(body.summary.packetCount).toBe(3);
  }, 10_000);

  it('removes the job even when the download fails (R-T2)', async () => {
    const dev = makeDevice({ download: { status: 500, data: { message: 'download exploded' } } });
    const out = await handleDiagnosticsRequest(
      'capture',
      { ...ADDR, credentials: CREDS, filter: 'tcp', interface: 'wan' },
      depsFor(dev.client),
    );

    expect(out.status).toBe(200);
    const body = out.body as DiagnosticsCaptureResult;
    expect(body.error).toMatch(/download failed/);
    expect(body.pcapBase64).toBe('');
    expect(body.summary.packetCount).toBe(0);
    expect(paths(dev.calls)).toContain(`/api/diagnostics/packet_capture/remove/${UUID}`);
  });
});

// --- Route registration ------------------------------------------------------------------------------

describe('registerOpnsenseDiagnosticsRoutes', () => {
  it('mounts one POST route per served type', () => {
    const mounted: string[] = [];
    const app = {
      post: (path: string) => {
        mounted.push(path);
      },
    } as unknown as Express;
    registerOpnsenseDiagnosticsRoutes(app, depsFor(makeDevice().client));
    expect(mounted).toEqual(DIAGNOSTICS_TYPES.map((t) => `/diagnostics/${t}`));
  });
});