/**
 * Task 3 tests: POST /diagnostics/capture (tcpdump packet capture).
 *
 * Same faking pattern as routes.test.ts: a fake SSH backend dispatching on
 * command content + a fake SFTP session for the pcap fetch. The capture flow
 * is multi-step (capture → stat → summary pass → SFTP fetch → cleanup), so
 * every test also asserts the FULL recorded command sequence — the pinned
 * shapes are the security boundary (the filter is free-form by SDK design;
 * shQuote + the filter guard in commands.ts are the only injection barriers).
 *
 * The temp filename uses a random UUID suffix (no `uuid` dependency in this
 * plugin — node:crypto.randomUUID instead of the api plugin's jest.mock
 * pattern), so commands are asserted via the tmp path extracted from the
 * capture command itself.
 */

import { SshError, SshTimeoutError, type ExecResult } from '@unm/plugin-sdk';
import { handleDiagnosticsRequest, type DiagnosticsExecBackend, type DiagnosticsRouteDeps } from './routes';
import { parseTcpdumpTextOutput } from './parsers';

const ADDR = { managementAddress: '192.168.1.10' };
const CREDS = { username: 'admin', password: 'secret' };

/** Real `tcpdump -nn -r` text: link-type header + one packet of each family. */
const TCPDUMP_TEXT = [
  'reading from file /tmp/unm-capture-x.pcap, link-type EN10MB (Ethernet), snaplen 262144',
  '10:11:12.000000 IP 192.168.1.10.443 > 1.1.1.1.52244: Flags [P.], seq 1:100, ack 1, win 64240, length 99',
  '10:11:12.100000 IP 1.1.1.1.52244 > 192.168.1.10.443: Flags [.], ack 100, win 501, length 0',
  '10:11:12.200000 IP 192.168.1.10.53 > 8.8.8.8.53: 12345+ A? example.com. (32)',
  '10:11:12.300000 IP 192.168.1.10 > 192.168.1.1: ICMP echo request, id 1234, seq 1, length 64',
  '10:11:12.400000 ARP, Request who-has 192.168.1.1 tell 192.168.1.10, length 28',
].join('\n');

interface CannedResponse {
  match: RegExp;
  result: ExecResult | Error;
}

function fakeBackend(responses: CannedResponse[] = []): DiagnosticsExecBackend & { calls: string[]; exec: jest.Mock } {
  const calls: string[] = [];
  const exec = jest.fn(async (command: string): Promise<ExecResult> => {
    calls.push(command);
    for (const r of responses) {
      if (r.match.test(command)) {
        if (r.result instanceof Error) throw r.result;
        return r.result;
      }
    }
    return { code: 0, stdout: '', stderr: '' };
  });
  return { exec, calls };
}

function fakeSftp(content = 'PCAPBYTES'): { readFile: jest.Mock } {
  return { readFile: jest.fn(async (): Promise<Buffer> => Buffer.from(content)) };
}

function depsFor(backend: DiagnosticsExecBackend, sftp: { readFile: jest.Mock }): DiagnosticsRouteDeps & { backendFor: jest.Mock; sftpFor: jest.Mock } {
  return {
    backendFor: jest.fn(async () => backend),
    sftpFor: jest.fn(async () => sftp),
  };
}

/** The capture command's tmp path (everything inside `-w '...'`). */
function tmpPathOf(captureCommand: string): string {
  const m = /-w '([^']+\.pcap)'/.exec(captureCommand);
  if (!m) throw new Error(`no -w tmp path in capture command: ${captureCommand}`);
  return m[1];
}

/** The standard happy-path exec responses (capture ok, size, summary text). */
function okResponses(sizeStdout = '4096\n', summaryStdout = TCPDUMP_TEXT): CannedResponse[] {
  return [
    { match: /^timeout \d+ tcpdump/, result: { code: 0, stdout: '', stderr: '' } },
    { match: /^stat -c %s/, result: { code: 0, stdout: sizeStdout, stderr: '' } },
    { match: /^tcpdump -nn -r/, result: { code: 0, stdout: summaryStdout, stderr: '' } },
  ];
}

// --- happy path + failure paths ----------------------------------------------------------------

describe('POST /diagnostics/capture', () => {
  it('happy path: 200 + summary + pcapBase64 + pinned command sequence + cleanup', async () => {
    const backend = fakeBackend(okResponses());
    const sftp = fakeSftp();
    const out = await handleDiagnosticsRequest(
      'capture',
      { ...ADDR, credentials: CREDS, filter: 'host 10.0.0.1', durationMs: 5000, maxPackets: 100, maxBytes: 1048576 },
      depsFor(backend, sftp),
    );
    expect(out.status).toBe(200);
    const body = out.body as {
      summary: {
        packetCount: number;
        byteCount: number;
        durationMs: number;
        filter: string;
        truncated: boolean;
        topTalkers: { ip: string; count: number }[];
        protocols: { proto: string; count: number }[];
      };
      pcapBase64: string;
      error?: string;
    };
    expect(body.error).toBeUndefined();
    expect(body.summary).toMatchObject({
      packetCount: 5,
      byteCount: 4096,
      filter: 'host 10.0.0.1',
      truncated: false,
      topTalkers: [
        { ip: '192.168.1.10', count: 3 },
        { ip: '1.1.1.1', count: 1 },
      ],
    });
    expect(typeof body.summary.durationMs).toBe('number');
    // Protocols: count desc, then name asc (deterministic tie-break).
    expect(body.summary.protocols).toEqual([
      { proto: 'tcp', count: 2 },
      { proto: 'arp', count: 1 },
      { proto: 'icmp', count: 1 },
      { proto: 'udp', count: 1 },
    ]);
    expect(body.pcapBase64).toBe(Buffer.from('PCAPBYTES').toString('base64'));

    // Pinned command shapes — capture → stat → summary → cleanup, in order.
    const tmp = tmpPathOf(backend.calls[0]);
    expect(tmp).toMatch(/^\/tmp\/unm-capture-[0-9a-f-]{36}\.pcap$/);
    expect(backend.calls[0]).toBe(`timeout 5 tcpdump -s 0 -c 100 -i 'any' -w '${tmp}' 'host 10.0.0.1'`);
    expect(backend.calls[1]).toBe(`stat -c %s '${tmp}'`);
    expect(backend.calls[2]).toBe(`tcpdump -nn -r '${tmp}' 2>/dev/null | head -c 2097152`);
    expect(backend.calls[3]).toBe(`rm -f '${tmp}'`);
    expect(sftp.readFile).toHaveBeenCalledTimes(1);
    expect(sftp.readFile.mock.calls[0][0]).toBe(tmp);
  });

  it('defaults: omitted durationMs/maxPackets use the SDK capture limits (60 s / 20000)', async () => {
    const backend = fakeBackend(okResponses());
    const out = await handleDiagnosticsRequest('capture', { ...ADDR, credentials: CREDS, filter: 'icmp' }, depsFor(backend, fakeSftp()));
    expect(out.status).toBe(200);
    expect(backend.calls[0]).toMatch(/^timeout 60 tcpdump -s 0 -c 20000 -i 'any' -w '\/tmp\/unm-capture-/);
  });

  it('exit 124 (capture window elapsed): 200 + truncated:true, partial file still fetched + cleaned', async () => {
    const backend = fakeBackend([
      { match: /^timeout \d+ tcpdump/, result: { code: 124, stdout: '', stderr: '' } },
      { match: /^stat -c %s/, result: { code: 0, stdout: '2048\n', stderr: '' } },
      { match: /^tcpdump -nn -r/, result: { code: 0, stdout: TCPDUMP_TEXT, stderr: '' } },
    ]);
    const sftp = fakeSftp();
    const out = await handleDiagnosticsRequest('capture', { ...ADDR, credentials: CREDS, filter: 'host 1.1.1.1' }, depsFor(backend, sftp));
    expect(out.status).toBe(200);
    const body = out.body as { summary: { truncated: boolean; byteCount: number }; pcapBase64: string; error?: string };
    expect(body.error).toBeUndefined();
    expect(body.summary.truncated).toBe(true);
    expect(body.summary.byteCount).toBe(2048);
    expect(body.pcapBase64).not.toBe('');
    expect(backend.calls[3]).toMatch(/^rm -f '\/tmp\/unm-capture-/);
  });

  it('oversize (stat > maxBytes): 200 + truncated:true, capture kept (not re-run), fetched + cleaned', async () => {
    const backend = fakeBackend(okResponses('20971520\n'));
    const sftp = fakeSftp();
    const out = await handleDiagnosticsRequest(
      'capture',
      { ...ADDR, credentials: CREDS, filter: 'host 1.1.1.1', maxBytes: 1024 },
      depsFor(backend, sftp),
    );
    expect(out.status).toBe(200);
    const body = out.body as { summary: { truncated: boolean; byteCount: number }; error?: string };
    expect(body.error).toBeUndefined();
    expect(body.summary.truncated).toBe(true);
    expect(body.summary.byteCount).toBe(20971520);
    // Exactly one capture exec — oversize never re-captures (validator accepts
    // an oversize maxBytes by design; this is its only enforcement point).
    expect(backend.calls.filter((c) => c.startsWith('timeout '))).toHaveLength(1);
    expect(sftp.readFile).toHaveBeenCalledTimes(1);
    expect(backend.calls[3]).toMatch(/^rm -f '\/tmp\/unm-capture-/);
  });

  it('SFTP fetch failure: 200 + error, summary still real, cleanup exec STILL recorded', async () => {
    const backend = fakeBackend(okResponses());
    const sftp = { readFile: jest.fn(async (): Promise<Buffer> => { throw new Error('SFTP stream broke'); }) };
    const out = await handleDiagnosticsRequest('capture', { ...ADDR, credentials: CREDS, filter: 'host 1.1.1.1' }, depsFor(backend, sftp));
    expect(out.status).toBe(200);
    const body = out.body as { summary: { byteCount: number; packetCount: number }; pcapBase64: string; error?: string };
    expect(body.error).toMatch(/pcap fetch failed/);
    expect(body.pcapBase64).toBe('');
    expect(body.summary.byteCount).toBe(4096);
    expect(body.summary.packetCount).toBe(5);
    // The global constraint: never leave artifacts on vantage devices — the
    // cleanup exec must be recorded even when the fetch failed.
    expect(backend.calls[3]).toMatch(/^rm -f '\/tmp\/unm-capture-/);
  });

  it('tcpdump missing (exit 127): 200 + error, no file work beyond cleanup', async () => {
    const backend = fakeBackend([
      { match: /^timeout \d+ tcpdump/, result: { code: 127, stdout: '', stderr: 'sh: tcpdump: not found\n' } },
    ]);
    const sftp = fakeSftp();
    const out = await handleDiagnosticsRequest('capture', { ...ADDR, credentials: CREDS, filter: 'host 1.1.1.1' }, depsFor(backend, sftp));
    expect(out.status).toBe(200);
    const body = out.body as { pcapBase64: string; error?: string };
    expect(body.error).toBe('tcpdump not installed');
    expect(body.pcapBase64).toBe('');
    // No file was ever created: only the capture exec + the (no-op) cleanup.
    expect(backend.calls).toHaveLength(2);
    expect(backend.calls[1]).toMatch(/^rm -f '\/tmp\/unm-capture-/);
    expect(sftp.readFile).not.toHaveBeenCalled();
  });

  it('device error (exit 2): 200 + device stderr as error, cleanup recorded', async () => {
    const backend = fakeBackend([
      { match: /^timeout \d+ tcpdump/, result: { code: 2, stdout: '', stderr: 'tcpdump: expression fails to parse' } },
    ]);
    const out = await handleDiagnosticsRequest('capture', { ...ADDR, credentials: CREDS, filter: 'bogus((' }, depsFor(backend, fakeSftp()));
    expect(out.status).toBe(200);
    const body = out.body as { error?: string };
    expect(body.error).toContain('expression fails to parse');
    expect(backend.calls).toHaveLength(2);
    expect(backend.calls[1]).toMatch(/^rm -f '\/tmp\/unm-capture-/);
  });

  it('summary pass timeout: best-effort zero stats, capture result still complete + cleaned', async () => {
    const backend = fakeBackend([
      { match: /^timeout \d+ tcpdump/, result: { code: 0, stdout: '', stderr: '' } },
      { match: /^stat -c %s/, result: { code: 0, stdout: '4096\n', stderr: '' } },
      { match: /^tcpdump -nn -r/, result: new SshTimeoutError('summary read timed out') },
    ]);
    const sftp = fakeSftp();
    const out = await handleDiagnosticsRequest('capture', { ...ADDR, credentials: CREDS, filter: 'host 1.1.1.1' }, depsFor(backend, sftp));
    expect(out.status).toBe(200);
    const body = out.body as { summary: { packetCount: number; byteCount: number }; pcapBase64: string; error?: string };
    expect(body.error).toBeUndefined();
    expect(body.summary.packetCount).toBe(0);
    expect(body.summary.byteCount).toBe(4096);
    expect(body.pcapBase64).not.toBe('');
    expect(backend.calls[3]).toMatch(/^rm -f '\/tmp\/unm-capture-/);
  });

  it('SSH transport failure mid-capture: 502, cleanup exec STILL recorded', async () => {
    const backend = fakeBackend([
      { match: /^timeout \d+ tcpdump/, result: new SshError('SSH connect failed: ECONNRESET') },
    ]);
    const out = await handleDiagnosticsRequest('capture', { ...ADDR, credentials: CREDS, filter: 'host 1.1.1.1' }, depsFor(backend, fakeSftp()));
    expect(out.status).toBe(502);
    expect(backend.calls).toHaveLength(2);
    expect(backend.calls[1]).toMatch(/^rm -f '\/tmp\/unm-capture-/);
  });
});

// --- validation + filter-injection guards (400 before any SSH/SFTP call) -------------------------

describe('POST /diagnostics/capture validation', () => {
  it('missing filter: 400 before any SSH/SFTP call', async () => {
    const backend = fakeBackend();
    const sftp = fakeSftp();
    const deps = depsFor(backend, sftp);
    const out = await handleDiagnosticsRequest('capture', { ...ADDR, credentials: CREDS }, deps);
    expect(out.status).toBe(400);
    expect((out.body as { error: string }).error).toMatch(/filter/);
    expect(deps.backendFor).not.toHaveBeenCalled();
    expect(deps.sftpFor).not.toHaveBeenCalled();
    expect(backend.exec).not.toHaveBeenCalled();
  });

  it('whitespace-only filter: 400 (validator trims)', async () => {
    const backend = fakeBackend();
    const out = await handleDiagnosticsRequest('capture', { ...ADDR, credentials: CREDS, filter: '   ' }, depsFor(backend, fakeSftp()));
    expect(out.status).toBe(400);
    expect(backend.exec).not.toHaveBeenCalled();
  });

  it("injection filter '; rm -rf / : arrives FULLY QUOTED — command structure unaltered", async () => {
    // Controller handoff (Task 1 review): the SDK validator does NOT restrict
    // filter characters (free-form by design) — injection safety is the
    // plugin's responsibility. shQuote must turn the whole filter into one
    // opaque argv token: POSIX '\'' escaping, no shell metacharacter escape.
    const backend = fakeBackend(okResponses());
    const out = await handleDiagnosticsRequest('capture', { ...ADDR, credentials: CREDS, filter: "'; rm -rf /" }, depsFor(backend, fakeSftp()));
    expect(out.status).toBe(200);
    const tmp = tmpPathOf(backend.calls[0]);
    // Exact command string: shQuote("'; rm -rf /") === ''\''; rm -rf /'
    expect(backend.calls[0]).toBe(`timeout 60 tcpdump -s 0 -c 20000 -i 'any' -w '${tmp}' ''\\''; rm -rf /'`);
    // Structure unaltered: exactly one tcpdump invocation; the payload never
    // appears outside the quoted filter token.
    expect(backend.calls[0].startsWith('timeout ')).toBe(true);
    expect(backend.calls.filter((c) => c.startsWith('timeout '))).toHaveLength(1);
    expect(backend.calls[0].endsWith("''\\''; rm -rf /'")).toBe(true);
  });

  it('filter starting with "-" (tcpdump option-injection guard): 400, no exec', async () => {
    const backend = fakeBackend();
    const out = await handleDiagnosticsRequest('capture', { ...ADDR, credentials: CREDS, filter: '-w /etc/shadow' }, depsFor(backend, fakeSftp()));
    expect(out.status).toBe(400);
    expect((out.body as { error: string }).error).toMatch(/option-injection|must not start/);
    expect(backend.exec).not.toHaveBeenCalled();
  });

  it('filter with control characters: 400, no exec', async () => {
    const backend = fakeBackend();
    const out = await handleDiagnosticsRequest('capture', { ...ADDR, credentials: CREDS, filter: 'host 1.1.1.1\n; rm -rf /' }, depsFor(backend, fakeSftp()));
    expect(out.status).toBe(400);
    expect((out.body as { error: string }).error).toMatch(/control character/);
    expect(backend.exec).not.toHaveBeenCalled();
  });
});

// --- parseTcpdumpTextOutput (pure parser, captured in this file per the brief's file list) -------

describe('parseTcpdumpTextOutput', () => {
  it('parses real tcpdump -nn -r text: counts, talkers (src IPs), protocols', () => {
    const r = parseTcpdumpTextOutput(TCPDUMP_TEXT);
    expect(r.packetCount).toBe(5);
    expect(r.topTalkers).toEqual([
      { ip: '192.168.1.10', count: 3 },
      { ip: '1.1.1.1', count: 1 },
    ]);
    expect(r.protocols).toEqual([
      { proto: 'tcp', count: 2 },
      { proto: 'arp', count: 1 },
      { proto: 'icmp', count: 1 },
      { proto: 'udp', count: 1 },
    ]);
  });

  it('caps top talkers at 5, count desc then ip asc (deterministic)', () => {
    const lines = ['10.0.0.7', '10.0.0.6', '10.0.0.5', '10.0.0.4', '10.0.0.3', '10.0.0.2', '10.0.0.1'].map(
      (ip) => `10:11:12.000000 IP ${ip} > 10.0.0.100: Flags [S.], seq 1:2, ack 0, win 65535, length 0`,
    );
    const r = parseTcpdumpTextOutput(lines.join('\n'));
    expect(r.packetCount).toBe(7);
    expect(r.topTalkers).toEqual([
      { ip: '10.0.0.1', count: 1 },
      { ip: '10.0.0.2', count: 1 },
      { ip: '10.0.0.3', count: 1 },
      { ip: '10.0.0.4', count: 1 },
      { ip: '10.0.0.5', count: 1 },
    ]);
  });

  it('IPv6 lines: src port stripped from the talker, ICMP6 buckets as icmp', () => {
    const r = parseTcpdumpTextOutput('10:00:00.000000 IP6 fe80::1.22 > ff02::1.22: ICMP6, echo request, length 8\n');
    expect(r.packetCount).toBe(1);
    expect(r.topTalkers).toEqual([{ ip: 'fe80::1', count: 1 }]);
    expect(r.protocols).toEqual([{ proto: 'icmp', count: 1 }]);
  });

  it('bare IPv4 endpoints (no port suffix) keep the full address', () => {
    const r = parseTcpdumpTextOutput('10:00:00.000000 IP 10.0.0.1 > 10.0.0.2: ICMP echo request, id 1, seq 1, length 64\n');
    expect(r.topTalkers).toEqual([{ ip: '10.0.0.1', count: 1 }]);
  });

  it('garbage / empty input never throws → zeros', () => {
    expect(parseTcpdumpTextOutput('')).toEqual({ packetCount: 0, topTalkers: [], protocols: [] });
    expect(parseTcpdumpTextOutput('total nonsense\n\nnot a packet line\n')).toEqual({ packetCount: 0, topTalkers: [], protocols: [] });
  });
});