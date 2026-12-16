/**
 * Route-level tests for POST /diagnostics/* (Task 2).
 *
 * The SSH pool is faked the way actions/firewallRules.test.ts fakes the action
 * runner: a fake backend whose `exec` dispatches on command content and
 * returns canned output. `handleDiagnosticsRequest` is the unit the express
 * routes call, so the whole validate → credentials → runner → HTTP-status
 * chain is exercised without a live device.
 */

import { SshError, type ExecResult } from '@unm/plugin-sdk';
import { handleDiagnosticsRequest, type DiagnosticsExecBackend, type DiagnosticsRouteDeps } from './routes';

const ADDR = { managementAddress: '192.168.1.10' };
const CREDS = { username: 'admin', password: 'secret' };

const PING_OK = [
  'PING 1.1.1.1 (1.1.1.1) 56(84) bytes of data.',
  '64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=12.3 ms',
  '64 bytes from 1.1.1.1: icmp_seq=2 ttl=57 time=13.1 ms',
  '',
  '--- 1.1.1.1 ping statistics ---',
  '2 packets transmitted, 2 received, 0% packet loss, time 1002ms',
  'rtt min/avg/max/mdev = 12.300/12.700/13.100/0.400 ms',
].join('\n');

const TRACEROUTE_OK = [
  'traceroute to 1.1.1.1 (1.1.1.1), 30 hops max, 60 byte packets',
  ' 1   192.168.1.1   0.512 ms  0.480 ms  0.455 ms',
  ' 2   * * *',
  ' 3   10.0.0.1   8.100 ms  8.200 ms  8.300 ms',
].join('\n');

const DIG_OK = [
  'example.com.\t\t300\tIN\tA\t93.184.216.34',
  'example.com.\t\t300\tIN\tA\t93.184.216.35',
  '',
  ';; SERVER: 192.168.1.1#53(192.168.1.1)',
].join('\n');

const GETENT_OK = '93.184.216.34  STREAM example.com.\n93.184.216.35  STREAM example.com.\n';

const ROUTE_GET_OK = 'default via 192.168.1.1 dev eth0 proto static src 192.168.1.50 uid 0\n cache\n';
const NEIGH_OK = '192.168.1.1 dev eth0 lladdr aa:bb:cc:dd:ee:ff REACHABLE\n';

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

function depsFor(backend: DiagnosticsExecBackend): DiagnosticsRouteDeps & { backendFor: jest.Mock } {
  return { backendFor: jest.fn(async () => backend) };
}

// --- happy paths ----------------------------------------------------------------------------

describe('POST /diagnostics happy paths', () => {
  it('ping: 200 + SDK-parsed result', async () => {
    const backend = fakeBackend([{ match: /^ping /, result: { code: 0, stdout: PING_OK, stderr: '' } }]);
    const out = await handleDiagnosticsRequest('ping', { ...ADDR, credentials: CREDS, host: '1.1.1.1', count: 2 }, depsFor(backend));
    expect(out.status).toBe(200);
    expect(out.body).toMatchObject({ reachable: true, sent: 2, received: 2, lossPercent: 0 });
    expect((out.body as { avgMs: number | null }).avgMs).toBeCloseTo(12.7, 1);
    expect(backend.calls[0]).toContain('ping -c 2');
  });

  it('traceroute: 200 + parsed hops (star hop = null ip/rtt)', async () => {
    const backend = fakeBackend([{ match: /traceroute/, result: { code: 0, stdout: TRACEROUTE_OK, stderr: '' } }]);
    const out = await handleDiagnosticsRequest('traceroute', { ...ADDR, credentials: CREDS, target: '1.1.1.1' }, depsFor(backend));
    expect(out.status).toBe(200);
    const body = out.body as { completed: boolean; hops: { hop: number; ip: string | null; rttMs: [number, number, number] | null }[] };
    expect(body.completed).toBe(true);
    expect(body.hops).toHaveLength(3);
    expect(body.hops[1]).toMatchObject({ hop: 2, ip: null, rttMs: null });
    expect(body.hops[0]?.ip).toBe('192.168.1.1');
  });

  it('port-check tcp: 200 + open with latency', async () => {
    const backend = fakeBackend([{ match: /dev\/tcp/, result: { code: 0, stdout: '', stderr: '' } }]);
    const out = await handleDiagnosticsRequest('port-check', { ...ADDR, credentials: CREDS, host: '1.1.1.1', port: 443 }, depsFor(backend));
    expect(out.status).toBe(200);
    expect(out.body).toMatchObject({ host: '1.1.1.1', port: 443, protocol: 'tcp', open: true });
    expect(typeof (out.body as { latencyMs: number | null }).latencyMs).toBe('number');
  });

  it('port-check udp without nc: 200 + documented best-effort error', async () => {
    const backend = fakeBackend([
      { match: /command -v nc/, result: { code: 1, stdout: '', stderr: '' } },
      { match: /nc -z/, result: { code: 0, stdout: '', stderr: '' } },
    ]);
    const out = await handleDiagnosticsRequest('port-check', { ...ADDR, credentials: CREDS, host: '1.1.1.1', port: 53, protocol: 'udp' }, depsFor(backend));
    expect(out.status).toBe(200);
    expect(out.body).toMatchObject({ open: false, error: 'udp-check unsupported: nc not installed' });
  });

  it('port-check tcp without tooling (exit 127): 200 + error, NOT a silent closed', async () => {
    // Reviewer fix: `timeout`/`bash` absent on the target must surface an
    // `error` — a silent {open:false} is indistinguishable from a closed port.
    const backend = fakeBackend([
      { match: /dev\/tcp/, result: { code: 127, stdout: '', stderr: 'bash: timeout: command not found\n' } },
    ]);
    const out = await handleDiagnosticsRequest('port-check', { ...ADDR, credentials: CREDS, host: '1.1.1.1', port: 443 }, depsFor(backend));
    expect(out.status).toBe(200);
    expect(out.body).toMatchObject({ host: '1.1.1.1', port: 443, protocol: 'tcp', open: false, latencyMs: null });
    const err = (out.body as { error?: string }).error;
    expect(typeof err).toBe('string');
    expect((err as string).length).toBeGreaterThan(0);
    expect(err).toContain('not found');
  });

  it('dns-check via dig: 200 + addresses + server', async () => {
    const backend = fakeBackend([
      { match: /command -v dig/, result: { code: 0, stdout: '/usr/bin/dig\n', stderr: '' } },
      { match: /^dig /, result: { code: 0, stdout: DIG_OK, stderr: '' } },
    ]);
    const out = await handleDiagnosticsRequest('dns-check', { ...ADDR, credentials: CREDS, name: 'example.com' }, depsFor(backend));
    expect(out.status).toBe(200);
    expect(out.body).toMatchObject({ name: 'example.com', addresses: ['93.184.216.34', '93.184.216.35'], serversUsed: ['192.168.1.1'] });
  });

  it('dns-check getent fallback (no dig): 200 + addresses, no servers', async () => {
    const backend = fakeBackend([
      { match: /command -v dig/, result: { code: 1, stdout: '', stderr: '' } },
      { match: /^getent /, result: { code: 0, stdout: GETENT_OK, stderr: '' } },
    ]);
    const out = await handleDiagnosticsRequest('dns-check', { ...ADDR, credentials: CREDS, name: 'example.com' }, depsFor(backend));
    expect(out.status).toBe(200);
    expect(out.body).toMatchObject({ addresses: ['93.184.216.34', '93.184.216.35'], serversUsed: [] });
    expect((out.body as { error?: string }).error).toBeUndefined();
  });

  it('dns-check: latencyMs excludes the `command -v dig` probe round-trip', async () => {
    // Reviewer fix (Important #2): the tool probe is a SEPARATE exec
    // round-trip; latencyMs must measure only the dig/getent run — the
    // port-check runner deliberately starts its clock AFTER its `nc` probe,
    // mirror that. Mocked clock: the probe burns 200 ms, the dig run 50 ms
    // → a correct runner reports 50, never 250.
    jest.useFakeTimers();
    try {
      const backend: DiagnosticsExecBackend = {
        exec: jest.fn(async (command: string): Promise<ExecResult> => {
          if (/command -v dig/.test(command)) {
            jest.advanceTimersByTime(200); // probe round-trip
            return { code: 0, stdout: '/usr/bin/dig\n', stderr: '' };
          }
          jest.advanceTimersByTime(50); // the dig run itself
          return { code: 0, stdout: DIG_OK, stderr: '' };
        }),
      };
      const out = await handleDiagnosticsRequest('dns-check', { ...ADDR, credentials: CREDS, name: 'example.com' }, depsFor(backend));
      expect(out.status).toBe(200);
      expect((out.body as { latencyMs: number | null }).latencyMs).toBe(50);
    } finally {
      jest.useRealTimers();
    }
  });

  it('route-lookup with arp: 200 + route fields + neigh entry', async () => {
    const backend = fakeBackend([
      { match: /^ip route get/, result: { code: 0, stdout: ROUTE_GET_OK, stderr: '' } },
      { match: /^ip neigh/, result: { code: 0, stdout: NEIGH_OK, stderr: '' } },
    ]);
    const out = await handleDiagnosticsRequest('route-lookup', { ...ADDR, credentials: CREDS, target: '192.168.1.1', arp: true }, depsFor(backend));
    expect(out.status).toBe(200);
    expect(out.body).toMatchObject({
      target: '192.168.1.1',
      route: { gateway: '192.168.1.1', interface: 'eth0', source: '192.168.1.50' },
      arp: [{ ip: '192.168.1.1', interface: 'eth0', mac: 'aa:bb:cc:dd:ee:ff' }],
    });
  });
});

// --- 400: validation, BEFORE any SSH call -----------------------------------------------------

describe('POST /diagnostics validation (400 before SSH)', () => {
  it('rejects an empty body', async () => {
    const backend = fakeBackend();
    const deps = depsFor(backend);
    const out = await handleDiagnosticsRequest('ping', {}, deps);
    expect(out.status).toBe(400);
    expect(deps.backendFor).not.toHaveBeenCalled();
    expect(backend.exec).not.toHaveBeenCalled();
  });

  it('rejects missing host params', async () => {
    const backend = fakeBackend();
    const deps = depsFor(backend);
    const out = await handleDiagnosticsRequest('ping', { ...ADDR, credentials: CREDS }, deps);
    expect(out.status).toBe(400);
    expect((out.body as { error: string }).error).toMatch(/host/);
    expect(backend.exec).not.toHaveBeenCalled();
  });

  it('rejects an injection host', async () => {
    const backend = fakeBackend();
    const deps = depsFor(backend);
    const out = await handleDiagnosticsRequest('ping', { ...ADDR, credentials: CREDS, host: 'h; rm -rf /' }, deps);
    expect(out.status).toBe(400);
    expect((out.body as { error: string }).error).toMatch(/injection|allowed set/i);
    expect(backend.exec).not.toHaveBeenCalled();
  });

  it('rejects port 70000', async () => {
    const backend = fakeBackend();
    const deps = depsFor(backend);
    const out = await handleDiagnosticsRequest('port-check', { ...ADDR, credentials: CREDS, host: '1.1.1.1', port: 70000 }, deps);
    expect(out.status).toBe(400);
    expect(backend.exec).not.toHaveBeenCalled();
  });

  it('rejects missing credentials BEFORE touching SSH', async () => {
    const backend = fakeBackend();
    const deps = depsFor(backend);
    const out = await handleDiagnosticsRequest('ping', { ...ADDR, host: '1.1.1.1' }, deps);
    expect(out.status).toBe(400);
    expect((out.body as { error: string }).error).toMatch(/credentials/);
    expect(deps.backendFor).not.toHaveBeenCalled();
    expect(backend.exec).not.toHaveBeenCalled();
  });
});

// --- device-side failure = 200 with error; transport failure = 502 ------------------------------

describe('POST /diagnostics failure semantics', () => {
  it('traceroute exit 127 (binary missing): 200 + completed:false + error', async () => {
    const backend = fakeBackend([{ match: /traceroute/, result: { code: 127, stdout: '', stderr: 'traceroute: not found' } }]);
    const out = await handleDiagnosticsRequest('traceroute', { ...ADDR, credentials: CREDS, target: '1.1.1.1' }, depsFor(backend));
    expect(out.status).toBe(200);
    expect(out.body).toMatchObject({ target: '1.1.1.1', completed: false, hops: [], error: 'traceroute not installed' });
  });

  it('SSH connect failure: 502 + error', async () => {
    const backend = fakeBackend([
      { match: /^ping /, result: new SshError('SSH connect to 192.168.1.10:22 failed: connect ECONNREFUSED') },
    ]);
    const out = await handleDiagnosticsRequest('ping', { ...ADDR, credentials: CREDS, host: '1.1.1.1' }, depsFor(backend));
    expect(out.status).toBe(502);
    expect((out.body as { error: string }).error).toMatch(/ECONNREFUSED/);
  });
});