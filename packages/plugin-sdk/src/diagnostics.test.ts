/**
 * Unit tests for the device-originated network-diagnostics contract
 * (capability 'diagnostics'). Pure-logic: request validation + the shared
 * ping-output parser. No exec, no network, no child_process.
 */

import {
  DiagnosticsTestType,
  validateDiagnosticsRequest,
  parsePingOutput,
  DEFAULT_DIAGNOSTIC_LIMITS,
} from './diagnostics';

// --- iputils-standard fixtures (real `ping` output shapes) -----------------
// 4 sent / 4 received — a clean run. Per-reply "time=NN.N ms" feeds avg/jitter.
const PING_FIXTURE_4OF4 = [
  'PING example.com (93.184.216.34) 56(84) bytes of data.',
  '64 bytes from 93.184.216.34 (93.184.216.34): icmp_seq=1 ttl=54 time=13.4 ms',
  '64 bytes from 93.184.216.34 (93.184.216.34): icmp_seq=2 ttl=54 time=13.7 ms',
  '64 bytes from 93.184.216.34 (93.184.216.34): icmp_seq=3 ttl=54 time=13.2 ms',
  '64 bytes from 93.184.216.34 (93.184.216.34): icmp_seq=4 ttl=54 time=14.1 ms',
  '',
  '--- example.com ping statistics ---',
  '4 packets transmitted, 4 received, 0% packet loss, time 3004ms',
  'rtt min/avg/max/mdev = 13.200/13.600/14.100/0.346 ms',
  '',
].join('\n');

// 4 sent / 2 received — 50% loss. Exit code would be 1, but the summary line
// is still present and must parse (partial output is a valid measurement).
const PING_FIXTURE_2OF4 = [
  'PING example.com (93.184.216.34) 56(84) bytes of data.',
  '64 bytes from 93.184.216.34 (93.184.216.34): icmp_seq=1 ttl=54 time=13.4 ms',
  '64 bytes from 93.184.216.34 (93.184.216.34): icmp_seq=3 ttl=54 time=14.2 ms',
  '',
  '--- example.com ping statistics ---',
  '4 packets transmitted, 2 received, 50% packet loss, time 3005ms',
  'rtt min/avg/max/mdev = 13.400/13.800/14.200/0.566 ms',
  '',
].join('\n');

// 4 sent / 0 received — total loss. No per-reply lines; only the summary.
const PING_FIXTURE_0OF4 = [
  'PING example.com (93.184.216.34) 56(84) bytes of data.',
  '',
  '--- example.com ping statistics ---',
  '4 packets transmitted, 0 received, 100% packet loss, time 3003ms',
  '',
].join('\n');

describe('validateDiagnosticsRequest — happy paths', () => {
  it('accepts a minimal ping request', () => {
    expect(validateDiagnosticsRequest('ping', { host: '10.0.0.1' }).ok).toBe(true);
  });

  it('accepts a port-check request', () => {
    expect(validateDiagnosticsRequest('port-check', { host: 'example.com', port: 443 }).ok).toBe(true);
  });

  it('accepts a capture request (BPF filter may contain spaces/operators)', () => {
    expect(validateDiagnosticsRequest('capture', { filter: 'host 10.0.0.1 and port 80' }).ok).toBe(true);
  });
});

describe('validateDiagnosticsRequest — rejects', () => {
  it('rejects empty params for every test type (required fields missing)', () => {
    (['ping', 'port-check', 'traceroute', 'dns-check', 'route-lookup', 'capture'] as DiagnosticsTestType[]).forEach((t) =>
      expect(validateDiagnosticsRequest(t, {}).ok).toBe(false));
  });

  it('rejects each empty-params case with a non-empty error string', () => {
    (['ping', 'port-check', 'traceroute', 'dns-check', 'route-lookup', 'capture'] as DiagnosticsTestType[]).forEach((t) => {
      const r = validateDiagnosticsRequest(t, {});
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.error.length).toBeGreaterThan(0);
    });
  });

  it('rejects port 0 and port above 65535', () => {
    expect(validateDiagnosticsRequest('port-check', { host: 'h', port: 0 }).ok).toBe(false);
    expect(validateDiagnosticsRequest('port-check', { host: 'h', port: 70000 }).ok).toBe(false);
  });

  it('rejects a host containing shell metacharacters (command-injection guard)', () => {
    expect(validateDiagnosticsRequest('ping', { host: 'h; rm -rf /' }).ok).toBe(false);
  });

  it('rejects count above the maxCount cap (no silent clamping)', () => {
    expect(validateDiagnosticsRequest('ping', { host: 'h', count: 999 }).ok).toBe(false); // > maxCount 20
  });

  it('rejects a blank capture filter', () => {
    expect(validateDiagnosticsRequest('capture', { filter: '   ' }).ok).toBe(false);
  });
});

describe('validateDiagnosticsRequest — defaults + limits override', () => {
  it('applies count and timeoutMs defaults on the happy path', () => {
    const r = validateDiagnosticsRequest('ping', { host: '10.0.0.1' });
    expect((r as { ok: true; params: { count: number } }).params.count).toBe(4);
    expect((r as { ok: true; params: { timeoutMs: number } }).params.timeoutMs).toBe(30000);
  });

  it('honours a limits override that raises the cap', () => {
    expect(validateDiagnosticsRequest('ping', { host: 'h', count: 30 }, { maxCount: 50 }).ok).toBe(true);
  });
});

describe('DEFAULT_DIAGNOSTIC_LIMITS', () => {
  it('pins the spec default limits', () => {
    expect(DEFAULT_DIAGNOSTIC_LIMITS.ping).toEqual({ maxCount: 20, defaultTimeoutMs: 30000 });
    expect(DEFAULT_DIAGNOSTIC_LIMITS['port-check']).toEqual({ maxPort: 65535, defaultTimeoutMs: 10000 });
    expect(DEFAULT_DIAGNOSTIC_LIMITS.traceroute).toEqual({ maxHops: 30, defaultTimeoutMs: 60000 });
    expect(DEFAULT_DIAGNOSTIC_LIMITS['dns-check']).toEqual({ defaultTimeoutMs: 15000 });
    expect(DEFAULT_DIAGNOSTIC_LIMITS['route-lookup']).toEqual({ defaultTimeoutMs: 10000 });
    expect(DEFAULT_DIAGNOSTIC_LIMITS.capture).toEqual({
      maxDurationMs: 60000,
      maxPackets: 20000,
      maxBytes: 10485760,
      defaultTimeoutMs: 60000,
    });
  });
});

describe('parsePingOutput', () => {
  it('parses a clean 4/4 run', () => {
    const res = parsePingOutput(PING_FIXTURE_4OF4, 4);
    expect(res).toMatchObject({ reachable: true, sent: 4, received: 4, lossPercent: 0 });
    // mean of fixture RTT samples (13.4 + 13.7 + 13.2 + 14.1) / 4 = 13.6
    expect(res.avgMs).toBeCloseTo(13.6, 1);
  });

  it('parses a 50%-loss run (exit-1 partial output is still a valid measurement)', () => {
    expect(parsePingOutput(PING_FIXTURE_2OF4, 4)).toMatchObject({
      reachable: true,
      sent: 4,
      received: 2,
      lossPercent: 50,
    });
  });

  it('parses a total-loss run (summary still parsed, no RTT samples)', () => {
    const res = parsePingOutput(PING_FIXTURE_0OF4, 4);
    expect(res).toMatchObject({ reachable: false, lossPercent: 100, received: 0 });
    expect(res.avgMs).toBeNull();
    expect(res.jitterMs).toBeNull();
  });
});