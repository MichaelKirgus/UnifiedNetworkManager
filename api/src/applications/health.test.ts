/**
 * Unit tests for the pure health-evaluation engine (app observability, Plan 2 Task 6).
 *
 * db-free module — no mocks of db needed; transports (http/tcp) are injected
 * as fakes, so no real sockets. What is pinned: defensive parsing (malformed
 * entries dropped, never throws), {ip}/{port} placeholder substitution, the
 * pass rules (default 2xx / expectStatus / tcp connect / exec exit code), the
 * exec gate (off → skipped-with-warning, never run), target-missing → UNKNOWN,
 * and the derivation (hard fail → UNHEALTHY; unrunnable → UNKNOWN; all pass →
 * HEALTHY). Plus builtin-preset data quality (round-trip, no exec checks).
 */

import { evaluateHealthChecks, parseHealthChecks } from './health';
import { BUILTIN_PROFILES } from './presets';

const TARGET = { ips: ['10.0.0.5'], ports: ['8080'] };

function execGate(enabled: boolean, impl?: () => Promise<{ exitCode: number; stdout: string; stderr: string; truncated: boolean }>) {
  return {
    enabled,
    run: jest.fn(impl ?? (async () => ({ exitCode: 0, stdout: '', stderr: '', truncated: false }))),
  };
}

// --- parseHealthChecks ---------------------------------------------------------------

describe('parseHealthChecks', () => {
  it('parses valid entries and drops malformed ones (never throws)', () => {
    const raw = JSON.stringify([
      { type: 'http', url: 'http://{ip}:{port}/health' },
      { type: 'tcp', port: 5432 },
      { type: 'tcp' },
      { type: 'http' },
      { type: 'exec', command: ['true'] },
      { type: 'exec', command: 'true' },
      { type: 'ftp', url: 'x' },
      'not-an-object',
      null,
    ]);
    const checks = parseHealthChecks(raw);
    expect(checks).toEqual([
      { type: 'http', url: 'http://{ip}:{port}/health' },
      { type: 'tcp', port: 5432 },
      { type: 'exec', command: ['true'] },
    ]);
  });

  it('invalid JSON → []', () => {
    expect(parseHealthChecks('{not json')).toEqual([]);
    expect(parseHealthChecks('')).toEqual([]);
    expect(parseHealthChecks('{"type":"tcp"}')).toEqual([]);
  });

  it('malformed optional fields are ignored, entry kept', () => {
    const checks = parseHealthChecks(JSON.stringify([
      { type: 'http', url: 'http://x/', expectStatus: '200', timeoutMs: 'fast' },
    ]));
    expect(checks).toEqual([{ type: 'http', url: 'http://x/' }]);
  });
});

// --- http checks -----------------------------------------------------------------------

describe('evaluateHealthChecks — http', () => {
  it('passes on 2xx by default', async () => {
    const http = jest.fn(async () => 200);
    const result = await evaluateHealthChecks(
      [{ type: 'http', url: 'http://{ip}:{port}/status.php' }],
      TARGET,
      execGate(false),
      { http },
    );
    expect(result).toEqual({ status: 'HEALTHY', reasons: [] });
    expect(http).toHaveBeenCalledWith('http://10.0.0.5:8080/status.php', expect.any(Number));
  });

  it('fails on non-2xx with a critical reason', async () => {
    const http = jest.fn(async () => 502);
    const result = await evaluateHealthChecks(
      [{ type: 'http', url: 'http://{ip}:{port}/status.php' }],
      TARGET,
      execGate(false),
      { http },
    );
    expect(result.status).toBe('UNHEALTHY');
    expect(result.reasons).toHaveLength(1);
    expect(result.reasons[0].severity).toBe('critical');
    expect(result.reasons[0].message).toContain('502');
  });

  it('honors expectStatus (exact match)', async () => {
    const checks = [{ type: 'http' as const, url: 'http://{ip}:{port}/', expectStatus: 301 }];
    const ok = await evaluateHealthChecks(checks, TARGET, execGate(false), { http: async () => 301 });
    expect(ok.status).toBe('HEALTHY');
    const bad = await evaluateHealthChecks(checks, TARGET, execGate(false), { http: async () => 200 });
    expect(bad.status).toBe('UNHEALTHY');
  });

  it('transport error/timeout → UNHEALTHY critical', async () => {
    const http = jest.fn(async () => { throw new Error('ETIMEDOUT'); });
    const result = await evaluateHealthChecks(
      [{ type: 'http', url: 'http://{ip}:{port}/' }],
      TARGET,
      execGate(false),
      { http },
    );
    expect(result.status).toBe('UNHEALTHY');
    expect(result.reasons[0].severity).toBe('critical');
  });

  it('forwards timeoutMs to the transport (default when absent)', async () => {
    const http = jest.fn(async () => 200);
    await evaluateHealthChecks([{ type: 'http', url: 'http://x/', timeoutMs: 1234 }], TARGET, execGate(false), { http });
    expect(http).toHaveBeenCalledWith('http://x/', 1234);
    await evaluateHealthChecks([{ type: 'http', url: 'http://x/' }], TARGET, execGate(false), { http });
    expect(http).toHaveBeenCalledWith('http://x/', expect.any(Number));
  });

  it('missing target ip/port → UNKNOWN + warning, transport untouched', async () => {
    const http = jest.fn(async () => 200);
    const result = await evaluateHealthChecks(
      [{ type: 'http', url: 'http://{ip}:{port}/status.php' }],
      { ips: [], ports: [] },
      execGate(false),
      { http },
    );
    expect(result.status).toBe('UNKNOWN');
    expect(result.reasons[0].severity).toBe('warning');
    expect(http).not.toHaveBeenCalled();
  });
});

// --- tcp checks ------------------------------------------------------------------------

describe('evaluateHealthChecks — tcp', () => {
  it('passes when the connect succeeds', async () => {
    const tcp = jest.fn(async () => undefined);
    const result = await evaluateHealthChecks([{ type: 'tcp', port: 5432 }], TARGET, execGate(false), { tcp });
    expect(result).toEqual({ status: 'HEALTHY', reasons: [] });
    expect(tcp).toHaveBeenCalledWith('10.0.0.5', 5432, expect.any(Number));
  });

  it('refused/timeout → UNHEALTHY critical', async () => {
    const tcp = jest.fn(async () => { throw new Error('ECONNREFUSED'); });
    const result = await evaluateHealthChecks([{ type: 'tcp', port: 5432 }], TARGET, execGate(false), { tcp });
    expect(result.status).toBe('UNHEALTHY');
    expect(result.reasons[0].severity).toBe('critical');
  });

  it('host placeholder substitutes the first target ip', async () => {
    const tcp = jest.fn(async () => undefined);
    await evaluateHealthChecks([{ type: 'tcp', host: '{ip}', port: 80 }], TARGET, execGate(false), { tcp });
    expect(tcp).toHaveBeenCalledWith('10.0.0.5', 80, expect.any(Number));
  });

  it('no target ip → UNKNOWN + warning, transport untouched', async () => {
    const tcp = jest.fn(async () => undefined);
    const result = await evaluateHealthChecks([{ type: 'tcp', port: 80 }], { ips: [], ports: [] }, execGate(false), { tcp });
    expect(result.status).toBe('UNKNOWN');
    expect(result.reasons[0].severity).toBe('warning');
    expect(tcp).not.toHaveBeenCalled();
  });
});

// --- exec checks -------------------------------------------------------------------------

describe('evaluateHealthChecks — exec', () => {
  const execCheck = { type: 'exec' as const, command: ['nginx', '-t'] };

  it('gated off → skipped with a warning, run never called, UNKNOWN', async () => {
    const gate = execGate(false);
    const result = await evaluateHealthChecks([execCheck], TARGET, gate, {});
    expect(result.status).toBe('UNKNOWN');
    expect(result.reasons[0].severity).toBe('warning');
    expect(gate.run).not.toHaveBeenCalled();
  });

  it('gate on + exit 0 → HEALTHY; command + timeoutMs forwarded', async () => {
    const gate = execGate(true);
    const result = await evaluateHealthChecks([{ ...execCheck, timeoutMs: 4321 }], TARGET, gate, {});
    expect(result.status).toBe('HEALTHY');
    expect(gate.run).toHaveBeenCalledWith(['nginx', '-t'], 4321);
  });

  it('gate on + exit ≠ 0 → UNHEALTHY critical', async () => {
    const gate = execGate(true, async () => ({ exitCode: 1, stdout: '', stderr: 'bad conf', truncated: false }));
    const result = await evaluateHealthChecks([execCheck], TARGET, gate, {});
    expect(result.status).toBe('UNHEALTHY');
    expect(result.reasons[0].severity).toBe('critical');
    expect(result.reasons[0].message).toContain('1');
  });

  it('run rejects (broker failure) → UNHEALTHY critical', async () => {
    const gate = execGate(true, async () => { throw new Error('plugin 502'); });
    const result = await evaluateHealthChecks([execCheck], TARGET, gate, {});
    expect(result.status).toBe('UNHEALTHY');
    expect(result.reasons[0].severity).toBe('critical');
  });
});

// --- derivation --------------------------------------------------------------------------

describe('evaluateHealthChecks — derivation', () => {
  it('hard fail + unrunnable mixed → UNHEALTHY (reasons carry both severities)', async () => {
    const result = await evaluateHealthChecks(
      [
        { type: 'http', url: 'http://{ip}:{port}/' },
        { type: 'exec', command: ['true'] },
      ],
      TARGET,
      execGate(false),
      { http: async () => 500 },
    );
    expect(result.status).toBe('UNHEALTHY');
    const severities = result.reasons.map((r) => r.severity);
    expect(severities).toContain('critical');
    expect(severities).toContain('warning');
  });

  it('no checks → HEALTHY (vacuous)', async () => {
    const result = await evaluateHealthChecks([], TARGET, execGate(false), {});
    expect(result).toEqual({ status: 'HEALTHY', reasons: [] });
  });
});

// --- builtin preset data quality -----------------------------------------------------------

describe('builtin preset healthChecks', () => {
  it('every builtin profile survives a parse round-trip (data quality)', () => {
    for (const profile of BUILTIN_PROFILES) {
      const parsed = parseHealthChecks(JSON.stringify(profile.healthChecks));
      expect(parsed).toHaveLength(profile.healthChecks.length);
    }
  });

  it('no builtin declares an exec check (conservative network-only rule)', () => {
    for (const profile of BUILTIN_PROFILES) {
      for (const check of parseHealthChecks(JSON.stringify(profile.healthChecks))) {
        expect(check.type).not.toBe('exec');
      }
    }
  });

  it('every builtin has at least one health check', () => {
    for (const profile of BUILTIN_PROFILES) {
      expect(profile.healthChecks.length).toBeGreaterThan(0);
    }
  });
});