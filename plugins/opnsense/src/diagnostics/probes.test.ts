/**
 * Unit tests for the diagnostics probe runners (probes.ts).
 *
 * runPing (Task 2) drives the firmware's persistent ping job; the Task 3
 * synchronous runners (runPortCheck, runTraceroute, runDnsCheck,
 * runRouteLookup) are one-shot POST set/ calls whose `response` field carries
 * the firmware script's JSON payload — no job lifecycle involved.
 *
 * No appliance, no network: the axios client is faked (frrRest.test.ts recipe)
 * with a scripted call sequence, and every call is recorded (including the
 * per-request axios config, so the fixed call timeouts 15s/30s/10s can be
 * asserted). Fixtures are hand-built from the firmware references:
 *   - references/PingController.php — envelopes for set/start/stop/remove/search;
 *   - references/scripts_interfaces_ping.py — job rows (settings + id + status
 *     + merged stats: send/received/loss/min/avg/max/std-dev) and the loss
 *     string formats ("0.0%" from the IPv6 summary token, "25.00 %" computed
 *     for IPv4).
 * The exact live shapes are confirmed in Task 6; until then these are
 * script-derived.
 *
 * Timing note: runPing's poll interval is fixed at 2000ms, so multi-poll
 * tests pass a small timeoutMs — the deadline path then completes in a few
 * hundred ms of real time instead of 30s.
 */
import type { AxiosInstance } from 'axios';
import { runPing, runPortCheck, runTraceroute, runDnsCheck, runRouteLookup } from './probes';
import { JobError } from './jobs';
import { parsePhpForm } from '../client/http';

const UUID = 'job-uuid-1';
const HOST = '198.51.100.1';

// --- Script-derived job rows (references/scripts_interfaces_ping.py) -------------

/** A job row exactly as the firmware's `list` action merges it. */
function jobRow(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    hostname: HOST,
    fam: 'ip',
    source_address: '',
    packetsize: '',
    disable_frag: '0',
    interval: '1',
    description: '',
    id: UUID,
    status: 'running',
    loss: null,
    send: null,
    received: null,
    min: null,
    avg: null,
    max: null,
    'std-dev': null,
    last_error: null,
    ...overrides,
  };
}

/** Stats of a completed 4-ping run (IPv4 summary format, loss computed). */
const DONE_STATS = {
  status: 'stopped',
  loss: '0.00 %',
  send: 4,
  received: 4,
  min: 12.9,
  avg: 13.05,
  max: 13.2,
  'std-dev': 0.12,
};

// --- Fake device -------------------------------------------------------------------

interface Body {
  status: number;
  data: unknown;
}
const ok = (data: unknown): Body => ({ status: 200, data });

interface Call {
  method: 'get' | 'post';
  path: string;
  body?: unknown;
}

interface DeviceScript {
  create?: Body;
  start?: Body;
  stop?: Body;
  remove?: Body;
  /** search_jobs bodies served in order; the last one repeats. */
  search?: Body[];
  /** When set, every search_jobs call rejects with this error (transport). */
  searchThrows?: Error;
}

function makeDevice(script: DeviceScript = {}): { client: AxiosInstance; calls: Call[]; searchCount: () => number } {
  const calls: Call[] = [];
  let searches = 0;
  const defaultSearch: Body[] = [ok({ total: 1, rows: [jobRow(DONE_STATS)] })];
  const client = {
    post: async (path: string, body?: unknown) => {
      // request() form-encodes POST bodies (OPNsense getPost ignores JSON) — decode for assertions.
      calls.push({ method: 'post', path, body: parsePhpForm(String(body ?? '')) });
      if (path === '/api/diagnostics/ping/set/') return script.create ?? ok({ result: 'ok', uuid: UUID });
      if (path === `/api/diagnostics/ping/start/${UUID}`) return script.start ?? ok({ status: 'ok' });
      if (path === `/api/diagnostics/ping/stop/${UUID}`) return script.stop ?? ok({ status: 'ok' });
      if (path === `/api/diagnostics/ping/remove/${UUID}`) return script.remove ?? ok({ status: 'ok' });
      return { status: 404, data: {} }; // unknown endpoint (old firmware)
    },
    get: async (path: string) => {
      calls.push({ method: 'get', path });
      if (path !== '/api/diagnostics/ping/search_jobs/') return { status: 404, data: {} };
      if (script.searchThrows !== undefined) throw script.searchThrows;
      const queue = script.search ?? defaultSearch;
      const body = queue[Math.min(searches, queue.length - 1)];
      searches += 1;
      return body;
    },
  } as unknown as AxiosInstance;
  return { client, calls, searchCount: () => searches };
}

const paths = (dev: { calls: Call[] }) => dev.calls.map((c) => c.path);

function setSettings(dev: { calls: Call[] }): Record<string, unknown> {
  const body = dev.calls[0]?.body as { ping?: { settings?: Record<string, unknown> } } | undefined;
  return body?.ping?.settings ?? {};
}

// --- Happy path ---------------------------------------------------------------------

describe('runPing — happy path', () => {
  it('runs set→start→search→stop→remove in exact order and maps the stats', async () => {
    const dev = makeDevice();
    const result = await runPing(dev.client, { host: HOST, count: 4 });

    expect(dev.calls).toEqual([
      {
        method: 'post',
        path: '/api/diagnostics/ping/set/',
        body: { ping: { settings: { hostname: HOST, fam: 'ip', interval: '1' } } },
      },
      { method: 'post', path: `/api/diagnostics/ping/start/${UUID}`, body: {} },
      { method: 'get', path: '/api/diagnostics/ping/search_jobs/' },
      { method: 'post', path: `/api/diagnostics/ping/stop/${UUID}`, body: {} },
      { method: 'post', path: `/api/diagnostics/ping/remove/${UUID}`, body: {} },
    ]);
    expect(result).toEqual({
      reachable: true,
      avgMs: 13.05,
      jitterMs: 0.12,
      lossPercent: 0,
      sent: 4,
      received: 4,
    });
  });

  it('keeps polling until received reaches count (search×2)', async () => {
    const dev = makeDevice({
      search: [
        ok({ total: 1, rows: [jobRow({ ...DONE_STATS, send: 2, received: 2, status: 'running' })] }),
        ok({ total: 1, rows: [jobRow(DONE_STATS)] }),
      ],
    });
    // Small deadline so the 2000ms poll interval clips to ~1.5s of real time;
    // the second poll (received=4) must complete before it.
    const result = await runPing(dev.client, { host: HOST, count: 4, timeoutMs: 1500 });

    expect(paths(dev)).toEqual([
      '/api/diagnostics/ping/set/',
      `/api/diagnostics/ping/start/${UUID}`,
      '/api/diagnostics/ping/search_jobs/',
      '/api/diagnostics/ping/search_jobs/',
      `/api/diagnostics/ping/stop/${UUID}`,
      `/api/diagnostics/ping/remove/${UUID}`,
    ]);
    expect(result).toMatchObject({ reachable: true, sent: 4, received: 4, lossPercent: 0 });
  }, 10_000);
});

// --- Default count -------------------------------------------------------------------

describe('runPing — default count', () => {
  it('defaults to 4: received=4 satisfies the predicate on the first poll', async () => {
    const dev = makeDevice({ search: [ok({ total: 1, rows: [jobRow(DONE_STATS)] })] });
    const result = await runPing(dev.client, { host: HOST }); // no count
    expect(dev.searchCount()).toBe(1); // matched immediately → threshold ≤ 4
    expect(result).toMatchObject({ reachable: true, sent: 4, received: 4 });
  });

  it('received=3 does NOT satisfy the default (polls on to the deadline)', async () => {
    const dev = makeDevice({
      search: [ok({ total: 1, rows: [jobRow({ ...DONE_STATS, send: 3, received: 3, loss: '0.00 %', status: 'running' })] })],
    });
    const result = await runPing(dev.client, { host: HOST, timeoutMs: 120 });
    // If the default were ≤3 the first poll would have matched; instead the
    // runner polled past it to the deadline and returned the partial stats.
    expect(dev.searchCount()).toBeGreaterThanOrEqual(2);
    expect(result).toMatchObject({ reachable: true, sent: 3, received: 3 });
    expect(result.error).toBeUndefined();
  }, 10_000);
});

// --- fam auto-detection ----------------------------------------------------------------

describe('runPing — fam auto-detection', () => {
  it('uses fam ip6 for an IPv6 literal', async () => {
    const dev = makeDevice();
    await runPing(dev.client, { host: '2001:db8::1', count: 4 });
    expect(setSettings(dev)).toEqual({ hostname: '2001:db8::1', fam: 'ip6', interval: '1' });
  });

  it('uses fam ip for IPv4 literals and hostnames', async () => {
    for (const host of [HOST, 'example.com']) {
      const dev = makeDevice();
      await runPing(dev.client, { host, count: 4 });
      expect(setSettings(dev).fam).toBe('ip');
      expect(setSettings(dev).hostname).toBe(host);
    }
  });
});

// --- Stats mapping ---------------------------------------------------------------------

describe('runPing — stats mapping', () => {
  async function runWithRow(row: Record<string, unknown>, params: { count?: number } = {}) {
    const dev = makeDevice({ search: [ok({ total: 1, rows: [row] })] });
    return runPing(dev.client, { host: HOST, count: params.count ?? 1 });
  }

  it('parses the IPv4-computed loss string ("25.00 %")', async () => {
    const result = await runWithRow(jobRow({ ...DONE_STATS, send: 4, received: 3, loss: '25.00 %' }));
    expect(result.lossPercent).toBe(25);
  });

  it('parses the IPv6 summary-token loss string ("0.0%")', async () => {
    const result = await runWithRow(jobRow({ ...DONE_STATS, loss: '0.0%', fam: 'ip6' }));
    expect(result.lossPercent).toBe(0);
  });

  it('falls back to (send − received) / send × 100 when loss is missing', async () => {
    const result = await runWithRow(jobRow({ ...DONE_STATS, send: 4, received: 1, loss: null }));
    expect(result.lossPercent).toBe(75);
  });

  it('falls back (rounded to 2 decimals) when the loss string is unparsable', async () => {
    const result = await runWithRow(jobRow({ ...DONE_STATS, send: 3, received: 1, loss: 'n/a' }));
    expect(result.lossPercent).toBe(66.67);
  });

  it('clamps an out-of-range loss string to 100', async () => {
    const result = await runWithRow(jobRow({ ...DONE_STATS, send: 4, received: 1, loss: '150.0%' }));
    expect(result.lossPercent).toBe(100);
  });

  it('maps std-dev to jitterMs and keeps a null avg as null', async () => {
    const result = await runWithRow(
      jobRow({ ...DONE_STATS, avg: null, min: null, max: null, 'std-dev': 1.25 }),
    );
    expect(result.avgMs).toBeNull();
    expect(result.jitterMs).toBe(1.25);
  });

  it('reports sent/received verbatim (device numbers may exceed count)', async () => {
    const result = await runWithRow(jobRow({ ...DONE_STATS, send: 10, received: 10 }), { count: 2 });
    expect(result).toMatchObject({ sent: 10, received: 10, reachable: true });
  });
});

// --- Deadline ---------------------------------------------------------------------------

describe('runPing — deadline', () => {
  it('returns partial stats when the row carries measurements at the deadline', async () => {
    const partial = jobRow({
      status: 'running',
      send: 10,
      received: 2,
      loss: '80.00 %',
      min: 5.0,
      avg: 5.5,
      max: 6.0,
      'std-dev': 0.4,
    });
    const dev = makeDevice({ search: [ok({ total: 1, rows: [partial] })] });
    const result = await runPing(dev.client, { host: HOST, count: 4, timeoutMs: 120 });

    expect(result).toEqual({ reachable: true, avgMs: 5.5, jitterMs: 0.4, lossPercent: 80, sent: 10, received: 2 });
    expect(paths(dev)).toContain(`/api/diagnostics/ping/stop/${UUID}`);
    expect(paths(dev)).toContain(`/api/diagnostics/ping/remove/${UUID}`);
  }, 10_000);

  it('returns the deadline error when the row carries no measurements', async () => {
    const dev = makeDevice({ search: [ok({ total: 1, rows: [jobRow()] })] }); // all stats null
    const result = await runPing(dev.client, { host: HOST, count: 5, timeoutMs: 120 });

    expect(result).toEqual({
      reachable: false,
      avgMs: null,
      jitterMs: null,
      lossPercent: 100,
      sent: 5,
      received: 0,
      error: 'ping deadline exceeded',
    });
    expect(paths(dev)).toContain(`/api/diagnostics/ping/stop/${UUID}`);
    expect(paths(dev)).toContain(`/api/diagnostics/ping/remove/${UUID}`);
  }, 10_000);

  it('returns the deadline error when the job row never appears', async () => {
    const dev = makeDevice({ search: [ok({ total: 0, rows: [] })] });
    const result = await runPing(dev.client, { host: HOST, count: 4, timeoutMs: 120 });

    expect(result).toMatchObject({ reachable: false, received: 0, error: 'ping deadline exceeded' });
    expect(paths(dev)).toContain(`/api/diagnostics/ping/remove/${UUID}`);
  }, 10_000);
});

// --- Failure paths: remove always runs (job hygiene) ---------------------------------------

describe('runPing — failure paths', () => {
  it('create failure: JobError propagates; no job exists, so nothing is removed', async () => {
    const dev = makeDevice({ create: ok({ result: 'failed', messages: ['hostname is required'] }) });
    const err = await runPing(dev.client, { host: HOST }).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(JobError);
    expect((err as Error).message).toMatch(/hostname is required/);
    // set/ failed before generateUUID() — the device never created a job,
    // so there is nothing to clean up and no remove can be attempted.
    expect(paths(dev)).toEqual(['/api/diagnostics/ping/set/']);
  });

  it('create transport error propagates as-is', async () => {
    const boom = new Error('connect ECONNRESET');
    const client = {
      post: async () => {
        throw boom;
      },
    } as unknown as AxiosInstance;
    await expect(runPing(client, { host: HOST })).rejects.toBe(boom);
  });

  it('start failure: JobError propagates but remove still runs', async () => {
    const dev = makeDevice({ start: ok({ status: 'failed', status_msg: 'already active (pids: 42)' }) });
    await expect(runPing(dev.client, { host: HOST })).rejects.toThrow(/already active \(pids: 42\)/);
    expect(paths(dev)).toEqual([
      '/api/diagnostics/ping/set/',
      `/api/diagnostics/ping/start/${UUID}`,
      `/api/diagnostics/ping/remove/${UUID}`,
    ]);
  });

  it('search transport error propagates as-is and remove still runs', async () => {
    const boom = new Error('connect ECONNREFUSED');
    const dev = makeDevice({ searchThrows: boom });
    await expect(runPing(dev.client, { host: HOST })).rejects.toBe(boom);
    expect(paths(dev)).toEqual([
      '/api/diagnostics/ping/set/',
      `/api/diagnostics/ping/start/${UUID}`,
      '/api/diagnostics/ping/search_jobs/',
      `/api/diagnostics/ping/remove/${UUID}`,
    ]);
  });

  it('search JobError (403) propagates and remove still runs', async () => {
    const dev = makeDevice({ search: [{ status: 403, data: { messages: ['forbidden'] } }] });
    await expect(runPing(dev.client, { host: HOST })).rejects.toThrow(JobError);
    expect(paths(dev)).toContain(`/api/diagnostics/ping/remove/${UUID}`);
  });

  it('stop failure propagates (JobError) and remove still runs', async () => {
    const dev = makeDevice({ stop: { status: 500, data: {} } });
    await expect(runPing(dev.client, { host: HOST })).rejects.toThrow(JobError);
    expect(paths(dev)).toContain(`/api/diagnostics/ping/remove/${UUID}`);
  });
});

// --- R-T2: cleanup must never mask the primary outcome ----------------------------------------------

describe('runPing — R-T2 cleanup discipline', () => {
  it('remove failure inside finally keeps the ping result and warns', async () => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      const dev = makeDevice({ remove: { status: 500, data: { messages: ['remove exploded'] } } });
      const result = await runPing(dev.client, { host: HOST, count: 4 });
      // The primary result stands even though the finally cleanup failed.
      expect(result).toMatchObject({ reachable: true, sent: 4, received: 4, lossPercent: 0 });
      expect(warn).toHaveBeenCalledTimes(1);
      expect(String(warn.mock.calls[0][0])).toContain('remove exploded');
      expect(paths(dev)).toContain(`/api/diagnostics/ping/remove/${UUID}`);
    } finally {
      warn.mockRestore();
    }
  });

  it('remove failure does not mask a primary JobError either', async () => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      const dev = makeDevice({
        start: ok({ status: 'failed', status_msg: 'already active (pids: 42)' }),
        remove: { status: 500, data: {} },
      });
      await expect(runPing(dev.client, { host: HOST })).rejects.toThrow(/already active \(pids: 42\)/);
      expect(warn).toHaveBeenCalledTimes(1);
    } finally {
      warn.mockRestore();
    }
  });
});

// --- Host validation (defence in depth) ------------------------------------------------------

describe('runPing — host validation', () => {
  it('rejects an empty host before any device call', async () => {
    const dev = makeDevice();
    await expect(runPing(dev.client, { host: '' })).rejects.toThrow(JobError);
    expect(dev.calls).toHaveLength(0);
  });

  it('rejects a whitespace-only host', async () => {
    const dev = makeDevice();
    await expect(runPing(dev.client, { host: '   ' })).rejects.toThrow(/host/);
    expect(dev.calls).toHaveLength(0);
  });
});

// =================================================================================================
// Task 3 — synchronous runners (port-check, traceroute, dns-check, route-lookup)
//
// Same fake-axios recipe, but the recorder also captures the per-request
// axios config so the fixed call timeouts can be asserted. Fixtures are
// script-derived from the firmware references (exact live shapes are confirmed
// in Task 6):
//   - references/PortprobeController.php + scripts_interfaces_portprobe.py:
//     POST portprobe/set/ → {result:'ok', response:{message?, payload}}; the
//     message carries nc's stderr (FreeBSD contrib/netcat/netcat.c:
//     "Connection to %s %s port [%s/%s] succeeded!" on success; warn() appends
//     ": <strerror>" on failure). The script appends -z (scan mode) when
//     showtext != '1' and always passes -v, so the success marker appears in
//     both modes.
//   - references/TracerouteController.php + scripts_interfaces_traceroute.py:
//     POST traceroute/set/ → {result:'ok', response:{rows:[{ttl, AS, host,
//     address, probes}], error?, notice?}}. The row fixtures below were
//     produced by running the script's own parsing loop over simulated
//     FreeBSD traceroute output (star lines with < 3 tokens are dropped by
//     the script itself; multi-responder continuation lines reuse the
//     previous ttl).
//   - references/DnsDiagnosticsController.php + query_dns.py:
//     POST dns_diagnostics/set/ → {result:'ok', response:{<TYPE>:{answers,
//     query_time, server}, error_message?}}; types without answers are
//     omitted; query_time/server come from the dig ADDITIONAL-section stats.
//   - src/opnsenseClient.ts ARP/NDP docblocks: search_arp/search_ndp →
//     {total, rowCount, current, rows:[{mac, ip, intf, manufacturer, ...}]}.
// =================================================================================================

interface SyncCall {
  method: 'get' | 'post';
  path: string;
  body?: unknown;
  /** Per-request axios config — carries {timeout} for the fixed call budgets. */
  config?: Record<string, unknown>;
}

interface SyncDeviceScript {
  /** Scripted response bodies keyed by full endpoint path. */
  routes?: Record<string, Body>;
  /** Endpoints whose call rejects with this error (transport failure). */
  throws?: Record<string, Error>;
}

function makeSyncDevice(script: SyncDeviceScript = {}): { client: AxiosInstance; calls: SyncCall[] } {
  const calls: SyncCall[] = [];
  const serve = (method: 'get' | 'post', path: string, body?: unknown, config?: Record<string, unknown>): Body => {
    calls.push({ method, path, body, config });
    const err = script.throws?.[path];
    if (err !== undefined) throw err;
    return script.routes?.[path] ?? { status: 404, data: {} }; // unknown endpoint (old firmware)
  };
  const client = {
    post: async (path: string, body?: unknown, config?: Record<string, unknown>) =>
      // request() form-encodes POST bodies — decode for object assertions.
      serve('post', path, parsePhpForm(String(body ?? '')), config),
    get: async (path: string, _cfg?: unknown, config?: Record<string, unknown>) => serve('get', path, undefined, config),
  } as unknown as AxiosInstance;
  return { client, calls };
}

const PORTPROBE_SET = '/api/diagnostics/portprobe/set/';

/** The {result:'ok', response} envelope the sync controllers return (no uuid — the probe ran inline). */
const syncOk = (response: unknown): Body => ok({ result: 'ok', response });

// nc strings as the firmware script captures them (stderr → `message`):
const NC_SUCCEEDED = 'Connection to 198.51.100.1 80 port [tcp/http] succeeded!';
const NC_REFUSED = 'nc: connect to 198.51.100.7 port 25 (tcp) failed: Connection refused';
const NC_TIMED_OUT = 'nc: connect to 10.255.255.1 port 443 (tcp) failed: Operation timed out';

describe('runPortCheck — scan mapping', () => {
  it('posts the TCP scan settings with the fixed 15s call timeout and maps success to open', async () => {
    const dev = makeSyncDevice({ routes: { [PORTPROBE_SET]: syncOk({ message: NC_SUCCEEDED, payload: '' }) } });
    const result = await runPortCheck(dev.client, { host: '198.51.100.1', port: 80 });

    expect(result).toEqual({ host: '198.51.100.1', port: 80, protocol: 'tcp', open: true, latencyMs: null });
    // showtext: 0 keeps the firmware script in -z scan mode (it appends -z
    // when showtext != '1'); showtext: 1 would make nc sit in interactive
    // readwrite for the full -w 10 on every OPEN port (netcat.c readwrite()
    // polls with the -w timeout). Deviation from the brief, noted in the task
    // report; Task 6 confirms live.
    expect(dev.calls).toEqual([
      {
        method: 'post',
        path: PORTPROBE_SET,
        body: { portprobe: { settings: { hostname: '198.51.100.1', port: '80', ipproto: 'inet', showtext: '0' } } },
        config: { timeout: 15_000, headers: { 'Content-Type': 'application/x-www-form-urlencoded' } },
      },
    ]);
  });

  it('selects inet6 for an IPv6 literal target', async () => {
    const dev = makeSyncDevice({ routes: { [PORTPROBE_SET]: syncOk({ message: NC_SUCCEEDED, payload: '' }) } });
    await runPortCheck(dev.client, { host: '2001:db8::1', port: 443 });
    expect(dev.calls[0]?.body).toEqual({
      portprobe: { settings: { hostname: '2001:db8::1', port: '443', ipproto: 'inet6', showtext: '0' } },
    });
  });

  it('matches the success marker case-insensitively', async () => {
    const dev = makeSyncDevice({
      routes: { [PORTPROBE_SET]: syncOk({ message: 'Connection to web 80 port [tcp/http] SUCCEEDED!', payload: '' }) },
    });
    const result = await runPortCheck(dev.client, { host: 'web', port: 80 });
    expect(result.open).toBe(true);
  });

  it('maps connection refused to open:false with NO error (a definitive negative)', async () => {
    const dev = makeSyncDevice({ routes: { [PORTPROBE_SET]: syncOk({ message: NC_REFUSED, payload: '' }) } });
    const result = await runPortCheck(dev.client, { host: '198.51.100.7', port: 25 });
    expect(result).toEqual({ host: '198.51.100.7', port: 25, protocol: 'tcp', open: false, latencyMs: null });
    expect(result.error).toBeUndefined();
  });

  it('maps a timed-out connect to open:false WITH error (indeterminate)', async () => {
    const dev = makeSyncDevice({ routes: { [PORTPROBE_SET]: syncOk({ message: NC_TIMED_OUT, payload: '' }) } });
    const result = await runPortCheck(dev.client, { host: '10.255.255.1', port: 443 });
    expect(result.open).toBe(false);
    // The device's own words, not a generic 'timed out' — more informative
    // and consistent with the unrecognised-text path below.
    expect(result.error).toBe(NC_TIMED_OUT);
  });

  it('surfaces unrecognised device text as open:false + error instead of guessing', async () => {
    const dev = makeSyncDevice({
      routes: { [PORTPROBE_SET]: syncOk({ message: 'nc: getaddrinfo: Name or service not known', payload: '' }) },
    });
    const result = await runPortCheck(dev.client, { host: 'no-such-host.invalid', port: 80 });
    expect(result.open).toBe(false);
    expect(result.error).toBe('nc: getaddrinfo: Name or service not known');
  });
});

describe('runPortCheck — protocol defence (R-T3: the firmware portprobe is TCP-only)', () => {
  it('answers udp with an honest typed error and makes no device call', async () => {
    const dev = makeSyncDevice();
    const result = await runPortCheck(dev.client, { host: '198.51.100.1', port: 53, protocol: 'udp' });
    expect(result).toEqual({
      host: '198.51.100.1',
      port: 53,
      protocol: 'udp',
      open: false,
      latencyMs: null,
      error: 'OPNsense portprobe is TCP-only',
    });
    expect(dev.calls).toHaveLength(0);
  });

  it('rejects an empty host or invalid port before any device call', async () => {
    const dev = makeSyncDevice();
    await expect(runPortCheck(dev.client, { host: '  ', port: 80 })).rejects.toThrow(JobError);
    await expect(runPortCheck(dev.client, { host: '198.51.100.1', port: 0 })).rejects.toThrow(JobError);
    await expect(runPortCheck(dev.client, { host: '198.51.100.1', port: 70_000 })).rejects.toThrow(JobError);
    expect(dev.calls).toHaveLength(0);
  });
});

describe('runPortCheck — device/transport failures', () => {
  it('folds a {result:failed} validation failure into a JobError', async () => {
    const dev = makeSyncDevice({
      routes: { [PORTPROBE_SET]: ok({ result: 'failed', messages: ['port: this field is required'] }) },
    });
    await expect(runPortCheck(dev.client, { host: '198.51.100.1', port: 80 })).rejects.toThrow(
      /port: this field is required/,
    );
  });

  it('folds a non-2xx into a JobError', async () => {
    const dev = makeSyncDevice({ routes: { [PORTPROBE_SET]: { status: 401, data: {} } } });
    await expect(runPortCheck(dev.client, { host: '198.51.100.1', port: 80 })).rejects.toThrow(/portprobe set failed/);
  });

  it('fails loudly when the success envelope carries no script payload (json_decode null)', async () => {
    const dev = makeSyncDevice({ routes: { [PORTPROBE_SET]: ok({ result: 'ok', response: '' }) } });
    await expect(runPortCheck(dev.client, { host: '198.51.100.1', port: 80 })).rejects.toThrow(/no script payload/);
  });

  it('fails loudly when the probe result carries no nc message', async () => {
    const dev = makeSyncDevice({ routes: { [PORTPROBE_SET]: syncOk({ payload: '' }) } });
    await expect(runPortCheck(dev.client, { host: '198.51.100.1', port: 80 })).rejects.toThrow(
      /unrecognisable probe result/,
    );
  });

  it('propagates transport errors unchanged (routes map them to 502)', async () => {
    const boom = new Error('socket hang up');
    const dev = makeSyncDevice({ throws: { [PORTPROBE_SET]: boom } });
    await expect(runPortCheck(dev.client, { host: '198.51.100.1', port: 80 })).rejects.toBe(boom);
  });
});

const TRACEROUTE_SET = '/api/diagnostics/traceroute/set/';

/**
 * Rows produced by running the firmware script's own parsing loop
 * (references/scripts_interfaces_traceroute.py) over simulated FreeBSD
 * traceroute output — see the task report. Hop 3 is a two-responder hop: the
 * continuation line reuses ttl '3'; the '!X' annotation rides along in probes
 * and must be ignored by the ms-token rule.
 */
const TRACEROUTE_ROWS = [
  { ttl: '1', AS: 'AS0', host: '192.168.1.1', address: '192.168.1.1', probes: '0.512 ms' },
  { ttl: '2', AS: 'AS1234', host: '203.0.113.1', address: '203.0.113.1', probes: '12.345 ms' },
  { ttl: '3', AS: 'AS5678', host: 'router0.example.net', address: '198.51.100.2', probes: '15.678 ms !X' },
  { ttl: '3', AS: 'AS5678', host: 'router0-alt.example.net', address: '198.51.100.3', probes: '16.012 ms' },
];

describe('runTraceroute', () => {
  it('posts the UDP trace settings with the fixed 30s call timeout and maps rows to hops', async () => {
    const dev = makeSyncDevice({ routes: { [TRACEROUTE_SET]: syncOk({ rows: TRACEROUTE_ROWS }) } });
    const result = await runTraceroute(dev.client, { target: 'example.com' });

    expect(result).toEqual({
      target: 'example.com',
      completed: true,
      hops: [
        { hop: 1, ip: '192.168.1.1', rttMs: [0.512, 0.512, 0.512] },
        { hop: 2, ip: '203.0.113.1', rttMs: [12.345, 12.345, 12.345] },
        // !X annotation ignored by the ms-token rule; address wins over host
        { hop: 3, ip: '198.51.100.2', rttMs: [15.678, 15.678, 15.678] },
        { hop: 3, ip: '198.51.100.3', rttMs: [16.012, 16.012, 16.012] },
      ],
    });
    // maxHops/timeoutMs are accepted but not forwarded — the firmware model
    // has no max-hops or timeout field (documented limitation).
    expect(dev.calls).toEqual([
      {
        method: 'post',
        path: TRACEROUTE_SET,
        body: { traceroute: { settings: { hostname: 'example.com', ipproto: 'inet', protocol: 'udp' } } },
        config: { timeout: 30_000, headers: { 'Content-Type': 'application/x-www-form-urlencoded' } },
      },
    ]);
  });

  it('selects inet6 for an IPv6 literal target', async () => {
    const dev = makeSyncDevice({ routes: { [TRACEROUTE_SET]: syncOk({ rows: [TRACEROUTE_ROWS[0]!] }) } });
    await runTraceroute(dev.client, { target: '2001:db8::1' });
    expect(dev.calls[0]?.body).toEqual({
      traceroute: { settings: { hostname: '2001:db8::1', ipproto: 'inet6', protocol: 'udp' } },
    });
  });

  it('maps a timeout-reached response to completed:false with the device error', async () => {
    // The script kills traceroute at its own 20s budget and reports the
    // partial rows plus error:'timeout reached'. notice always carries the
    // run header (FreeBSD prints it to stderr) and is dropped, never mapped
    // to error.
    const dev = makeSyncDevice({
      routes: {
        [TRACEROUTE_SET]: syncOk({
          rows: [TRACEROUTE_ROWS[0]!],
          error: 'timeout reached',
          notice: 'traceroute to example.com (93.184.216.34), 30 hops max, 60 byte packets',
        }),
      },
    });
    const result = await runTraceroute(dev.client, { target: 'example.com' });
    expect(result).toEqual({
      target: 'example.com',
      completed: false,
      hops: [{ hop: 1, ip: '192.168.1.1', rttMs: [0.512, 0.512, 0.512] }],
      error: 'timeout reached',
    });
  });

  it('maps multi-probe rows to the generic-ssh rttMs triples (2 samples → [t0,t1,t1], 3 → [t0,t1,t2])', async () => {
    const dev = makeSyncDevice({
      routes: {
        [TRACEROUTE_SET]: syncOk({
          rows: [
            { ttl: '1', AS: 'AS0', host: 'gw.example.net', address: '192.168.1.1', probes: '2.5 ms 3.75 ms' },
            { ttl: '2', AS: 'AS1234', host: '203.0.113.1', address: '203.0.113.1', probes: '1.1 ms 2.2 ms 3.3 ms' },
          ],
        }),
      },
    });
    const result = await runTraceroute(dev.client, { target: 'example.com' });
    expect(result.hops.map((h) => h.rttMs)).toEqual([[2.5, 3.75, 3.75], [1.1, 2.2, 3.3]]);
  });

  it('maps star probes to a timed-out hop (ip null, rttMs null — generic-ssh rule)', async () => {
    // With -q > 1 an all-star hop reaches the script as host '*' + probes
    // '*'; no ms samples → generic-ssh parseTracerouteHop returns null/null.
    const dev = makeSyncDevice({
      routes: { [TRACEROUTE_SET]: syncOk({ rows: [{ ttl: '4', AS: '', host: '*', address: '', probes: '*' }] }) },
    });
    const result = await runTraceroute(dev.client, { target: 'example.com' });
    expect(result).toEqual({ target: 'example.com', completed: true, hops: [{ hop: 4, ip: null, rttMs: null }] });
  });

  it('reports completed:false for an empty trace with no error', async () => {
    const dev = makeSyncDevice({
      routes: { [TRACEROUTE_SET]: syncOk({ rows: [], notice: 'traceroute to example.com, 30 hops max' }) },
    });
    const result = await runTraceroute(dev.client, { target: 'example.com' });
    expect(result).toEqual({ target: 'example.com', completed: false, hops: [] });
  });

  it('fails loudly when the response carries no rows array', async () => {
    const dev = makeSyncDevice({
      routes: { [TRACEROUTE_SET]: syncOk({ error: 'traceroute: unknown host example.com' }) },
    });
    await expect(runTraceroute(dev.client, { target: 'example.com' })).rejects.toThrow(/unrecognisable/);
  });

  it('fails loudly when a row carries no parsable ttl', async () => {
    const dev = makeSyncDevice({
      routes: { [TRACEROUTE_SET]: syncOk({ rows: [{ ttl: 'one', host: 'x', address: '', probes: '1 ms' }] }) },
    });
    await expect(runTraceroute(dev.client, { target: 'example.com' })).rejects.toThrow(JobError);
  });

  it('rejects an empty target before any device call', async () => {
    const dev = makeSyncDevice();
    await expect(runTraceroute(dev.client, { target: ' ' })).rejects.toThrow(JobError);
    expect(dev.calls).toHaveLength(0);
  });
});

const DNS_SET = '/api/diagnostics/dns_diagnostics/set/';

/**
 * Script-derived from references/query_dns.py: for a hostname it runs drill
 * per type (A,AAAA,MX,TXT) and records {answers, query_time, server} per type
 * — the type key is emitted ONLY when that type returned answers, query_time
 * comes from the ADDITIONAL section ("3 msec") and server from "SERVER:"
 * ("127.0.0.1#53(127.0.0.1)"). CNAME lines ride along in the ANSWER section
 * of an A query, so the address extractor must filter on the type column.
 * On any drill stderr the script records error_message and breaks the loop —
 * types answered before the failure are still present.
 */
const DNS_RESPONSE = {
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
};

describe('runDnsCheck', () => {
  it('posts the query settings with the fixed 10s call timeout and maps answers, servers and latency', async () => {
    const dev = makeSyncDevice({ routes: { [DNS_SET]: syncOk(DNS_RESPONSE) } });
    const result = await runDnsCheck(dev.client, { name: 'example.com' });

    expect(result).toEqual({
      name: 'example.com',
      // CNAME line skipped (type-column filter); A then AAAA in response order
      addresses: ['93.184.216.34', '93.184.216.35', '2001:db8::1'],
      serversUsed: ['127.0.0.1#53(127.0.0.1)'],
      latencyMs: 3,
    });
    // No server given → empty string = the appliance's system resolver.
    expect(dev.calls).toEqual([
      {
        method: 'post',
        path: DNS_SET,
        body: { dns: { settings: { hostname: 'example.com', server: '' } } },
        config: { timeout: 10_000, headers: { 'Content-Type': 'application/x-www-form-urlencoded' } },
      },
    ]);
  });

  it('forwards an explicit server and keeps serversUsed deduped in response order', async () => {
    const dev = makeSyncDevice({
      routes: {
        [DNS_SET]: syncOk({
          A: {
            answers: ['example.com. 30 IN A 93.184.216.34'],
            query_time: '1 msec',
            server: '192.0.2.53#53(192.0.2.53)',
          },
          AAAA: {
            answers: ['example.com. 30 IN AAAA 2001:db8::1'],
            query_time: '2 msec',
            server: '192.0.2.54#53(192.0.2.54)',
          },
        }),
      },
    });
    const result = await runDnsCheck(dev.client, { name: 'example.com', server: '192.0.2.53' });
    expect(dev.calls[0]?.body).toEqual({ dns: { settings: { hostname: 'example.com', server: '192.0.2.53' } } });
    expect(result.serversUsed).toEqual(['192.0.2.53#53(192.0.2.53)', '192.0.2.54#53(192.0.2.54)']);
    // First parseable query_time wins (A answered first).
    expect(result.latencyMs).toBe(1);
  });

  it('maps error_message to error while keeping the answers parsed before it', async () => {
    const dev = makeSyncDevice({
      routes: {
        [DNS_SET]: syncOk({
          A: {
            answers: ['example.com. 30 IN A 93.184.216.34'],
            query_time: '1 msec',
            server: '127.0.0.1#53(127.0.0.1)',
          },
          error_message: 'drill: could not reach server',
        }),
      },
    });
    const result = await runDnsCheck(dev.client, { name: 'example.com' });
    expect(result).toEqual({
      name: 'example.com',
      addresses: ['93.184.216.34'],
      serversUsed: ['127.0.0.1#53(127.0.0.1)'],
      latencyMs: 1,
      error: 'drill: could not reach server',
    });
  });

  it('returns an honest empty result for a response with no A/AAAA answers and no error', async () => {
    // NXDOMAIN: drill prints no ANSWER section and nothing on stderr, so
    // query_dns.py answers {} — no fake failure, just no addresses.
    const dev = makeSyncDevice({ routes: { [DNS_SET]: syncOk({}) } });
    const result = await runDnsCheck(dev.client, { name: 'nx.invalid' });
    expect(result).toEqual({ name: 'nx.invalid', addresses: [], serversUsed: [], latencyMs: null });
  });

  it('does not treat MX/TXT answers as addresses', async () => {
    const dev = makeSyncDevice({
      routes: {
        [DNS_SET]: syncOk({
          MX: {
            answers: ['example.com. 3600 IN MX 10 mail.example.com.'],
            query_time: '2 msec',
            server: '127.0.0.1#53(127.0.0.1)',
          },
          TXT: {
            answers: ['example.com. 3600 IN TXT "v=spf1 -all"'],
            query_time: '2 msec',
            server: '127.0.0.1#53(127.0.0.1)',
          },
        }),
      },
    });
    const result = await runDnsCheck(dev.client, { name: 'example.com' });
    expect(result.addresses).toEqual([]);
    expect(result.serversUsed).toEqual(['127.0.0.1#53(127.0.0.1)']);
    expect(result.latencyMs).toBe(2);
  });

  it('rounds a fractional query_time to whole milliseconds', async () => {
    const dev = makeSyncDevice({
      routes: {
        [DNS_SET]: syncOk({
          A: {
            answers: ['example.com. 30 IN A 93.184.216.34'],
            query_time: '2.7 msec',
            server: '127.0.0.1#53(127.0.0.1)',
          },
        }),
      },
    });
    const result = await runDnsCheck(dev.client, { name: 'example.com' });
    expect(result.latencyMs).toBe(3);
  });

  it('fails loudly when the response carries keys that are not type objects', async () => {
    const dev = makeSyncDevice({ routes: { [DNS_SET]: syncOk({ unexpected: 'shape' }) } });
    await expect(runDnsCheck(dev.client, { name: 'example.com' })).rejects.toThrow(/unrecognisable/);
  });

  it('rejects an empty name before any device call', async () => {
    const dev = makeSyncDevice();
    await expect(runDnsCheck(dev.client, { name: ' ' })).rejects.toThrow(JobError);
    expect(dev.calls).toHaveLength(0);
  });
});

const SEARCH_ARP = '/api/diagnostics/interface/search_arp/';
const SEARCH_NDP = '/api/diagnostics/interface/search_ndp/';

/**
 * search_arp/search_ndp envelope (src/opnsenseClient.ts docblocks):
 * { total, rowCount, current, rows: [{ mac, ip, intf, manufacturer,
 * intf_description, ... }] } — the row interface key is `intf`, and the web
 * UI uses the POST "search" endpoints (GET /getArp returns 403).
 */
const ARP_ROWS = {
  total: 2,
  rowCount: 2,
  current: 2,
  rows: [
    { mac: 'aa:bb:cc:dd:ee:ff', ip: '192.168.1.1', intf: 'igb1', manufacturer: '', intf_description: 'LAN' },
    { mac: '00:11:22:33:44:55', ip: '192.168.1.50', intf: 'igb1', manufacturer: '', intf_description: 'LAN' },
  ],
};
const NDP_ROWS = {
  total: 1,
  rowCount: 1,
  current: 1,
  rows: [{ mac: 'aa:bb:cc:dd:ee:ff', ip: 'fe80::1', intf: 'igb1', manufacturer: '', intf_description: 'LAN' }],
};

describe('runRouteLookup', () => {
  it('looks up the ARP table for an IPv4 target and maps rows to {ip, mac, interface}', async () => {
    const dev = makeSyncDevice({ routes: { [SEARCH_ARP]: ok(ARP_ROWS) } });
    const result = await runRouteLookup(dev.client, { target: '192.168.1.1' });

    expect(result).toEqual({
      target: '192.168.1.1',
      route: null, // no kernel-route REST API — documented limitation
      arp: [
        { ip: '192.168.1.1', mac: 'aa:bb:cc:dd:ee:ff', interface: 'igb1' },
        { ip: '192.168.1.50', mac: '00:11:22:33:44:55', interface: 'igb1' },
      ],
    });
    // The whole table is returned (entries carry their own ip); the client
    // helper posts an empty query with no timeout override (default 10s).
    expect(dev.calls).toEqual([{ method: 'post', path: SEARCH_ARP, body: {}, config: { headers: { 'Content-Type': 'application/x-www-form-urlencoded' } } }]);
  });

  it('looks up the NDP table for an IPv6 target', async () => {
    const dev = makeSyncDevice({ routes: { [SEARCH_NDP]: ok(NDP_ROWS) } });
    const result = await runRouteLookup(dev.client, { target: 'fe80::1' });
    expect(result.route).toBeNull();
    expect(result.arp).toEqual([{ ip: 'fe80::1', mac: 'aa:bb:cc:dd:ee:ff', interface: 'igb1' }]);
    expect(dev.calls.map((c) => c.path)).toEqual([SEARCH_NDP]);
  });

  it('skips the lookup entirely when arp === false', async () => {
    const dev = makeSyncDevice({ routes: { [SEARCH_ARP]: ok(ARP_ROWS) } });
    const result = await runRouteLookup(dev.client, { target: '192.168.1.1', arp: false });
    expect(result).toEqual({ target: '192.168.1.1', route: null, arp: [] });
    expect(dev.calls).toHaveLength(0);
  });

  it('maps a missing MAC (incomplete entry) to null and omits a missing interface', async () => {
    const dev = makeSyncDevice({
      routes: { [SEARCH_ARP]: ok({ total: 1, rowCount: 1, current: 1, rows: [{ mac: '', ip: '192.168.1.99' }] }) },
    });
    const result = await runRouteLookup(dev.client, { target: '192.168.1.99' });
    expect(result.arp).toEqual([{ ip: '192.168.1.99', mac: null }]);
  });

  it('returns a device failure as an error field (the 200 path), not a throw', async () => {
    const dev = makeSyncDevice({
      routes: { [SEARCH_ARP]: { status: 403, data: { messages: ['not privileged'] } } },
    });
    const result = await runRouteLookup(dev.client, { target: '192.168.1.1' });
    expect(result.route).toBeNull();
    expect(result.arp).toEqual([]);
    expect(result.error).toMatch(/search_arp failed/);
  });

  it('fails loudly when the 200 envelope carries no rows', async () => {
    const dev = makeSyncDevice({ routes: { [SEARCH_ARP]: ok({ unexpected: true }) } });
    await expect(runRouteLookup(dev.client, { target: '192.168.1.1' })).rejects.toThrow(/unrecognisable/);
  });

  it('propagates transport errors unchanged (routes map them to 502)', async () => {
    const boom = new Error('socket hang up');
    const dev = makeSyncDevice({ throws: { [SEARCH_ARP]: boom } });
    await expect(runRouteLookup(dev.client, { target: '192.168.1.1' })).rejects.toBe(boom);
  });

  it('rejects an empty target before any device call', async () => {
    const dev = makeSyncDevice();
    await expect(runRouteLookup(dev.client, { target: '' })).rejects.toThrow(JobError);
    expect(dev.calls).toHaveLength(0);
  });
});
