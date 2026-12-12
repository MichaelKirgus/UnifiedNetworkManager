/**
 * Unit tests for the ping runner (probes.ts → runPing).
 *
 * No appliance, no network: the axios client is faked (frrRest.test.ts recipe)
 * with a scripted set/start/stop/remove/search_jobs sequence, and every call
 * is recorded so the exact flow (set → start → search×N → stop → remove) can
 * be asserted. Fixtures are hand-built from the firmware references:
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
import { runPing } from './probes';
import { JobError } from './jobs';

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
      calls.push({ method: 'post', path, body });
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
        body: { ping: { settings: { hostname: HOST, fam: 'ip', interval: 1 } } },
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
    expect(setSettings(dev)).toEqual({ hostname: '2001:db8::1', fam: 'ip6', interval: 1 });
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
