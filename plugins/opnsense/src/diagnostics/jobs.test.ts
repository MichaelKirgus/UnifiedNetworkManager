/**
 * Unit tests for the diagnostics job lifecycle (jobs.ts).
 *
 * Pure logic — no appliance, no network. The axios client is faked (the
 * frrRest.test.ts recipe): a call recorder plus canned per-path responses.
 * Fixtures are hand-built from the firmware references:
 *   - references/PingController.php — set → {result:'ok', uuid}; start/stop/
 *     remove → configd payload passthrough ({status:'ok'|'failed'});
 *     search_jobs → searchRecordsetBase wrapper.
 *   - references/scripts_interfaces_ping.py — job rows = settings + id +
 *     status + merged stats (send/received/loss/min/avg/max/std-dev).
 * The exact live envelope is confirmed in Task 6; these shapes are
 * script-derived until then.
 */
import type { AxiosInstance } from 'axios';
import { createJobOps, pollUntil, JobError } from './jobs';
import { parsePhpForm } from '../client/http';

// --- Fake client ---------------------------------------------------------------

interface Call {
  method: 'get' | 'post';
  path: string;
  body?: unknown;
}

/**
 * Builds a fake axios instance. `routes` maps path → canned {status, data};
 * every call is recorded in order. A missing route answers 404 for BOTH
 * verbs — the real client is built with `validateStatus: () => true`
 * (src/client/http.ts), so an endpoint missing on old firmware surfaces as a
 * non-2xx result, never a thrown transport error. Transport throws are
 * simulated with hand-built clients in the dedicated tests below.
 */
function makeClient(routes: Record<string, { status: number; data: unknown }>): { client: AxiosInstance; calls: Call[] } {
  const calls: Call[] = [];
  const notFound = { status: 404, data: {} };
  const client = {
    get: async (path: string) => {
      calls.push({ method: 'get', path });
      return routes[path] ?? notFound;
    },
    post: async (path: string, body?: unknown) => {
      // request() form-encodes POST bodies (OPNsense getPost ignores JSON) — decode for assertions.
      calls.push({ method: 'post', path, body: parsePhpForm(String(body ?? '')) });
      return routes[path] ?? notFound;
    },
  } as unknown as AxiosInstance;
  return { client, calls };
}

const ok = (data: unknown) => ({ status: 200, data });

// --- Script-derived fixtures (references/scripts_interfaces_ping.py) -------------

/** A finished ping job row: settings + id + status + merged stats. */
const PING_JOB_ROW = {
  hostname: '198.51.100.1',
  fam: 'ip',
  source_address: '',
  packetsize: '',
  disable_frag: '0',
  interval: '1',
  description: '',
  id: 'job-uuid-1',
  status: 'stopped',
  loss: '0.00 %',
  send: 4,
  received: 4,
  min: 12.9,
  avg: 13.05,
  max: 13.2,
  'std-dev': 0.12,
  last_error: null,
};

// --- createJobOps ----------------------------------------------------------------

describe('createJobOps — create', () => {
  it('POSTs {[node]: {settings}} to set/ and returns the uuid on {result:ok, uuid}', async () => {
    const { client, calls } = makeClient({
      '/api/diagnostics/ping/set/': ok({ result: 'ok', uuid: 'abc-123' }),
    });
    const ops = createJobOps(client);
    const uuid = await ops.create('ping', 'ping', { hostname: '198.51.100.1', fam: 'ip', interval: 1 });
    expect(uuid).toBe('abc-123');
    expect(calls).toEqual([
      { method: 'post', path: '/api/diagnostics/ping/set/', body: { ping: { settings: { hostname: '198.51.100.1', fam: 'ip', interval: '1' } } } },
    ]);
  });

  it('throws JobError with joined messages when the device reports failure', async () => {
    const { client } = makeClient({
      '/api/diagnostics/ping/set/': ok({ result: 'failed', messages: ['hostname is required', 'interval out of range'] }),
    });
    const ops = createJobOps(client);
    await expect(ops.create('ping', 'ping', {})).rejects.toThrow(JobError);
    await expect(ops.create('ping', 'ping', {})).rejects.toThrow(/hostname is required.*interval out of range/s);
  });

  it('joins ApiMutableModelControllerBase validation failures into the JobError', async () => {
    const { client } = makeClient({
      '/api/diagnostics/ping/set/': ok({ result: 'failed', validations: { hostname: 'Provide a valid hostname or address to ping.' } }),
    });
    const ops = createJobOps(client);
    await expect(ops.create('ping', 'ping', {})).rejects.toThrow(/hostname.*Provide a valid hostname/s);
  });

  it('throws JobError when set/ returns a non-2xx status', async () => {
    const { client } = makeClient({
      '/api/diagnostics/ping/set/': { status: 500, data: { messages: ['backend exploded'] } },
    });
    const ops = createJobOps(client);
    await expect(ops.create('ping', 'ping', {})).rejects.toThrow(/backend exploded/);
  });

  it('throws JobError when the success envelope carries no uuid', async () => {
    const { client } = makeClient({
      '/api/diagnostics/ping/set/': ok({ result: 'ok' }),
    });
    const ops = createJobOps(client);
    await expect(ops.create('ping', 'ping', {})).rejects.toThrow(/no uuid/);
  });

  it('propagates transport errors as-is (never wraps them in JobError)', async () => {
    const boom = new Error('connect ECONNREFUSED');
    const client = {
      post: async () => {
        throw boom;
      },
    } as unknown as AxiosInstance;
    const ops = createJobOps(client);
    await expect(ops.create('ping', 'ping', {})).rejects.toBe(boom);
  });

  it('passes timeoutMs through to the request options', async () => {
    const seen: unknown[] = [];
    const client = {
      post: async (_path: string, _body: unknown, config?: unknown) => {
        seen.push(config);
        return { status: 200, data: { result: 'ok', uuid: 'u1' } };
      },
    } as unknown as AxiosInstance;
    const ops = createJobOps(client, { timeoutMs: 1234 });
    await ops.create('ping', 'ping', {});
    expect(seen[0]).toMatchObject({ timeout: 1234 });
  });
});

describe('createJobOps — start / stop / remove', () => {
  it('POSTs start/<uuid> and resolves on {status:ok}', async () => {
    const { client, calls } = makeClient({
      '/api/diagnostics/ping/start/job-1': ok({ status: 'ok' }),
    });
    const ops = createJobOps(client);
    await expect(ops.start('ping', 'job-1')).resolves.toBeUndefined();
    expect(calls).toEqual([{ method: 'post', path: '/api/diagnostics/ping/start/job-1', body: {} }]);
  });

  it('POSTs stop/<uuid> and resolves on {status:ok}', async () => {
    const { client, calls } = makeClient({
      '/api/diagnostics/ping/stop/job-1': ok({ status: 'ok', stopped_processes: 1 }),
    });
    const ops = createJobOps(client);
    await expect(ops.stop('ping', 'job-1')).resolves.toBeUndefined();
    expect(calls).toEqual([{ method: 'post', path: '/api/diagnostics/ping/stop/job-1', body: {} }]);
  });

  it('POSTs remove/<uuid> and resolves on {status:ok}', async () => {
    const { client, calls } = makeClient({
      '/api/diagnostics/ping/remove/job-1': ok({ status: 'ok', stopped_processes: 0 }),
    });
    const ops = createJobOps(client);
    await expect(ops.remove('ping', 'job-1')).resolves.toBeUndefined();
    expect(calls).toEqual([{ method: 'post', path: '/api/diagnostics/ping/remove/job-1', body: {} }]);
  });

  it('throws JobError with the device status_msg when start reports failure', async () => {
    const { client } = makeClient({
      '/api/diagnostics/ping/start/job-1': ok({ status: 'failed', status_msg: 'already active (pids: 42)' }),
    });
    const ops = createJobOps(client);
    await expect(ops.start('ping', 'job-1')).rejects.toThrow(/already active \(pids: 42\)/);
  });

  it('throws JobError when stop/remove report a non-ok status', async () => {
    const { client } = makeClient({
      '/api/diagnostics/ping/stop/job-1': ok({ status: 'failed' }),
      '/api/diagnostics/ping/remove/job-1': { status: 502, data: { status: 'failed' } },
    });
    const ops = createJobOps(client);
    await expect(ops.stop('ping', 'job-1')).rejects.toThrow(JobError);
    await expect(ops.remove('ping', 'job-1')).rejects.toThrow(JobError);
  });

  it('throws JobError when a job endpoint is missing (old firmware 404)', async () => {
    const { client } = makeClient({}); // no routes → 404 for every path
    const ops = createJobOps(client);
    await expect(ops.start('ping', 'job-1')).rejects.toThrow(/HTTP 404/);
  });
});

describe('createJobOps — search', () => {
  it('GETs search_jobs/ and unwraps the {rows:[...]} recordset', async () => {
    const { client, calls } = makeClient({
      '/api/diagnostics/ping/search_jobs/': ok({ total: 1, rows: [PING_JOB_ROW] }),
    });
    const ops = createJobOps(client);
    const rows = await ops.search('ping');
    expect(rows).toEqual([PING_JOB_ROW]);
    expect(calls).toEqual([{ method: 'get', path: '/api/diagnostics/ping/search_jobs/' }]);
  });

  it('accepts a {response:{rows}} wrapper (the envelope sibling controllers emit)', async () => {
    const { client } = makeClient({
      '/api/diagnostics/ping/search_jobs/': ok({ response: { total: 1, rows: [PING_JOB_ROW] } }),
    });
    const ops = createJobOps(client);
    expect(await ops.search('ping')).toEqual([PING_JOB_ROW]);
  });

  it('accepts a bare array payload', async () => {
    const { client } = makeClient({
      '/api/diagnostics/ping/search_jobs/': ok([PING_JOB_ROW]),
    });
    const ops = createJobOps(client);
    expect(await ops.search('ping')).toEqual([PING_JOB_ROW]);
  });

  it('returns [] for an empty recordset', async () => {
    const { client } = makeClient({
      '/api/diagnostics/ping/search_jobs/': ok({ total: 0, rows: [] }),
    });
    const ops = createJobOps(client);
    expect(await ops.search('ping')).toEqual([]);
  });

  it('throws JobError on a non-2xx search', async () => {
    const { client } = makeClient({
      '/api/diagnostics/ping/search_jobs/': { status: 403, data: { messages: ['forbidden'] } },
    });
    const ops = createJobOps(client);
    await expect(ops.search('ping')).rejects.toThrow(/forbidden/);
  });

  it('throws JobError on an unrecognisable payload shape', async () => {
    const { client } = makeClient({
      '/api/diagnostics/ping/search_jobs/': ok({ unexpected: true }),
    });
    const ops = createJobOps(client);
    await expect(ops.search('ping')).rejects.toThrow(JobError);
  });
});

// --- pollUntil ---------------------------------------------------------------------

describe('pollUntil', () => {
  it('returns the predicate hit on the first read without waiting', async () => {
    const read = jest.fn(async () => [{ id: 'a' }]);
    const hit = await pollUntil(read, (rows) => rows.find((r) => r.id === 'a'), { deadlineMs: 1000, intervalMs: 5 });
    expect(hit).toEqual({ id: 'a' });
    expect(read).toHaveBeenCalledTimes(1);
  });

  it('polls at the given interval until the predicate matches', async () => {
    let n = 0;
    const read = jest.fn(async () => {
      n += 1;
      return n >= 3 ? [{ id: 'a', done: true }] : [{ id: 'a', done: false }];
    });
    const t0 = Date.now();
    const hit = await pollUntil(read, (rows) => rows.find((r) => (r as { done?: boolean }).done), { deadlineMs: 5000, intervalMs: 10 });
    expect(read).toHaveBeenCalledTimes(3);
    expect(hit).toMatchObject({ id: 'a', done: true });
    expect(Date.now() - t0).toBeGreaterThanOrEqual(15); // two 10ms waits elapsed
  });

  it('defaults the poll interval to 2000ms', async () => {
    jest.useFakeTimers();
    try {
      const read = jest.fn(async () => [{ id: 'a' }]);
      const p = pollUntil(read, () => undefined, { deadlineMs: 10_000 });
      await jest.advanceTimersByTimeAsync(10_000);
      await expect(p).resolves.toBeUndefined();
      // Reads at t=0,2,4,6,8,10s — a 2s default interval under a 10s deadline
      // (a 1s interval would give 11 reads, a 5s interval 3).
      expect(read).toHaveBeenCalledTimes(6);
    } finally {
      jest.useRealTimers();
    }
  });

  it('returns undefined when the deadline is reached without a match', async () => {
    // Fake timers make the 45ms/10ms budget deterministic. Under real timers a
    // loaded suite can stall the event loop between reads, so the deadline is
    // exhausted after one or two reads and the read-count assertion flaked
    // (the deadline itself was always honoured — the interval starved).
    jest.useFakeTimers();
    try {
      const read = jest.fn(async () => [{ id: 'a', done: false }]);
      const p = pollUntil(read, (rows) => rows.find((r) => (r as { done?: boolean }).done), { deadlineMs: 45, intervalMs: 10 });
      await jest.advanceTimersByTimeAsync(100); // well past the 45ms deadline
      await expect(p).resolves.toBeUndefined();
      // Reads at t=0,10,20,30,40,45 — six reads within the 45ms budget at a
      // 10ms interval: the interval is honoured (the 2s default interval would
      // give a single read) and the loop stops at the deadline (an unbounded
      // poll would never resolve).
      expect(read.mock.calls.length).toBeGreaterThanOrEqual(3);
      const readsAtDeadline = read.mock.calls.length;
      await jest.advanceTimersByTimeAsync(5_000);
      expect(read.mock.calls.length).toBe(readsAtDeadline); // no reads past the deadline
    } finally {
      jest.useRealTimers();
    }
  });

  it('still reads once when the deadline is already exhausted', async () => {
    const read = jest.fn(async () => [{ id: 'a' }]);
    const hit = await pollUntil(read, () => undefined, { deadlineMs: 0 });
    expect(hit).toBeUndefined();
    expect(read).toHaveBeenCalledTimes(1);
  });

  it('propagates read errors immediately (no retry loop)', async () => {
    const read = jest.fn(async () => {
      throw new Error('search blew up');
    });
    await expect(pollUntil(read, () => undefined, { deadlineMs: 1000, intervalMs: 5 })).rejects.toThrow('search blew up');
    expect(read).toHaveBeenCalledTimes(1);
  });
});
