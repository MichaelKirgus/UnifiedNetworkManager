/**
 * Plan 3b Task 3 — metric collector engine (pure, injectable transports).
 * Fake transports throughout — no axios, no network.
 */
import {
  collectAppMetrics,
  defaultMetricHttpGet,
  type MetricCandidate,
  type MetricExecGate,
} from './metricCollect';
import type { AppMetricDecl, MetricField } from './metrics';

jest.mock('axios', () => ({ __esModule: true, default: { get: jest.fn() } }));
import axios from 'axios';

const axiosGet = axios.get as unknown as jest.Mock;

const NOW_MS = 1797880800000; // fixed cycle timestamp
const NOW_ISO = new Date(NOW_MS).toISOString();

function httpDecl(url: string, fields: MetricField[]): AppMetricDecl {
  return { type: 'http', url, fields };
}

function makeGate(result: { stdout: string; exitCode: number }, enabled = true): MetricExecGate {
  return { enabled, run: jest.fn(async () => result) };
}

describe('collectAppMetrics (Plan 3b Task 3)', () => {
  let warnSpy: jest.SpyInstance;
  beforeEach(() => {
    warnSpy = jest.spyOn(console, 'warn').mockImplementation(() => {});
  });
  afterEach(() => {
    warnSpy.mockRestore();
  });

  it('produces one sample per candidate with fields merged across http decls', async () => {
    const httpGet = jest.fn(async (url: string) =>
      url.endsWith('/a') ? JSON.stringify({ up: 1 }) : JSON.stringify({ conns: 42 }),
    );
    const candidates: MetricCandidate[] = [
      {
        applicationId: 'app-1',
        decls: [
          httpDecl('http://x/a', [{ name: 'up', jsonPath: 'up' }]),
          httpDecl('http://x/b', [{ name: 'conns', jsonPath: 'conns' }]),
        ],
        execGate: makeGate({ stdout: '', exitCode: 0 }),
      },
    ];
    const samples = await collectAppMetrics({
      candidates,
      httpGet,
      nowMs: NOW_MS,
    });
    expect(samples).toHaveLength(1);
    expect(samples[0]).toEqual({
      applicationId: 'app-1',
      collectedAt: NOW_ISO,
      metrics: { up: 1, conns: 42 },
    });
  });

  it('runs exec decls through the gate with the decl timeout (default when absent)', async () => {
    const gate = makeGate({ stdout: 'load 0.52', exitCode: 0 });
    const candidates: MetricCandidate[] = [
      {
        applicationId: 'app-1',
        decls: [
          { type: 'exec', command: ['uptime'], fields: [{ name: 'load', regex: 'load (\\d+\\.\\d+)' }] },
          { type: 'exec', command: ['x'], fields: [{ name: 'n', regex: 'nothing(\\d+)' }], timeoutMs: 1234 },
        ],
        execGate: gate,
      },
    ];
    // The second decl's regex misses on 'load 0.52' → only the first field lands.
    const samples = await collectAppMetrics({
      candidates,
      httpGet: jest.fn(async () => ''),
      nowMs: NOW_MS,
    });
    expect(samples).toHaveLength(1);
    expect(samples[0]!.metrics).toEqual({ load: 0.52 });
    const calls = (gate.run as jest.Mock).mock.calls;
    expect(calls[0]![1]).toBe(5000); // DEFAULT_METRIC_TIMEOUT_MS
    expect(calls[1]![1]).toBe(1234); // decl timeout honored
  });

  it('skips exec decls entirely when the gate is disabled', async () => {
    const gate = makeGate({ stdout: 'x', exitCode: 0 }, false);
    const samples = await collectAppMetrics({
      candidates: [
        {
          applicationId: 'app-1',
          decls: [{ type: 'exec', command: ['c'], fields: [{ name: 'a', regex: '\\d' }] }],
          execGate: gate,
        },
      ],
      httpGet: jest.fn(async () => ''),
      nowMs: NOW_MS,
    });
    expect(samples).toEqual([]);
    expect(gate.run).not.toHaveBeenCalled();
    expect(warnSpy).toHaveBeenCalled();
  });

  it('isolates per-app failures: a throwing http decl kills only its own app', async () => {
    const httpGet = jest.fn(async (url: string) => {
      if (url.includes('bad')) throw new Error('ECONNREFUSED');
      return JSON.stringify({ ok: 1 });
    });
    const samples = await collectAppMetrics({
      candidates: [
        {
          applicationId: 'app-bad',
          decls: [httpDecl('http://bad/x', [{ name: 'a', jsonPath: 'a' }])],
          execGate: makeGate({ stdout: '', exitCode: 0 }),
        },
        {
          applicationId: 'app-good',
          decls: [httpDecl('http://good/x', [{ name: 'ok', jsonPath: 'ok' }])],
          execGate: makeGate({ stdout: '', exitCode: 0 }),
        },
      ],
      httpGet,
      nowMs: NOW_MS,
    });
    expect(samples).toHaveLength(1);
    expect(samples[0]!.applicationId).toBe('app-good');
    // one warn for the failed app
    const warns = warnSpy.mock.calls.filter((c) => String(c[0]).includes('app-bad'));
    expect(warns).toHaveLength(1);
  });

  it('drops a sample when every decl fails or yields no finite field', async () => {
    const gate = makeGate({ stdout: 'nothing numeric', exitCode: 1 });
    const samples = await collectAppMetrics({
      candidates: [
        {
          applicationId: 'app-1',
          decls: [{ type: 'exec', command: ['c'], fields: [{ name: 'a', regex: '\\d+' }] }],
          execGate: gate,
        },
        {
          applicationId: 'app-2',
          decls: [httpDecl('http://x', [{ name: 'a', jsonPath: 'missing' }])],
          execGate: makeGate({ stdout: '', exitCode: 0 }),
        },
      ],
      httpGet: jest.fn(async () => JSON.stringify({ other: 1 })),
      nowMs: NOW_MS,
    });
    expect(samples).toEqual([]);
    expect(warnSpy).toHaveBeenCalledTimes(2);
  });

  it('emits a partial sample when one decl of an app succeeds and another fails', async () => {
    const httpGet = jest.fn(async (url: string) => {
      if (url.includes('bad')) throw new Error('boom');
      return JSON.stringify({ ok: 7 });
    });
    const samples = await collectAppMetrics({
      candidates: [
        {
          applicationId: 'app-1',
          decls: [
            httpDecl('http://bad/x', [{ name: 'a', jsonPath: 'a' }]),
            httpDecl('http://good/x', [{ name: 'ok', jsonPath: 'ok' }]),
          ],
          execGate: makeGate({ stdout: '', exitCode: 0 }),
        },
      ],
      httpGet,
      nowMs: NOW_MS,
    });
    expect(samples).toHaveLength(1);
    expect(samples[0]!.metrics).toEqual({ ok: 7 });
  });

  it('propagates nowMs to every sample collectedAt', async () => {
    const samples = await collectAppMetrics({
      candidates: [
        {
          applicationId: 'a1',
          decls: [httpDecl('http://x/1', [{ name: 'n', jsonPath: 'n' }])],
          execGate: makeGate({ stdout: '', exitCode: 0 }),
        },
        {
          applicationId: 'a2',
          decls: [httpDecl('http://x/2', [{ name: 'n', jsonPath: 'n' }])],
          execGate: makeGate({ stdout: '', exitCode: 0 }),
        },
      ],
      httpGet: jest.fn(async () => JSON.stringify({ n: 1 })),
      nowMs: NOW_MS,
    });
    expect(samples.map((s) => s.collectedAt)).toEqual([NOW_ISO, NOW_ISO]);
  });

  it('defaultMetricHttpGet returns the body for 2xx and rejects non-2xx / errors', async () => {
    axiosGet.mockResolvedValueOnce({ status: 200, data: 'body-ok' });
    await expect(defaultMetricHttpGet('http://x', 1000)).resolves.toBe('body-ok');
    expect(axiosGet).toHaveBeenCalledWith(
      'http://x',
      expect.objectContaining({ timeout: 1000, responseType: 'text' }),
    );

    axiosGet.mockResolvedValueOnce({ status: 500, data: 'server error' });
    await expect(defaultMetricHttpGet('http://x', 1000)).rejects.toThrow();

    axiosGet.mockRejectedValueOnce(new Error('ECONNREFUSED'));
    await expect(defaultMetricHttpGet('http://x', 1000)).rejects.toThrow('ECONNREFUSED');
  });
});