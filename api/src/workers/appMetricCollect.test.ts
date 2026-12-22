/**
 * Plan 3b Task 4 — appMetricCollect worker: pure candidate selection,
 * sample-row shaping, and retention sweep. The DB/broker/settings shells are
 * mocked (house pattern: appObservability.test.ts — keeps ESM-only deps out
 * of Jest-CommonJS).
 */
jest.mock('../db', () => ({
  db: {},
  pool: {},
  poolTelemetry: {},
  isTelemetrySplit: false,
}));
jest.mock('../deviceWorkload', () => ({
  fetchWorkloadExec: jest.fn(),
  fetchWorkloadResolve: jest.fn(),
}));
jest.mock('../systemSettings', () => ({
  getEffectiveSettingValue: jest.fn(async () => false),
}));
jest.mock('./retentionSweep', () => ({
  BusyGuard: class {
    private busy = false;
    tryStart(): boolean {
      if (this.busy) return false;
      this.busy = true;
      return true;
    }
    end(): void {
      this.busy = false;
    }
  },
  batchedDelete: jest.fn(async () => 0),
  DEFAULT_RETENTION_SWEEP_BATCH_ROWS: 5000,
}));

import {
  selectMetricCandidates,
  buildMetricSampleRows,
  sweepMetricRetention,
  resolveMetricTargets,
  type MetricAppInput,
  type MetricProfileInput,
  type MetricCollectCandidate,
  type MetricContainerInput,
} from './appMetricCollect';
import { batchedDelete, DEFAULT_RETENTION_SWEEP_BATCH_ROWS } from './retentionSweep';
import { pool } from '../db';
import { expandMetricDecls } from '../applications/metrics';
import { collectAppMetrics } from '../applications/metricCollect';

const app = (over: Partial<MetricAppInput> = {}): MetricAppInput => ({
  id: 'a1',
  status: 'UNKNOWN',
  profileId: 'nextcloud',
  sourceDeviceId: 'd1',
  sourcePluginId: 'ix-truenas',
  sourceLocator: 'nextcloud',
  ...over,
});

const HTTP_PROFILE: MetricProfileInput = {
  id: 'nextcloud',
  metrics: JSON.stringify([
    { type: 'http', url: 'http://host:8080/status.php', fields: [{ name: 'execTime', jsonPath: 'timeserver' }] },
  ]),
};
const EXEC_PROFILE: MetricProfileInput = {
  id: 'pg',
  metrics: JSON.stringify([
    { type: 'exec', command: ['psql', '-c', 'select 1'], fields: [{ name: 'n', regex: '(\\d+)' }] },
  ]),
};
const MIXED_PROFILE: MetricProfileInput = {
  id: 'mixed',
  metrics: JSON.stringify([
    { type: 'http', url: 'http://h/m', fields: [{ name: 'a', jsonPath: 'a' }] },
    { type: 'exec', command: ['c'], fields: [{ name: 'b', regex: '(\\d+)' }] },
  ]),
};

describe('selectMetricCandidates (Plan 3b Task 4)', () => {
  it('keeps apps whose profile declares metrics and binds execTarget from the app row', () => {
    const out = selectMetricCandidates({
      apps: [app()],
      profiles: [HTTP_PROFILE],
    });
    expect(out).toHaveLength(1);
    expect(out[0]!.applicationId).toBe('a1');
    expect(out[0]!.decls).toHaveLength(1);
    expect(out[0]!.execTarget).toEqual({ deviceId: 'd1', pluginId: 'ix-truenas', locator: 'nextcloud' });
  });

  it('skips STALE apps, profile-less apps, and profiles without usable declarations', () => {
    const profiles = [
      HTTP_PROFILE,
      { id: 'empty', metrics: '[]' },
      { id: 'garbage', metrics: 'not json' },
      { id: 'no-fields', metrics: JSON.stringify([{ type: 'http', url: 'http://x' }]) },
    ];
    const out = selectMetricCandidates({
      apps: [
        app({ id: 'stale', status: 'STALE' }),
        app({ id: 'no-profile', profileId: null }),
        app({ id: 'empty-profile', profileId: 'empty' }),
        app({ id: 'garbage-profile', profileId: 'garbage' }),
        app({ id: 'no-fields-profile', profileId: 'no-fields' }),
        app({ id: 'unknown-profile', profileId: 'missing' }),
      ],
      profiles,
    });
    expect(out).toEqual([]);
  });

  it('keeps a host-less app when it has http decls (execTarget null)', () => {
    const out = selectMetricCandidates({
      apps: [app({ sourceDeviceId: null, profileId: 'mixed' })],
      profiles: [MIXED_PROFILE],
    });
    expect(out).toHaveLength(1);
    expect(out[0]!.execTarget).toBeNull();
    // Both decls travel — the disabled gate skips the exec one at collection.
    expect(out[0]!.decls).toHaveLength(2);
  });

  it('skips a host-less app whose decls are exec-only (nothing can run)', () => {
    const out = selectMetricCandidates({
      apps: [app({ sourceDeviceId: null, profileId: 'pg' })],
      profiles: [EXEC_PROFILE],
    });
    expect(out).toEqual([]);
  });

  it('preserves application order', () => {
    const out = selectMetricCandidates({
      apps: [app({ id: 'b' }), app({ id: 'a' })],
      profiles: [HTTP_PROFILE],
    });
    expect(out.map((c) => c.applicationId)).toEqual(['b', 'a']);
  });
});

describe('buildMetricSampleRows (Plan 3b Task 4)', () => {
  it('shapes rows with fresh uuid ids and JSON-stringified metrics', () => {
    const rows = buildMetricSampleRows([
      { applicationId: 'a1', collectedAt: '2026-12-21T00:00:00.000Z', metrics: { up: 1 } },
      { applicationId: 'a2', collectedAt: '2026-12-21T00:00:00.000Z', metrics: {} },
    ]);
    expect(rows).toHaveLength(2);
    for (const row of rows) {
      expect(typeof row.id).toBe('string');
      expect(row.id).toMatch(/^[0-9a-f-]{36}$/);
      expect(row.applicationId).toBeTruthy();
      expect(row.collectedAt).toBe('2026-12-21T00:00:00.000Z');
    }
    expect(rows[0]!.metrics).toBe('{"up":1}');
    expect(rows[1]!.metrics).toBe('{}');
  });
});

describe('sweepMetricRetention (Plan 3b Task 4)', () => {
  beforeEach(() => {
    (batchedDelete as jest.Mock).mockClear();
  });

  it('deletes by collectedAt cutoff in batches against the core pool', async () => {
    const nowMs = Date.parse('2026-12-21T12:00:00.000Z');
    const deleted = await sweepMetricRetention(nowMs, 30);
    const cutoff = new Date(nowMs - 30 * 86_400_000).toISOString();
    expect(batchedDelete).toHaveBeenCalledWith(
      'app_metric_samples',
      '"collectedAt" < $1',
      [cutoff],
      DEFAULT_RETENTION_SWEEP_BATCH_ROWS,
      pool,
    );
    expect(deleted).toBe(0);
  });

  it('computes the cutoff for small retentions too', async () => {
    const nowMs = Date.parse('2026-12-21T12:00:00.000Z');
    await sweepMetricRetention(nowMs, 1);
    const cutoff = new Date(nowMs - 86_400_000).toISOString();
    expect((batchedDelete as jest.Mock).mock.calls[0]![2]).toEqual([cutoff]);
  });
});

describe('resolveMetricTargets (Task 1 — container-inventory target resolution)', () => {
  const container = (over: Partial<MetricContainerInput> = {}): MetricContainerInput => ({
    deviceId: 'd1',
    pluginId: 'ix-truenas',
    name: 'nextcloud',
    extra: JSON.stringify({ ips: ['10.0.0.5'], ports: [80, 443] }),
    ...over,
  });
  const selected = (over: Partial<MetricCollectCandidate> = {}): MetricCollectCandidate => ({
    applicationId: 'a1',
    decls: [
      { type: 'http', url: 'http://{ip}:{port}/status.php', fields: [{ name: 'execTime', jsonPath: 'timeserver' }] },
    ],
    execTarget: { deviceId: 'd1', pluginId: 'ix-truenas', locator: 'nextcloud' },
    ...over,
  });

  it('resolves a target from the matching container row (numeric ports stringified)', () => {
    const out = resolveMetricTargets([selected()], [container()]);
    expect(out.get('a1')).toEqual({ ips: ['10.0.0.5'], ports: ['80', '443'] });
  });

  it('yields null when no container row matches the locator', () => {
    const out = resolveMetricTargets([selected()], [container({ name: 'other' })]);
    expect(out.get('a1')).toBeNull();
  });

  it('yields null for host-less apps (execTarget null)', () => {
    const out = resolveMetricTargets([selected({ execTarget: null })], [container()]);
    expect(out.get('a1')).toBeNull();
  });

  it('last container wins on duplicate locators (map semantics, appObservability precedent)', () => {
    const out = resolveMetricTargets([selected()], [
      container({ extra: JSON.stringify({ ips: ['1.1.1.1'], ports: [] }) }),
      container({ extra: JSON.stringify({ ips: ['2.2.2.2'], ports: [] }) }),
    ]);
    expect(out.get('a1')).toEqual({ ips: ['2.2.2.2'], ports: [] });
  });
});

describe('expanded decls reach the scraper (Task 1 composition)', () => {
  it('scrapes the expanded url for a container-matched app; the sample carries extracted values', async () => {
    const sel: MetricCollectCandidate[] = [
      {
        applicationId: 'a1',
        decls: [
          { type: 'http', url: 'http://{ip}:{port}/status.php', fields: [{ name: 'execTime', jsonPath: 'timeserver' }] },
        ],
        execTarget: { deviceId: 'd1', pluginId: 'ix-truenas', locator: 'nextcloud' },
      },
    ];
    const targets = resolveMetricTargets(sel, [
      { deviceId: 'd1', pluginId: 'ix-truenas', name: 'nextcloud', extra: JSON.stringify({ ips: ['10.0.0.5'], ports: [80] }) },
    ]);
    const decls = expandMetricDecls(sel[0]!.decls, targets.get('a1') ?? null);
    const httpGet = jest.fn(async () => JSON.stringify({ timeserver: 42 }));
    const samples = await collectAppMetrics({
      candidates: [
        {
          applicationId: 'a1',
          decls,
          execGate: { enabled: false, run: async () => ({ stdout: '', exitCode: 0 }) },
        },
      ],
      httpGet,
      nowMs: Date.parse('2026-12-22T00:00:00.000Z'),
    });
    expect(httpGet).toHaveBeenCalledWith('http://10.0.0.5:80/status.php', 5000);
    expect(samples).toEqual([
      { applicationId: 'a1', collectedAt: '2026-12-22T00:00:00.000Z', metrics: { execTime: 42 } },
    ]);
  });

  it('no container match: placeholder decl dropped (no http call); exec decl runs only with the gate on', async () => {
    const warn = jest.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      const sel: MetricCollectCandidate[] = [
        {
          applicationId: 'a2',
          decls: [
            { type: 'http', url: 'http://{ip}/m', fields: [{ name: 'a', jsonPath: 'a' }] },
            { type: 'exec', command: ['c'], fields: [{ name: 'b', regex: '(\\d+)' }] },
          ],
          execTarget: { deviceId: 'd9', pluginId: 'p', locator: 'gone' }, // no container row
        },
      ];
      const targets = resolveMetricTargets(sel, []);
      const decls = expandMetricDecls(sel[0]!.decls, targets.get('a2') ?? null);
      expect(decls).toHaveLength(1); // placeholder http dropped; exec survives

      const httpGet = jest.fn(async () => 'x');
      const gateOff = jest.fn(async () => ({ stdout: '7', exitCode: 0 }));
      const s1 = await collectAppMetrics({
        candidates: [{ applicationId: 'a2', decls, execGate: { enabled: false, run: gateOff } }],
        httpGet,
        nowMs: 1,
      });
      expect(s1).toEqual([]); // zero fields → no sample
      expect(httpGet).not.toHaveBeenCalled();
      expect(gateOff).not.toHaveBeenCalled();

      const gateOn = jest.fn(async () => ({ stdout: '7', exitCode: 0 }));
      const s2 = await collectAppMetrics({
        candidates: [{ applicationId: 'a2', decls, execGate: { enabled: true, run: gateOn } }],
        httpGet,
        nowMs: 1,
      });
      expect(gateOn).toHaveBeenCalledWith(['c'], 5000);
      expect(httpGet).not.toHaveBeenCalled();
      expect(s2).toEqual([
        { applicationId: 'a2', collectedAt: new Date(1).toISOString(), metrics: { b: 7 } },
      ]);
    } finally {
      warn.mockRestore();
    }
  });
});

describe('tier-2 preset shapes vs the exec gate (app-metrics-support Task 4)', () => {
  it('exec-only candidates from the real tier-2 profiles: zero samples with the gate off, real samples with it on', async () => {
    const { BUILTIN_PROFILES } = await import('../applications/presets');
    const tier2 = ['redis', 'postgres', 'mysql', 'mariadb', 'mongo'];
    const profiles: MetricProfileInput[] = BUILTIN_PROFILES
      .filter((p) => tier2.includes(p.id))
      .map((p) => ({ id: p.id, metrics: JSON.stringify(p.metrics) }));
    const apps: MetricAppInput[] = tier2.map((id) =>
      app({
        id: `app-${id}`,
        profileId: id,
        status: 'ACTIVE',
        sourceDeviceId: 'dev-1',
        sourcePluginId: 'docker',
        sourceLocator: `${id}-0`,
      }),
    );
    const selected = selectMetricCandidates({ apps, profiles });
    expect(selected.map((c) => c.applicationId)).toEqual(tier2.map((id) => `app-${id}`));
    // every tier-2 candidate is exec-only — the gate is the ONLY thing that
    // can make them produce samples
    for (const c of selected) expect(c.decls.every((d) => d.type === 'exec')).toBe(true);

    const httpGet = jest.fn(async () => '');
    const nowMs = Date.parse('2026-12-22T00:00:00.000Z');

    const gateOffRun = jest.fn(async () => ({ stdout: '', exitCode: 0 }));
    const off = await collectAppMetrics({
      candidates: selected.map((c) => ({
        applicationId: c.applicationId,
        decls: c.decls,
        execGate: { enabled: false, run: gateOffRun },
      })),
      httpGet,
      nowMs,
    });
    expect(off).toEqual([]);
    expect(gateOffRun).not.toHaveBeenCalled();
    expect(httpGet).not.toHaveBeenCalled();

    // gate on: the exec seam receives each profile's verbatim command; the
    // fake dispatches on argv[0] (mysql/mariadb share a command — same stdout)
    const stdoutFor = (command: string[]): string => {
      if (command[0] === 'redis-cli') {
        return 'used_memory:1000\nconnected_clients:2\ninstantaneous_ops_per_sec:5\nkeyspace_hits:7\nkeyspace_misses:9\n';
      }
      if (command[0] === 'psql') {
        return '{"xact_commit":1,"xact_rollback":2,"tuples_fetched":3,"blks_hit":4,"blks_read":5}';
      }
      if (command[0] === 'mongosh') {
        return '{"current_connections":1,"resident_mb":2.5,"opcounters_insert":3,"opcounters_query":4,"opcounters_delete":5}';
      }
      if (command[0] === 'sh') {
        return '{"threads_connected":"1","threads_running":"2","questions":"3","uptime":"4"}';
      }
      throw new Error(`unexpected command: ${command.join(' ')}`);
    };
    const gateOnRun = jest.fn(async (command: string[]) => ({
      stdout: stdoutFor(command),
      exitCode: 0,
    }));
    const on = await collectAppMetrics({
      candidates: selected.map((c) => ({
        applicationId: c.applicationId,
        decls: c.decls,
        execGate: { enabled: true, run: gateOnRun },
      })),
      httpGet,
      nowMs,
    });
    expect(on.map((s) => s.applicationId)).toEqual(tier2.map((id) => `app-${id}`));
    expect(on[0]!.metrics).toEqual({
      used_memory: 1000,
      connected_clients: 2,
      instantaneous_ops_per_sec: 5,
      keyspace_hits: 7,
      keyspace_misses: 9,
    });
    expect(on[1]!.metrics).toEqual({
      xact_commit: 1,
      xact_rollback: 2,
      tuples_fetched: 3,
      blks_hit: 4,
      blks_read: 5,
    });
    expect(on[2]!.metrics).toEqual({ threads_connected: 1, threads_running: 2, questions: 3, uptime: 4 });
    expect(on[3]!.metrics).toEqual({ threads_connected: 1, threads_running: 2, questions: 3, uptime: 4 });
    expect(on[4]!.metrics).toEqual({
      current_connections: 1,
      resident_mb: 2.5,
      opcounters_insert: 3,
      opcounters_query: 4,
      opcounters_delete: 5,
    });
    expect(gateOnRun).toHaveBeenCalledTimes(5);
    expect(httpGet).not.toHaveBeenCalled();
  });
});