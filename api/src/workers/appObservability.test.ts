// appObservability.ts wraps the pure cores under test with the DB worker
// shell (db/leader/stats). Mock the DB module so the ESM `uuid` package inside
// db.ts is never required (Jest runs CommonJS) — same pattern as
// appAutoSeed.test.ts.
jest.mock('../db', () => ({
  db: {},
  pool: {},
  poolTelemetry: {},
  isTelemetrySplit: () => false,
}));

// The broker + settings modules are never exercised by the pure-core tests,
// but loading them drags in the ESM-only `uuid` package (deviceWorkload →
// pluginSettings), which Jest-CommonJS cannot require — house pattern per
// deviceWorkload.test.ts (which mocks ./pluginSettings for the same reason).
jest.mock('../deviceWorkload', () => ({
  fetchWorkloadExec: jest.fn(),
  fetchWorkloadResolve: jest.fn(),
}));
jest.mock('../systemSettings', () => ({
  getEffectiveSettingValue: jest.fn(async () => false),
}));

import {
  selectHealthCandidates,
  computeApplicationHealth,
  healthWriteNeeded,
  parseContainerExtra,
  parseContainerExtraRaw,
  type HealthAppInput,
  type HealthProfileInput,
  type HealthContainerInput,
} from './appObservability';
import { evaluateHealthChecks, type AppHealthCheck } from '../applications/health';

const app = (over: Partial<HealthAppInput> = {}): HealthAppInput => ({
  id: 'a1',
  status: 'UNKNOWN',
  profileId: 'nextcloud',
  sourceDeviceId: 'd1',
  sourcePluginId: 'ix-truenas',
  sourceLocator: 'nextcloud',
  ...over,
});

const profile = (over: Partial<HealthProfileInput> = {}): HealthProfileInput => ({
  id: 'nextcloud',
  healthChecks: JSON.stringify([{ type: 'tcp', port: 8081 }]),
  imageMatchers: '[]',
  ...over,
});

const container = (over: Partial<HealthContainerInput> = {}): HealthContainerInput => ({
  deviceId: 'd1',
  pluginId: 'ix-truenas',
  name: 'nextcloud',
  state: 'RUNNING',
  extra: JSON.stringify({ ips: ['10.0.0.5'], ports: [8081] }),
  ...over,
});

describe('parseContainerExtra', () => {
  it('reads ips and stringifies numeric ports', () => {
    expect(parseContainerExtra('{"ips":["10.0.0.5","fd00::5"],"ports":[8081,443]}')).toEqual({
      ips: ['10.0.0.5', 'fd00::5'],
      ports: ['8081', '443'],
    });
  });

  it('malformed or non-object extra yields an empty target (never throws)', () => {
    expect(parseContainerExtra('not json')).toEqual({ ips: [], ports: [] });
    expect(parseContainerExtra('null')).toEqual({ ips: [], ports: [] });
    expect(parseContainerExtra('{}')).toEqual({ ips: [], ports: [] });
  });

  it('non-string ip / port entries are dropped', () => {
    expect(parseContainerExtra('{"ips":["10.0.0.5",42,null],"ports":["8081",{}]}')).toEqual({
      ips: ['10.0.0.5'],
      ports: ['8081'],
    });
  });
});

describe('parseContainerExtra exposedPorts fold', () => {
  it('falls back to exposedPorts when no published ports exist', () => {
    const extra = JSON.stringify({ ips: ['10.0.0.5'], ports: [], exposedPorts: [5432, 8080] });
    expect(parseContainerExtra(extra)).toEqual({ ips: ['10.0.0.5'], ports: ['5432', '8080'] });
  });

  it('published ports win over exposedPorts', () => {
    const extra = JSON.stringify({ ips: ['10.0.0.5'], ports: [8080], exposedPorts: [80] });
    expect(parseContainerExtra(extra).ports).toEqual(['8080']);
  });

  it('raw parse keeps the three lists separate', () => {
    const extra = JSON.stringify({ ips: ['10.0.0.5'], ports: [], exposedPorts: [443] });
    expect(parseContainerExtraRaw(extra)).toEqual({
      ips: ['10.0.0.5'],
      ports: [],
      exposedPorts: ['443'],
    });
  });

  it('exposedPorts entries follow ports parity: numbers stringified, strings kept, rest dropped', () => {
    const extra = JSON.stringify({ ips: [], ports: [], exposedPorts: [80, 'x', null] });
    expect(parseContainerExtraRaw(extra).exposedPorts).toEqual(['80', 'x']);
  });

  it('malformed or missing extra degrades to empty lists', () => {
    expect(parseContainerExtraRaw('{oops')).toEqual({ ips: [], ports: [], exposedPorts: [] });
    expect(parseContainerExtraRaw(undefined)).toEqual({ ips: [], ports: [], exposedPorts: [] });
    expect(parseContainerExtraRaw(null)).toEqual({ ips: [], ports: [], exposedPorts: [] });
  });
});

describe('selectHealthCandidates', () => {
  it('joins app → profile checks → container extra on (device, plugin, locator)', () => {
    const { candidates } = selectHealthCandidates({
      apps: [app()],
      profiles: [profile()],
      containers: [container()],
    });
    expect(candidates).toHaveLength(1);
    expect(candidates[0].id).toBe('a1');
    expect(candidates[0].checks).toEqual([{ type: 'tcp', port: 8081 }]);
    expect(candidates[0].target).toEqual({ ips: ['10.0.0.5'], ports: ['8081'] });
    expect(candidates[0].sourceDeviceId).toBe('d1');
    expect(candidates[0].sourceLocator).toBe('nextcloud');
  });

  it('skips STALE applications', () => {
    const { candidates } = selectHealthCandidates({
      apps: [app({ status: 'STALE' })],
      profiles: [profile()],
      containers: [container()],
    });
    expect(candidates).toHaveLength(0);
  });

  it('skips applications with no profile', () => {
    const { candidates } = selectHealthCandidates({
      apps: [app({ profileId: null })],
      profiles: [profile()],
      containers: [container()],
    });
    expect(candidates).toHaveLength(0);
  });

  it('skips applications whose profile has no health checks', () => {
    const { candidates } = selectHealthCandidates({
      apps: [app()],
      profiles: [profile({ healthChecks: '[]' })],
      containers: [container()],
    });
    expect(candidates).toHaveLength(0);
  });

  it('skips applications with no matching container row (exact three-part join)', () => {
    const { candidates } = selectHealthCandidates({
      apps: [app()],
      profiles: [profile()],
      containers: [
        container({ name: 'other' }),
        container({ deviceId: 'd2' }),
        container({ pluginId: 'docker' }),
      ],
    });
    expect(candidates).toHaveLength(0);
  });

  it('keeps an application whose container extra lacks ips/ports (checks become unrunnable → UNKNOWN)', () => {
    const { candidates } = selectHealthCandidates({
      apps: [app()],
      profiles: [profile()],
      containers: [container({ extra: '{}' })],
    });
    expect(candidates).toHaveLength(1);
    expect(candidates[0].target).toEqual({ ips: [], ports: [] });
  });

  it('skips applications with a null sourceDeviceId (host gone — STALE sweep owns them)', () => {
    const { candidates } = selectHealthCandidates({
      apps: [app({ sourceDeviceId: null })],
      profiles: [profile()],
      containers: [container()],
    });
    expect(candidates).toHaveLength(0);
  });

  // --- Task 6 (D1): only RUNNING containers are probed; every other state
  // yields a skip delta that names the state (UNKNOWN, never a stale verdict).

  it('stopped containers produce skip deltas naming the state', () => {
    const sel = selectHealthCandidates({
      apps: [app()],
      profiles: [profile()],
      containers: [container({ state: 'STOPPED' })],
    });
    expect(sel.candidates).toEqual([]);
    expect(sel.skipped).toEqual([{
      id: 'a1',
      status: 'UNKNOWN',
      reasons: [{ severity: 'warning', message: 'container state STOPPED — health checks skipped' }],
    }]);
  });

  it.each(['RESTARTING', 'PAUSED', 'ERROR', 'UNKNOWN'])('state %s also skips with a named-state delta', (state) => {
    const sel = selectHealthCandidates({
      apps: [app()],
      profiles: [profile()],
      containers: [container({ state })],
    });
    expect(sel.candidates).toEqual([]);
    expect(sel.skipped).toHaveLength(1);
    expect(sel.skipped[0].reasons[0].message).toContain(`container state ${state}`);
  });

  it('STALE apps are still excluded entirely (no skip delta)', () => {
    const sel = selectHealthCandidates({
      apps: [app({ status: 'STALE' })],
      profiles: [profile()],
      containers: [container({ state: 'STOPPED' })],
    });
    expect(sel.candidates).toEqual([]);
    expect(sel.skipped).toEqual([]);
  });
});

// Task 8 (D2b): member-aware targeting — multi-member container rows carry
// per-service ip/exposedPorts; the probe aims at the member whose image
// matches the app's profile imageMatchers. Any miss keeps the app-level
// target (fold: published ports, else container-side exposedPorts).
describe('selectHealthCandidates member targeting', () => {
  const MEMBER_EXTRA = JSON.stringify({
    ips: ['10.35.2.1', '10.35.2.2'], ports: [], exposedPorts: [4000, 5432],
    containers: [
      { service: 'litellm', image: 'docker.litellm.ai/berriai/litellm:latest', ip: '10.35.2.1', exposedPorts: [4000] },
      { service: 'postgres', image: 'postgres:16', ip: '10.35.2.2', exposedPorts: [5432] },
    ],
  });
  const LITELLM_PROFILE = {
    id: 'litellm',
    healthChecks: JSON.stringify([{ type: 'http', url: 'http://{ip}:{port}/health/liveness', expectStatus: 200 }]),
    imageMatchers: JSON.stringify(['^litellm$']),
  };

  it('targets the profile-matched member on multi-member rows', () => {
    const sel = selectHealthCandidates({
      apps: [app({ profileId: 'litellm' })],
      profiles: [LITELLM_PROFILE],
      containers: [container({ extra: MEMBER_EXTRA })],
    });
    expect(sel.candidates[0].target).toEqual({ ips: ['10.35.2.1'], ports: ['4000'] });
  });

  it('falls back to the app-level target when no member matches the profile', () => {
    const sel = selectHealthCandidates({
      apps: [app({ profileId: 'litellm' })],
      profiles: [{ ...LITELLM_PROFILE, imageMatchers: JSON.stringify(['^nothing$']) }],
      containers: [container({ extra: MEMBER_EXTRA })],
    });
    expect(sel.candidates[0].target).toEqual({
      ips: ['10.35.2.1', '10.35.2.2'],
      ports: ['4000', '5432'],
    });
  });

  it('falls back when the matched member has no ip', () => {
    const noIpExtra = JSON.stringify({
      ips: ['10.9.9.9'], ports: [], exposedPorts: [4000],
      containers: [
        { service: 'litellm', image: 'docker.litellm.ai/berriai/litellm:latest', exposedPorts: [4000] },
        { service: 'other', image: 'other:1', ip: '10.9.9.8' },
      ],
    });
    const sel = selectHealthCandidates({
      apps: [app({ profileId: 'litellm' })],
      profiles: [LITELLM_PROFILE],
      containers: [container({ extra: noIpExtra })],
    });
    // litellm member matches but carries no ip; the other member doesn't match
    expect(sel.candidates[0].target).toEqual({ ips: ['10.9.9.9'], ports: ['4000'] });
  });

  it('single-member rows keep the app-level target', () => {
    const singleExtra = JSON.stringify({
      ips: ['10.0.0.5'], ports: [8081], exposedPorts: [],
      containers: [{ service: 'nextcloud', image: 'nextcloud:28', ip: '10.0.0.5' }],
    });
    const sel = selectHealthCandidates({
      apps: [app()],
      profiles: [profile()],
      containers: [container({ extra: singleExtra })],
    });
    expect(sel.candidates[0].target).toEqual({ ips: ['10.0.0.5'], ports: ['8081'] });
  });

  it('falls back to app-level ports when the matched member exposes none', () => {
    const extra = JSON.stringify({
      ips: ['10.35.2.1', '10.35.2.2'], ports: ['9000'], exposedPorts: [4000],
      containers: [
        { service: 'litellm', image: 'docker.litellm.ai/berriai/litellm:latest', ip: '10.35.2.1', exposedPorts: [] },
        { service: 'postgres', image: 'postgres:16', ip: '10.35.2.2', exposedPorts: [5432] },
      ],
    });
    const sel = selectHealthCandidates({
      apps: [app({ profileId: 'litellm' })],
      profiles: [LITELLM_PROFILE],
      containers: [container({ extra })],
    });
    expect(sel.candidates[0].target).toEqual({ ips: ['10.35.2.1'], ports: ['9000'] });
  });
});

describe('computeApplicationHealth', () => {
  const target = { ips: ['10.0.0.5'], ports: ['8081'] };
  const checks: AppHealthCheck[] = [{ type: 'tcp', port: 8081 }];
  const gate = { enabled: true, run: jest.fn() };

  it('UNKNOWN → HEALTHY when every check passes', async () => {
    const evaluate = jest.fn(async () => ({ status: 'HEALTHY' as const, reasons: [] }));
    const deltas = await computeApplicationHealth(
      [{ id: 'a1', checks, target, execGate: gate }],
      evaluate,
    );
    expect(deltas).toEqual([{ id: 'a1', status: 'HEALTHY', reasons: [] }]);
    expect(evaluate).toHaveBeenCalledTimes(1);
  });

  it('→ UNHEALTHY with the engine\'s critical reasons', async () => {
    const evaluate = jest.fn(async () => ({
      status: 'UNHEALTHY' as const,
      reasons: [{ severity: 'critical' as const, message: 'tcp check failed: 10.0.0.5:8081 — refused' }],
    }));
    const deltas = await computeApplicationHealth(
      [{ id: 'a1', checks, target, execGate: gate }],
      evaluate,
    );
    expect(deltas[0].status).toBe('UNHEALTHY');
    expect(deltas[0].reasons[0].severity).toBe('critical');
  });

  it('recovery: a previously unhealthy app evaluates HEALTHY again (no latching)', async () => {
    const evaluate = jest.fn(async () => ({ status: 'HEALTHY' as const, reasons: [] }));
    const deltas = await computeApplicationHealth(
      [{ id: 'a1', checks, target, execGate: gate }],
      evaluate,
    );
    expect(deltas[0].status).toBe('HEALTHY');
  });

  it('exec gate OFF → exec checks unrunnable (real engine: UNKNOWN + warning)', async () => {
    const deltas = await computeApplicationHealth(
      [
        {
          id: 'a1',
          checks: [{ type: 'exec', command: ['true'] }],
          target,
          execGate: { enabled: false, run: jest.fn() },
        },
      ],
    );
    expect(deltas[0].status).toBe('UNKNOWN');
    expect(deltas[0].reasons[0].message).toContain('exec health disabled');
  });

  it('one app whose evaluation throws does not abort the cycle', async () => {
    const evaluate = jest.fn(async (_checks, t) => {
      if (t.ips[0] === 'bad') throw new Error('boom');
      return { status: 'HEALTHY' as const, reasons: [] };
    });
    const deltas = await computeApplicationHealth(
      [
        { id: 'a1', checks, target: { ips: ['bad'], ports: [] }, execGate: gate },
        { id: 'a2', checks, target, execGate: gate },
      ],
      evaluate,
    );
    expect(deltas).toHaveLength(1);
    expect(deltas[0].id).toBe('a2');
  });
});

describe('healthWriteNeeded', () => {
  it('false when status and reasons are unchanged', () => {
    expect(
      healthWriteNeeded(
        { status: 'HEALTHY', healthReasons: '[]' },
        { status: 'HEALTHY', reasons: [] },
      ),
    ).toBe(false);
  });

  it('true when the status changed', () => {
    expect(
      healthWriteNeeded(
        { status: 'UNKNOWN', healthReasons: '[]' },
        { status: 'HEALTHY', reasons: [] },
      ),
    ).toBe(true);
  });

  it('true when reasons changed even if the status did not', () => {
    expect(
      healthWriteNeeded(
        { status: 'UNKNOWN', healthReasons: '[]' },
        { status: 'UNKNOWN', reasons: [{ severity: 'warning', message: 'tcp check skipped: target has no ip' }] },
      ),
    ).toBe(true);
  });

  it('true when the persisted reasons JSON is malformed', () => {
    expect(
      healthWriteNeeded(
        { status: 'HEALTHY', healthReasons: 'not json' },
        { status: 'HEALTHY', reasons: [] },
      ),
    ).toBe(true);
  });

  it('compares reasons field-by-field (key order in the persisted JSON is irrelevant)', () => {
    expect(
      healthWriteNeeded(
        { status: 'UNHEALTHY', healthReasons: '[{"message":"refused","severity":"critical"}]' },
        { status: 'UNHEALTHY', reasons: [{ severity: 'critical', message: 'refused' }] },
      ),
    ).toBe(false);
  });

  // Task 6 (D1): skip deltas ride the same write path — an app that flipped
  // HEALTHY → stopped container gets exactly ONE UNKNOWN write; a second
  // cycle with unchanged persisted state writes nothing.
  it('skip deltas write once (HEALTHY → UNKNOWN) then nothing when unchanged', () => {
    const skipDelta = {
      status: 'UNKNOWN',
      reasons: [{ severity: 'warning' as const, message: 'container state STOPPED — health checks skipped' }],
    };
    expect(
      healthWriteNeeded({ status: 'HEALTHY', healthReasons: '[]' }, skipDelta),
    ).toBe(true);
    expect(
      healthWriteNeeded(
        { status: 'UNKNOWN', healthReasons: JSON.stringify(skipDelta.reasons) },
        skipDelta,
      ),
    ).toBe(false);
  });
});

// Sanity: the engine itself is exercised end-to-end (http check via injected
// transport) so a wiring regression between the worker core and health.ts is
// caught here, not only in health.test.ts.
describe('engine wiring', () => {
  it('runs the real engine with injected transports', async () => {
    const http = jest.fn(async () => 200);
    const deltas = await computeApplicationHealth(
      [
        {
          id: 'a1',
          checks: [{ type: 'http', url: 'http://{ip}:{port}/status.php', expectStatus: 200 }],
          target: { ips: ['10.0.0.5'], ports: ['8081'] },
          execGate: { enabled: false, run: jest.fn() },
        },
      ],
      (checks, target, execGate) =>
        evaluateHealthChecks(checks, target, execGate, { http }),
    );
    expect(http).toHaveBeenCalledWith('http://10.0.0.5:8081/status.php', 5000);
    expect(deltas[0].status).toBe('HEALTHY');
  });
});