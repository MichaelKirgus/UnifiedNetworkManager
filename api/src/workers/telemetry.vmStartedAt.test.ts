/**
 * vms.startedAt derivation — vendor-reported uptime vs. UNM-observed transitions.
 *
 * The VMs page computes uptime = now − startedAt. Historically the telemetry
 * worker stamped startedAt with UNM's own first-RUNNING-observation, so
 * netcup SCP VMs (which DO report real uptime via uptimeInSeconds) showed
 * "time since UNM first inventoried them" instead of the VM's actual boot
 * time. deriveVmStartedAt is the pure core of that ingestion:
 *
 *   - plausible vendor uptime  → boot instant derived from collection time
 *   - implausible/absent       → UNM-observed contract (same as containers):
 *                                keep prev stamp while continuously RUNNING,
 *                                stamp on fresh transition / first observation,
 *                                clear outside RUNNING.
 *
 * Pure function — no DB, no timers. The module-graph mocks below only exist
 * so importing telemetry.ts doesn't drag in real transports (house pattern,
 * cf. telemetry.statusHardening.test.ts).
 */

// uuid v14 ships an ESM node entry jest cannot require (house pattern).
jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));

jest.mock('../db', () => {
  const db = {
    query: {
      devices: { findFirst: jest.fn(), findMany: jest.fn() },
      devicePlugins: { findMany: jest.fn() },
      plugins: { findMany: jest.fn() },
      deviceIps: { findMany: jest.fn() },
    },
    insert: jest.fn(),
    update: jest.fn(),
    delete: jest.fn(),
  };
  // Split-DB alias: tests key assertions on the same stub object.
  return { pool: { query: jest.fn() }, db, dbTelemetry: db };
});
jest.mock('../utils/pluginHttp', () => ({ pluginAxios: jest.fn() }));
jest.mock('../secretsProvider', () => ({
  getSecret: jest.fn(),
  getSecretFresh: jest.fn(),
}));
jest.mock('../pluginSettings', () => ({
  getEffectiveSettings: jest.fn(),
  settingsHeaders: jest.fn(),
}));
jest.mock('../notifications', () => ({
  deviceStatusDedupeKey: jest.fn((id: string, s: string) => `${id}:${s}`),
  emitNotification: jest.fn(),
  resolveNotificationsByDedupeKeys: jest.fn(),
  statusToSeverity: jest.fn((s: string) =>
    s === 'offline' ? 'critical' : s === 'online' || s === 'unknown' ? null : 'warning'
  ),
}));
jest.mock('./automations', () => ({
  onDeviceStatusTransition: jest.fn(),
  onUpdateTransitions: jest.fn(),
}));
jest.mock('../automations/engine', () => ({ diffUpdateTransitions: jest.fn() }));
jest.mock('./trigger', () => ({
  registerWorkerTrigger: jest.fn(),
  unregisterWorkerTrigger: jest.fn(),
}));
jest.mock('./stats', () => ({
  initWorker: jest.fn(),
  recordSkippedTelemetryBeat: jest.fn(),
  recordTelemetryCycle: jest.fn(),
  recordTelemetryPoll: jest.fn(),
  trackBeat: jest.fn(),
  setLeaderState: jest.fn(),
  getWorkerRuntimes: jest.fn(),
  getEvents: jest.fn(),
  getPostgresStats: jest.fn(),
  telemetryStats: {
    cyclesCompleted: 0,
    cyclesSkippedOverlap: 0,
    devicesPolledLastCycle: 0,
    assignmentsPolledLastCycle: 0,
    lastCycleDurationMs: null,
    pollsInFlight: 0,
    pollsPerMinute: 0,
    overdueWaiting: 0,
    lastPollDurationMs: null,
    pollsSkippedInfra: 0,
    persistFailures: 0,
  },
}));

import { deriveVmStartedAt } from './telemetry';

const COLLECTED = '2026-12-28T12:00:00.000Z';

describe('deriveVmStartedAt — vendor-reported uptime wins', () => {
  it('derives the boot instant from vendor uptime (first observation)', () => {
    expect(
      deriveVmStartedAt({ state: 'RUNNING', vendorUptimeSeconds: 3600, collectedAt: COLLECTED, prev: undefined })
    ).toBe('2026-12-28T11:00:00.000Z');
  });

  it('uptime 0 → boot == collection time', () => {
    expect(
      deriveVmStartedAt({ state: 'RUNNING', vendorUptimeSeconds: 0, collectedAt: COLLECTED, prev: undefined })
    ).toBe(COLLECTED);
  });

  it('recomputes from THIS poll while continuously RUNNING (reboot self-correction, not the stale prev stamp)', () => {
    const prev = { state: 'RUNNING', startedAt: '2020-01-01T00:00:00.000Z' };
    expect(
      deriveVmStartedAt({ state: 'RUNNING', vendorUptimeSeconds: 60, collectedAt: COLLECTED, prev })
    ).toBe('2026-12-28T11:59:00.000Z');
  });

  it('sub-second precision preserved (ms math)', () => {
    expect(
      deriveVmStartedAt({ state: 'RUNNING', vendorUptimeSeconds: 1.5, collectedAt: COLLECTED, prev: undefined })
    ).toBe('2026-12-28T11:59:58.500Z');
  });
});

describe('deriveVmStartedAt — implausible vendor uptime falls back to the UNM-observed contract', () => {
  const bad: Array<[string, unknown]> = [
    ['negative', -1],
    ['NaN', NaN],
    ['Infinity', Infinity],
    ['string', '3600'],
    ['object', {}],
    ['ms-confusion 1e9 (31.7y as seconds)', 1e9],
    ['beyond 30y cap', 30 * 365.25 * 24 * 3600 + 1],
    ['huge 1e15 (Date-range overflow)', 1e15],
  ];
  it.each(bad)('%s → first observation stamps collectedAt', (_label, badValue) => {
    expect(
      deriveVmStartedAt({ state: 'RUNNING', vendorUptimeSeconds: badValue, collectedAt: COLLECTED, prev: undefined })
    ).toBe(COLLECTED);
  });
  it.each(bad)('%s → continuous RUNNING keeps the prev stamp', (_label, badValue) => {
    const prev = { state: 'RUNNING', startedAt: '2026-01-01T00:00:00.000Z' };
    expect(
      deriveVmStartedAt({ state: 'RUNNING', vendorUptimeSeconds: badValue, collectedAt: COLLECTED, prev })
    ).toBe('2026-01-01T00:00:00.000Z');
  });
  it('invalid collectedAt + vendor uptime → fallback, never throws', () => {
    expect(() =>
      deriveVmStartedAt({ state: 'RUNNING', vendorUptimeSeconds: 3600, collectedAt: 'not-a-date', prev: undefined })
    ).not.toThrow();
  });
});

describe('deriveVmStartedAt — UNM-observed contract unchanged for plugins without vendor uptime', () => {
  it('first RUNNING observation → collectedAt', () => {
    expect(
      deriveVmStartedAt({ state: 'RUNNING', vendorUptimeSeconds: null, collectedAt: COLLECTED, prev: undefined })
    ).toBe(COLLECTED);
  });
  it('undefined vendor uptime (field absent) → collectedAt', () => {
    expect(
      deriveVmStartedAt({ state: 'RUNNING', vendorUptimeSeconds: undefined, collectedAt: COLLECTED, prev: undefined })
    ).toBe(COLLECTED);
  });
  it('continuous RUNNING → keeps prev stamp', () => {
    const prev = { state: 'RUNNING', startedAt: '2026-01-01T00:00:00.000Z' };
    expect(
      deriveVmStartedAt({ state: 'RUNNING', vendorUptimeSeconds: null, collectedAt: COLLECTED, prev })
    ).toBe('2026-01-01T00:00:00.000Z');
  });
  it('fresh transition (prev not RUNNING) → collectedAt', () => {
    const prev = { state: 'STOPPED', startedAt: null };
    expect(
      deriveVmStartedAt({ state: 'RUNNING', vendorUptimeSeconds: null, collectedAt: COLLECTED, prev })
    ).toBe(COLLECTED);
  });
  it('prev RUNNING but startedAt null → collectedAt', () => {
    const prev = { state: 'RUNNING', startedAt: null };
    expect(
      deriveVmStartedAt({ state: 'RUNNING', vendorUptimeSeconds: null, collectedAt: COLLECTED, prev })
    ).toBe(COLLECTED);
  });
  it('non-RUNNING states → null, even with vendor uptime', () => {
    for (const state of ['STOPPED', 'SUSPENDED', 'PAUSED', 'ERROR', 'UNKNOWN']) {
      expect(
        deriveVmStartedAt({ state, vendorUptimeSeconds: 3600, collectedAt: COLLECTED, prev: undefined })
      ).toBeNull();
    }
  });
});