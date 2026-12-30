/**
 * C1 regression test (final fix wave): serializeRun must pass through the
 * `warning` column. The run-history warning feature (schema.ts warning column
 * → workers/automations.ts persist → Automations.tsx render) was dead
 * end-to-end because the serializer's explicit field list omitted `warning`,
 * so `run.warning` was always undefined in the browser.
 *
 * Unit test of the exported serializeRun seam (minimum-diff equivalent of the
 * dnsZones house pattern — the serializer is pure, no req/res needed).
 *
 * Mocks: ../db is mocked so the ESM `uuid` package inside db.ts is never
 * required under Jest's CJS runtime; ../workers/automations and
 * ../secretsProvider are stubbed to keep the router's module graph light.
 */
jest.mock('uuid', () => ({ v4: () => '33333333-3333-3333-3333-333333333333' }));

jest.mock('../db', () => ({
  db: {
    insert: jest.fn(),
    select: jest.fn(),
    update: jest.fn(),
    delete: jest.fn(),
    query: {},
  },
  pool: { query: jest.fn(), connect: jest.fn() },
  poolTelemetry: { query: jest.fn() },
  // db.ts exports these as module-level constants — the mock must match.
  isTelemetrySplit: false,
  DEFAULT_CONNECTION_TIMEOUT_MS: 5000,
  DEFAULT_POOL_MAX: 20,
}));
jest.mock('../auth/middleware', () => ({
  requireAuth: (_req: unknown, _res: unknown, next: () => void) => next(),
  requirePermission: () => (_req: unknown, _res: unknown, next: () => void) => next(),
}));
jest.mock('../workers/automations', () => ({
  dryRunRule: jest.fn(),
  fireRule: jest.fn(),
  invalidateRulesCache: jest.fn(),
  manualTriggerRule: jest.fn(),
  scanLogMatches: jest.fn(),
  seedPendingUpdateWindows: jest.fn(),
}));
jest.mock('../secretsProvider', () => ({
  deleteSecret: jest.fn(),
}));

import { serializeRun } from './automations';

const baseRow = {
  id: 'run-1',
  automationId: 'auto-1',
  firedAt: '2026-12-29T00:00:00.000Z',
  triggerType: 'schedule',
  context: '{}',
  status: 'succeeded',
  error: null,
  planIds: '[]',
};

describe('serializeRun — warning passthrough (C1)', () => {
  it('serializes a row carrying a warning with the exact warning value', () => {
    const out = serializeRun({
      ...baseRow,
      warning: 'retention policy no longer exists; backups kept forever',
    });
    expect(out.warning).toBe('retention policy no longer exists; backups kept forever');
  });

  it('serializes a row with warning: null as warning: null', () => {
    const out = serializeRun({ ...baseRow, warning: null });
    expect(out.warning).toBe(null);
  });
});