// Focused seam tests for POST /plugin/app-logs (Plan 3 Task 9). Same pattern
// as applications.test.ts: mock the DB module (so the ESM `uuid` inside db.ts
// is never required under Jest's CJS runtime) and drive the exported handler
// seam `ingestAppLogPush` directly with a plain body — no supertest, no live
// server. The ingest queue is mocked so we assert WHAT was enqueued.
jest.mock('uuid', () => ({ v4: () => '11111111-1111-4111-8111-111111111111' }));

const mockAppQuery = { findFirst: jest.fn() };

jest.mock('../db', () => ({
  db: {
    query: {
      applications: mockAppQuery,
    },
  },
  dbTelemetry: {},
  pool: {},
  poolTelemetry: {},
  isTelemetrySplit: () => false,
}));

const mockEnqueueAppLogRows = jest.fn((_rows: unknown[]) => 0);
jest.mock('../appLogs/ingest', () => ({
  enqueueAppLogRows: (rows: unknown[]) => mockEnqueueAppLogRows(rows),
}));

import { ingestAppLogPush } from './internal';

beforeEach(() => {
  jest.clearAllMocks();
  mockAppQuery.findFirst.mockResolvedValue({ id: 'a1', status: 'HEALTHY' });
});

const entry = (over: Record<string, unknown> = {}) => ({ message: 'hello world', ...over });

describe('POST /plugin/app-logs (ingestAppLogPush seam)', () => {
  it('accepts a valid batch: rows enqueued with the application id, NULL device/plugin', async () => {
    const outcome = await ingestAppLogPush({
      applicationId: 'a1',
      entries: [entry({ tsMs: 1797880899000, level: 'error', message: 'boom' }), entry()],
    });
    expect(outcome.status).toBe(201);
    expect(outcome.body).toEqual({ accepted: 2 });
    expect(mockAppQuery.findFirst).toHaveBeenCalled();
    const rows = mockEnqueueAppLogRows.mock.calls[0]![0] as Array<Record<string, unknown>>;
    expect(rows).toHaveLength(2);
    expect(rows[0]).toMatchObject({
      id: '11111111-1111-4111-8111-111111111111',
      tsMs: 1797880899000,
      applicationId: 'a1',
      deviceId: null,
      pluginId: null,
      level: 'error',
      message: 'boom',
      extra: '{}',
    });
    // second entry: tsMs defaults to "now" (a plausible epoch-ms value)
    expect(typeof rows[1]!.tsMs).toBe('number');
    expect(rows[1]!.tsMs as number).toBeGreaterThan(1_700_000_000_000);
  });

  it('normalizes levels via normalizeLevel and coerces bad numerics to null', async () => {
    await ingestAppLogPush({
      applicationId: 'a1',
      entries: [
        entry({ level: 'critical', status: '200', bytes: 'lots', srcIp: 42 }),
        entry({ level: 'CRITICAL-ish' }), // unknown string → info fallback
      ],
    });
    const rows = mockEnqueueAppLogRows.mock.calls[0]![0] as Array<Record<string, unknown>>;
    expect(rows[0]!.level).toBe('error'); // 'critical' is in the error family
    expect(rows[1]!.level).toBe('info');
    expect(rows[0]!.status).toBeNull();
    expect(rows[0]!.bytes).toBeNull();
    expect(rows[0]!.srcIp).toBeNull();
  });

  it('unknown applicationId → 400, nothing enqueued', async () => {
    mockAppQuery.findFirst.mockResolvedValue(undefined);
    const outcome = await ingestAppLogPush({ applicationId: 'nope', entries: [entry()] });
    expect(outcome.status).toBe(400);
    expect(mockEnqueueAppLogRows).not.toHaveBeenCalled();
  });

  it('missing applicationId or non-array entries → 400', async () => {
    expect((await ingestAppLogPush({ entries: [entry()] })).status).toBe(400);
    expect((await ingestAppLogPush({ applicationId: 'a1' })).status).toBe(400);
    expect((await ingestAppLogPush({ applicationId: 'a1', entries: 'nope' })).status).toBe(400);
    expect(mockEnqueueAppLogRows).not.toHaveBeenCalled();
  });

  it('caps batches at 500 entries per request', async () => {
    const entries = Array.from({ length: 600 }, () => entry());
    const outcome = await ingestAppLogPush({ applicationId: 'a1', entries });
    expect(outcome.status).toBe(201);
    expect(outcome.body).toEqual({ accepted: 500 });
    const rows = mockEnqueueAppLogRows.mock.calls[0]![0] as unknown[];
    expect(rows).toHaveLength(500);
  });

  it('caps message at 8 KB and extra at 4 KB', async () => {
    await ingestAppLogPush({
      applicationId: 'a1',
      entries: [
        entry({
          message: 'x'.repeat(20_000),
          extra: { blob: 'y'.repeat(10_000) },
        }),
      ],
    });
    const rows = mockEnqueueAppLogRows.mock.calls[0]![0] as Array<Record<string, unknown>>;
    expect(rows[0]!.message).toHaveLength(8192);
    expect((rows[0]!.extra as string).length).toBeLessThanOrEqual(4096);
  });

  it('serializes extra objects; non-serializable extra falls back to {}', async () => {
    await ingestAppLogPush({
      applicationId: 'a1',
      entries: [
        entry({ extra: { k: 'v' } }),
        entry({ extra: (() => undefined) as unknown }), // functions don't serialize
      ],
    });
    const rows = mockEnqueueAppLogRows.mock.calls[0]![0] as Array<Record<string, unknown>>;
    expect(rows[0]!.extra).toBe('{"k":"v"}');
    expect(rows[1]!.extra).toBe('{}');
  });

  it('skips entries without a usable message', async () => {
    const outcome = await ingestAppLogPush({
      applicationId: 'a1',
      entries: [entry(), { message: '' }, { tsMs: 1 }, null, entry()],
    });
    expect(outcome.status).toBe(201);
    expect(outcome.body).toEqual({ accepted: 2 });
    const rows = mockEnqueueAppLogRows.mock.calls[0]![0] as unknown[];
    expect(rows).toHaveLength(2);
  });

  it('empty batch → 201 with accepted 0, nothing enqueued', async () => {
    const outcome = await ingestAppLogPush({ applicationId: 'a1', entries: [] });
    expect(outcome.status).toBe(201);
    expect(outcome.body).toEqual({ accepted: 0 });
    expect(mockEnqueueAppLogRows).not.toHaveBeenCalled();
  });
});