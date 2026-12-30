/**
 * Unit tests for pickFlowTable (routes/flows.ts).
 *
 * The 5m-vs-1h aggregate-table choice was inlined as nine identical
 * `use5m` pairs across the flows endpoints; it is now this single exported
 * helper next to resolveWindow. These tests pin the exact boundary semantics:
 * a window of AT MOST 31 days (31 * 86_400_000 ms) uses the 5-minute table,
 * anything wider falls back to the hourly table.
 *
 * House pattern (cf. flows.ipHistory.test.ts): uuid ships an ESM entry this
 * jest config cannot require, and the router's module graph reaches db — mock
 * both before importing. pickFlowTable itself is pure; no query assertions.
 */

jest.mock('uuid', () => ({ v4: () => '00000000-0000-4000-8000-000000000000' }));

jest.mock('../db', () => {
  const pool = { query: jest.fn() };
  const db = { query: { devices: { findMany: jest.fn() } }, select: jest.fn() };
  return { pool, db, poolTelemetry: pool, dbTelemetry: db };
});

import { pickFlowTable } from './flows';

const DAY_MS = 86_400_000;
const THIRTY_ONE_DAYS_MS = 31 * DAY_MS;

describe('pickFlowTable', () => {
  it('uses the 5-minute table for windows up to 31 days', () => {
    expect(pickFlowTable(0, THIRTY_ONE_DAYS_MS)).toBe('flow_agg_5m');
    expect(pickFlowTable(0, DAY_MS)).toBe('flow_agg_5m');
    expect(pickFlowTable(0, 0)).toBe('flow_agg_5m'); // empty window
  });

  it('falls back to the hourly table one millisecond past 31 days', () => {
    expect(pickFlowTable(0, THIRTY_ONE_DAYS_MS + 1)).toBe('flow_agg_1h');
  });

  it('uses the hourly table for the full 400-day capped range', () => {
    // resolveWindow clamps ranges to 400 days — the widest window that occurs.
    expect(pickFlowTable(0, 400 * DAY_MS)).toBe('flow_agg_1h');
  });

  it('depends only on the window width, not on absolute timestamps', () => {
    const now = Date.parse('2026-12-25T12:00:00.000Z');
    expect(pickFlowTable(now - THIRTY_ONE_DAYS_MS, now)).toBe('flow_agg_5m');
    expect(pickFlowTable(now - THIRTY_ONE_DAYS_MS - 1, now)).toBe('flow_agg_1h');
  });
});
