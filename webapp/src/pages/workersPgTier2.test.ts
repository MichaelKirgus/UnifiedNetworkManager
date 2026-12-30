import { describe, expect, test } from 'vitest';
import { tier2MirrorNames } from './workersPgTier2';
import type { PostgresTableStat } from '../api/client';

/** Minimal fixture — tier2MirrorNames only reads name + approxRows. */
const tbl = (name: string, approxRows: number): PostgresTableStat => ({
  name,
  approxRows,
  totalSizeBytes: approxRows * 100,
  totalSizePretty: `${approxRows} rows`,
});

describe('tier2MirrorNames — core tables whose data lives on tier-2', () => {
  test('marks a core table as a mirror when core is empty and tier-2 has rows', () => {
    const names = tier2MirrorNames([tbl('telemetry', 0)], [tbl('telemetry', 3768362)]);
    expect(names.has('telemetry')).toBe(true);
  });

  test('excludes a core table that already has rows', () => {
    const names = tier2MirrorNames([tbl('users', 42)], [tbl('users', 99)]);
    expect(names.has('users')).toBe(false);
  });

  test('excludes a core table when the tier-2 same-name table is also empty', () => {
    const names = tier2MirrorNames([tbl('radacct', 0)], [tbl('radacct', 0)]);
    expect(names.has('radacct')).toBe(false);
  });

  test('excludes a core table with no tier-2 counterpart', () => {
    const names = tier2MirrorNames([tbl('devices', 0)], [tbl('telemetry', 10)]);
    expect(names.has('devices')).toBe(false);
  });

  test('returns an empty set when tier-2 stats are absent (single-instance mode)', () => {
    const names = tier2MirrorNames([tbl('telemetry', 0)], undefined);
    expect(names.size).toBe(0);
  });

  test('returns an empty set for empty table lists', () => {
    expect(tier2MirrorNames([], []).size).toBe(0);
  });
});
