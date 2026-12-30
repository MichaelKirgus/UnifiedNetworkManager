/**
 * Unit tests for the daily RANGE-partition helpers shared by db.ts bootstrap
 * and the security_events retention sweep. Pure functions — the exact DDL
 * text is pinned here because it is interpolated into SQL (house precedent:
 * retentionSweep.test.ts pins the batched-delete statement).
 */

import {
  DAY_MS,
  utcDayStartMs,
  dailyPartitionName,
  dailyPartitionDDL,
  partitionEndMs,
  partitionNameDayStartMs,
  isoDayBounds,
  dailyPartitionDDLText,
  defaultPartitionDDLText,
} from './partitioning';

describe('utcDayStartMs', () => {
  it('floors an instant to UTC midnight', () => {
    expect(utcDayStartMs(Date.UTC(2026, 11, 15, 14, 32, 5, 123))).toBe(Date.UTC(2026, 11, 15));
    expect(utcDayStartMs(new Date(Date.UTC(2026, 0, 1, 0, 0, 0, 999)))).toBe(Date.UTC(2026, 0, 1));
  });
});

describe('dailyPartitionName', () => {
  it('encodes the UTC day as a YYYYMMDD suffix', () => {
    expect(dailyPartitionName('security_events', Date.UTC(2026, 11, 5))).toBe('security_events_20261205');
    expect(dailyPartitionName('security_events', Date.UTC(2026, 0, 1))).toBe('security_events_20260101');
  });
});

describe('dailyPartitionDDL', () => {
  it('builds the exact PARTITION OF statement with epoch-ms bounds', () => {
    const from = Date.UTC(2026, 11, 15);
    expect(dailyPartitionDDL('security_events', from)).toBe(
      `CREATE TABLE IF NOT EXISTS security_events_20261215 ` +
        `PARTITION OF security_events FOR VALUES FROM (${from}) TO (${from + DAY_MS})`
    );
  });
});

describe('partitionEndMs', () => {
  it('is the start plus exactly one day', () => {
    expect(partitionEndMs(Date.UTC(2026, 11, 15))).toBe(Date.UTC(2026, 11, 16));
  });
});

describe('isoDayBounds', () => {
  it('produces ISO-8601 string bounds for a UTC day', () => {
    expect(isoDayBounds(utcDayStartMs(Date.UTC(2027, 0, 1)))).toEqual({
      from: '2027-01-01T00:00:00.000Z',
      to: '2027-01-02T00:00:00.000Z',
    });
  });

  it('handles a leap day (2028-02-29) via Date math, not hand-rolled arithmetic', () => {
    expect(isoDayBounds(utcDayStartMs(Date.UTC(2028, 1, 29)))).toEqual({
      from: '2028-02-29T00:00:00.000Z',
      to: '2028-03-01T00:00:00.000Z',
    });
  });
});

describe('dailyPartitionDDLText', () => {
  it('builds the exact PARTITION OF statement with quoted ISO-string bounds', () => {
    const dayStart = utcDayStartMs(Date.UTC(2027, 0, 1));
    expect(dailyPartitionDDLText('telemetry', dayStart)).toBe(
      "CREATE TABLE IF NOT EXISTS telemetry_20270101 PARTITION OF telemetry " +
        "FOR VALUES FROM ('2027-01-01T00:00:00.000Z') TO ('2027-01-02T00:00:00.000Z')"
    );
  });
});

describe('defaultPartitionDDLText', () => {
  it('builds the exact default-partition statement', () => {
    expect(defaultPartitionDDLText('telemetry')).toBe(
      'CREATE TABLE IF NOT EXISTS telemetry_default PARTITION OF telemetry DEFAULT'
    );
  });
});

describe('partitionNameDayStartMs', () => {
  it('parses the day start back out of a well-formed daily partition name', () => {
    expect(partitionNameDayStartMs('security_events', 'security_events_20261205')).toBe(Date.UTC(2026, 11, 5));
  });

  it('returns null for anything that is not a daily partition of the table', () => {
    expect(partitionNameDayStartMs('security_events', 'security_events_default')).toBeNull();
    expect(partitionNameDayStartMs('security_events', 'security_events_pre_partition')).toBeNull();
    expect(partitionNameDayStartMs('security_events', 'other_table_20261205')).toBeNull();
  });

  it('rejects malformed or impossible date suffixes instead of rolling them over', () => {
    // month 13, Feb 30, short suffix — Date.UTC would silently roll these over
    // into the next month; the helper must validate the round-trip.
    expect(partitionNameDayStartMs('security_events', 'security_events_20261301')).toBeNull();
    expect(partitionNameDayStartMs('security_events', 'security_events_20260230')).toBeNull();
    expect(partitionNameDayStartMs('security_events', 'security_events_2026120')).toBeNull();
  });
});