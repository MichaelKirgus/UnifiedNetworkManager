/**
 * StatusBadge.test.tsx — pins for the Devices-list mute affordance
 * (device-health-catalog Task 9): the ` — muted` tooltip suffix on
 * statusReasonsTitle and the hasMutedReasons predicate that gates the
 * VolumeX icon. Pure-function tests — no jsdom, no API mocking needed.
 */
import { describe, expect, it } from 'vitest';
import { hasMutedReasons, statusReasonsTitle } from './StatusBadge';

describe('statusReasonsTitle', () => {
  it('statusReasonsTitle appends " — muted" to muted entries only', () => {
    const title = statusReasonsTitle('degraded', [
      { severity: 'warning', message: 'Pool X is DEGRADED', muted: true },
      { severity: 'warning', message: 'Plain' },
    ]);
    expect(title).toContain('Pool X is DEGRADED — muted');
    expect(title).not.toContain('Plain — muted');
  });

  it('statusReasonsTitle is unchanged for non-muted inputs (existing behavior pinned)', () => {
    // No reasons → null (healthy/unknown badges get no tooltip).
    expect(statusReasonsTitle('ok')).toBeNull();
    expect(statusReasonsTitle('ok', [])).toBeNull();
    // Existing shape: status line first, then `[plugin] message` lines.
    expect(
      statusReasonsTitle('degraded', [
        { pluginName: 'ZFS', severity: 'critical', message: 'pool faulted' },
        { pluginName: null, severity: 'warning', message: 'scrubbing' },
      ])
    ).toBe('degraded\n[ZFS] pool faulted\nscrubbing');
    // muted:false / muted absent must NOT add the suffix.
    expect(
      statusReasonsTitle('degraded', [
        { pluginName: 'ZFS', severity: 'warning', message: 'clean', muted: false },
      ])
    ).toBe('degraded\n[ZFS] clean');
  });
});

describe('hasMutedReasons', () => {
  it('hasMutedReasons is false for null/empty/non-muted, true when any entry is muted', () => {
    expect(hasMutedReasons(null)).toBe(false);
    expect(hasMutedReasons(undefined)).toBe(false);
    expect(hasMutedReasons([])).toBe(false);
    expect(hasMutedReasons([{ muted: false }, {}])).toBe(false);
    expect(hasMutedReasons([{ muted: false }, { muted: true }])).toBe(true);
  });
});