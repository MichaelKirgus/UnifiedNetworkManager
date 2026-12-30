import { describe, it, expect } from 'vitest';
import { groupByDevice } from './grouping';

type Row = { pluginId: string; deviceId: string; name: string };

describe('groupByDevice', () => {
  it('groups rows by the pluginId|deviceId composite key', () => {
    const rows: Row[] = [
      { pluginId: 'p1', deviceId: 'd1', name: 'a' },
      { pluginId: 'p1', deviceId: 'd1', name: 'b' },
      { pluginId: 'p1', deviceId: 'd2', name: 'c' },
    ];
    const grouped = groupByDevice(rows, (r) => ({ pluginId: r.pluginId, deviceId: r.deviceId }), (r) => r.name);
    expect(grouped.size).toBe(2);
    expect(grouped.has('p1|d1')).toBe(true);
    expect(grouped.has('p1|d2')).toBe(true);
  });

  it('collects per-group values in row insertion order', () => {
    const rows: Row[] = [
      { pluginId: 'p1', deviceId: 'd1', name: 'first' },
      { pluginId: 'p1', deviceId: 'd1', name: 'second' },
      { pluginId: 'p1', deviceId: 'd1', name: 'third' },
    ];
    const grouped = groupByDevice(rows, (r) => ({ pluginId: r.pluginId, deviceId: r.deviceId }), (r) => r.name);
    expect(Array.from(grouped.get('p1|d1')!.values)).toEqual(['first', 'second', 'third']);
  });

  it('keeps the same deviceId under different pluginIds in separate groups', () => {
    const rows: Row[] = [
      { pluginId: 'p1', deviceId: 'shared', name: 'a' },
      { pluginId: 'p2', deviceId: 'shared', name: 'b' },
    ];
    const grouped = groupByDevice(rows, (r) => ({ pluginId: r.pluginId, deviceId: r.deviceId }), (r) => r.name);
    expect(Array.from(grouped.get('p1|shared')!.values)).toEqual(['a']);
    expect(Array.from(grouped.get('p2|shared')!.values)).toEqual(['b']);
  });

  it('preserves the pluginId and deviceId on each group entry', () => {
    const rows: Row[] = [{ pluginId: 'p1', deviceId: 'd1', name: 'a' }];
    const grouped = groupByDevice(rows, (r) => ({ pluginId: r.pluginId, deviceId: r.deviceId }), (r) => r.name);
    const g = grouped.get('p1|d1')!;
    expect(g.pluginId).toBe('p1');
    expect(g.deviceId).toBe('d1');
  });

  it('supports non-string value types (Mail groups number ids)', () => {
    const rows = [
      { pluginId: 'p1', deviceId: 'd1', id: 1 },
      { pluginId: 'p1', deviceId: 'd1', id: 2 },
    ];
    const grouped = groupByDevice(rows, (r) => ({ pluginId: r.pluginId, deviceId: r.deviceId }), (r) => r.id);
    expect(Array.from(grouped.get('p1|d1')!.values)).toEqual([1, 2]);
  });

  it('returns an empty map for empty input', () => {
    const grouped = groupByDevice([] as Row[], (r) => ({ pluginId: r.pluginId, deviceId: r.deviceId }), (r) => r.name);
    expect(grouped.size).toBe(0);
  });
});
