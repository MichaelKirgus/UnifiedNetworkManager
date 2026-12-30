/**
 * Metric emission + descriptor tests (pure, no server).
 */

import { buildWindowsDescriptors, buildWindowsMetrics } from './monitoring';
import type { InventorySnapshot, MonitorSnapshot, SoftwareInventory } from './types';

function soft(over: Partial<SoftwareInventory> = {}): SoftwareInventory {
  return {
    apps: [
      { name: 'Google Chrome', version: '120.0.6099.109', publisher: 'Google LLC', installDate: '20261101' },
    ],
    os: {
      caption: 'Microsoft Windows 11 Pro',
      version: '10.0.26300',
      build: '26300',
      arch: '64-bit',
      displayVersion: '24H2',
      currentBuild: '26300',
      ubr: '9457',
    },
    ...over,
  };
}

function snap(over: Partial<MonitorSnapshot> = {}): MonitorSnapshot {
  return {
    cpuPercent: 25,
    memTotalKB: 16 * 1024 * 1024, // 16 GiB in KB
    memFreeKB: 8 * 1024 * 1024,
    swapTotalMB: null,
    swapUsedMB: null,
    uptimeSec: 7200,
    hostname: 'DESKTOP-TEST',
    osCaption: 'Microsoft Windows 11 Pro',
    osVersion: '10.0.26300',
    buildNumber: '26300',
    privilege: 'admin',
    counters: {},
    ...over,
  };
}

function inv(over: Partial<InventorySnapshot> = {}): InventorySnapshot {
  return {
    networks: [{ name: 'vEthernet', ip: '10.0.0.5', prefix: 24, version: 'ipv4', mac: 'AABBCCDDEEFF', status: 'Up' }],
    arp: [],
    ndp: [],
    routes: [],
    services: [],
    filesystems: [],
    disks: [],
    pendingReboot: { csvm: false, wua: false, fileRename: false, any: false },
    osCaption: 'Microsoft Windows 11 Pro',
    osVersion: '10.0.26300',
    buildNumber: '26300',
    hostname: 'DESKTOP-TEST',
    uptimeSec: 7200,
    ...over,
  };
}

describe('buildWindowsMetrics', () => {
  it('converts KB/MB to bytes and computes percents', () => {
    const { metrics, health } = buildWindowsMetrics({ hostKey: 'h:5985', snap: snap(), inv: null, updates: null });
    expect(metrics['memory.total']).toBe(16 * 1024 * 1024 * 1024);
    expect(metrics['memory.used']).toBe(8 * 1024 * 1024 * 1024);
    expect(metrics['memory.percent']).toBe(50);
    expect(metrics['cpu.percent']).toBe(25);
    expect(metrics['swap.total']).toBeUndefined(); // no page file → key absent
    expect(health).toBe('ok');
  });

  it('emits swap keys when a page file exists', () => {
    const { metrics } = buildWindowsMetrics({
      hostKey: 'h:5985',
      snap: snap({ swapTotalMB: 4096, swapUsedMB: 1024 }),
      inv: null,
      updates: null,
    });
    expect(metrics['swap.total']).toBe(4096 * 1024 * 1024);
    expect(metrics['swap.used']).toBe(1024 * 1024 * 1024);
    expect(metrics['swap.percent']).toBe(25);
  });

  it('updates: null omits the key, [] emits authoritative empty', () => {
    const a = buildWindowsMetrics({ hostKey: 'h:5985', snap: snap(), inv: null, updates: null });
    expect(a.metrics['updates']).toBeUndefined();
    const b = buildWindowsMetrics({ hostKey: 'h:5985', snap: snap(), inv: null, updates: [] });
    expect(b.metrics['updates']).toEqual([]);
  });

  it('software BOM: null/absent omits installedPackages; present emits OS row + apps', () => {
    const a = buildWindowsMetrics({ hostKey: 'h:5985', snap: snap(), inv: null, updates: null });
    expect(a.metrics['installedPackages']).toBeUndefined();
    const b = buildWindowsMetrics({ hostKey: 'h:5985', snap: snap(), inv: null, updates: null, software: soft() });
    const rows = b.metrics['installedPackages'] as { name: string; ecosystem: string }[];
    expect(Array.isArray(rows)).toBe(true);
    expect(rows[0].name).toBe('windows_11_pro'); // OS row first
    expect(rows[0].ecosystem).toBe('windows');
    expect(rows[1].name).toBe('Google Chrome');
    expect(rows[1].ecosystem).toBe('windows');
  });

  it('pending reboot: 0 is authoritative-none, 1 when any', () => {
    const off = buildWindowsMetrics({ hostKey: 'h:5985', snap: snap(), inv: inv(), updates: null });
    expect(off.metrics['system.rebootPending']).toBe(0);
    const on = buildWindowsMetrics({
      hostKey: 'h:5985',
      snap: snap(),
      inv: inv({ pendingReboot: { csvm: true, wua: false, fileRename: false, any: true } }),
      updates: null,
    });
    expect(on.metrics['system.rebootPending']).toBe(1);
  });

  it('health: cpu+memory missing → warning; full snapshot → ok', () => {
    const warn = buildWindowsMetrics({
      hostKey: 'h:5985',
      snap: snap({ cpuPercent: null, memTotalKB: null, uptimeSec: 10 }),
      inv: null,
      updates: null,
    });
    expect(warn.health).toBe('warning');
    const ok = buildWindowsMetrics({ hostKey: 'h:5985', snap: snap(), inv: null, updates: null });
    expect(ok.health).toBe('ok');
    // NOTE: 'critical' is a route-level verdict (collection threw / no creds);
    // a parsed snapshot always carries identity metrics.
  });

  it('bandwidth: first sample yields nothing, second yields bps', () => {
    const s1 = snap({ counters: { eth0: { rx: 1000, tx: 500 } } });
    const r1 = buildWindowsMetrics({ hostKey: 'h:5985', snap: s1, inv: null, updates: null, nowMs: 1000 });
    expect(r1.metrics['bandwidth.rx']).toBeUndefined(); // cold start
    expect(r1.metrics['traffic']).toEqual({ eth0: { rx: 1000, tx: 500 } });
    const s2 = snap({ counters: { eth0: { rx: 1000 + 12500, tx: 500 + 2500 } } }); // +12500 B/s over 1 s → 100000 bps
    const r2 = buildWindowsMetrics({ hostKey: 'h:5985', snap: s2, inv: null, updates: null, nowMs: 2000 });
    expect(r2.metrics['bandwidth.rx']).toBe(100000);
    expect(r2.metrics['bandwidth.tx']).toBe(20000);
  });
});

describe('buildWindowsDescriptors', () => {
  it('descriptors match the emitted metric types', () => {
    const { metrics } = buildWindowsMetrics({
      hostKey: 'h:5985',
      snap: snap({ counters: { eth0: { rx: 1, tx: 2 } } }),
      inv: inv(),
      updates: [],
    });
    const ds = buildWindowsDescriptors(metrics);
    const byKey = new Map(ds.map((d) => [d.key, d]));
    expect(byKey.get('cpu.percent')?.visualization).toBe('gauge');
    expect(byKey.get('memory.used')?.visualization).toBe('text');
    expect(byKey.get('memory.used')?.format).toBe('bytes');
    expect(byKey.get('networks')?.type).toBe('string'); // tables use type 'string'
    expect(byKey.get('networks')?.visualization).toBe('table');
    expect(byKey.get('traffic')?.visualization).toBe('table');
    expect(byKey.get('system.swVersion')?.visualization).toBe('text');
    // updates has no descriptor (API handles the key specially) — parity with generic-ssh
    expect(byKey.has('updates')).toBe(false);
  });

  it('dedupes keys', () => {
    const ds = buildWindowsDescriptors({ 'cpu.percent': 1, 'cpu.percent ': 2 });
    expect(ds.filter((d) => d.key === 'cpu.percent')).toHaveLength(1);
  });

  it('fallback: unknown numeric metrics become text cards', () => {
    const ds = buildWindowsDescriptors({ somethingCustom: 42 });
    expect(ds[0]).toMatchObject({ key: 'somethingCustom', visualization: 'text', group: 'Other' });
  });
});